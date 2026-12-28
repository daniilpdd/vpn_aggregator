mod update;

use crate::{pins, run, sha256};
use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, File},
    io::{self, Cursor, Read, Write},
    path::{Component, Path, PathBuf},
    process::Command,
    time::Duration,
};
use winreg::{RegKey, enums::HKEY_LOCAL_MACHINE};
use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};

const PROTON: &str =
    "https://raw.githubusercontent.com/ProtonVPN/win-app/52b9967ae9b196117adce7a52774dc148672b72c";
const WG_URL: &str = "https://download.wireguard.com/wireguard-nt/wireguard-nt-1.1.zip";
const WG_ZIP: &str = "DCEB30A9BC4BE48CCE0F74160FC88A585A2C2627366E8F846FC6658F9038DACE";
const INF_LF: &str = "96D0C5AC0114BB2EFA31EC435F1EAA62438B45E9B0CCC9E39F3426DAF30066D5";
const LICENSE: &str = "8B1BA204BB69A0ADE2BFCF65EF294A920F6BB361B317DBA43C7EF29D96332B9B";
const SOURCES: &str = include_str!("../../installer/driver-source.sha256");
const CACHE: &str = "target/native";
const SYS: &str = "ProtonVPN.CalloutDriver.sys";
const INF: &str = "ProtonVPN.CalloutDriver.inf";
const CAT: &str = "protonvpn.calloutdriver.cat";
pub(super) const DRIVER_FILES: [(&str, &str); 3] =
    [(SYS, pins::SYS), (CAT, pins::CAT), (INF, INF_LF)];
const SOURCE_ZIP: &str = "ProtonVPN.CalloutDriver-source.zip";

#[derive(clap::Subcommand)]
pub enum Action {
    /// Проверить кеш и готовый комплект без загрузок и перезаписи
    Verify,
    /// Скачать выбранные версии во временный каталог и показать изменения SHA-256
    Update(update::Options),
}

pub fn deps(action: Option<Action>) -> Result<()> {
    let tool = sign_tool()?;
    match action {
        Some(Action::Update(options)) => update::run(options, &tool)?,
        None => {
            let stage = prepare(&tool)?;
            println!("Зависимости проверены: {}", stage.display());
        }
        Some(Action::Verify) => {
            verify_cache(Path::new(CACHE), &tool).context("Проверьте кеш и комплект в target/native. Для подготовки выполните cargo xtask deps")?;
            println!("Кеш, комплект, исходники и подписи проверены.");
        }
    }
    Ok(())
}

pub(super) fn source_files() -> Result<Vec<(&'static str, &'static str)>> {
    let mut files: Vec<(&str, &str)> = Vec::new();
    for line in SOURCES.lines() {
        let (digest, name) = line
            .split_once("  ")
            .context("Ошибка формата driver-source.sha256")?;
        ensure!(
            digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()),
            "Неверная SHA-256 исходника {name}"
        );
        ensure!(
            !name.is_empty()
                && !name.contains([':', '\\'])
                && name.split('/').all(|part| !part.is_empty()
                    && !part.ends_with(['.', ' '])
                    && matches!(
                        Path::new(part).components().next(),
                        Some(Component::Normal(_))
                    ))
                && !files.iter().any(|(_, old)| old.eq_ignore_ascii_case(name)),
            "Недопустимый или повторный путь исходника {name}"
        );
        files.push((digest, name));
    }
    ensure!(!files.is_empty(), "Пустой список исходников драйвера");
    Ok(files)
}

pub fn sign_tool() -> Result<PathBuf> {
    let kits: String = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"SOFTWARE\Microsoft\Windows Kits\Installed Roots")
        .context("Не найден Windows SDK")?
        .get_value("KitsRoot10")?;
    fs::read_dir(Path::new(&kits).join("bin"))?
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let name = entry.file_name();
            let version = name
                .to_str()?
                .strip_prefix("10.")?
                .split('.')
                .map(str::parse::<u32>)
                .collect::<Result<Vec<_>, _>>()
                .ok()?;
            let tool = entry.path().join("x64/signtool.exe");
            tool.is_file().then_some((version, tool))
        })
        .max()
        .map(|(_, tool)| tool)
        .context("Установите компонент Windows SDK Signing Tools")
}

fn verify(name: &Path, bytes: &[u8], expected: &str) -> Result<()> {
    ensure!(
        sha256(bytes)? == expected,
        "Неверная SHA-256 для {}",
        name.display()
    );
    Ok(())
}

fn pinned(path: &Path, url: &str, digest: &str) -> Result<Vec<u8>> {
    if path.try_exists()? {
        let bytes = fs::read(path)?;
        verify(path, &bytes, digest)?;
        return Ok(bytes);
    }
    println!("Загрузка {}", path.display());
    let bytes = download(url)?;
    verify(path, &bytes, digest)?;
    let parent = path.parent().context("Нет каталога кеша")?;
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(&bytes)?;
    tmp.persist(path)?;
    Ok(bytes)
}

fn download(url: &str) -> Result<Vec<u8>> {
    let mut response = ureq::get(url)
        .config()
        .https_only(true)
        .timeout_global(Some(Duration::from_secs(120)))
        .build()
        .call()
        .with_context(|| format!("Не удалось загрузить {url}"))?;
    ensure!(response.status() == 200, "Неполный ответ от {url}");
    let bytes = response
        .body_mut()
        .with_config()
        .limit(32 * 1024 * 1024)
        .read_to_vec()?;
    Ok(bytes)
}

fn wireguard(cache: &Path, stage: &Path) -> Result<()> {
    let data = pinned(&cache.join("wg.zip"), WG_URL, WG_ZIP)?;
    let mut zip = ZipArchive::new(Cursor::new(data))?;
    let mut dll = Vec::new();
    zip.by_name("wireguard-nt/bin/amd64/wireguard.dll")?
        .read_to_end(&mut dll)?;
    let dest = stage.join("wireguard.dll");
    verify(&dest, &dll, pins::DLL_HASH)?;
    fs::write(dest, dll)?;
    io::copy(
        &mut zip.by_name("wireguard-nt/LICENSE.txt")?,
        &mut File::create(stage.join("LICENSE-WireGuardNT.txt"))?,
    )?;
    Ok(())
}

fn driver(cache: &Path, dir: &Path, sign_tool: &Path) -> Result<()> {
    for (name, digest) in DRIVER_FILES {
        let url = format!("{PROTON}/Setup/Native/x64/{name}");
        let mut bytes = pinned(&cache.join(name), &url, digest)?;
        if name == INF {
            bytes = signed_inf(bytes)?;
            verify(&dir.join(INF), &bytes, pins::INF)?;
        }
        fs::write(dir.join(name), bytes)?;
    }
    verify_catalog(dir, sign_tool)
}

fn signed_inf(bytes: Vec<u8>) -> Result<Vec<u8>> {
    Ok(String::from_utf8(bytes)?
        .replace("\r\n", "\n")
        .replace('\n', "\r\n")
        .into_bytes())
}

fn verify_catalog(dir: &Path, sign_tool: &Path) -> Result<()> {
    // Одной подписи CAT недостаточно. Проверяем оба файла по каталогу.
    for member in [INF, SYS] {
        run(Command::new(sign_tool)
            .args(["verify", "/kp", "/c"])
            .arg(dir.join(CAT))
            .arg(dir.join(member)))?;
    }
    Ok(())
}

pub fn verify_signatures(bundle: &Path, sign_tool: &Path) -> Result<()> {
    for file in [
        "wireguard.dll",
        "wfp/ProtonVPN.CalloutDriver.sys",
        "wfp/protonvpn.calloutdriver.cat",
    ] {
        run(Command::new(sign_tool)
            .args(["verify", "/pa"])
            .arg(bundle.join(file)))?;
    }
    Ok(())
}

fn sources(cache: &Path, stage: &Path) -> Result<()> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    for (digest, name) in source_files()? {
        let url = format!("{PROTON}/src/ProtonVPN.CalloutDriver/{name}");
        let bytes = pinned(&cache.join("driver-source").join(name), &url, digest)?;
        zip.start_file(name, SimpleFileOptions::default())?;
        zip.write_all(&bytes)?;
    }
    fs::write(stage.join(SOURCE_ZIP), zip.finish()?.into_inner())?;
    let license = pinned(
        &cache.join("LICENSE-Proton"),
        &format!("{PROTON}/LICENSE"),
        LICENSE,
    )?;
    fs::write(stage.join("LICENSE-Proton.txt"), license)?;
    Ok(())
}

pub fn prepare(sign_tool: &Path) -> Result<PathBuf> {
    prepare_in(Path::new(CACHE), sign_tool)
}

fn prepare_in(cache: &Path, sign_tool: &Path) -> Result<PathBuf> {
    let stage = cache.join("bundle");
    fs::create_dir_all(stage.join("wfp"))?;
    wireguard(cache, &stage)?;
    driver(cache, &stage.join("wfp"), sign_tool)?;
    sources(cache, &stage)?;
    fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../README.md"),
        stage.join("README.md"),
    )?;
    Ok(stage)
}

fn checked_file(path: &Path, expected: &str) -> Result<File> {
    use std::io::Seek;
    let mut file =
        File::open(path).with_context(|| format!("Не удалось открыть {}", path.display()))?;
    ensure!(
        sha256(&mut file)? == expected,
        "Неверная SHA-256 для {}",
        path.display()
    );
    file.rewind()?;
    Ok(file)
}

fn verify_sources(cache: &Path, path: &Path, entries: &[(&str, &str)]) -> Result<()> {
    let file = File::open(path).with_context(|| format!("Нет {}", path.display()))?;
    let mut zip = ZipArchive::new(file)?;
    ensure!(zip.len() == entries.len(), "Неверный состав {SOURCE_ZIP}");
    for &(digest, name) in entries {
        let file = checked_file(&cache.join(name), digest)?;
        let mut member = zip
            .by_name(name)
            .with_context(|| format!("Нет {name} в {SOURCE_ZIP}"))?;
        let size = file.metadata()?.len();
        ensure!(
            member.size() == size && sha256((&mut member).take(size + 1))? == digest,
            "Изменён {name} в {SOURCE_ZIP}"
        );
    }
    Ok(())
}

fn verify_cache(cache: &Path, tool: &Path) -> Result<()> {
    let stage = cache.join("bundle");
    let wfp = stage.join("wfp");
    let mut zip = ZipArchive::new(checked_file(&cache.join("wg.zip"), WG_ZIP)?)?;
    let license = sha256(zip.by_name("wireguard-nt/LICENSE.txt")?)?;
    checked_file(&stage.join("LICENSE-WireGuardNT.txt"), &license)?;
    ensure!(
        sha256(zip.by_name("wireguard-nt/bin/amd64/wireguard.dll")?)? == pins::DLL_HASH,
        "Неверная DLL в wg.zip"
    );
    checked_file(&stage.join("wireguard.dll"), pins::DLL_HASH)?;
    for (name, digest) in DRIVER_FILES {
        checked_file(&cache.join(name), digest)?;
        checked_file(
            &wfp.join(name),
            if name == INF { pins::INF } else { digest },
        )?;
    }
    checked_file(&cache.join("LICENSE-Proton"), LICENSE)?;
    checked_file(&stage.join("LICENSE-Proton.txt"), LICENSE)?;
    verify_sources(
        &cache.join("driver-source"),
        &stage.join(SOURCE_ZIP),
        &source_files()?,
    )?;
    verify_catalog(&wfp, tool)?;
    verify_signatures(&stage, tool)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "Загружает зависимости по HTTPS и запускает SignTool"]
    fn live_dependencies() -> Result<()> {
        let cache = tempfile::tempdir()?;
        let tool = sign_tool()?;
        prepare_in(cache.path(), &tool)?;
        verify_cache(cache.path(), &tool)?;
        Ok(())
    }

    #[test]
    fn verification_never_repairs_missing_or_corrupt_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        assert!(verify_cache(root, Path::new("unused")).is_err());
        assert_eq!(fs::read_dir(root)?.count(), 0);
        let path = root.join(SOURCE_ZIP);
        let file = root.join("source");
        let digest = sha256(&b"abc"[..])?;
        let check = || verify_sources(root, &path, &[(&digest, "source")]);
        let write_zip = |data: &[u8]| -> Result<()> {
            let mut out = ZipWriter::new(File::create(&path)?);
            out.start_file("source", SimpleFileOptions::default())?;
            out.write_all(data)?;
            out.finish()?;
            Ok(())
        };
        write_zip(b"abc")?;
        assert!(check().is_err() && !file.exists());
        fs::write(&file, b"abc")?;
        check()?;
        fs::write(&file, b"bad")?;
        assert!(check().is_err());
        assert_eq!(fs::read(&file)?, b"bad");
        fs::write(&file, b"abc")?;
        write_zip(b"bad")?;
        assert!(check().is_err());
        Ok(())
    }

    #[test]
    fn cached_files_are_rechecked_before_use() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("cached");
        let digest = "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD";
        fs::write(&file, b"abc")?;
        assert_eq!(pinned(&file, "", digest)?, b"abc");
        fs::write(&file, b"bad")?;
        assert!(
            pinned(&file, "", digest)
                .unwrap_err()
                .to_string()
                .contains("SHA-256")
        );
        Ok(())
    }
}
