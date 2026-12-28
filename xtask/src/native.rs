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
    verify(path, &bytes, digest)?;
    let parent = path.parent().context("Нет каталога кеша")?;
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(&bytes)?;
    tmp.persist(path)?;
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
    let sys = "ProtonVPN.CalloutDriver.sys";
    let inf = "ProtonVPN.CalloutDriver.inf";
    let cat = "protonvpn.calloutdriver.cat";
    for (name, digest) in [(sys, pins::SYS), (cat, pins::CAT), (inf, INF_LF)] {
        let url = format!("{PROTON}/Setup/Native/x64/{name}");
        let mut bytes = pinned(&cache.join(name), &url, digest)?;
        if name == inf {
            bytes = String::from_utf8(bytes)?.replace('\n', "\r\n").into_bytes();
            verify(&dir.join(inf), &bytes, pins::INF)?;
        }
        fs::write(dir.join(name), bytes)?;
    }
    // Одной подписи CAT недостаточно. Проверяем оба файла по каталогу.
    for member in [inf, sys] {
        run(Command::new(sign_tool)
            .args(["verify", "/kp", "/c"])
            .arg(dir.join(cat))
            .arg(dir.join(member)))?;
    }
    Ok(())
}

fn sources(cache: &Path, stage: &Path) -> Result<()> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    for line in SOURCES.lines() {
        let (digest, name) = line
            .split_once("  ")
            .context("Ошибка формата driver-source.sha256")?;
        ensure!(
            !name.is_empty()
                && Path::new(name)
                    .components()
                    .all(|c| matches!(c, Component::Normal(_))),
            "Недопустимый путь исходника {name}"
        );
        let url = format!("{PROTON}/src/ProtonVPN.CalloutDriver/{name}");
        let bytes = pinned(&cache.join("driver-source").join(name), &url, digest)?;
        zip.start_file(name, SimpleFileOptions::default())?;
        zip.write_all(&bytes)?;
    }
    fs::write(
        stage.join("ProtonVPN.CalloutDriver-source.zip"),
        zip.finish()?.into_inner(),
    )?;
    let license = pinned(
        &cache.join("LICENSE-Proton"),
        &format!("{PROTON}/LICENSE"),
        LICENSE,
    )?;
    fs::write(stage.join("LICENSE-Proton.txt"), license)?;
    Ok(())
}

pub fn prepare(sign_tool: &Path) -> Result<PathBuf> {
    prepare_in(Path::new("target/native"), sign_tool)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "Загружает зависимости по HTTPS и запускает SignTool"]
    fn live_dependencies() -> Result<()> {
        let cache = tempfile::tempdir()?;
        let stage = prepare_in(cache.path(), &sign_tool()?)?;
        let mut zip = ZipArchive::new(File::open(
            stage.join("ProtonVPN.CalloutDriver-source.zip"),
        )?)?;
        assert_eq!(zip.len(), SOURCES.lines().count());
        for line in SOURCES.lines() {
            let (digest, name) = line.split_once("  ").unwrap();
            assert_eq!(sha256(zip.by_name(name)?)?, digest);
        }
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
