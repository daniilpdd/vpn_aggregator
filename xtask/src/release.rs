//! Только утилита выпуска работает с закрытым ключом издателя.
mod github;
use crate::{
    DEFAULT_ISCC, DIST, Task, cargo,
    manifest::{self, KEY_FINGERPRINT, Manifest},
};
use anyhow::{Context, Result, ensure};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const LOCAL_TEST: &str = "updates::tests::verify_packaged_update";
const PUBLISHED_TEST: &str = "updates::tests::live_published_update";

#[derive(clap::Subcommand)]
pub enum Action {
    /// Проверить инструменты, версию, описание, тег и ключ до начала сборки
    Preflight {
        #[arg(long, default_value = DEFAULT_ISCC)]
        iscc: PathBuf,
    },
    /// Вывести описание текущего выпуска из CHANGELOG.md
    Notes,
    /// Сравнить текущую версию с Latest на GitHub
    Status,
    /// Создать черновик GitHub Release для существующего тега и загрузить вложения
    Draft {
        /// Проверить локальный комплект без обращения к GitHub
        #[arg(long)]
        dry_run: bool,
    },
    /// Проверить вложения черновика и опубликовать его как Latest
    Publish {
        /// Проверить локальный комплект без обращения к GitHub
        #[arg(long)]
        dry_run: bool,
    },
    /// Выполнить проверки, собрать и протестировать установщик, подписать и проверить выпуск
    Prepare {
        /// Путь к компилятору Inno Setup 7
        #[arg(long, default_value = DEFAULT_ISCC)]
        iscc: PathBuf,
    },
    /// Один раз создать ключ издателя без перезаписи существующего ключа
    Init,
    /// Показать SHA-256 открытого ключа издателя
    Fingerprint,
    /// Проверить установщик в dist и записать подписанный файл dist/update.json
    Sign,
    /// Проверить подписанный update.json и установщик в dist через код клиента
    Verify,
    /// Скачать и проверить выпуск Latest на GitHub без запуска установщика
    VerifyPublished,
}

fn key_path() -> Result<PathBuf> {
    let directory = PathBuf::from(std::env::var_os("LOCALAPPDATA").context("Нет LOCALAPPDATA")?)
        .join("VpnAggregatorRelease");
    Ok(directory.join("signing.key"))
}

pub fn run(action: Action) -> Result<()> {
    match action {
        Action::Preflight { iscc } => preflight(&iscc),
        Action::Notes => {
            println!("{}", crate::version::notes(&app_version()?)?);
            Ok(())
        }
        Action::Status => github::status(),
        Action::Draft { dry_run } => github::release(github::Operation::Draft, dry_run),
        Action::Publish { dry_run } => github::release(github::Operation::Publish, dry_run),
        Action::Prepare { iscc } => prepare(iscc, crate::execute),
        Action::Init => {
            let path = key_path()?;
            fs::create_dir_all(path.parent().context("Нет каталога ключа выпуска")?)?;
            init(&path)
        }
        Action::Fingerprint => {
            println!("{}", fingerprint(&read_key(&key_path()?)?));
            Ok(())
        }
        Action::Sign => sign(&read_key(&key_path()?)?, Path::new(DIST)),
        Action::Verify => verify(LOCAL_TEST, "в dist"),
        Action::VerifyPublished => verify(PUBLISHED_TEST, "на GitHub (Latest)"),
    }
}

fn preflight(iscc: &Path) -> Result<()> {
    use std::process::Command;
    crate::doctor::run(iscc)?;
    let current = app_version()?;
    let previous = crate::version::previous()?;
    ensure!(
        manifest::version(&previous)? < manifest::version(&current)?,
        "Версия {current} должна быть выше {previous}"
    );
    crate::version::notes(&current)?;
    let tag = format!("v{current}");
    let tags = crate::output(Command::new("git").args(["tag", "--list", &tag]))?;
    ensure!(
        tags.is_empty(),
        "Локальный тег {tag} уже существует. Подготовьте новую версию через cargo xtask version bump."
    );
    if !crate::output(Command::new("git").args(["status", "--porcelain"]))?.is_empty() {
        eprintln!("В рабочем каталоге есть незакоммиченные изменения.");
    }
    check_key(&read_key(&key_path()?)?)?;
    println!("Всё готово для сборки {tag}. Предыдущий выпуск {previous}.");
    Ok(())
}

fn prepare(iscc: PathBuf, mut execute: impl FnMut(Task) -> Result<()>) -> Result<()> {
    eprintln!("> cargo xtask check");
    execute(Task::Check)?;
    eprintln!(
        "> cargo xtask installer --smoke-test --iscc {}",
        iscc.display()
    );
    execute(Task::Installer {
        smoke_test: true,
        output_dir: DIST.into(),
        iscc,
    })?;
    eprintln!("> cargo xtask release sign");
    execute(Task::Release(Action::Sign))?;
    eprintln!("> cargo xtask release verify");
    execute(Task::Release(Action::Verify))
}

fn verify(test: &str, source: &str) -> Result<()> {
    eprintln!("Проверка выпуска {source} через код клиента…");
    crate::suites::ignored(crate::suites::Target::Lib, &[test])
        .with_context(|| format!("Ошибка проверки выпуска {source}"))?;
    println!("Клиент подтвердил подпись, версию, размер и SHA-256 выпуска {source}.");
    Ok(())
}

pub fn app_version() -> Result<String> {
    let result = cargo()
        .args(["metadata", "--locked", "--format-version", "1", "--no-deps"])
        .output()?;
    ensure!(
        result.status.success(),
        "Ошибка cargo metadata: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let metadata = serde_json::from_slice(&result.stdout)?;
    Ok(version_from_metadata(&metadata)?.to_owned())
}

fn version_from_metadata(metadata: &Value) -> Result<&str> {
    let version = metadata["packages"]
        .as_array()
        .and_then(|packages| packages.iter().find(|p| p["name"] == "vpn_aggregator"))
        .and_then(|app| app["version"].as_str())
        .context("Не найдена версия vpn_aggregator")?;
    manifest::version(version).context("Для выпуска нужна версия X.Y.Z")?;
    Ok(version)
}

fn fingerprint(key: &Ed25519KeyPair) -> String {
    format!("{:x}", Sha256::digest(key.public_key().as_ref()))
}

fn init(path: &Path) -> Result<()> {
    let key = Ed25519KeyPair::generate().map_err(|_| anyhow::anyhow!("Ошибка генерации ключа"))?;
    let encoded = key
        .to_pkcs8()
        .map_err(|_| anyhow::anyhow!("Ошибка кодирования ключа"))?;
    let mut file = File::create_new(path)
        .context("Не удалось создать ключ. Существующий ключ перезаписывать нельзя")?;
    file.write_all(encoded.as_ref())?;
    file.sync_all()?;
    println!("SHA-256 открытого ключа  {}", fingerprint(&key));
    Ok(())
}

fn read_key(path: &Path) -> Result<Ed25519KeyPair> {
    let bytes = Zeroizing::new(fs::read(path).context("Закрытый ключ выпуска не найден")?);
    Ed25519KeyPair::from_pkcs8(&bytes).map_err(|_| anyhow::anyhow!("Неверный формат ключа выпуска"))
}

fn check_key(key: &Ed25519KeyPair) -> Result<()> {
    ensure!(
        fingerprint(key) == KEY_FINGERPRINT,
        "Ключ не соответствует закреплённому отпечатку"
    );
    Ok(())
}

fn sign(key: &Ed25519KeyPair, dist: &Path) -> Result<()> {
    check_key(key)?;
    let manifest = signed_manifest(key, dist, &app_version()?)?;
    write_manifest(dist, &manifest)?;
    println!(
        "Метаданные выпуска v{} подписаны и записаны в dist/update.json.",
        manifest.version
    );
    Ok(())
}

fn write_manifest(dist: &Path, manifest: &Manifest) -> Result<()> {
    let mut output = tempfile::NamedTempFile::new_in(dist)?;
    serde_json::to_writer_pretty(&mut output, manifest)?;
    output.as_file().sync_all()?;
    output.persist(dist.join("update.json"))?;
    Ok(())
}

fn signed_manifest(key: &Ed25519KeyPair, dist: &Path, version: &str) -> Result<Manifest> {
    let mut manifest = Manifest {
        version: version.into(),
        size: 0,
        sha256: String::new(),
        public_key: STANDARD.encode(key.public_key().as_ref()),
        signature: String::new(),
    };
    let name = manifest.filename();
    let mut file =
        File::open(dist.join(&name)).context("Сначала соберите установщик нужной версии")?;
    let mut hash = Sha256::new();
    manifest.size = std::io::copy(&mut file, &mut hash)?;
    manifest.sha256 = format!("{:x}", hash.finalize());
    let checksum = fs::read_to_string(dist.join(format!("{name}.sha256")))?;
    ensure!(
        checksum
            .trim()
            .eq_ignore_ascii_case(&format!("{}  {name}", manifest.sha256)),
        "SHA-256 не совпадает с файлом сборки"
    );
    manifest.signature = STANDARD.encode(key.sign(&manifest.signing_bytes()?).as_ref());
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn prepare_checks_then_smoke_tests_then_signs_and_verifies() -> Result<()> {
        let compiler = Path::new("Inno Setup 7/ISCC.exe");
        let mut steps = Vec::new();
        prepare(compiler.into(), |task| {
            steps.push(task);
            Ok(())
        })?;
        assert!(matches!(
            steps.as_slice(),
            [
                Task::Check,
                Task::Installer { smoke_test: true, output_dir, iscc },
                Task::Release(Action::Sign),
                Task::Release(Action::Verify)
            ] if output_dir == Path::new("dist") && iscc == compiler
        ));
        Ok(())
    }

    #[test]
    fn prepare_stops_at_the_first_failure() {
        for fail_at in 1..=4 {
            let mut calls = 0;
            let result = prepare(DEFAULT_ISCC.into(), |_| {
                calls += 1;
                ensure!(calls != fail_at, "Ошибка шага {calls}");
                Ok(())
            });
            assert!(result.is_err());
            assert_eq!(calls, fail_at);
        }
    }

    #[test]
    fn verify_requires_the_selected_client_test_to_pass() {
        use crate::suites::confirm_verification;
        for (selected, other) in [(LOCAL_TEST, PUBLISHED_TEST), (PUBLISHED_TEST, LOCAL_TEST)] {
            assert!(
                confirm_verification(selected, "running 0 tests\ntest result: ok. 0 passed")
                    .is_err()
            );
            assert!(
                confirm_verification(selected, &format!("\nsuccesses:\n    {other}\n")).is_err()
            );
            assert!(
                confirm_verification(selected, &format!("test {selected} ... ignored")).is_err()
            );
            assert!(
                confirm_verification(
                    selected,
                    &format!(
                        "test {selected} ... \r\nchild\r\nok\r\nsuccesses:\r\n    {selected}\r\n"
                    )
                )
                .is_ok()
            );
        }
    }

    #[test]
    fn release_version_is_from_the_application() {
        let mut metadata = json!({"packages": [
            {"name": "xtask", "version": "0.1.0"},
            {"name": "vpn_aggregator", "version": "2.3.4"}
        ]});
        assert_eq!(version_from_metadata(&metadata).unwrap(), "2.3.4");
        for invalid in ["02.3.4", "2.3", "2..4", "2.3.4-beta", "2.3.4+local"] {
            metadata["packages"][1]["version"] = json!(invalid);
            assert!(version_from_metadata(&metadata).is_err());
        }
        assert!(version_from_metadata(&json!({"packages": []})).is_err());
    }

    #[test]
    fn publisher_never_overwrites_keys_or_signs_an_unexpected_file() -> Result<()> {
        use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
        const VERSION: &str = "1.2.3";
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("test.key");
        init(&path)?;
        let key = read_key(&path)?;
        assert!(init(&path).is_err());
        assert_eq!(fingerprint(&key), fingerprint(&read_key(&path)?));
        let name = format!("VPN-Aggregator-{VERSION}-x64-Setup.exe");
        let file = dir.path().join(&name);
        fs::write(&file, b"example")?;
        let digest = Sha256::digest(b"example");
        fs::write(
            dir.path().join(format!("{name}.sha256")),
            format!("{digest:X}  {name}\r\n"),
        )?;
        let output = dir.path().join("update.json");
        fs::write(&output, b"previous")?;
        let err = sign(&key, dir.path()).unwrap_err();
        assert!(err.to_string().contains("отпечатку"));
        assert_eq!(fs::read(&output)?, b"previous");
        let manifest = signed_manifest(&key, dir.path(), VERSION)?;
        write_manifest(dir.path(), &manifest)?;
        let manifest: Manifest = serde_json::from_slice(&fs::read(output)?)?;
        assert_eq!(manifest.filename(), name);
        assert_eq!(manifest.size, 7);
        assert_eq!(manifest.sha256, format!("{digest:x}"));
        assert_eq!(
            STANDARD.decode(&manifest.public_key)?,
            key.public_key().as_ref()
        );
        UnparsedPublicKey::new(&ED25519, key.public_key().as_ref())
            .verify(
                &manifest.signing_bytes()?,
                &STANDARD.decode(&manifest.signature)?,
            )
            .unwrap();
        fs::write(&file, b"different")?;
        assert!(signed_manifest(&key, dir.path(), VERSION).is_err());
        Ok(())
    }
}
