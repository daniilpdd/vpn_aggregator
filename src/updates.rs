//! Manual Windows x64 updates. Trust only the repository and public key
//! selected at build time. Never use a URL or command line supplied by a release.
use anyhow::{Context, Result, ensure};
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::windows::{ffi::OsStrExt, fs::OpenOptionsExt},
    path::Path,
    time::Duration,
};
use windows_sys::Win32::{
    Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_READ, FILE_SHARE_WRITE},
    System::Com::{
        COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
    },
    UI::{Shell::*, WindowsAndMessaging::SW_SHOWNORMAL},
};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const REPOSITORY: &str = "daniilpdd/vpn_aggregator";
pub const KEY_FINGERPRINT: &str =
    "13f1d84f402a677d9d0b34b02309cd668756696601dcb56684c657e9f44ac1d6";
const MAX_SETUP: u64 = 128 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub version: String,
    pub size: u64,
    pub sha256: String,
    pub public_key: String,
    pub signature: String,
}

fn version(text: &str) -> Result<[u32; 3]> {
    let mut parts = text.split('.');
    let mut result = [0; 3];
    for part in &mut result {
        let s = parts.next().context("Неполная версия")?;
        *part = s.parse().context("Ожидалась стабильная версия X.Y.Z")?;
        ensure!(part.to_string() == s, "Некорректная версия");
    }
    ensure!(parts.next().is_none(), "Некорректная версия");
    Ok(result)
}

impl Manifest {
    pub fn filename(&self) -> String {
        format!("VPN-Aggregator-{}-x64-Setup.exe", self.version)
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        version(&self.version)?;
        ensure!(
            (1..=MAX_SETUP).contains(&self.size),
            "Неверный размер установщика"
        );
        ensure!(
            self.sha256.len() == 64 && self.sha256.bytes().all(|x| x.is_ascii_hexdigit()),
            "Некорректная контрольная сумма SHA-256"
        );
        Ok(format!(
            "VPN Aggregator update v1\n{REPOSITORY}\n{}\n{}\n{}\n",
            self.filename(),
            self.size,
            self.sha256
        )
        .into_bytes())
    }
}

#[derive(Clone)]
pub struct Feed {
    fingerprint: String,
}

impl Feed {
    pub fn configured() -> Self {
        Self {
            fingerprint: KEY_FINGERPRINT.into(),
        }
    }

    pub fn check(&self) -> Result<Option<Release>> {
        self.check_for(VERSION)
    }

    fn check_for(&self, current: &str) -> Result<Option<Release>> {
        let url = format!("https://github.com/{REPOSITORY}/releases/latest/download/update.json");
        let mut response = match fetch(&url, 20) {
            Err(err)
                if matches!(
                    err.downcast_ref::<ureq::Error>(),
                    Some(ureq::Error::StatusCode(404))
                ) =>
            {
                anyhow::bail!(
                    "Публичный выпуск с файлом update.json пока недоступен. Повторите проверку позже."
                )
            }
            result => result.context("Не удалось получить update.json из GitHub Releases")?,
        };
        let data = response
            .body_mut()
            .with_config()
            .limit(16 * 1024)
            .read_to_vec()?;
        self.inspect(&data, current)
    }

    fn inspect(&self, data: &[u8], current: &str) -> Result<Option<Release>> {
        let manifest: Manifest =
            serde_json::from_slice(data).context("Некорректный update.json")?;
        let message = manifest.signing_bytes()?;
        let key = STANDARD
            .decode(&manifest.public_key)
            .context("Некорректный формат открытого ключа")?;
        ensure!(
            key.len() == 32 && format!("{:x}", Sha256::digest(&key)) == self.fingerprint,
            "Ключ издателя не совпадает. Установка заблокирована."
        );
        let signature = STANDARD
            .decode(&manifest.signature)
            .context("Некорректный формат подписи")?;
        UnparsedPublicKey::new(&ED25519, key)
            .verify(&message, &signature)
            .map_err(|_| {
                anyhow::anyhow!("Подпись обновления недействительна. Установка заблокирована.")
            })?;
        if version(&manifest.version)? <= version(current)? {
            return Ok(None);
        }
        Ok(Some(Release { manifest }))
    }
}

fn fetch(url: &str, seconds: u64) -> Result<ureq::http::Response<ureq::Body>> {
    let response = ureq::get(url)
        .config()
        .https_only(true)
        .max_redirects(5)
        .timeout_global(Some(Duration::from_secs(seconds)))
        .build()
        .call()?;
    ensure!(response.status() == 200, "GitHub вернул неполный ответ");
    Ok(response)
}

#[derive(Clone)]
pub struct Release {
    manifest: Manifest,
}

impl Release {
    pub fn version(&self) -> &str {
        &self.manifest.version
    }
    pub fn size(&self) -> u64 {
        self.manifest.size
    }
    pub fn page(&self) -> String {
        format!(
            "https://github.com/{REPOSITORY}/releases/tag/v{}",
            self.version()
        )
    }

    pub fn download(&self, progress: impl FnMut(u64) -> bool) -> Result<Installer> {
        let url = format!(
            "https://github.com/{REPOSITORY}/releases/download/v{}/{}",
            self.version(),
            self.manifest.filename()
        );
        let mut response = fetch(&url, 180).context("Не удалось скачать установщик с GitHub")?;
        self.stage(response.body_mut().as_reader(), progress)
    }

    fn stage(
        &self,
        mut source: impl Read,
        mut progress: impl FnMut(u64) -> bool,
    ) -> Result<Installer> {
        let temp = tempfile::Builder::new()
            .prefix("VpnAggregator-")
            .tempdir()?;
        // Keep the staging directory from being renamed while the user decides.
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(temp.path())?;
        let path = temp.path().join(self.manifest.filename());
        let mut output = File::create_new(&path)?;
        let mut count = 0;
        let mut buffer = [0; 65536];
        loop {
            ensure!(progress(count), "Загрузка отменена");
            let n = source.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            count += n as u64;
            ensure!(
                count <= self.size(),
                "Установщик превышает заявленный размер"
            );
            output.write_all(&buffer[..n])?;
        }
        ensure!(count == self.size(), "Установщик загружен не полностью");
        output.sync_all()?;
        drop(output);

        // Deny modification and deletion from verification through ShellExecuteExW.
        let mut file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&path)?;
        let mut hash = Sha256::new();
        let size = std::io::copy(&mut (&mut file).take(self.size() + 1), &mut hash)?;
        ensure!(
            size == self.size()
                && format!("{:x}", hash.finalize()).eq_ignore_ascii_case(&self.manifest.sha256),
            "Контрольная сумма установщика не совпала. Установка заблокирована."
        );
        Ok(Installer {
            _file: file,
            _directory: directory,
            temp,
            release: self.clone(),
        })
    }
}

pub struct Installer {
    _file: File,
    _directory: File,
    temp: tempfile::TempDir,
    release: Release,
}

impl Installer {
    pub fn release(&self) -> &Release {
        &self.release
    }

    pub fn install(self, disconnect: impl FnOnce() -> Result<()>) -> Result<()> {
        self.run(disconnect, launch)?;
        // Inno Setup still reads its archive after the parent process exits.
        // Leave successful launches in Windows' temporary directory.
        let _ = self.temp.keep();
        Ok(())
    }

    fn run(
        &self,
        disconnect: impl FnOnce() -> Result<()>,
        start: impl FnOnce(&Path) -> Result<()>,
    ) -> Result<()> {
        disconnect().context("Обновление остановлено при отключении VPN")?;
        let path = self.temp.path().join(self.release.manifest.filename());
        start(&path).context("Не удалось запустить мастер обновления")?;
        Ok(())
    }
}

fn launch(path: &Path) -> Result<()> {
    let file: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        lpVerb: windows_sys::w!("runas"),
        lpFile: file.as_ptr(),
        nShow: SW_SHOWNORMAL,
        ..Default::default()
    };
    // SAFETY: fresh worker thread. The path and arguments live until ShellExecuteEx returns.
    unsafe {
        let hr = CoInitializeEx(
            std::ptr::null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        );
        ensure!(hr >= 0, "Не удалось инициализировать COM ({hr:#x})");
        let failure = (ShellExecuteExW(&mut info) == 0).then(std::io::Error::last_os_error);
        CoUninitialize();
        if let Some(err) = failure {
            return Err(err.into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

    const FILE: &[u8] = b"test file only";
    const PREVIOUS_RELEASE: &str = "0.5.1";

    fn signed() -> (Feed, Manifest) {
        let key = Ed25519KeyPair::generate().unwrap();
        let public = key.public_key().as_ref();
        let feed = Feed {
            fingerprint: format!("{:x}", Sha256::digest(public)),
        };
        let mut manifest = Manifest {
            version: "0.10.0".into(),
            size: FILE.len() as u64,
            sha256: format!("{:x}", Sha256::digest(FILE)),
            signature: String::new(),
            public_key: STANDARD.encode(public),
        };
        manifest.signature = STANDARD.encode(key.sign(&manifest.signing_bytes().unwrap()).as_ref());
        (feed, manifest)
    }

    #[test]
    fn only_a_newer_stable_version_is_available() {
        let (feed, manifest) = signed();
        let bytes = serde_json::to_vec_pretty(&manifest).unwrap();
        for current in ["0.10.0", "1.0.0"] {
            assert!(feed.inspect(&bytes, current).unwrap().is_none());
        }
        let release = feed.inspect(&bytes, "0.9.9").unwrap().unwrap();
        assert_eq!(release.version(), "0.10.0");
        assert_eq!(
            release.page(),
            "https://github.com/daniilpdd/vpn_aggregator/releases/tag/v0.10.0"
        );
        for invalid in [
            "",
            "01.2.3",
            "0.3",
            "0.5.0-rc1",
            "v0.5.0",
            "0.5.0.1",
            "1.2.3/../",
        ] {
            assert!(version(invalid).is_err());
        }
    }

    #[test]
    fn rejects_different_publisher_and_tampered_release() {
        let (feed, manifest) = signed();
        let inspect = |m: &Manifest| feed.inspect(&serde_json::to_vec(m).unwrap(), "0.1.0");
        assert!(inspect(&signed().1).is_err());
        assert!(
            inspect(&Manifest {
                version: "1.0.0".into(),
                ..manifest.clone()
            })
            .is_err()
        );
        assert!(
            inspect(&Manifest {
                size: MAX_SETUP + 1,
                ..manifest.clone()
            })
            .is_err()
        );
        assert!(
            inspect(&Manifest {
                sha256: "1".repeat(64),
                ..manifest.clone()
            })
            .is_err()
        );
        assert!(
            inspect(&Manifest {
                signature: String::new(),
                ..manifest
            })
            .is_err()
        );
        assert!(feed.inspect(b"{}", "0.1.0").is_err());
    }

    #[test]
    fn validates_download_before_disconnect_and_never_starts_on_disconnect_error() {
        let (feed, manifest) = signed();
        let release = feed
            .inspect(&serde_json::to_vec(&manifest).unwrap(), "0.1.0")
            .unwrap()
            .unwrap();
        for invalid in [&FILE[..3], b"test file only!", b"TEST file only"] {
            assert!(release.stage(invalid, |_| true).is_err());
        }
        assert!(release.stage(FILE, |_| false).is_err());
        let setup = release.stage(FILE, |_| true).unwrap();
        let directory = setup.temp.path().to_owned();
        assert!(
            setup
                .run(|| anyhow::bail!("active"), |_| panic!("unexpected launch"))
                .is_err()
        );
        let stopped = std::cell::Cell::new(false);
        setup
            .run(
                || {
                    stopped.set(true);
                    Ok(())
                },
                |file| {
                    assert!(stopped.get());
                    assert_eq!(std::fs::read(file)?, FILE);
                    assert!(File::create(file).is_err());
                    assert_eq!(
                        file.file_name().unwrap(),
                        "VPN-Aggregator-0.10.0-x64-Setup.exe"
                    );
                    Ok(())
                },
            )
            .unwrap();
        drop(setup);
        assert!(!directory.exists());
    }

    #[test]
    #[ignore = "requires signed update.json and installer in dist"]
    fn verify_packaged_update() -> Result<()> {
        let feed = Feed::configured();
        let dist = Path::new(env!("CARGO_MANIFEST_DIR")).join("dist");
        let data = std::fs::read(dist.join("update.json"))?;
        assert!(feed.inspect(&data, VERSION)?.is_none());
        let release = feed
            .inspect(&data, PREVIOUS_RELEASE)?
            .context("Нет выпуска")?;
        assert_eq!(release.version(), VERSION);
        let file = File::open(dist.join(release.manifest.filename()))?;
        let _verified = release.stage(file, |_| true)?;
        Ok(())
    }

    #[test]
    #[ignore = "downloads the latest installer from GitHub without running it"]
    fn live_published_update() -> Result<()> {
        let feed = Feed::configured();
        let release = feed
            .check_for(PREVIOUS_RELEASE)?
            .context("Обновление не найдено")?;
        assert_eq!(release.version(), VERSION);
        let _verified = release.download(|_| true)?;
        assert!(feed.check()?.is_none());
        Ok(())
    }

    #[test]
    #[ignore = "queries public GitHub release metadata only"]
    fn live_updates() -> Result<()> {
        match Feed::configured().check() {
            Ok(_) => Ok(()),
            Err(error) if error.to_string().contains("пока недоступен") => Ok(()),
            Err(error) => Err(error),
        }
    }
}
