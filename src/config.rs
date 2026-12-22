//! Per-profile WireGuard snapshots protected by Windows DPAPI for the current user.
use crate::wireguard;
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    ptr,
    sync::Arc,
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    },
};
use zeroize::{Zeroize, Zeroizing};

// Old settings stored only a path. Never resolve a saved configuration by its
// display name, even if decryption fails or the original file changes.
#[derive(Clone, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Config {
    Legacy(PathBuf),
    Saved { filename: PathBuf, dpapi: Arc<str> },
}

impl Config {
    pub fn import(path: &Path) -> Result<Self> {
        let filename = path.file_name().context("Выберите файл .conf")?.into();
        let mut file = File::open(path).context("Не удалось открыть .conf WireGuard")?;
        let mut plaintext = Zeroizing::new(Vec::new());
        file.read_to_end(&mut plaintext)
            .context("Не удалось прочитать .conf WireGuard")?;
        let text = std::str::from_utf8(&plaintext).context("Нужен .conf в кодировке UTF-8")?;
        wireguard::parse(text).context("Не удалось импортировать .conf WireGuard")?;
        let ciphertext = Blob::convert(&plaintext, Operation::Protect)
            .context("Windows не смогла зашифровать конфигурацию")?;
        Ok(Self::Saved {
            filename,
            dpapi: STANDARD.encode(ciphertext.bytes()).into(),
        })
    }

    pub fn name(&self) -> &Path {
        match self {
            Self::Legacy(path) => path,
            Self::Saved { filename, .. } => filename,
        }
    }

    pub(crate) fn with_text<T>(&self, use_config: impl FnOnce(&str) -> Result<T>) -> Result<T> {
        let Self::Saved { dpapi, .. } = self else {
            anyhow::bail!("Копия WireGuard недоступна. Выберите исходный .conf заново.");
        };
        let encrypted = STANDARD
            .decode(dpapi.as_bytes())
            .context("Копия WireGuard повреждена. Выберите .conf заново.")?;
        let plaintext = Blob::convert(&encrypted, Operation::Unprotect).context(
            "Не удалось расшифровать копию WireGuard. Войдите под исходной учётной записью Windows или выберите .conf заново.",
        )?;
        let text = std::str::from_utf8(plaintext.bytes()).context("Копия WireGuard повреждена")?;
        use_config(text)
    }
}

enum Operation {
    Protect,
    Unprotect,
}

struct Blob(CRYPT_INTEGER_BLOB);

impl Blob {
    fn convert(bytes: &[u8], operation: Operation) -> Result<Self> {
        ensure!(!bytes.is_empty(), "Пустая конфигурация WireGuard");
        let input = CRYPT_INTEGER_BLOB {
            cbData: bytes
                .len()
                .try_into()
                .context("Файл слишком большой для DPAPI")?,
            pbData: bytes.as_ptr().cast_mut(),
        };
        let mut out = CRYPT_INTEGER_BLOB::default();
        // SAFETY: DPAPI reads the input only during the call. It allocates
        // the output with LocalAlloc. Omit LOCAL_MACHINE and forbid UI.
        let ok = unsafe {
            match operation {
                Operation::Protect => CryptProtectData(
                    &input,
                    ptr::null(),
                    ptr::null(),
                    ptr::null(),
                    ptr::null(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut out,
                ),
                Operation::Unprotect => CryptUnprotectData(
                    &input,
                    ptr::null_mut(),
                    ptr::null(),
                    ptr::null(),
                    ptr::null(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut out,
                ),
            }
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        ensure!(!out.pbData.is_null(), "DPAPI не вернула данные");
        Ok(Self(out))
    }

    fn bytes(&self) -> &[u8] {
        // SAFETY: the allocated buffer is valid for this borrow of the owner.
        unsafe { std::slice::from_raw_parts(self.0.pbData, self.0.cbData as usize) }
    }
}

impl Drop for Blob {
    fn drop(&mut self) {
        // SAFETY: sole owner of the DPAPI output, including on parse errors.
        unsafe {
            std::slice::from_raw_parts_mut(self.0.pbData, self.0.cbData as usize).zeroize();
            LocalFree(self.0.pbData.cast());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn encrypted_snapshot_survives_replacement_and_removal() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("Работа.conf");
        fs::write(&path, wireguard::SAMPLE)?;
        let saved = Config::import(&path)?;
        let json = serde_json::to_string(&saved)?;
        assert!(!json.contains("PrivateKey") && !json.contains("Endpoint"));
        fs::write(&path, "invalid")?;
        assert!(Config::import(&path).is_err());
        saved.with_text(|text| {
            assert!(text == wireguard::SAMPLE);
            Ok(())
        })?;
        fs::remove_file(&path)?;
        let loaded: Config = serde_json::from_str(&json)?;
        loaded.with_text(|text| {
            assert!(text == wireguard::SAMPLE);
            Ok(())
        })
    }

    #[test]
    fn corrupted_copy_never_loads_a_different_file() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("test.conf");
        fs::write(&path, wireguard::SAMPLE)?;
        let mut saved = Config::import(&path)?;
        if let Config::Saved { filename, dpapi } = &mut saved {
            *filename = path;
            let mut corrupted = STANDARD.decode(dpapi.as_bytes())?;
            corrupted[0] ^= 1;
            *dpapi = STANDARD.encode(corrupted).into();
        }
        assert!(saved.with_text(|_| Ok(())).is_err());
        Ok(())
    }
}
