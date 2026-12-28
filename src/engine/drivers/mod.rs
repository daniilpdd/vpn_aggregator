//! Проверка файлов комплекта и взаимодействие с драйверами Windows.

pub(super) mod callout;
pub(super) mod wfp;
pub(super) mod wireguard_nt;

use super::pins;
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    env, fs, io,
    net::IpAddr,
    path::{Path, PathBuf},
};

fn win_bool(ok: i32) -> Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error().into())
    } else {
        Ok(())
    }
}

fn verify_hash(file: &Path, expected: &str) -> Result<()> {
    let bytes = fs::read(file).with_context(|| {
        format!(
            "Не удалось открыть {}. Проверьте комплект поставки",
            file.display()
        )
    })?;
    ensure!(
        format!("{:X}", Sha256::digest(bytes)) == expected,
        "Неверная контрольная сумма {}",
        file.display()
    );
    Ok(())
}

fn verified(name: &str, hash: &str) -> Result<PathBuf> {
    let exe = env::current_exe()?;
    let root = exe.parent().context("Нет каталога приложения")?;
    #[cfg(test)]
    let root = root.parent().unwrap();
    let file = root.join(name);
    verify_hash(&file, hash)?;
    Ok(file)
}

fn put_ip(dst: &mut [u8], ip: IpAddr) {
    match ip {
        IpAddr::V4(a) => dst[..4].copy_from_slice(&a.octets()),
        IpAddr::V6(a) => dst[..16].copy_from_slice(&a.octets()),
    }
}
