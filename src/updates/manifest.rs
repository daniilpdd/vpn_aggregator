//! Общий формат метаданных выпуска для клиента и cargo xtask.
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

pub const REPOSITORY: &str = "daniilpdd/vpn_aggregator";
pub const KEY_FINGERPRINT: &str =
    "13f1d84f402a677d9d0b34b02309cd668756696601dcb56684c657e9f44ac1d6";
pub(super) const MAX_SETUP: u64 = 128 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub version: String,
    pub size: u64,
    pub sha256: String,
    pub public_key: String,
    pub signature: String,
}

pub(super) fn version(text: &str) -> Result<[u32; 3]> {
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
