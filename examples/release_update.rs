//! Build-side publisher only. The client never opens the release private key.
use anyhow::{Context, Result, ensure};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
};
use vpn_aggregator::updates::{KEY_FINGERPRINT, Manifest, VERSION};
use zeroize::Zeroizing;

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

fn sign(key: &Ed25519KeyPair, dist: &Path) -> Result<()> {
    ensure!(
        fingerprint(key) == KEY_FINGERPRINT,
        "Ключ не соответствует закреплённому отпечатку"
    );
    let manifest = signed_manifest(key, dist)?;
    let mut output = tempfile::NamedTempFile::new_in(dist)?;
    serde_json::to_writer_pretty(&mut output, &manifest)?;
    output.as_file().sync_all()?;
    output.persist(dist.join("update.json"))?;
    println!(
        "К выпуску v{VERSION} приложите update.json и {}.",
        manifest.filename()
    );
    Ok(())
}

fn signed_manifest(key: &Ed25519KeyPair, dist: &Path) -> Result<Manifest> {
    let mut manifest = Manifest {
        version: VERSION.into(),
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

fn main() -> Result<()> {
    let directory = PathBuf::from(std::env::var_os("LOCALAPPDATA").context("Нет LOCALAPPDATA")?)
        .join("VpnAggregatorRelease");
    let path = directory.join("signing.key");
    match std::env::args().nth(1).as_deref() {
        Some("init") => {
            fs::create_dir_all(&directory)?;
            init(&path)
        }
        Some("fingerprint") => {
            println!("{}", fingerprint(&read_key(&path)?));
            Ok(())
        }
        Some("sign") => sign(
            &read_key(&path)?,
            &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("dist"),
        ),
        _ => anyhow::bail!("Укажите init, fingerprint или sign"),
    }
}

#[test]
fn publisher_never_overwrites_keys_or_signs_an_unexpected_file() -> Result<()> {
    use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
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
    let manifest = signed_manifest(&key, dir.path())?;
    UnparsedPublicKey::new(&ED25519, key.public_key().as_ref())
        .verify(
            &manifest.signing_bytes()?,
            &STANDARD.decode(&manifest.signature)?,
        )
        .unwrap();
    fs::write(&file, b"different")?;
    assert!(signed_manifest(&key, dir.path()).is_err());
    Ok(())
}
