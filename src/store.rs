use crate::profiles::Profiles;
use anyhow::{Context, Result};
use std::{
    fs::{self, File},
    io::{BufReader, BufWriter, Write},
    path::{Path, PathBuf},
};
use vpn_aggregator::{config::Config, routes::Settings};

fn path() -> Result<PathBuf> {
    Ok(
        PathBuf::from(std::env::var_os("LOCALAPPDATA").context("Нет LOCALAPPDATA")?)
            .join("VpnAggregator")
            .join("settings.json"),
    )
}

fn read(file: &Path) -> Result<Profiles> {
    let source = match File::open(file) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Profiles::default()),
        Err(e) => return Err(e.into()),
    };
    let (mut profiles, mut changed) =
        match serde_json::from_reader::<_, Profiles>(BufReader::new(source)) {
            Ok(profiles) => (profiles, false),
            Err(_) => (read_previous(file)?, true),
        };
    profiles.validate()?;
    // Missing or invalid sources must not prevent using other profiles. Keep
    // the old reference for a retry, but never refresh a completed snapshot.
    for item in &mut profiles.items {
        if let Some(Config::Legacy(path)) = &item.profile
            && let Ok(copy) = Config::import(path)
        {
            item.profile = Some(copy);
            changed = true;
        }
    }
    if changed {
        backup(file, "settings-before-0.4-")?;
        write(file, &profiles)?;
    }
    Ok(profiles)
}

fn read_previous(file: &Path) -> Result<Profiles> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Previous {
        active: usize,
        items: Vec<PreviousItem>,
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PreviousItem {
        name: String,
        rules: Settings,
    }

    if let Ok(old) = serde_json::from_reader::<_, Previous>(BufReader::new(File::open(file)?)) {
        Profiles::migrate(
            old.active,
            old.items.into_iter().map(|p| (p.name, p.rules)).collect(),
        )
    } else {
        let rules: Settings = serde_json::from_reader(BufReader::new(File::open(file)?))?;
        Profiles::migrate(0, vec![("Основной".into(), rules)])
    }
}

fn backup(file: &Path, prefix: &str) -> Result<()> {
    let mut backup = tempfile::Builder::new()
        .prefix(prefix)
        .suffix(".json")
        .tempfile_in(file.parent().context("Нет каталога настроек")?)?;
    std::io::copy(&mut File::open(file)?, backup.as_file_mut())?;
    backup.as_file().sync_all()?;
    backup.keep()?;
    Ok(())
}

// 0.5.1 rejects unknown fields. Keep one snapshot from before the first
// opt-in, without copying a potentially large catalog on every mode change.
pub fn backup_before_exclusions() -> Result<()> {
    snapshot_before_exclusions(&path()?)
}

fn snapshot_before_exclusions(file: &Path) -> Result<()> {
    if !file.try_exists()? {
        return Ok(());
    }
    let prefix = "settings-before-exclusions-";
    for entry in fs::read_dir(file.parent().context("Нет каталога настроек")?)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().starts_with(prefix) && entry.file_type()?.is_file() {
            return Ok(());
        }
    }
    backup(file, prefix)
}

fn write(file: &Path, settings: &Profiles) -> Result<()> {
    settings.validate()?;
    let dir = file.parent().context("Нет каталога настроек")?;
    fs::create_dir_all(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    {
        let mut writer = BufWriter::new(tmp.as_file_mut());
        serde_json::to_writer(&mut writer, settings)?;
        writer.flush()?;
    }
    tmp.as_file().sync_all()?;
    tmp.persist(file)?;
    Ok(())
}

pub fn load() -> Result<Profiles> {
    read(&path()?).context("Не удалось прочитать settings.json")
}

pub fn save(settings: &Profiles) -> Result<()> {
    write(&path()?, settings).context("Не удалось сохранить настройки")
}

#[test]
fn enabling_exclusions_keeps_one_compatible_snapshot() {
    use vpn_aggregator::routes::Mode;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("settings.json");
    let mut profiles = Profiles::default();
    write(&file, &profiles).unwrap();
    let old = fs::read(&file).unwrap();
    snapshot_before_exclusions(&file).unwrap();
    profiles.current_mut().mode = Mode::Exclude;
    write(&file, &profiles).unwrap();
    snapshot_before_exclusions(&file).unwrap();
    let copies = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| *p != file)
        .collect::<Vec<_>>();
    assert_eq!(copies.len(), 1);
    assert!(fs::read(&copies[0]).unwrap() == old);
    assert_eq!(read(&file).unwrap().rules().mode, Mode::Exclude);
}

#[test]
fn round_trip_and_replace() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("settings.json");
    let mut s = read(&file).unwrap();
    s.current_mut().profile = Some(Config::Legacy("test.conf".into()));
    write(&file, &s).unwrap();
    s.add_list(vpn_aggregator::routes::import(&b"::1"[..], "IPv6".into()).unwrap())
        .unwrap();
    write(&file, &s).unwrap();
    let s = read(&file).unwrap();
    assert_eq!(s.catalog[0].nets[0].to_string(), "::1/128");
    assert_eq!(
        s.current().profile.as_ref().unwrap().name(),
        Path::new("test.conf")
    );
}
#[test]
fn migrates_available_configs_only_and_keeps_copies_independent() -> Result<()> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use std::collections::BTreeSet;
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("settings.json");
    let original = dir.path().join("example.conf");
    let missing = dir.path().join("missing.conf");
    let key = STANDARD.encode([1u8; 32]);
    let sample = format!(
        "[Interface]\nAddress=10.10.0.2/32\nPrivateKey={key}\n[Peer]\nPublicKey={}\nEndpoint=192.0.2.1:51820\nAllowedIPs=192.0.2.0/24\n",
        STANDARD.encode([2u8; 32])
    );
    fs::write(&original, &sample)?;
    let mut previous = Profiles::default();
    previous.current_mut().profile = Some(Config::Legacy(original.clone()));
    previous.create("Офис", true)?;
    previous.current_mut().profile = Some(Config::Legacy(missing.clone()));
    write(&file, &previous)?;
    let before = fs::read(&file)?;
    let mut profiles = read(&file)?;
    assert_eq!(profiles.name(), "Офис");
    assert!(matches!(
        profiles.current().profile,
        Some(Config::Legacy(_))
    ));
    let backups = || -> Result<Vec<PathBuf>> {
        Ok(fs::read_dir(dir.path())?
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("settings-before-")
            })
            .map(|e| e.path())
            .collect())
    };
    let copies = backups()?;
    assert_eq!(copies.len(), 1);
    assert!(fs::read(&copies[0])? == before);
    let stored = fs::read_to_string(&file)?;
    assert!(!stored.contains(&key) && !stored.contains("PrivateKey"));
    fs::remove_file(&original)?;
    profiles = read(&file)?;
    assert_eq!(backups()?.len(), 1);
    profiles.select(0)?;
    assert!(matches!(
        profiles.rules().profile,
        Some(Config::Saved { .. })
    ));
    profiles.create("Копия", true)?;
    fs::write(&missing, &sample)?;
    profiles.current_mut().profile = Some(Config::import(&missing)?);
    write(&file, &profiles)?;
    let profiles = read(&file)?;
    assert_eq!(profiles.items.len(), 3);
    let names = profiles
        .items
        .iter()
        .map(|p| p.profile.as_ref().unwrap().name())
        .collect::<BTreeSet<_>>();
    assert_eq!(names.len(), 2);
    assert!(
        profiles
            .items
            .iter()
            .all(|p| matches!(p.profile, Some(Config::Saved { .. })))
    );
    assert_eq!(
        profiles.items[0].profile.as_ref().unwrap().name(),
        Path::new("example.conf")
    );
    assert_eq!(
        profiles.current().profile.as_ref().unwrap().name(),
        Path::new("missing.conf")
    );
    Ok(())
}

#[test]
fn migrate_old_and_reopen_current() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    fs::write(&path,r#"{"profile":"wg.conf","apps":["test.exe"],"lists":[{"name":"old","query":null,"nets":["192.0.2.0/24"]}]}"#).unwrap();
    let mut p = read(&path).unwrap();
    assert_eq!(p.name(), "Основной");
    assert!(p.enabled(p.catalog[0].id));
    p.create("Work", true).unwrap();
    p.toggle(p.catalog[0].id, false).unwrap();
    write(&path, &p).unwrap();
    let mut saved = read(&path).unwrap();
    assert_eq!(saved.name(), "Work");
    assert!(!saved.enabled(saved.catalog[0].id));
    saved.select(0).unwrap();
    assert!(saved.enabled(saved.catalog[0].id));
    assert_eq!(saved.current().apps, ["test.exe"]);
    fs::write(&path, r#"{"active":1,"items":[]}"#).unwrap();
    assert!(read(&path).is_err());
}

#[test]
fn migrate_profiles_and_consolidate_snapshots() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let original = r#"{"active":1,"items":[
        {"name":"A","rules":{"profile":"one.conf","apps":[],"lists":[
            {"name":"Home","query":null,"nets":["192.0.2.0/24"]},
            {"name":"BGP A","query":"refilter","nets":["203.0.113.1/32"],"disabled":true}]}},
        {"name":"B","rules":{"profile":"two.conf","apps":["B.exe"],"lists":[
            {"name":"Home","query":null,"nets":["192.0.2.0/24"],"disabled":true},
            {"name":"BGP B","query":"refilter","nets":["203.0.113.2/32"]},
            {"name":"Home","query":null,"nets":["198.51.100.0/24"]}]}}
    ]}"#;
    fs::write(&path, original).unwrap();
    let mut p = read(&path).unwrap();
    assert_eq!(p.catalog.len(), 3);
    assert_eq!(p.name(), "B");
    assert_eq!(p.rules().lists.len(), 2);
    assert!(p.matches_ip("203.0.113.2".parse().unwrap()));
    assert!(!p.matches_ip("192.0.2.1".parse().unwrap()));
    p.select(0).unwrap();
    assert_eq!(p.rules().lists.len(), 1);
    assert!(p.matches_ip("192.0.2.1".parse().unwrap()));
    assert!(!p.matches_ip("203.0.113.2".parse().unwrap()));
    let updated = fs::read_to_string(&path).unwrap();
    assert_eq!(updated.matches("192.0.2.0/24").count(), 1);
    assert_eq!(updated.matches("refilter").count(), 1);
    assert_eq!(read(&path).unwrap().active, 1);
    let backups: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|f| f.unwrap().path())
        .filter(|p| p != &path)
        .collect();
    assert_eq!(backups.len(), 1);
    assert_eq!(fs::read_to_string(&backups[0]).unwrap(), original);
}
