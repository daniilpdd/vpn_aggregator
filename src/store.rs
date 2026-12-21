use crate::profiles::Profiles;
use anyhow::{Context, Result};
use std::{
    fs::{self, File},
    io::{BufReader, BufWriter, Write},
    path::{Path, PathBuf},
};
use vpn_aggregator::routes::Settings;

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
    if let Ok(profiles) = serde_json::from_reader::<_, Profiles>(BufReader::new(source)) {
        profiles.validate()?;
        return Ok(profiles);
    }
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

    let profiles = if let Ok(old) =
        serde_json::from_reader::<_, Previous>(BufReader::new(File::open(file)?))
    {
        Profiles::migrate(
            old.active,
            old.items.into_iter().map(|p| (p.name, p.rules)).collect(),
        )?
    } else {
        let rules: Settings = serde_json::from_reader(BufReader::new(File::open(file)?))?;
        Profiles::migrate(0, vec![("Основной".into(), rules)])?
    };
    // Preserve the original before consolidating potentially different BGP snapshots.
    let mut backup = tempfile::Builder::new()
        .prefix("settings-before-0.4-")
        .suffix(".json")
        .tempfile_in(file.parent().context("Нет каталога настроек")?)?;
    std::io::copy(&mut File::open(file)?, backup.as_file_mut())?;
    backup.as_file().sync_all()?;
    backup.keep()?;
    write(file, &profiles)?;
    Ok(profiles)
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
fn round_trip_and_replace() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("settings.json");
    let mut s = read(&file).unwrap();
    s.current_mut().profile = Some("test.conf".into());
    write(&file, &s).unwrap();
    s.add_list(vpn_aggregator::routes::import(&b"::1"[..], "IPv6".into()).unwrap())
        .unwrap();
    write(&file, &s).unwrap();
    let s = read(&file).unwrap();
    assert_eq!(s.catalog[0].nets[0].to_string(), "::1/128");
    assert_eq!(
        s.current().profile.as_deref().unwrap(),
        Path::new("test.conf")
    );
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
