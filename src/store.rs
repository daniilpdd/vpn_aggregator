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
    // Only the first load of a 0.1/0.2 file needs a second streaming pass.
    let profiles = match serde_json::from_reader::<_, Profiles>(BufReader::new(source)) {
        Ok(profiles) => profiles,
        Err(err) => Profiles::from(
            serde_json::from_reader::<_, Settings>(BufReader::new(File::open(file)?))
                .map_err(|_| err)?,
        ),
    };
    profiles.validate()?;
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
    s.profile = Some("test.conf".into());
    write(&file, &s).unwrap();
    s.lists
        .push(vpn_aggregator::routes::import(&b"::1"[..], "IPv6".into()).unwrap());
    write(&file, &s).unwrap();
    let s = read(&file).unwrap();
    assert_eq!(s.lists[0].nets[0].to_string(), "::1/128");
    assert_eq!(s.profile.as_deref().unwrap(), Path::new("test.conf"));
}
#[test]
fn migrate_old_and_reopen_current() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    fs::write(&path,r#"{"profile":"wg.conf","apps":["test.exe"],"lists":[{"name":"old","query":null,"nets":["192.0.2.0/24"]}]}"#).unwrap();
    let mut p = read(&path).unwrap();
    assert_eq!(p.name(), "Основной");
    assert!(!p.lists[0].disabled);
    p.create("Work", true).unwrap();
    p.lists[0].disabled = true;
    write(&path, &p).unwrap();
    let mut saved = read(&path).unwrap();
    assert_eq!(saved.name(), "Work");
    assert!(saved.lists[0].disabled);
    saved.select(0).unwrap();
    assert!(!saved.lists[0].disabled);
    assert_eq!(saved.apps, ["test.exe"]);
    fs::write(&path, r#"{"active":1,"items":[]}"#).unwrap();
    assert!(read(&path).is_err());
}
