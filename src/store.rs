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

fn read(file: &Path) -> Result<Settings> {
    let source = match File::open(file) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Settings::default()),
        Err(e) => return Err(e.into()),
    };
    Ok(serde_json::from_reader(BufReader::new(source))?)
}

fn write(file: &Path, settings: &Settings) -> Result<()> {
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

pub fn load() -> Result<Settings> {
    read(&path()?).context("Не удалось прочитать settings.json")
}

pub fn save(settings: &Settings) -> Result<()> {
    write(&path()?, settings).context("Не удалось сохранить настройки")
}

#[test]
fn round_trip_and_replace() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("settings.json");
    let mut s = read(&file).unwrap();
    s.profile = Some("test.conf".into());
    write(&file, &s).unwrap();
    s.lists.push(
        vpn_aggregator::routes::import(&b"::1"[..], "IPv6".into())
            .unwrap()
            .into(),
    );
    write(&file, &s).unwrap();
    let s = read(&file).unwrap();
    assert_eq!(s.lists[0].nets[0].to_string(), "::1/128");
    assert_eq!(s.profile.unwrap(), Path::new("test.conf"));
}
