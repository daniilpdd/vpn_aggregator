//! Чтение, миграция и сохранение пользовательских настроек.

use super::profiles::Profiles;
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
    for item in profiles.configs.values_mut() {
        if let Config::Legacy(path) = item
            && let Ok(copy) = Config::import(path)
        {
            *item = copy;
            changed = true;
        }
    }
    if changed {
        backup(file, "settings-before-catalog-")?;
        write(file, &profiles)?;
    }
    Ok(profiles)
}

fn read_previous(file: &Path) -> Result<Profiles> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LegacyCatalog {
        active: usize,
        items: Vec<LegacyProfile>,
        catalog: Vec<super::profiles::Shared>,
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LegacyProfile {
        name: String,
        #[serde(default)]
        mode: vpn_aggregator::routes::Mode,
        profile: Option<Config>,
        apps: Vec<String>,
        enabled: std::collections::BTreeSet<u64>,
    }
    if let Ok(old) = serde_json::from_reader::<_, LegacyCatalog>(BufReader::new(File::open(file)?))
    {
        let mut result = Profiles::from_catalog(old.catalog);
        for item in old.items {
            let id = result.create(&item.name, None)?;
            let config = item.profile.map(|c| result.add_config(c)).transpose()?;
            let apps = item
                .apps
                .into_iter()
                .map(|path| result.add_program(path))
                .collect::<Result<_>>()?;
            let p = result.get_mut(id)?;
            p.config = config;
            p.mode = item.mode;
            p.apps = apps;
            p.enabled = item.enabled;
        }
        let id = result
            .items
            .get(old.active)
            .context("Текущий профиль не найден")?
            .id;
        result.select(id)?;
        return Ok(result);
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

    if let Ok(old) = serde_json::from_reader::<_, Previous>(BufReader::new(File::open(file)?)) {
        Profiles::migrate(
            old.active,
            old.items.into_iter().map(|p| (p.name, p.rules)).collect(),
        )
    } else {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Single {
            #[serde(default)]
            mode: vpn_aggregator::routes::Mode,
            profile: Option<Config>,
            apps: Vec<String>,
            lists: Vec<vpn_aggregator::routes::List>,
        }
        let Single {
            mode,
            profile,
            apps,
            lists,
        }: Single = serde_json::from_reader(BufReader::new(File::open(file)?))?;
        let rules = Settings {
            mode,
            kill_switch: false,
            profile,
            apps,
            lists,
        };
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

// Старые версии отклоняют неизвестные поля. Сохраняем одну копию перед
// первым включением каждой функции, даже если позже её отключат.
pub fn backup_before_exclusions() -> Result<()> {
    snapshot_once(&path()?, "settings-before-exclusions-")
}

/// Сохраняет настройки для отката к версии без Kill Switch.
pub fn backup_before_kill_switch() -> Result<()> {
    snapshot_once(&path()?, "settings-before-kill-switch-")
}

fn snapshot_once(file: &Path, prefix: &str) -> Result<()> {
    if !file.try_exists()? {
        return Ok(());
    }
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
    let id = profiles.create("Test", None).unwrap();
    write(&file, &profiles).unwrap();
    let old = fs::read(&file).unwrap();
    snapshot_once(&file, "settings-before-exclusions-").unwrap();
    profiles.get_mut(id).unwrap().mode = Mode::Exclude;
    write(&file, &profiles).unwrap();
    snapshot_once(&file, "settings-before-exclusions-").unwrap();
    let copies = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| *p != file)
        .collect::<Vec<_>>();
    assert_eq!(copies.len(), 1);
    assert!(fs::read(&copies[0]).unwrap() == old);
    assert_eq!(
        read(&file).unwrap().rules_for(id).unwrap().mode,
        Mode::Exclude
    );
}

#[test]
fn kill_switch_is_optional_and_cloned_independently() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("settings.json");
    let mut profiles = Profiles::default();
    let home = profiles.create("Дом", None)?;
    write(&file, &profiles)?;
    assert!(!fs::read_to_string(&file)?.contains("kill_switch"));
    let mut profiles = read(&file)?;
    assert!(!profiles.rules_for(home)?.kill_switch);
    snapshot_once(&file, "settings-before-kill-switch-")?;
    profiles.get_mut(home)?.kill_switch = true;
    let office = profiles.create("Офис", Some(home))?;
    assert!(profiles.rules_for(office)?.kill_switch);
    profiles.get_mut(office)?.kill_switch = false;
    write(&file, &profiles)?;
    let loaded = read(&file)?;
    assert!(loaded.rules_for(home)?.kill_switch);
    assert!(!loaded.rules_for(office)?.kill_switch);
    let backup = fs::read_dir(dir.path())?
        .flatten()
        .find(|f| f.path() != file)
        .unwrap();
    assert!(!read(&backup.path())?.rules_for(home)?.kill_switch);
    Ok(())
}

#[test]
fn round_trip_and_replace() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("settings.json");
    let mut s = read(&file).unwrap();
    assert!(s.items.is_empty() && s.selected.is_none());
    let id = s.create("Office", None).unwrap();
    let config = s.add_config(Config::Legacy("test.conf".into())).unwrap();
    s.get_mut(id).unwrap().config = Some(config);
    write(&file, &s).unwrap();
    s.add_list(vpn_aggregator::routes::import(&b"::1"[..], "IPv6".into()).unwrap())
        .unwrap();
    write(&file, &s).unwrap();
    let s = read(&file).unwrap();
    assert_eq!(s.catalog[0].nets[0].to_string(), "::1/128");
    assert_eq!(s.configs[&config].name(), Path::new("test.conf"));
}
#[cfg(test)]
pub(crate) fn sample_config() -> String {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let key = STANDARD.encode([1u8; 32]);
    format!(
        "[Interface]\nAddress=10.10.0.2/32\nPrivateKey={key}\n[Peer]\nPublicKey={}\nEndpoint=192.0.2.1:51820\nAllowedIPs=192.0.2.0/24\n",
        STANDARD.encode([2u8; 32])
    )
}

#[test]
fn migrates_available_configs_only_and_keeps_copies_independent() -> Result<()> {
    use std::collections::BTreeSet;
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("settings.json");
    let original = dir.path().join("example.conf");
    let missing = dir.path().join("missing.conf");
    let sample = sample_config();
    fs::write(&original, &sample)?;
    let old = serde_json::json!({"active":1,"items":[
        {"name":"Home","profile":original,"apps":["a.exe"],"enabled":[9]},
        {"name":"Офис","profile":missing,"apps":["A.exe","b.exe"],"enabled":[],"mode":"exclude"}],
        "catalog":[{"id":9,"name":"Test","query":null,"nets":["192.0.2.0/24"]},
                   {"id":20,"name":"Unused","query":null,"nets":["203.0.113.1/32"]}]});
    fs::write(&file, serde_json::to_vec(&old)?)?;
    let before = fs::read(&file)?;
    let mut profiles = read(&file)?;
    assert_eq!(profiles.selected().unwrap().name, "Офис");
    assert_eq!(
        profiles.selected().unwrap().mode,
        vpn_aggregator::routes::Mode::Exclude
    );
    assert_eq!(profiles.programs.len(), 2);
    assert_eq!(profiles.catalog[1].id, 20);
    assert!(profiles.items[0].enabled.contains(&9));
    assert!(matches!(
        profiles.rules_for(profiles.selected.unwrap())?.profile,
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
    use base64::Engine;
    let key = base64::engine::general_purpose::STANDARD.encode([1u8; 32]);
    assert!(!stored.contains(&key) && !stored.contains("PrivateKey"));
    fs::remove_file(&original)?;
    profiles = read(&file)?;
    assert_eq!(backups()?.len(), 1);
    let first = profiles.items[0].id;
    let first_config = profiles.items[0].config.unwrap();
    assert!(matches!(
        profiles.configs[&first_config],
        Config::Saved { .. }
    ));
    let copy = profiles.create("Копия", Some(first))?;
    fs::write(&missing, &sample)?;
    let new_config = profiles.add_config(Config::import(&missing)?)?;
    profiles.get_mut(copy)?.config = Some(new_config);
    write(&file, &profiles)?;
    let profiles = read(&file)?;
    assert_eq!(profiles.items.len(), 3);
    assert_eq!(profiles.configs.len(), 3);
    assert_eq!(
        profiles
            .configs
            .values()
            .map(Config::name)
            .collect::<BTreeSet<_>>()
            .len(),
        2
    );
    assert!(
        profiles
            .configs
            .values()
            .all(|c| matches!(c, Config::Saved { .. }))
    );
    assert_eq!(
        profiles.configs[&first_config].name(),
        Path::new("example.conf")
    );
    assert_ne!(profiles.items[1].config, profiles.items[2].config);
    assert_eq!(read(&file)?.configs.len(), 3);
    Ok(())
}

#[test]
fn migrate_old_and_reopen_current() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    fs::write(&path,r#"{"profile":"wg.conf","apps":["test.exe"],"lists":[{"name":"old","query":null,"nets":["192.0.2.0/24"]}]}"#).unwrap();
    let mut p = read(&path).unwrap();
    let first = p.selected.unwrap();
    assert_eq!(p.get(first).unwrap().name, "Основной");
    let list = p.catalog[0].id;
    assert!(p.get(first).unwrap().enabled.contains(&list));
    let copy = p.create("Work", Some(first)).unwrap();
    p.bind(copy, super::profiles::Resource::Source(list), false)
        .unwrap();
    p.select(copy).unwrap();
    write(&path, &p).unwrap();
    let saved = read(&path).unwrap();
    assert_eq!(saved.selected().unwrap().name, "Work");
    assert!(saved.get(copy).unwrap().enabled.is_empty());
    assert!(saved.get(first).unwrap().enabled.contains(&list));
    assert_eq!(saved.rules_for(first).unwrap().apps, ["test.exe"]);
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
    let selected = p.selected.unwrap();
    let first = p.items[0].id;
    assert_eq!(p.selected().unwrap().name, "B");
    assert_eq!(p.rules_for(p.selected.unwrap()).unwrap().lists.len(), 2);
    assert!(p.matches_ip(p.selected.unwrap(), "203.0.113.2".parse().unwrap()));
    assert!(!p.matches_ip(p.selected.unwrap(), "192.0.2.1".parse().unwrap()));
    p.select(first).unwrap();
    assert_eq!(p.rules_for(p.selected.unwrap()).unwrap().lists.len(), 1);
    assert!(p.matches_ip(p.selected.unwrap(), "192.0.2.1".parse().unwrap()));
    assert!(!p.matches_ip(p.selected.unwrap(), "203.0.113.2".parse().unwrap()));
    let updated = fs::read_to_string(&path).unwrap();
    assert_eq!(updated.matches("192.0.2.0/24").count(), 1);
    assert_eq!(updated.matches("refilter").count(), 1);
    assert_eq!(read(&path).unwrap().selected, Some(selected));
    let backups: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|f| f.unwrap().path())
        .filter(|p| p != &path)
        .collect();
    assert_eq!(backups.len(), 1);
    assert_eq!(fs::read_to_string(&backups[0]).unwrap(), original);
    fs::copy(&backups[0], &path).unwrap();
    assert_eq!(read_previous(&path).unwrap().selected().unwrap().name, "B");
}

#[test]
fn broken_settings_are_never_replaced() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("settings.json");
    for bytes in [
        r#"{"version":99,"apps":[],"lists":[]}"#,
        r#"{"active":0,"items":[{"name":"A","profile":null,"apps":[],"enabled":[10]}],"catalog":[]}"#,
    ] {
        fs::write(&file, bytes)?;
        assert!(read(&file).is_err());
        assert_eq!(fs::read_to_string(&file)?, bytes);
    }
    let mut invalid = Profiles::default();
    invalid.version = 9;
    let before = fs::read(&file)?;
    assert!(write(&file, &invalid).is_err());
    assert_eq!(fs::read(&file)?, before);
    Ok(())
}
