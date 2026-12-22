use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, HashSet},
    net::IpAddr,
    sync::Arc,
};
use vpn_aggregator::{
    bgp::peer::Peer,
    config::Config,
    routes::{self, List, Mode, Settings},
};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Named {
    pub name: String,
    #[serde(default, skip_serializing_if = "Mode::is_selective")]
    pub mode: Mode,
    pub profile: Option<Config>,
    pub apps: Vec<String>,
    pub enabled: BTreeSet<u64>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Shared {
    pub id: u64,
    pub name: String,
    pub query: Option<String>,
    pub nets: Arc<[IpNet]>,
}

impl Shared {
    fn new(id: u64, list: List) -> Self {
        Self {
            id,
            name: list.name,
            query: list.query,
            nets: list.nets,
        }
    }
    pub fn server(&self) -> Option<Peer> {
        Peer::from_query(self.query.as_deref()?).ok()
    }
    pub fn is_server(&self) -> bool {
        self.query
            .as_deref()
            .is_some_and(|q| q == "refilter" || q.starts_with("bgp|"))
    }
    fn as_rule(&self) -> List {
        List {
            name: self.name.clone(),
            query: self.query.clone(),
            nets: self.nets.clone(),
            disabled: false,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profiles {
    pub active: usize,
    pub items: Vec<Named>,
    pub catalog: Vec<Shared>,
}

impl Default for Profiles {
    fn default() -> Self {
        Self {
            active: 0,
            items: vec![Named {
                name: "Основной".into(),
                mode: Mode::Selective,
                profile: None,
                apps: vec![],
                enabled: BTreeSet::new(),
            }],
            catalog: vec![],
        }
    }
}

impl Profiles {
    pub fn current(&self) -> &Named {
        &self.items[self.active]
    }
    pub fn current_mut(&mut self) -> &mut Named {
        &mut self.items[self.active]
    }
    pub fn name(&self) -> &str {
        &self.current().name
    }
    pub fn enabled(&self, id: u64) -> bool {
        self.current().enabled.contains(&id)
    }
    pub fn has_rules(&self) -> bool {
        !self.current().enabled.is_empty() || !self.current().apps.is_empty()
    }
    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        self.catalog
            .iter()
            .any(|entry| self.enabled(entry.id) && routes::contains(&entry.nets, ip))
    }

    pub fn rules(&self) -> Settings {
        Settings {
            mode: self.current().mode,
            profile: self.current().profile.clone(),
            apps: self.current().apps.clone(),
            lists: self
                .catalog
                .iter()
                .filter(|s| self.enabled(s.id))
                .map(Shared::as_rule)
                .collect(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(self.active < self.items.len(), "Текущий профиль не найден");
        let mut names = HashSet::new();
        let mut ids = HashSet::new();
        let mut queries = HashSet::new();
        for entry in &self.catalog {
            ensure!(
                entry.id > 0 && ids.insert(entry.id),
                "Повтор идентификатора списка"
            );
            if let Some(q) = &entry.query {
                ensure!(queries.insert(q), "Источник уже сохранён");
            }
            ensure!(
                !entry.nets.is_empty() || entry.server().is_some(),
                "Список без сетей"
            );
        }
        let available: HashSet<_> = self
            .catalog
            .iter()
            .filter(|s| !s.nets.is_empty())
            .map(|s| s.id)
            .collect();
        for p in &self.items {
            let name = p.name.trim();
            ensure!(
                !name.is_empty()
                    && name.chars().count() <= 48
                    && !name.chars().any(char::is_control),
                "Введите название профиля от 1 до 48 символов"
            );
            ensure!(
                names.insert(name.to_lowercase()),
                "Профиль с таким названием уже есть"
            );
            ensure!(
                p.enabled.iter().all(|id| available.contains(id)),
                "В профиле «{}» есть ссылка на отсутствующий список или сервер без снимка",
                p.name
            );
        }
        Ok(())
    }

    fn insert(&mut self, list: List) -> Result<u64> {
        let id = self
            .catalog
            .iter()
            .map(|s| s.id)
            .max()
            .unwrap_or(0)
            .checked_add(1)
            .context("Исчерпаны идентификаторы списков")?;
        self.catalog.push(Shared::new(id, list));
        Ok(id)
    }

    pub fn add_list(&mut self, list: List) -> Result<u64> {
        ensure!(!list.nets.is_empty(), "Пустой список");
        let enabled = !list.disabled;
        let id = self.insert(list)?;
        if enabled {
            self.current_mut().enabled.insert(id);
        }
        Ok(id)
    }

    pub fn save_server(&mut self, peer: Peer) -> Result<String> {
        let query = peer.query();
        ensure!(
            !self
                .catalog
                .iter()
                .any(|s| s.query.as_ref() == Some(&query)),
            "Сервер уже есть в общем каталоге"
        );
        self.insert(List {
            name: peer.label(),
            query: Some(query),
            nets: Arc::from([]),
            disabled: true,
        })?;
        Ok("Сервер сохранён для всех профилей. Загрузите маршруты, чтобы включить его.".into())
    }

    pub fn upsert_bgp(&mut self, list: List) -> Result<()> {
        ensure!(
            list.query.is_some() && !list.nets.is_empty(),
            "Нет полного снимка источника"
        );
        if let Some(entry) = self.catalog.iter_mut().find(|s| s.query == list.query) {
            let id = entry.id;
            let first = entry.nets.is_empty();
            *entry = Shared::new(id, list);
            if first {
                self.current_mut().enabled.insert(id);
            }
        } else {
            self.add_list(list)?;
        }
        Ok(())
    }

    pub fn toggle(&mut self, id: u64, enabled: bool) -> Result<String> {
        let entry = self
            .catalog
            .iter()
            .find(|s| s.id == id)
            .context("Список удалён")?;
        ensure!(
            !enabled || !entry.nets.is_empty(),
            "Сначала загрузите снимок сервера"
        );
        if enabled {
            self.current_mut().enabled.insert(id);
        } else {
            self.current_mut().enabled.remove(&id);
        }
        Ok(format!(
            "Источник {} в профиле «{}».",
            if enabled {
                "включён"
            } else {
                "выключен"
            },
            self.name()
        ))
    }

    pub fn delete_source(&mut self, id: u64) -> Result<String> {
        let index = self
            .catalog
            .iter()
            .position(|s| s.id == id)
            .context("Источник не найден")?;
        self.catalog.remove(index);
        for p in &mut self.items {
            p.enabled.remove(&id);
        }
        Ok("Источник удалён из общего каталога.".into())
    }

    // One entry per remote query. Prefer the active profile's snapshot on
    // conflict. Local lists coalesce only if both name and contents match.
    pub fn migrate(active: usize, old: Vec<(String, Settings)>) -> Result<Self> {
        let mut result = Self {
            active,
            items: vec![],
            catalog: vec![],
        };
        for (index, (name, rules)) in old.into_iter().enumerate() {
            let mut profile = Named {
                name,
                mode: rules.mode,
                profile: rules.profile,
                apps: rules.apps,
                enabled: BTreeSet::new(),
            };
            let mut used = HashSet::new();
            for mut list in rules.lists {
                let enabled = !list.disabled;
                let found = result.catalog.iter_mut().find(|s| match &list.query {
                    Some(q) => s.query.as_ref() == Some(q),
                    None => {
                        s.query.is_none()
                            && s.name == list.name
                            && s.nets == list.nets
                            && !used.contains(&s.id)
                    }
                });
                let id = if let Some(source) = found {
                    if index == active && list.query.is_some() {
                        *source = Shared::new(source.id, list);
                    }
                    source.id
                } else {
                    list.disabled = false;
                    result.insert(list)?
                };
                used.insert(id);
                if enabled {
                    profile.enabled.insert(id);
                }
            }
            result.items.push(profile);
        }
        result.validate()?;
        Ok(result)
    }

    pub fn create(&mut self, name: &str, copy: bool) -> Result<String> {
        let mut item = self.current().clone();
        item.name = name.trim().into();
        if !copy {
            item.mode = Mode::Selective;
            item.enabled.clear();
            item.apps.clear();
        }
        let old = self.active;
        self.active = self.items.len();
        self.items.push(item);
        if let Err(e) = self.validate() {
            self.items.pop();
            self.active = old;
            return Err(e);
        }
        Ok(format!("Создан профиль «{}».", self.name()))
    }

    pub fn rename(&mut self, name: &str) -> Result<String> {
        let old = std::mem::replace(&mut self.current_mut().name, name.trim().into());
        if let Err(e) = self.validate() {
            self.current_mut().name = old;
            return Err(e);
        }
        Ok("Профиль переименован.".into())
    }

    pub fn select(&mut self, index: usize) -> Result<String> {
        ensure!(index < self.items.len(), "Профиль не найден");
        self.active = index;
        Ok(format!("Выбран профиль «{}».", self.name()))
    }

    pub fn remove_current(&mut self) -> Result<String> {
        ensure!(self.items.len() > 1, "Нельзя удалить единственный профиль");
        self.items.remove(self.active);
        self.select(self.active.min(self.items.len() - 1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn list(ip: &str, query: Option<String>) -> List {
        let mut l = routes::import(ip.as_bytes(), "List".into()).unwrap();
        l.query = query;
        l
    }
    #[test]
    fn modes_round_trip_and_share_updated_sources_without_sharing_switches() {
        let mut p: Profiles = serde_json::from_str(
            r#"{"active":0,"items":[{"name":"old","profile":null,"apps":[],"enabled":[]}],"catalog":[]}"#
        ).unwrap();
        assert_eq!(p.rules().mode, Mode::Selective);
        assert!(!serde_json::to_string(&p).unwrap().contains("\"mode\""));
        let id = p
            .add_list(list("192.0.2.1", Some("refilter".into())))
            .unwrap();
        p.create("direct", true).unwrap();
        p.current_mut().mode = Mode::Exclude;
        p.current_mut().apps.push("test.exe".into());
        p.create("clone", true).unwrap();
        p.toggle(id, false).unwrap();
        p.upsert_bgp(list("192.0.2.2", Some("refilter".into())))
            .unwrap();
        let mut p: Profiles = serde_json::from_slice(&serde_json::to_vec(&p).unwrap()).unwrap();
        p.validate().unwrap();
        assert_eq!(p.rules().mode, Mode::Exclude);
        assert!(!p.enabled(id));
        assert_eq!(p.rules().apps, ["test.exe"]);
        p.create("fresh", false).unwrap();
        assert_eq!(p.rules().mode, Mode::Selective);
        assert!(!p.has_rules());
        for (i, mode) in [(0, Mode::Selective), (1, Mode::Exclude)] {
            p.select(i).unwrap();
            assert_eq!(p.rules().mode, mode);
            assert!(p.matches_ip("192.0.2.2".parse().unwrap()));
            assert!(!p.matches_ip("192.0.2.1".parse().unwrap()));
        }
    }

    #[test]
    fn sharing_keeps_per_profile_rules_and_apps() {
        let mut p = Profiles::default();
        p.current_mut().profile = Some(Config::Legacy("test.conf".into()));
        p.current_mut().apps.push("one.exe".into());
        let first = p.add_list(list("192.0.2.1", None)).unwrap();
        p.create(" Дом ", true).unwrap();
        p.toggle(first, false).unwrap();
        p.current_mut().apps.clear();
        assert!(!p.has_rules() && !p.rules().has_rules());
        assert!(p.rename("ОСНОВНОЙ").is_err());
        assert!(p.create("  ", false).is_err());
        assert_eq!(p.name(), "Дом");
        let other = p.add_list(list("203.0.113.1", None)).unwrap();
        p.create("Работа", false).unwrap();
        assert_eq!(p.catalog.len(), 2);
        assert!(
            p.rules().lists.is_empty()
                && p.current().apps.is_empty()
                && p.current().profile.is_some()
        );
        p.current_mut().profile = None;
        p.select(0).unwrap();
        assert!(p.current().profile.is_some() && p.enabled(first) && !p.enabled(other));
        assert_eq!(p.current().apps, ["one.exe"]);
        assert_eq!(p.rules().networks(), p.catalog[0].nets.as_ref());
        p.remove_current().unwrap();
        assert_eq!(p.catalog.len(), 2);
        assert_eq!(p.name(), "Дом");
        p.remove_current().unwrap();
        assert!(p.remove_current().is_err());
        assert!(p.select(1).is_err());
    }

    #[test]
    fn server_saved_then_refreshed_from_another_profile() {
        let mut p = Profiles::default();
        let server = Peer::from_fields("192.0.2.1:1179", "65432", "64999").unwrap();
        p.save_server(server).unwrap();
        assert!(p.save_server(server).is_err());
        let id = p.catalog[0].id;
        assert!(p.toggle(id, true).is_err());
        p.create("Home", false).unwrap();
        assert_eq!(p.catalog[0].server(), Some(server));
        p.upsert_bgp(list("203.0.113.0/24", Some(server.query())))
            .unwrap();
        assert!(p.enabled(id));
        p.select(0).unwrap();
        assert!(!p.enabled(id));
        p.upsert_bgp(list("198.51.100.0/24", Some(server.query())))
            .unwrap();
        assert_eq!(p.catalog.len(), 1);
        assert!(!p.enabled(id));
        assert!(!p.matches_ip("198.51.100.2".parse().unwrap()));
        p.select(1).unwrap();
        assert!(p.matches_ip("198.51.100.2".parse().unwrap()));
        assert!(!p.matches_ip("203.0.113.2".parse().unwrap()));
        let mut empty = list("198.51.100.0/24", Some(server.query()));
        empty.nets = Arc::from([]);
        assert!(p.upsert_bgp(empty).is_err());
        assert!(p.matches_ip("198.51.100.2".parse().unwrap()));
        p.select(0).unwrap();
        p.toggle(id, true).unwrap();
        p.delete_source(id).unwrap();
        assert!(p.items.iter().all(|i| i.enabled.is_empty()));
        assert!(p.catalog.is_empty());
        p.validate().unwrap();
    }
}
