//! Профили, общий каталог и привязки правил по идентификаторам.

use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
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
    pub id: u64,
    pub name: String,
    #[serde(default, skip_serializing_if = "Mode::is_selective")]
    pub mode: Mode,
    /// Блокировать обход VPN при обрыве туннеля этого профиля.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub kill_switch: bool,
    pub config: Option<u64>,
    pub apps: BTreeSet<u64>,
    pub enabled: BTreeSet<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Resource {
    WireGuard(u64),
    App(u64),
    Source(u64),
}

impl Named {
    pub fn uses(&self, resource: Resource) -> bool {
        match resource {
            Resource::WireGuard(id) => self.config == Some(id),
            Resource::App(id) => self.apps.contains(&id),
            Resource::Source(id) => self.enabled.contains(&id),
        }
    }
    pub fn loses_last_rule(&self, resource: Resource) -> bool {
        !matches!(resource, Resource::WireGuard(_))
            && self.uses(resource)
            && self.apps.len() + self.enabled.len() == 1
    }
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
    pub version: u32,
    pub selected: Option<u64>,
    pub items: Vec<Named>,
    pub catalog: Vec<Shared>,
    pub configs: BTreeMap<u64, Config>,
    pub programs: BTreeMap<u64, String>,
    last_id: u64,
}

impl Default for Profiles {
    fn default() -> Self {
        Self {
            version: 1,
            selected: None,
            items: vec![],
            catalog: vec![],
            configs: BTreeMap::new(),
            programs: BTreeMap::new(),
            last_id: 0,
        }
    }
}

impl Profiles {
    fn next_id(&mut self) -> Result<u64> {
        self.last_id = self
            .last_id
            .checked_add(1)
            .context("Исчерпаны идентификаторы")?;
        Ok(self.last_id)
    }
    pub fn get(&self, id: u64) -> Result<&Named> {
        self.items
            .iter()
            .find(|p| p.id == id)
            .context("Профиль не найден")
    }
    pub fn get_mut(&mut self, id: u64) -> Result<&mut Named> {
        self.items
            .iter_mut()
            .find(|p| p.id == id)
            .context("Профиль не найден")
    }
    pub fn selected(&self) -> Option<&Named> {
        self.selected.and_then(|id| self.get(id).ok())
    }
    pub fn select(&mut self, id: u64) -> Result<String> {
        let msg = format!("Выбран профиль «{}».", self.get(id)?.name);
        self.selected = Some(id);
        Ok(msg)
    }
    pub fn matches_ip(&self, id: u64, ip: IpAddr) -> bool {
        self.get(id).is_ok_and(|p| {
            self.catalog
                .iter()
                .any(|s| p.enabled.contains(&s.id) && routes::contains(&s.nets, ip))
        })
    }
    pub fn rules_for(&self, id: u64) -> Result<Settings> {
        let p = self.get(id)?;
        let profile = p
            .config
            .map(|key| {
                self.configs
                    .get(&key)
                    .cloned()
                    .context("Конфигурация не найдена")
            })
            .transpose()?;
        let apps = p
            .apps
            .iter()
            .map(|key| {
                self.programs
                    .get(key)
                    .cloned()
                    .context("Программа не найдена")
            })
            .collect::<Result<_>>()?;
        let lists: Vec<_> = self
            .catalog
            .iter()
            .filter(|s| p.enabled.contains(&s.id) && !s.nets.is_empty())
            .map(Shared::as_rule)
            .collect();
        ensure!(
            lists.len() == p.enabled.len(),
            "Не найден список или снимок сервера"
        );
        Ok(Settings {
            mode: p.mode,
            kill_switch: p.kill_switch,
            profile,
            apps,
            lists,
        })
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(self.version == 1, "Неподдерживаемая версия настроек");
        ensure!(
            if self.items.is_empty() {
                self.selected.is_none()
            } else {
                self.selected().is_some()
            },
            "Текущий профиль не найден"
        );
        let mut keys = HashSet::new();
        for id in self
            .items
            .iter()
            .map(|p| p.id)
            .chain(self.configs.keys().copied())
            .chain(self.programs.keys().copied())
            .chain(self.catalog.iter().map(|s| s.id))
        {
            ensure!(
                id > 0 && id <= self.last_id && keys.insert(id),
                "Некорректный или повторный идентификатор"
            );
        }
        let mut names = HashSet::new();

        let mut queries = HashSet::new();
        for entry in &self.catalog {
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
                p.config.is_none_or(|id| self.configs.contains_key(&id))
                    && p.apps.iter().all(|id| self.programs.contains_key(id)),
                "В профиле «{}» есть ссылка на отсутствующую запись",
                p.name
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
        let id = self.next_id()?;
        self.catalog.push(Shared::new(id, list));
        Ok(id)
    }
    pub fn add_list(&mut self, list: List) -> Result<u64> {
        ensure!(!list.nets.is_empty(), "Пустой список");
        self.insert(list)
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
            *entry = Shared::new(id, list);
        } else {
            self.add_list(list)?;
        }
        Ok(())
    }

    pub fn add_config(&mut self, c: Config) -> Result<u64> {
        let id = self.next_id()?;
        self.configs.insert(id, c);
        Ok(id)
    }
    pub fn add_program(&mut self, path: String) -> Result<u64> {
        if let Some((&id, _)) = self
            .programs
            .iter()
            .find(|(_, p)| p.eq_ignore_ascii_case(&path))
        {
            return Ok(id);
        }
        let id = self.next_id()?;
        self.programs.insert(id, path);
        Ok(id)
    }
    pub fn bind(&mut self, profile: u64, resource: Resource, enable: bool) -> Result<String> {
        match resource {
            Resource::WireGuard(id) => {
                ensure!(self.configs.contains_key(&id), "Конфигурация не найдена");
                let p = self.get_mut(profile)?;
                if enable {
                    p.config = Some(id);
                } else if p.config == Some(id) {
                    p.config = None;
                }
            }
            Resource::App(id) => {
                ensure!(self.programs.contains_key(&id), "Программа не найдена");
                let apps = &mut self.get_mut(profile)?.apps;
                if enable {
                    apps.insert(id);
                } else {
                    apps.remove(&id);
                }
            }
            Resource::Source(id) => {
                let entry = self
                    .catalog
                    .iter()
                    .find(|s| s.id == id)
                    .context("Источник не найден")?;
                ensure!(
                    !enable || !entry.nets.is_empty(),
                    "Сначала загрузите снимок сервера"
                );
                let ids = &mut self.get_mut(profile)?.enabled;
                if enable {
                    ids.insert(id);
                } else {
                    ids.remove(&id);
                }
            }
        }
        Ok("Настройки профиля сохранены.".into())
    }
    pub fn users(&self, resource: Resource) -> impl Iterator<Item = &Named> {
        self.items.iter().filter(move |p| p.uses(resource))
    }
    pub fn delete(&mut self, resource: Resource) -> Result<String> {
        match resource {
            Resource::WireGuard(id) => {
                ensure!(
                    self.users(resource).next().is_none(),
                    "Сначала отвяжите конфигурацию от профилей"
                );
                self.configs
                    .remove(&id)
                    .context("Конфигурация не найдена")?;
            }
            Resource::App(id) => {
                self.programs.remove(&id).context("Программа не найдена")?;
                for p in &mut self.items {
                    p.apps.remove(&id);
                }
            }
            Resource::Source(id) => {
                let index = self
                    .catalog
                    .iter()
                    .position(|s| s.id == id)
                    .context("Источник не найден")?;
                self.catalog.remove(index);
                for p in &mut self.items {
                    p.enabled.remove(&id);
                }
            }
        }
        Ok("Запись удалена из каталога.".into())
    }

    pub fn from_catalog(catalog: Vec<Shared>) -> Self {
        Self {
            last_id: catalog.iter().map(|s| s.id).max().unwrap_or(0),
            catalog,
            ..Self::default()
        }
    }
    pub fn migrate(active: usize, old: Vec<(String, Settings)>) -> Result<Self> {
        let mut result = Self::default();
        for (index, (name, rules)) in old.into_iter().enumerate() {
            let id = result.create(&name, None)?;
            let config = rules.profile.map(|c| result.add_config(c)).transpose()?;
            let apps = rules
                .apps
                .into_iter()
                .map(|path| result.add_program(path))
                .collect::<Result<_>>()?;
            let mut profile = Named {
                id,
                name,
                mode: rules.mode,
                kill_switch: rules.kill_switch,
                config,
                apps,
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
            *result.get_mut(id)? = profile;
        }
        let id = result
            .items
            .get(active)
            .context("Текущий профиль не найден")?
            .id;
        result.select(id)?;
        result.validate()?;
        Ok(result)
    }
    pub fn create(&mut self, name: &str, copy: Option<u64>) -> Result<u64> {
        let mut item = if let Some(source) = copy {
            self.get(source)?.clone()
        } else {
            Named {
                id: 0,
                name: String::new(),
                mode: Mode::Selective,
                kill_switch: false,
                config: None,
                apps: BTreeSet::new(),
                enabled: BTreeSet::new(),
            }
        };
        let id = self.next_id()?;
        item.id = id;
        item.name = name.trim().into();
        let old = self.selected;
        self.selected.get_or_insert(id);
        self.items.push(item);
        if let Err(e) = self.validate() {
            self.items.pop();
            self.selected = old;
            return Err(e);
        }
        Ok(id)
    }
    pub fn rename(&mut self, id: u64, name: &str) -> Result<String> {
        let old = std::mem::replace(&mut self.get_mut(id)?.name, name.trim().into());
        if let Err(e) = self.validate() {
            self.get_mut(id)?.name = old;
            return Err(e);
        }
        Ok("Профиль переименован.".into())
    }
    pub fn remove(&mut self, id: u64) -> Result<String> {
        self.get(id)?;
        self.items.retain(|p| p.id != id);
        if self.selected == Some(id) {
            self.selected = self.items.first().map(|p| p.id);
        }
        Ok("Профиль удалён. Каталог сохранён.".into())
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
    fn catalog_and_references_are_validated() -> Result<()> {
        let mut p = Profiles::default();
        p.validate()?;
        let a = p.create("Дом", None)?;
        assert!(p.create(" дом ", None).is_err());
        assert!(p.create(" ", None).is_err());
        let b = p.create("Work", None)?;
        p.get_mut(b)?.id = a;
        assert!(p.validate().is_err());
        p.items.pop();
        p.get_mut(a)?.enabled.insert(999);
        assert!(p.validate().is_err() && p.rules_for(a).is_err());
        p.get_mut(a)?.enabled.clear();
        p.get_mut(a)?.config = Some(999);
        assert!(p.validate().is_err() && p.rules_for(a).is_err());
        Ok(())
    }

    #[test]
    fn cloning_and_removing_keeps_catalog() -> Result<()> {
        use Resource::*;
        let mut p = Profiles::default();
        let wg = WireGuard(p.add_config(Config::Legacy("one.conf".into()))?);
        let other = WireGuard(p.add_config(Config::Legacy("one.conf".into()))?);
        let app = App(p.add_program(r"C:\A\test.exe".into())?);
        assert_eq!(app, App(p.add_program(r"c:\a\test.exe".into())?));
        assert_ne!(app, App(p.add_program(r"C:\B\test.exe".into())?));
        let list = Source(p.add_list(list("192.0.2.1", None))?);
        let a = p.create("A", None)?;
        for r in [wg, app, list] {
            p.bind(a, r, true)?;
        }
        let b = p.create("B", Some(a))?;
        p.get_mut(b)?.mode = Mode::Exclude;
        let c = p.create("C", Some(b))?;
        let d = p.create("D", None)?;
        assert!(!p.rules_for(d)?.has_rules() && p.get(d)?.config.is_none());
        assert_eq!(p.selected, Some(a));
        assert_eq!(p.users(wg).count(), 3);
        assert!(p.delete(wg).is_err());
        p.bind(b, other, true)?;
        p.bind(b, app, false)?;
        p.bind(b, list, false)?;
        assert!(p.get(c)?.uses(wg) && p.get(c)?.uses(app));
        assert!(p.rules_for(c)?.has_rules() && !p.rules_for(b)?.has_rules());
        assert_eq!(p.rules_for(a)?.mode, Mode::Selective);
        assert_eq!(p.rules_for(c)?.mode, Mode::Exclude);
        assert_eq!(p.rules_for(a)?.apps, [r"C:\A\test.exe"]);
        assert!(p.matches_ip(c, "192.0.2.1".parse()?));
        assert!(p.rename(c, "B").is_err());
        p.rename(c, "Office")?;
        p.delete(app)?;
        assert!(p.get(c)?.loses_last_rule(list));
        p.delete(list)?;
        assert!(!p.rules_for(c)?.has_rules());
        for id in [a, b, c, d] {
            p.remove(id)?;
            p.validate()?;
        }
        assert!(p.selected.is_none());
        assert_eq!(p.configs.len(), 2);
        p.delete(wg)?;
        Ok(())
    }
    #[test]
    fn server_saved_then_refreshed_from_another_profile() -> Result<()> {
        let mut p = Profiles::default();
        let server = Peer::from_fields("192.0.2.1:1179", "65432", "64999")?;
        p.save_server(server)?;
        assert!(p.save_server(server).is_err());
        let id = p.catalog[0].id;
        let a = p.create("A", None)?;
        let b = p.create("B", None)?;
        let source = Resource::Source(id);
        assert!(p.bind(a, source, true).is_err());
        p.get_mut(a)?.enabled.insert(id);
        assert!(p.validate().is_err() && p.rules_for(a).is_err());
        p.get_mut(a)?.enabled.clear();
        p.upsert_bgp(list("192.0.2.0/24", Some(server.query())))?;
        assert_eq!(p.users(source).count(), 0);
        p.bind(b, source, true)?;
        p.upsert_bgp(list("198.51.100.0/24", Some(server.query())))?;
        let mut empty = list("198.51.100.0/24", Some(server.query()));
        empty.nets = Arc::from([]);
        assert!(p.upsert_bgp(empty).is_err());
        let p: Profiles = serde_json::from_slice(&serde_json::to_vec(&p)?)?;
        p.validate()?;
        assert_eq!(p.catalog[0].id, id);
        assert_eq!(p.users(source).count(), 1);
        assert!(!p.matches_ip(a, "198.51.100.2".parse()?));
        assert!(p.matches_ip(b, "198.51.100.2".parse()?));
        assert!(!p.matches_ip(b, "192.0.2.1".parse()?));
        Ok(())
    }
}
