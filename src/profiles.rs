use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::ops::{Deref, DerefMut};
use vpn_aggregator::routes::Settings;

#[derive(Clone, Serialize, Deserialize)]
pub struct Named {
    pub name: String,
    pub rules: Settings,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Profiles {
    pub active: usize,
    pub items: Vec<Named>,
}

impl Default for Profiles {
    fn default() -> Self {
        Self::from(Settings::default())
    }
}

impl From<Settings> for Profiles {
    fn from(rules: Settings) -> Self {
        Self {
            active: 0,
            items: vec![Named {
                name: "Основной".into(),
                rules,
            }],
        }
    }
}

impl Deref for Profiles {
    type Target = Settings;
    fn deref(&self) -> &Settings {
        &self.items[self.active].rules
    }
}

impl DerefMut for Profiles {
    fn deref_mut(&mut self) -> &mut Settings {
        &mut self.items[self.active].rules
    }
}

impl Profiles {
    pub fn name(&self) -> &str {
        &self.items[self.active].name
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(self.active < self.items.len(), "Текущий профиль не найден");
        let mut names = std::collections::HashSet::new();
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
        }
        Ok(())
    }

    pub fn create(&mut self, name: &str, copy: bool) -> Result<String> {
        let rules = if copy {
            self.items[self.active].rules.clone()
        } else {
            Settings {
                profile: self.profile.clone(),
                ..Settings::default()
            }
        };
        let old = self.active;
        self.active = self.items.len();
        self.items.push(Named {
            name: name.trim().into(),
            rules,
        });
        if let Err(e) = self.validate() {
            self.items.pop();
            self.active = old;
            return Err(e);
        }
        Ok(format!("Создан профиль «{}».", self.name()))
    }

    pub fn rename(&mut self, name: &str) -> Result<String> {
        let old = std::mem::replace(&mut self.items[self.active].name, name.trim().into());
        if let Err(e) = self.validate() {
            self.items[self.active].name = old;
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

#[test]
fn independent_rules_and_safe_edits() {
    let mut p = Profiles::from(Settings {
        profile: Some("test.conf".into()),
        ..Default::default()
    });
    p.add_app("one.exe".into());
    p.lists
        .push(vpn_aggregator::routes::import(&b"192.0.2.1"[..], "Test".into()).unwrap());
    p.create(" Дом ", true).unwrap();
    p.lists[0].disabled = true;
    p.apps.clear();
    assert!(!p.has_rules());
    assert!(p.rename("ОСНОВНОЙ").is_err());
    assert!(p.create("  ", false).is_err());
    assert_eq!(p.name(), "Дом");
    p.create("Работа", false).unwrap();
    assert!(p.lists.is_empty() && p.apps.is_empty() && p.profile.is_some());
    p.profile = None;
    p.select(0).unwrap();
    assert!(p.profile.is_some() && p.has_rules() && !p.lists[0].disabled);
    assert_eq!(p.apps, ["one.exe"]);
    p.remove_current().unwrap();
    assert_eq!(p.name(), "Дом");
    p.remove_current().unwrap();
    assert!(p.remove_current().is_err());
    assert!(p.select(1).is_err());
}
