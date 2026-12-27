use super::*;

pub(super) fn config_title(id: u64, config: &Config) -> String {
    let name = filename(config.name());
    if matches!(config, Config::Legacy(_)) {
        format!("{name}  ·  №{id}  ·  файл недоступен")
    } else {
        format!("{name}  ·  №{id}")
    }
}
fn picker(ui: &mut Ui, settings: &Profiles, id: u64, salt: &str) -> u64 {
    let mut selected = id;
    ComboBox::from_id_salt(salt)
        .selected_text(&settings.get(id).unwrap().name)
        .width((ui.available_width() - 12.).clamp(150., 340.))
        .truncate()
        .show_ui(ui, |ui| {
            for p in &settings.items {
                let name = if p.mode == Mode::Exclude {
                    format!("{}  ·  Исключения", p.name)
                } else {
                    p.name.clone()
                };
                ui.selectable_value(&mut selected, p.id, name);
            }
        });
    selected
}

impl App {
    pub(super) fn dashboard(&mut self, ui: &mut Ui) {
        let Some(p) = self.settings.selected() else {
            if !self.load_failed && self.task.is_none() && primary(ui, "Создать профиль")
            {
                self.switch(Page::Profiles, ui.ctx());
            }
            return;
        };
        let id = p.id;
        let ready = p.config.is_some();
        card(ui, |ui| {
            title(ui, "Профиль");
            ui.add_space(6.);
            ui.horizontal_wrapped(|ui| {
                let chosen = picker(ui, &self.settings, id, "connect-profile");
                if chosen != id {
                    self.select_profile(ui.ctx(), chosen);
                    return;
                }
                if self.session.is_some() {
                    if primary(ui, "Отключить")
                        && let Some(s) = self.session.take()
                    {
                        self.lifecycle(ui.ctx(), "Отключение WireGuardNT", move || {
                            s.tunnel.disconnect()?;
                            Ok(Event::Message("Туннель остановлен.".into()))
                        });
                    }
                } else if ui
                    .add_enabled_ui(ready, |ui| primary(ui, "Подключить"))
                    .inner
                {
                    self.run(ui.ctx(), id, true);
                }
            });
            if !ready {
                label(ui, "Выберите конфигурацию WireGuard на вкладке «Профили».");
            }
        });
        ui.add_space(6.);
        card(ui, |ui| {
            title(ui, "Текущая сессия");
            ui.add_space(6.);
            traffic(ui, self.session.as_ref().and_then(|s| s.tunnel.stats()));
            if let Some(text) = self.session.as_ref().and_then(|s| s.tunnel.warning) {
                ui.colored_label(RED, text);
            }
        });
    }

    pub(super) fn profiles(&mut self, ui: &mut Ui) {
        self.profile_editor(ui, self.session.is_none());
    }
    pub(super) fn profile_editor(&mut self, ui: &mut Ui, editable: bool) {
        card(ui, |ui| {
            if let Some(id) = self.editing {
                let next = picker(ui, &self.settings, id, "edit-profile");
                if next != id {
                    self.editing = Some(next);
                    self.profile_name.clear();
                    self.confirm_delete = false;
                    self.test_ip.clear();
                    self.note = None;
                }
            } else {
                title(ui, "Создайте первый профиль");
                label(
                    ui,
                    "Задайте имя, затем выберите конфигурацию WireGuard и при необходимости фильтры.",
                );
            }
            if editable {
                self.profile_actions(ui);
            }
        });
        let Some(id) = self.editing else {
            return;
        };
        let p = self.settings.get(id).unwrap().clone();
        ui.add_space(4.);
        card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                title(ui, "WireGuard");
                if editable && secondary(ui, "Добавить .conf") {
                    self.import_config(ui);
                }
                if ui
                    .add_enabled_ui(editable && p.config.is_some(), |ui| {
                        secondary(ui, "Проверить")
                    })
                    .inner
                {
                    self.run(ui.ctx(), id, false);
                }
            });
            let mut selected = p.config;
            ui.add_enabled_ui(editable, |ui| {
                ComboBox::from_id_salt("config")
                    .selected_text(
                        selected
                            .map(|key| config_title(key, &self.settings.configs[&key]))
                            .unwrap_or_else(|| "Выберите конфигурацию".into()),
                    )
                    .width(ui.available_width() - 8.)
                    .truncate()
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut selected, None, "Без конфигурации");
                        for (&key, c) in &self.settings.configs {
                            ui.selectable_value(&mut selected, Some(key), config_title(key, c));
                        }
                    });
            });
            if selected != p.config
                && let Some(key) = selected.or(p.config)
            {
                self.edit(ui, move |s| {
                    s.bind(id, Resource::WireGuard(key), selected.is_some())
                });
            }
            if p.config.is_none() {
                label(
                    ui,
                    "Для подключения выберите конфигурацию WireGuard из каталога или добавьте .conf.",
                );
            }
            ui.separator();
            let mut mode = p.mode;
            ui.add_enabled_ui(editable, |ui| {
                ui.horizontal_wrapped(|ui| {
                    label(ui, "Режим");
                    ui.selectable_value(&mut mode, Mode::Selective, "Выборочный");
                    ui.selectable_value(&mut mode, Mode::Exclude, "Исключения");
                });
            });
            if mode != p.mode {
                self.edit(ui, move |s| {
                    if mode == Mode::Exclude && s.items.iter().all(|p| p.mode.is_selective()) {
                        store::backup_before_exclusions()?;
                    }
                    s.get_mut(id)?.mode = mode;
                    Ok("Режим сохранён.".into())
                });
            }
            label(
                ui,
                if p.enabled.is_empty() && p.apps.is_empty() {
                    "Без правил клиент запросит подтверждение сетей AllowedIPs перед запуском."
                } else if p.mode == Mode::Exclude {
                    "Совпадение по IP или программе направит соединение напрямую. Остальные сети из AllowedIPs пойдут через VPN."
                } else {
                    "Совпадение по IP или программе направит соединение через VPN. Остальной трафик пойдёт напрямую."
                },
            );
        });
        for section in [Section::Lists, Section::Apps] {
            ui.add_space(4.);
            card(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    title(
                        ui,
                        if section == Section::Lists {
                            "Списки IP и BGP"
                        } else {
                            "Приложения"
                        },
                    );
                    if editable && secondary(ui, "Добавить в каталог") {
                        self.section = section;
                        self.switch(Page::Catalog, ui.ctx());
                    }
                });
                let mut change = None;
                let mut row = |r: Resource, caption: String, available: bool| {
                    let mut enabled = p.uses(r);
                    if ui
                        .add_enabled(editable && available, Checkbox::new(&mut enabled, caption))
                        .changed()
                    {
                        change = Some((r, enabled));
                    }
                };
                if section == Section::Lists {
                    for entry in &self.settings.catalog {
                        let ready = !entry.nets.is_empty();
                        let count = if ready {
                            format!("{} сетей", entry.nets.len())
                        } else {
                            "загрузите снимок в каталоге".into()
                        };
                        row(
                            Resource::Source(entry.id),
                            format!("{}  ·  {count}", entry.name),
                            ready,
                        );
                    }
                } else {
                    for (&key, path) in &self.settings.programs {
                        row(Resource::App(key), path.clone(), true);
                    }
                }
                if let Some((r, enabled)) = change {
                    self.edit(ui, move |s| s.bind(id, r, enabled));
                }
            });
        }
        if !p.enabled.is_empty() {
            self.check_ip(ui, id, p.mode == Mode::Exclude);
        }
        if editable && primary(ui, "К подключению") {
            self.switch(Page::Connection, ui.ctx());
            if Some(id) != self.settings.selected {
                self.select_profile(ui.ctx(), id);
            }
        }
    }

    fn profile_actions(&mut self, ui: &mut Ui) {
        ui.add(
            TextEdit::singleline(&mut self.profile_name)
                .hint_text("Новое имя профиля")
                .desired_width(f32::INFINITY)
                .margin(7),
        );
        ui.horizontal_wrapped(|ui| {
            let name = self.profile_name.trim().to_owned();
            let id = self.editing;
            let create = primary(ui, "Создать");
            let clone = id.is_some() && secondary(ui, "Клонировать");
            if create || clone {
                self.edit(ui, move |s| {
                    s.create(&name, if clone { id } else { None })?;
                    Ok(format!("Создан профиль «{name}»."))
                });
            } else if let Some(id) = id {
                if secondary(ui, "Переименовать") {
                    self.edit(ui, move |s| s.rename(id, &name));
                }
                if remove(ui) {
                    self.confirm_delete = true;
                }
            }
        });
        if self.confirm_delete
            && let Some(id) = self.editing
        {
            label(
                ui,
                format!(
                    "Удалить профиль «{}»? Ресурсы останутся в каталоге.",
                    self.settings.get(id).unwrap().name
                ),
            );
            ui.horizontal(|ui| {
                if secondary(ui, "Отмена") {
                    self.confirm_delete = false;
                }
                if secondary(ui, "Удалить профиль") {
                    self.confirm_delete = false;
                    self.edit(ui, move |s| s.remove(id));
                }
            });
        }
    }
    fn check_ip(&mut self, ui: &mut Ui, id: u64, inverse: bool) {
        ui.add_space(4.);
        card(ui, |ui| {
            title(ui, "Проверка IP по спискам");
            ui.horizontal(|ui| {
                ui.add(
                    TextEdit::singleline(&mut self.test_ip)
                        .hint_text("Например, 1.1.1.1")
                        .desired_width(210.)
                        .margin(7),
                );
                if !self.test_ip.trim().is_empty() {
                    let result = match self.test_ip.trim().parse::<IpAddr>() {
                        Ok(ip) if inverse && self.settings.matches_ip(id, ip) => "Напрямую",
                        Ok(_) if inverse => "По AllowedIPs, если приложение не исключено",
                        Ok(ip) if self.settings.matches_ip(id, ip) => "Через VPN",
                        Ok(_) => "Напрямую, если приложение не выбрано",
                        Err(_) => "Введите IPv4 или IPv6",
                    };
                    ui.label(RichText::new(result).color(TEAL));
                }
            });
        });
    }
}
