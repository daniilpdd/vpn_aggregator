use super::*;
use profile_ui::config_title;

#[derive(Default, Copy, Clone, PartialEq, Eq, Hash)]
pub(super) enum Section {
    #[default]
    WireGuard,
    Lists,
    Bgp,
    Apps,
}

fn usage(settings: &Profiles, r: Resource) -> String {
    let names = settings
        .users(r)
        .map(|p| p.name.as_str())
        .collect::<Vec<_>>();
    if names.is_empty() {
        "Не используется".into()
    } else {
        format!("Профили — {}", names.join(", "))
    }
}

pub(super) fn add_files(s: &mut Profiles, files: Vec<PathBuf>) -> Result<String> {
    let mut lists = Vec::new();
    for path in files {
        let name = filename(&path);
        let reader = BufReader::new(
            File::open(&path).with_context(|| format!("Не удалось открыть {name}"))?,
        );
        lists.push(routes::import(reader, name.clone()).context(name)?);
    }
    let count = lists.len();
    for list in lists {
        s.add_list(list)?;
    }
    Ok(format!("Загружено файлов — {count}"))
}

impl App {
    pub(super) fn catalog(&mut self, ui: &mut Ui) {
        ui.horizontal_wrapped(|ui| {
            for (section, name) in [
                (Section::WireGuard, "WireGuard"),
                (Section::Lists, "Списки IP"),
                (Section::Bgp, "Сети BGP"),
                (Section::Apps, "Приложения"),
            ] {
                if ui
                    .selectable_value(&mut self.section, section, name)
                    .changed()
                {
                    self.note = None;
                    if section == Section::Apps && self.session.is_none() {
                        self.refresh(ui.ctx());
                    }
                }
            }
        });
        label(
            ui,
            "Новые записи можно выбрать на вкладке «Профили». Обновление снимка действует во всех профилях, где он включён.",
        );
        ui.add_space(4.);
        ui.push_id(self.section, |ui| match self.section {
            Section::WireGuard => self.configurations(ui),
            Section::Lists => self.lists(ui),
            Section::Bgp => self.bgp(ui),
            Section::Apps => self.apps(ui),
        });
    }
    pub(super) fn import_config(&mut self, ui: &Ui) {
        if let Some(path) = rfd::FileDialog::new()
            .add_filter("WireGuard", &["conf"])
            .pick_file()
        {
            self.edit(ui, move |s| {
                let id = s.add_config(Config::import(&path)?)?;
                Ok(format!(
                    "Конфигурация №{id} сохранена в каталоге. Выберите её в профиле."
                ))
            });
        }
    }
    fn configurations(&mut self, ui: &mut Ui) {
        card(ui, |ui| {
            title(ui, "Конфигурации WireGuard");
            label(
                ui,
                "Каждый импорт создаёт отдельную зашифрованную копию для текущего пользователя Windows.",
            );
            if self.session.is_none() && primary(ui, "Добавить .conf") {
                self.import_config(ui);
            }
            for (&id, c) in &self.settings.configs {
                ui.separator();
                let r = Resource::WireGuard(id);
                ui.horizontal(|ui| {
                    limited(ui, ui.available_width() - 100., &config_title(id, c));
                    if self.session.is_none()
                        && ui
                            .add_enabled_ui(self.settings.users(r).next().is_none(), remove)
                            .inner
                    {
                        self.deleting = Some(r);
                    }
                });
                label(ui, usage(&self.settings, r));
            }
        });
    }
    pub(super) fn confirm_resource_removal(&mut self, ctx: &Context) {
        let Some(r) = self.deleting else {
            return;
        };
        let name = match r {
            Resource::WireGuard(id) => self.settings.configs.get(&id).map(|c| config_title(id, c)),
            Resource::Source(id) => self
                .settings
                .catalog
                .iter()
                .find(|s| s.id == id)
                .map(|s| s.name.clone()),
            Resource::App(id) => self.settings.programs.get(&id).cloned(),
        };
        let Some(name) = name else {
            self.deleting = None;
            return;
        };
        let response = Modal::new(Id::new("remove-resource")).show(ctx, |ui| {
            ui.set_width(420.);
            title(ui, "Удалить из каталога?");
            ui.label(name);
            ScrollArea::vertical().max_height(180.).show(ui, |ui| {
                label(ui, usage(&self.settings, r));
                for p in self.settings.users(r).filter(|p| p.loses_last_rule(r)) {
                    let message = format!(
                        "«{}» останется без правил. Потребуется подтверждение AllowedIPs.",
                        p.name
                    );
                    ui.colored_label(RED, message);
                }
            });
            ui.horizontal(|ui| {
                if secondary(ui, "Отмена") {
                    ui.close();
                }
                if remove(ui) {
                    self.deleting = None;
                    self.edit(ui, move |s| s.delete(r));
                }
            });
        });
        if response.should_close() {
            self.deleting = None;
        }
    }
    fn files(&mut self, ui: &mut Ui) {
        if let Some(files) = rfd::FileDialog::new()
            .add_filter("Списки IP", &["txt", "csv", "list", "cidr"])
            .add_filter("Все файлы", &["*"])
            .pick_files()
        {
            self.edit(ui, move |s| add_files(s, files));
        }
    }
    fn lists(&mut self, ui: &mut Ui) {
        let editable = self.session.is_none();
        if editable {
            card(ui, |ui| {
                ui.horizontal(|ui| {
                    title(ui, "Новый список");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if secondary(ui, "Загрузить из файла") {
                            self.files(ui);
                        }
                    });
                });
                label(
                    ui,
                    "IPv4, IPv6 и CIDR. Разделяйте пробелом, запятой или новой строкой.",
                );
                ui.add(
                    TextEdit::singleline(&mut self.list_name)
                        .hint_text("Название списка")
                        .desired_width(f32::INFINITY)
                        .margin(8),
                );
                ScrollArea::vertical()
                    .id_salt("input")
                    .max_height(136.)
                    .show(ui, |ui| {
                        ui.add(
                            TextEdit::multiline(&mut self.input)
                                .font(TextStyle::Monospace)
                                .desired_rows(4)
                                .desired_width(f32::INFINITY)
                                .hint_text("192.0.2.1\n198.51.100.0/24\n2001:db8::/32")
                                .margin(8),
                        );
                    });
                ui.horizontal(|ui| {
                    if primary(ui, "Добавить текст") {
                        let name = if self.list_name.trim().is_empty() {
                            format!("Список {}", self.settings.catalog.len() + 1)
                        } else {
                            self.list_name.trim().to_owned()
                        };
                        let input = self.input.clone();
                        self.clear_input = true;
                        self.edit(ui, move |s| {
                            let list = routes::import(input.as_bytes(), name)?;
                            let message =
                                format!("Добавлено сетей после объединения — {}", list.nets.len());
                            s.add_list(list)?;
                            Ok(message)
                        });
                    }
                    if secondary(ui, "Найти по BGP") {
                        self.section = Section::Bgp;
                    }
                });
            });
        }
        ui.add_space(4.);
        self.shared_sources(ui, false);
    }

    fn shared_sources(&mut self, ui: &mut Ui, servers_only: bool) {
        let editable = self.session.is_none();
        title(
            ui,
            if servers_only {
                "Общие BGP-серверы"
            } else {
                "Общие списки и серверы"
            },
        );
        if !self
            .settings
            .catalog
            .iter()
            .any(|entry| !servers_only || entry.is_server())
        {
            label(
                ui,
                if servers_only {
                    "Сохраните сервер или загрузите маршруты Re:filter."
                } else {
                    "Добавьте список IP или источник BGP."
                },
            );
            return;
        }
        let entries = self.settings.catalog.clone();
        for entry in entries
            .into_iter()
            .filter(|s| !servers_only || s.is_server())
        {
            let id = entry.id;
            let pending = entry.nets.is_empty();
            ui.push_id(id, |ui| {
                card(ui, |ui| {
                    ui.horizontal(|ui| {
                        let refresh = entry.query.is_some() && editable;
                        let delete = editable;
                        let reserve =
                            if refresh { 117. } else { 0. } + if delete { 90. } else { 0. };
                        limited(ui, (ui.available_width() - reserve).max(64.), &entry.name);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if delete && remove(ui) {
                                self.deleting = Some(Resource::Source(id));
                            }
                            if refresh
                                && secondary(
                                    ui,
                                    if pending {
                                        "Загрузить"
                                    } else {
                                        "Обновить"
                                    },
                                )
                            {
                                let query = entry.query.clone().unwrap();
                                self.preview = None;
                                self.edit(ui, move |s| {
                                    let result = bgp::download(&query)?;
                                    let message = format!(
                                        "Общий снимок обновлён. Сетей — {}. {}",
                                        result.list.nets.len(),
                                        result.notice.unwrap_or_default()
                                    );
                                    s.upsert_bgp(result.list)?;
                                    Ok(message)
                                });
                            }
                        });
                    });
                    label(ui, usage(&self.settings, Resource::Source(id)));
                    if pending {
                        label(ui, "Чтобы выбрать сервер в профиле, загрузите снимок.");
                    } else {
                        ui.collapsing(
                            format!("Сети после объединения ({})", entry.nets.len()),
                            |ui| show_prefixes(ui, &entry.nets),
                        );
                    }
                    if servers_only && let Some(server) = entry.server() {
                        ui.horizontal_wrapped(|ui| {
                            label(
                                ui,
                                format!(
                                    "{} · AS{} · локальная AS{}",
                                    server.address, server.remote, server.local
                                ),
                            );
                            if editable && secondary(ui, "Вставить параметры") {
                                self.server = ServerFields {
                                    address: server.address.to_string(),
                                    remote: server.remote.to_string(),
                                    local: server.local.to_string(),
                                };
                                self.source = Source::Server;
                                self.preview = None;
                            }
                        });
                    }
                });
            });
        }
    }
    fn fetch_source(&mut self, ui: &Ui, query: String, https_only: bool) {
        self.preview = None;
        let progress = if https_only {
            "Загрузка ipsum.lst с GitHub"
        } else if bgp::is_refilter(&query) {
            "Получаем Re:filter по BGP или через GitHub"
        } else if query.starts_with("bgp|") {
            "Подключаемся и получаем таблицу BGP"
        } else {
            "Запрос к RIPEstat"
        };
        self.spawn(ui.ctx(), progress, move || {
            let result = if https_only {
                bgp::refilter_https()?
            } else {
                bgp::download(&query)?
            };
            Ok(Event::Preview(result))
        });
    }

    fn refilter_panel(&mut self, ui: &mut Ui) {
        title(ui, "Маршруты Re:filter");
        label(
            ui,
            "Сначала подключимся к BGP-серверу. Если он недоступен, загрузим список ipsum.lst из репозитория проекта на GitHub.",
        );
        let server = bgp::peer::REFILTER;
        ui.label(
            RichText::new(format!(
                "{}    ·    AS{}    ·    локальная AS{}",
                server.address, server.remote, server.local
            ))
            .monospace()
            .color(MUTED),
        );
        let saved = self
            .settings
            .catalog
            .iter()
            .find(|list| list.query.as_deref() == Some(bgp::REFILTER_ID));

        if let Some(list) = saved {
            label(ui, format!("{}  ·  {} сетей", list.name, list.nets.len()));
        }
        ui.horizontal_wrapped(|ui| {
            if primary(ui, "Получить маршруты") {
                self.fetch_source(ui, bgp::REFILTER_ID.into(), false);
            }
            if secondary(ui, "Скачать с GitHub") {
                self.fetch_source(ui, bgp::REFILTER_ID.into(), true);
            }
        });
    }

    fn server_panel(&mut self, ui: &mut Ui) {
        title(ui, "Прямое подключение BGP");
        label(
            ui,
            "Получим снимок IPv4-маршрутов. Свои сети не публикуем. Порт по умолчанию — 179.",
        );
        let mut changed = false;
        ui.columns(3, |cols| {
            for (col, (caption, value, hint)) in cols.iter_mut().zip([
                (
                    "IPv4 или IPv4:порт",
                    &mut self.server.address,
                    "165.22.127.207",
                ),
                ("AS сервера", &mut self.server.remote, "65412"),
                ("Локальная AS", &mut self.server.local, "64999"),
            ]) {
                label(col, caption);
                changed |= col
                    .add(
                        TextEdit::singleline(value)
                            .hint_text(hint)
                            .desired_width(f32::INFINITY)
                            .margin(7),
                    )
                    .changed();
            }
        });
        if changed {
            self.preview = None;
            self.note = None;
        }
        ui.horizontal_wrapped(|ui| {
            if primary(ui, "Подключиться по BGP") {
                self.preview = None;
                match bgp::peer::Peer::from_fields(
                    &self.server.address,
                    &self.server.remote,
                    &self.server.local,
                ) {
                    Ok(server) => self.fetch_source(ui, server.query(), false),
                    Err(e) => self.note = Some((format!("{e:#}"), RED)),
                }
            }
            if secondary(ui, "Сохранить сервер") {
                match bgp::peer::Peer::from_fields(
                    &self.server.address,
                    &self.server.remote,
                    &self.server.local,
                ) {
                    Ok(server) => self.edit(ui, move |s| s.save_server(server)),
                    Err(err) => self.note = Some((format!("{err:#}"), RED)),
                }
            }
            if secondary(ui, "Параметры Re:filter") {
                self.server = ServerFields::default();
                self.note = None;
                self.preview = None;
            }
        });
        label(
            ui,
            "Для автоматического перехода на GitHub используйте вкладку Re:filter.",
        );
    }

    fn ripe_panel(&mut self, ui: &mut Ui) {
        title(ui, "Поиск в RIPEstat");
        label(
            ui,
            "IP покажет его сеть и AS. Номер AS загрузит объявленные ей сети. Для соединения с сервером выберите вкладку BGP.",
        );
        ui.horizontal(|ui| {
            let field = ui.add(
                TextEdit::singleline(&mut self.query)
                    .hint_text("1.1.1.1 или AS13335")
                    .desired_width(ui.available_width() - 116.)
                    .margin(9),
            );
            if field.changed() {
                self.preview = None;
            }
            if primary(ui, "Найти")
                || (field.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)))
            {
                if bgp::is_refilter(&self.query) {
                    self.source = Source::Refilter;
                    self.fetch_source(ui, bgp::REFILTER_ID.into(), false);
                } else if self.query.trim().starts_with("bgp|") {
                    self.note =
                        Some(("Для BGP используйте вкладку «Свой BGP-сервер».".into(), RED));
                } else {
                    self.fetch_source(ui, self.query.clone(), false);
                }
            }
        });
        label(ui, "Поисковый запрос отправляется в RIPEstat.");
    }

    fn bgp(&mut self, ui: &mut Ui) {
        let editable = self.session.is_none();
        ui.horizontal_wrapped(|ui| {
            for (source, text) in [
                (Source::Refilter, "Re:filter"),
                (Source::Server, "Свой BGP-сервер"),
                (Source::Ripe, "Поиск по IP / AS"),
            ] {
                if ui.selectable_label(self.source == source, text).clicked()
                    && source != self.source
                {
                    self.source = source;
                    self.preview = None;
                    self.note = None;
                }
            }
        });
        card(ui, |ui| {
            ui.add_enabled_ui(editable, |ui| match self.source {
                Source::Refilter => self.refilter_panel(ui),
                Source::Server => self.server_panel(ui),
                Source::Ripe => self.ripe_panel(ui),
            });
        });
        if let Some(result) = &self.preview {
            let list = &result.list;
            let previous = self
                .settings
                .catalog
                .iter()
                .find(|old| old.query == list.query);
            let mut add = false;
            card(ui, |ui| {
                title(ui, &list.name);
                if let Some(reason) = &result.notice {
                    ui.colored_label(MUTED, "BGP недоступен. Получен резервный список с GitHub.")
                        .on_hover_text(reason);
                }
                label(ui, format!("Сетей после объединения — {}", list.nets.len()));
                if editable {
                    ui.horizontal_wrapped(|ui| {
                        add = primary(
                            ui,
                            if previous.is_some() {
                                "Обновить список"
                            } else {
                                "Добавить в списки IP"
                            },
                        );
                    });
                }
                ui.collapsing("Посмотреть сети", |ui| show_nets(ui, list));
            });

            if add {
                let list = list.clone();
                self.preview = None;
                self.edit(ui, move |s| {
                    let message = format!("Сохранено сетей — {}. {}", list.nets.len(), list.name);
                    s.upsert_bgp(list)?;
                    Ok(message)
                });
            }
        }
        self.shared_sources(ui, true);
    }
    fn add_exe(&mut self, ui: &Ui, path: PathBuf) {
        self.edit(ui, move |s| {
            let path = path.to_str().context("Некорректный путь к приложению")?;
            s.add_program(path.to_owned())?;
            Ok("Программа сохранена в каталоге.".into())
        });
    }
    fn apps(&mut self, ui: &mut Ui) {
        let editable = self.session.is_none();
        if editable {
            card(ui, |ui| {
                title(ui, "Маршрутизация приложений");
                label(
                    ui,
                    "Для правил по .exe один раз установите подписанный драйвер ProtonVPN Callout от имени администратора. Для списков IP он не нужен.",
                );
                if secondary(ui, "Установить драйвер WFP") {
                    self.lifecycle(ui.ctx(), "Установка драйвера WFP", || {
                        engine::install_wfp().map(Event::Message)
                    });
                }
            });
        }
        card(ui, |ui| {
            ui.horizontal(|ui| {
                title(ui, "Программы");
                if editable {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if secondary(ui, "Выбрать .exe")
                            && let Some(path) = rfd::FileDialog::new()
                                .add_filter("Приложения", &["exe"])
                                .pick_file()
                        {
                            self.add_exe(ui, path);
                        }
                    });
                }
            });
            label(
                ui,
                "Правило действует для всех процессов с тем же путём к файлу.",
            );

            for (&id, path) in &self.settings.programs {
                let r = Resource::App(id);
                ui.separator();
                ui.horizontal(|ui| {
                    limited(ui, ui.available_width() - 100., path);
                    if editable && remove(ui) {
                        self.deleting = Some(r);
                    }
                });
                label(ui, usage(&self.settings, r));
            }
        });
        if editable {
            card(ui, |ui| {
                title(ui, "Запущенные процессы");
                ui.horizontal(|ui| {
                    ui.add(
                        TextEdit::singleline(&mut self.search)
                            .hint_text("Поиск по имени или пути")
                            .desired_width(ui.available_width() - 146.)
                            .margin(8),
                    );
                    if secondary(ui, "Обновить") {
                        self.refresh(ui.ctx());
                    }
                });
                let q = self.search.to_lowercase();
                let mut selected = None;
                for path in &self.processes {
                    if !path.to_lowercase().contains(&q)
                        || self
                            .settings
                            .programs
                            .values()
                            .any(|p| p.eq_ignore_ascii_case(path))
                    {
                        continue;
                    }
                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            let w = ui.available_width() - 120.;
                            limited(ui, w, &filename(Path::new(path)));
                            ui.set_max_width(w);
                            ui.add(
                                Label::new(RichText::new(path).size(12.).color(MUTED)).truncate(),
                            )
                            .on_hover_text(path);
                        });
                        if secondary(ui, "Добавить") {
                            selected = Some(PathBuf::from(path));
                        }
                    });
                }
                if let Some(path) = selected {
                    self.add_exe(ui, path);
                }
            });
        }
    }
}
