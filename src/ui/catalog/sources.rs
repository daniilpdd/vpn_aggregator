//! Получение сетей из Re:filter, BGP и RIPEstat.

use super::*;

impl App {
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
        self.spawn(ui.ctx(), Operation::Background(progress), move || {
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

    pub(super) fn bgp(&mut self, ui: &mut Ui) {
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
                self.edit(ui, move |s| s.save_source(list));
            }
        }
        self.shared_sources(ui, true);
    }
}
