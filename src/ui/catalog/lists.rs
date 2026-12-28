//! Пользовательские списки IP и сохранённые снимки.

use super::*;
use crate::app::catalog::add_files;

impl App {
    fn files(&mut self, ui: &mut Ui) {
        if let Some(files) = rfd::FileDialog::new()
            .add_filter("Списки IP", &["txt", "csv", "list", "cidr"])
            .add_filter("Все файлы", &["*"])
            .pick_files()
        {
            self.edit(ui, move |s| add_files(s, files));
        }
    }
    pub(super) fn lists(&mut self, ui: &mut Ui) {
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
                        self.edit(ui, move |s| s.import_text(&input, name));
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

    pub(super) fn shared_sources(&mut self, ui: &mut Ui, servers_only: bool) {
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
                                self.edit(ui, move |s| s.refresh_source(&query));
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
}
