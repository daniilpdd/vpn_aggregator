//! Выбор программ и установка драйвера по запросу пользователя.

use super::*;
use std::path::{Path, PathBuf};

impl App {
    fn add_exe(&mut self, ui: &Ui, path: PathBuf) {
        self.edit(ui, move |s| s.import_program(&path));
    }
    pub(super) fn apps(&mut self, ui: &mut Ui) {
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
