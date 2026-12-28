//! Каталог конфигураций, приложений и источников сетей.

mod apps;
mod lists;
mod sources;

use super::profiles::config_title;
use super::*;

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
            self.edit(ui, move |s| s.import_config(&path));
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
}
