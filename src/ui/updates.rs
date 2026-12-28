//! Экран обновлений и подтверждение установки.

use super::style::*;
use crate::app::updates::{self, State, Updates};
use eframe::egui::*;
use std::time::Duration;
use vpn_aggregator::updates::{Installer, REPOSITORY, Release, VERSION};

impl Updates {
    fn show(&mut self, ui: &mut Ui, connected: bool) -> Option<Installer> {
        self.poll();
        let mut install = false;
        card(ui, |ui| {
            title(ui, &format!("VPN Aggregator  ·  {VERSION}"));
            label(ui, "Windows x64   /   Стабильные выпуски");
            label(ui, format!("GitHub Releases   /   {REPOSITORY}"));
            ui.separator();
            if let Some(job) = &self.job {
                if let Some((bytes, size)) = job.downloaded() {
                    label(
                        ui,
                        format!(
                            "Загружено {} из {}",
                            super::style::size(bytes),
                            super::style::size(size)
                        ),
                    );
                    ui.add(ProgressBar::new(bytes as f32 / size as f32).show_percentage());
                } else {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        label(ui, "Проверяем обновления…");
                    });
                }
                if job.cancelled() {
                    label(ui, "Отмена…");
                } else if secondary(ui, "Отменить") {
                    job.cancel();
                }
                ui.ctx().request_repaint_after(Duration::from_millis(100));
                return;
            }

            match &self.state {
                State::Idle => label(ui, "Проверка выполняется по запросу."),
                State::Current => {
                    ui.colored_label(TEAL, "Установлена актуальная версия.");
                }
                State::Failed(message) => {
                    ui.colored_label(RED, message);
                }
                State::Available(release) => {
                    details(ui, release);
                    if primary(ui, "Скачать обновление") {
                        self.download(release.clone());
                    }
                }
                State::Ready(setup) => {
                    details(ui, setup.release());
                    ui.colored_label(TEAL, "Подпись выпуска и SHA-256 файла проверены.");
                    if connected {
                        label(
                            ui,
                            "VPN отключится перед запуском мастера. До следующего подключения трафик пойдёт напрямую.",
                        );
                    }
                    label(
                        ui,
                        "Приложение закроется после запуска мастера Windows. Потребуются права администратора. Переносная копия останется в своей папке.",
                    );
                    ui.horizontal_wrapped(|ui| {
                        install = primary(ui, "Установить и выйти");
                        if secondary(ui, "Отложить") {
                            self.state = State::Idle;
                        }
                    });
                    return;
                }
            }
            if self.job.is_none() && secondary(ui, "Проверить обновления") {
                self.check();
            }
            if self.job.is_some() {
                ui.ctx().request_repaint();
            }
        });
        if install && let State::Ready(setup) = std::mem::take(&mut self.state) {
            return Some(setup);
        }
        None
    }
}

fn details(ui: &mut Ui, release: &Release) {
    title(ui, &format!("Доступна версия {}", release.version()));
    ui.horizontal_wrapped(|ui| {
        label(ui, size(release.size()));
        ui.hyperlink_to("Что нового в этом выпуске", release.page());
    });
}

impl super::App {
    pub(super) fn update_page(&mut self, ui: &mut Ui) {
        if let Some(installer) = self.updates.show(ui, self.session.is_some()) {
            let session = self.session.take().map(|s| s.tunnel);
            self.lifecycle(
                ui.ctx(),
                "Подготовка к установке",
                move || updates::install(installer, session),
            );
        }
    }
}

#[test]
fn opening_the_page_never_contacts_github() {
    let mut updates = Updates::default();
    let ctx = Context::default();
    let output = ctx.run(RawInput::default(), |ctx| {
        CentralPanel::default().show(ctx, |ui| {
            assert!(updates.show(ui, true).is_none());
        });
    });
    assert!(updates.job.is_none());
    assert!(
        output.shapes.iter().any(
            |s| matches!(&s.shape, Shape::Text(t) if t.galley.text() == "Проверить обновления")
        )
    );
}
