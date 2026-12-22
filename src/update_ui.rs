use crate::style::*;
use anyhow::Result;
use eframe::egui::*;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};
use vpn_aggregator::updates::{Feed, Installer, REPOSITORY, Release, VERSION};

#[derive(Default)]
enum State {
    #[default]
    Idle,
    Current,
    Available(Release),
    Ready(Installer),
    Failed(String),
}

#[derive(Default)]
struct Progress {
    bytes: AtomicU64,
    cancelled: AtomicBool,
}

struct Job {
    handle: thread::JoinHandle<Result<State>>,
    progress: Arc<Progress>,
    size: Option<u64>,
}

#[derive(Default)]
pub struct Updates {
    state: State,
    job: Option<Job>,
}

impl Updates {
    fn start(
        &mut self,
        size: Option<u64>,
        work: impl FnOnce(&Progress) -> Result<State> + Send + 'static,
    ) {
        let progress = Arc::<Progress>::default();
        let shared = progress.clone();
        self.job = Some(Job {
            handle: thread::spawn(move || work(&shared)),
            progress,
            size,
        });
    }

    fn poll(&mut self) {
        if self
            .job
            .as_ref()
            .is_some_and(|job| job.handle.is_finished())
        {
            let job = self.job.take().unwrap();
            let result = job.handle.join();
            if !job.progress.cancelled.load(Ordering::Relaxed) {
                self.state = match result {
                    Ok(Ok(state)) => state,
                    Ok(Err(err)) => State::Failed(format!("{err:#}")),
                    Err(_) => State::Failed("Проверка обновлений прервана.".into()),
                };
            }
        }
    }

    pub fn show(&mut self, ui: &mut Ui, connected: bool) -> Option<Installer> {
        self.poll();
        let mut install = false;
        card(ui, |ui| {
            title(ui, &format!("VPN Aggregator  ·  {VERSION}"));
            label(ui, "Windows x64   /   Стабильные выпуски");
            label(ui, format!("GitHub Releases   /   {REPOSITORY}"));
            ui.separator();
            if let Some(job) = &self.job {
                if let Some(size) = job.size {
                    let bytes = job.progress.bytes.load(Ordering::Relaxed);
                    label(
                        ui,
                        format!(
                            "Загружено {} из {}",
                            crate::style::size(bytes),
                            crate::style::size(size)
                        ),
                    );
                    ui.add(ProgressBar::new(bytes as f32 / size as f32).show_percentage());
                } else {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        label(ui, "Проверяем обновления…");
                    });
                }
                if job.progress.cancelled.load(Ordering::Relaxed) {
                    label(ui, "Отмена…");
                } else if secondary(ui, "Отменить") {
                    job.progress.cancelled.store(true, Ordering::Relaxed);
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
                        let release = release.clone();
                        self.start(Some(release.size()), move |progress| {
                            release
                                .download(|bytes| {
                                    progress.bytes.store(bytes, Ordering::Relaxed);
                                    !progress.cancelled.load(Ordering::Relaxed)
                                })
                                .map(State::Ready)
                        });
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
                self.start(None, move |_| {
                    Ok(match Feed::configured().check()? {
                        Some(release) => State::Available(release),
                        None => State::Current,
                    })
                });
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

#[test]
fn opening_the_page_never_contacts_github_and_cancel_discards_results() {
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
    updates.start(None, |_| Ok(State::Current));
    let job = updates.job.as_ref().unwrap();
    job.progress.cancelled.store(true, Ordering::Relaxed);
    while !job.handle.is_finished() {
        thread::yield_now();
    }
    updates.poll();
    assert!(updates.job.is_none() && matches!(updates.state, State::Idle));
}
