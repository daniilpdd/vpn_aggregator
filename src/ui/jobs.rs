//! Запуск фоновых задач и обработка их результатов в потоке окна.

use super::*;
use std::time::Duration;
use vpn_aggregator::{engine::Session, windows};

impl App {
    pub(super) fn spawn(
        &mut self,
        ctx: &Context,
        operation: Operation,
        action: impl FnOnce() -> Result<Event> + Send + 'static,
    ) {
        if self.task.is_some() {
            return;
        }
        self.note = None;
        let ctx = ctx.clone();
        let wake = self.tray.as_ref().map(tray::Tray::completion);
        self.task = Some(Task::spawn(operation, action, move || {
            if let Some(wake) = wake {
                wake();
            }
            ctx.request_repaint();
        }));
    }

    pub(super) fn lifecycle(
        &mut self,
        ctx: &Context,
        label: &'static str,
        action: impl FnOnce() -> Result<Event> + Send + 'static,
    ) {
        self.spawn(ctx, Operation::Lifecycle(label), action);
    }

    pub(super) fn edit(
        &mut self,
        ui: &Ui,
        change: impl FnOnce(&mut Profiles) -> Result<String> + Send + 'static,
    ) {
        if self.session.is_some() || self.load_failed || self.review.is_some() {
            return;
        }
        let mut next = self.settings.clone();
        self.lifecycle(
            ui.ctx(),
            "Сохранение настроек",
            move || {
                let message = change(&mut next)?;
                store::save(&next)?;
                Ok(Event::Saved(next, message))
            },
        );
    }

    pub(super) fn poll(&mut self, ctx: &Context) {
        if let Some(task) = &self.task
            && let Some(r) = task.poll()
        {
            let loading = matches!(task.operation(), Operation::Load);
            self.task = None;
            match r {
                Ok(Event::InstallerStarted) => {
                    self.begin_exit();
                    self.reveal();
                    return;
                }
                Ok(Event::Load(s)) => {
                    self.page = if s.items.is_empty() {
                        Page::Profiles
                    } else {
                        Page::Connection
                    };
                    self.apply_profiles(s);
                }
                Ok(Event::Saved(s, message)) => {
                    self.apply_profiles(s);
                    self.note = Some((message, TEAL));
                    if self.clear_input {
                        self.input.clear();
                        self.list_name.clear();
                    }
                }
                Ok(Event::Processes(p)) => self.processes = p,
                Ok(Event::Preview(result)) => self.preview = Some(result),
                Ok(Event::Review(plan)) => {
                    if plan.profile_routes().is_some() {
                        self.review = Some(plan);
                        if self.switching.is_some() {
                            self.reveal();
                        }
                    } else {
                        self.start_plan(ctx, *plan);
                    }
                }
                Ok(Event::Changed(profiles, session)) => {
                    self.apply_profiles(profiles);
                    self.attach(session);
                    self.note = Some((
                        format!(
                            "Выбран профиль «{}».",
                            self.settings.selected().unwrap().name
                        ),
                        TEAL,
                    ));
                }
                Ok(Event::Recovered(session, reason)) => {
                    self.switching = None;
                    self.attach(session);
                    self.note = Some((reason, RED));
                    self.reveal();
                }
                Ok(Event::Message(text)) => self.note = Some((text, TEAL)),
                Ok(Event::Warning(text)) => self.note = Some((text, RED)),
                Ok(Event::Connected(session)) => {
                    self.attach(session);
                }
                Err(e) => {
                    if self.switching.take().is_some() {
                        self.reveal();
                    }
                    self.load_failed = loading;
                    self.note = Some((format!("{e:#}"), RED));
                }
            }
            self.clear_input = false;
        }
        if let Some(session) = &mut self.session {
            ctx.request_repaint_after(Duration::from_secs(1));
            if self
                .last_health_check
                .is_some_and(|at| at.elapsed() < Duration::from_secs(1))
            {
                return;
            }
            self.last_health_check = Some(Instant::now());
            if !session.tunnel.running() {
                let result = self.session.take().unwrap().tunnel.disconnect();
                let message = match result {
                    Ok(()) => "Туннель остановился. VPN больше не активен.".into(),
                    Err(err) => format!("{err:#}"),
                };
                self.note = Some((message, RED));
            }
        }
    }

    fn attach(&mut self, tunnel: Session) {
        self.session = Some(Running {
            profile_id: self.settings.selected.expect("Запущен выбранный профиль"),
            tunnel,
        });
        self.last_health_check = None;
    }

    pub(super) fn refresh(&mut self, ctx: &Context) {
        self.spawn(
            ctx,
            Operation::Background("Поиск процессов"),
            || Ok(Event::Processes(windows::processes()?)),
        );
    }
}
