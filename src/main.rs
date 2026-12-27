#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod profiles;
use profiles::Profiles;
mod store;
mod style;
mod tray;
mod update_ui;

use anyhow::{Context as _, Result};
use eframe::egui::*;
use std::{
    fs::File,
    io::BufReader,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::mpsc,
    time::{Duration, Instant},
};
use style::*;
use vpn_aggregator::{
    bgp,
    config::Config,
    engine::{self, Session},
    routes::{self, List, Mode},
    windows,
};

fn main() -> eframe::Result {
    if std::env::args_os().skip(1).eq(["--install-wfp"]) {
        std::process::exit(install_driver_from_setup());
    }
    let opts = eframe::NativeOptions {
        viewport: ViewportBuilder::default()
            .with_icon(tray::icon())
            .with_inner_size([960., 680.])
            .with_min_inner_size([810., 560.]),
        renderer: eframe::Renderer::Glow,
        ..Default::default()
    };
    eframe::run_native(
        "VPN Aggregator",
        opts,
        Box::new(|cc| {
            theme(&cc.egui_ctx);
            let mut app = App {
                tray: tray::Tray::attach(cc),
                ..Default::default()
            };
            app.spawn(&cc.egui_ctx, "Загрузка настроек", || {
                Ok(Event::Load(store::load()?))
            });
            Ok(Box::new(app))
        }),
    )
}

// Only the opt-in action on the last page of Setup uses this mode.
// Avoid opening the UI or accessing the elevated account's profiles.
fn install_driver_from_setup() -> i32 {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MB_ICONERROR, MB_ICONINFORMATION, MessageBoxW,
    };

    let (message, icon, code) = match engine::install_wfp() {
        Ok(message) => (message, MB_ICONINFORMATION, 0),
        Err(error) => (
            format!(
                "Не удалось установить ProtonVPN Callout.\n{error:#}\n\nПовторить установку можно на вкладке «Приложения»."
            ),
            MB_ICONERROR,
            1,
        ),
    };
    let text: Vec<_> = message.encode_utf16().chain([0]).collect();
    // SAFETY: both UTF-16 strings remain valid until the dialog closes.
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            windows_sys::w!("VPN Aggregator — драйвер WFP"),
            icon,
        );
    }
    code
}

enum Event {
    InstallerStarted,
    Load(Profiles),
    Saved(Profiles, String),
    Processes(Vec<String>),
    Review(Box<engine::Plan>),
    Message(String),
    Connected(Session),
    Changed(Profiles, Session),
    Recovered(Session, String),
    Warning(String),
    Preview(bgp::Download),
    Imported(Profiles, String, bool),
}

enum Change<T> {
    Connected(T),
    Recovered(T, String),
}

// Both adapters use one global reservation. Close the old session before
// connecting. On a failed save also close the new one before recovering.
fn handover<T>(
    current: Option<T>,
    disconnect: impl Fn(T) -> Result<()>,
    connect: impl FnOnce() -> Result<T>,
    persist: impl FnOnce() -> Result<()>,
    restore: Option<impl FnOnce() -> Result<T>>,
) -> Result<Change<T>> {
    if let Some(old) = current {
        disconnect(old)?;
    }
    let result = connect().and_then(|next| {
        if let Err(error) = persist() {
            disconnect(next)?;
            return Err(error);
        }
        Ok(next)
    });
    match result {
        Ok(next) => Ok(Change::Connected(next)),
        Err(error) => {
            if let Some(restore) = restore {
                let previous = restore().with_context(|| {
                    format!("Переключение не удалось ({error:#}). Прежний туннель не восстановлен")
                })?;
                Ok(Change::Recovered(
                    previous,
                    format!("Восстановлен прежний туннель. Ошибка переключения — {error:#}"),
                ))
            } else {
                Err(error)
            }
        }
    }
}

struct Task {
    wait_on_exit: bool,
    label: &'static str,
    rx: mpsc::Receiver<Result<Event>>,
}

// On exit do not process UI actions such as automatically connecting after
// an import. A worker can still return a live session after the last frame.
fn finish_shutdown(session: Option<Session>, task: Option<Task>) -> Result<()> {
    let active = session.map(Session::disconnect).transpose();
    if let Some(task) = task.filter(|t| t.wait_on_exit) {
        match task
            .rx
            .recv()
            .context("Фоновая операция прервана при выходе")??
        {
            Event::Connected(s) | Event::Changed(_, s) | Event::Recovered(s, _) => {
                s.disconnect()?
            }
            _ => {}
        }
    }
    active?;
    Ok(())
}

const TABS: [&str; 6] = [
    "Подключение",
    "Списки IP",
    "Сети BGP",
    "Приложения",
    "Профили",
    "Обновления",
];

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Source {
    #[default]
    Refilter,
    Server,
    Ripe,
}

struct ServerFields {
    address: String,
    remote: String,
    local: String,
}

impl Default for ServerFields {
    fn default() -> Self {
        let preset = bgp::peer::REFILTER;
        Self {
            address: preset.address.ip().to_string(),
            remote: preset.remote.to_string(),
            local: preset.local.to_string(),
        }
    }
}

#[derive(Default)]
struct App {
    updates: update_ui::Updates,
    exiting: Option<std::thread::JoinHandle<Result<()>>>,
    confirm_exit: bool,
    tray: Option<tray::Tray>,
    settings: Profiles,
    profile_name: String,
    confirm_delete: bool,
    confirm_forget: bool,
    delete_source: Option<u64>,
    page: usize,
    task: Option<Task>,
    session: Option<Session>,
    last_health_check: Option<Instant>,
    review: Option<Box<engine::Plan>>,
    switching: Option<usize>,
    note: Option<(String, Color32)>,
    load_failed: bool,
    input: String,
    list_name: String,
    query: String,
    source: Source,
    server: ServerFields,
    preview: Option<bgp::Download>,
    processes: Vec<String>,
    search: String,
    test_ip: String,
    clear_input: bool,
}

fn filename(path: &Path) -> String {
    path.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

fn limited(ui: &mut Ui, width: f32, text: &str) {
    ui.allocate_ui_with_layout(
        vec2(width.max(30.), 24.),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.set_min_width(ui.available_width());
            ui.add(Label::new(text).truncate()).on_hover_text(text);
        },
    );
}

impl App {
    fn spawn(
        &mut self,
        ctx: &Context,
        label: &'static str,
        action: impl FnOnce() -> Result<Event> + Send + 'static,
    ) {
        if self.task.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.task = Some(Task {
            label,
            rx,
            wait_on_exit: false,
        });
        self.note = None;
        let ctx = ctx.clone();
        let wake = self.tray.as_ref().map(tray::Tray::completion);
        std::thread::spawn(move || {
            if tx.send(action()).is_ok() {
                if let Some(wake) = wake {
                    wake();
                }
                ctx.request_repaint();
            }
        });
    }

    fn lifecycle(
        &mut self,
        ctx: &Context,
        label: &'static str,
        action: impl FnOnce() -> Result<Event> + Send + 'static,
    ) {
        if self.task.is_none() {
            self.spawn(ctx, label, action);
            self.task.as_mut().unwrap().wait_on_exit = true;
        }
    }

    fn begin_exit(&mut self) {
        self.confirm_exit = false;
        if let Some(tray) = &self.tray {
            tray.update(&self.settings, true);
        }
        let session = self.session.take();
        let task = self.task.take();
        self.exiting = Some(std::thread::spawn(move || finish_shutdown(session, task)));
    }

    fn exit_frame(&mut self, ctx: &Context) -> bool {
        let tray_exit = self.tray.as_ref().is_some_and(tray::Tray::exit_requested);
        self.handle_exit(ctx, tray_exit, |tray| tray.is_some_and(tray::Tray::hide))
    }

    fn handle_exit(
        &mut self,
        ctx: &Context,
        tray_exit: bool,
        hide: impl FnOnce(Option<&tray::Tray>) -> bool,
    ) -> bool {
        let close = ctx.input(|i| i.viewport().close_requested());
        if self.exiting.is_none() {
            if !tray_exit {
                if close {
                    ctx.send_viewport_cmd(ViewportCommand::CancelClose);
                    self.confirm_exit = !hide(self.tray.as_ref());
                }
                // A hidden window may only get this frame to collect a worker result.
                return false;
            }
            self.begin_exit();
        }
        if self.exiting.as_ref().is_some_and(|job| job.is_finished()) {
            if !close {
                ctx.send_viewport_cmd(ViewportCommand::Close);
            }
        } else {
            if close {
                ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            }
            ctx.request_repaint_after(Duration::from_millis(40));
            CentralPanel::default().show(ctx, |ui| {
                ui.centered_and_justified(|ui| ui.heading("Завершаем работу VPN…"));
            });
        }
        true
    }

    fn confirm_exit_without_tray(&mut self, ctx: &Context) {
        let response = Modal::new(Id::new("exit_without_tray")).show(ctx, |ui| {
            title(ui, "Значок в трее недоступен");
            label(ui, "Завершить работу приложения?");
            ui.horizontal(|ui| {
                if secondary(ui, "Отмена") {
                    ui.close();
                }
                if ui
                    .button(RichText::new("Отключить и выйти").color(RED))
                    .clicked()
                {
                    self.begin_exit();
                    ctx.request_repaint();
                }
            });
        });
        if response.should_close() {
            self.confirm_exit = false;
        }
    }

    fn shutdown(&mut self) -> Result<()> {
        let result = if let Some(job) = self.exiting.take() {
            job.join()
                .map_err(|_| anyhow::anyhow!("Поток отключения прерван"))?
        } else {
            finish_shutdown(self.session.take(), self.task.take())
        };
        self.tray = None;
        result
    }

    fn edit(
        &mut self,
        ui: &Ui,
        change: impl FnOnce(&mut Profiles) -> Result<String> + Send + 'static,
    ) {
        let mut next = self.settings.clone();
        self.lifecycle(ui.ctx(), "Обработка правил", move || {
            let message = change(&mut next)?;
            store::save(&next)?;
            Ok(Event::Saved(next, message))
        });
    }

    fn poll(&mut self, ctx: &Context) {
        if let Some(task) = &self.task {
            let result = match task.rx.try_recv() {
                Ok(r) => Some(r),
                Err(mpsc::TryRecvError::Disconnected) => {
                    Some(Err(anyhow::anyhow!("Фоновая операция прервана")))
                }
                Err(mpsc::TryRecvError::Empty) => None,
            };
            if let Some(r) = result {
                let loading = task.label == "Загрузка настроек";
                self.task = None;
                match r {
                    Ok(Event::InstallerStarted) => {
                        self.begin_exit();
                        self.reveal();
                        return;
                    }
                    Ok(Event::Load(s)) => self.settings = s,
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
                    Ok(Event::Imported(settings, message, connect)) => {
                        self.settings = settings;
                        self.preview = None;
                        self.page = 0;
                        if connect {
                            self.run(ctx, true);
                        } else {
                            self.note = Some((message, TEAL));
                        }
                    }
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
                        self.last_health_check = None;
                        self.session = Some(session);
                        self.note =
                            Some((format!("Выбран профиль «{}».", self.settings.name()), TEAL));
                    }
                    Ok(Event::Recovered(session, reason)) => {
                        self.switching = None;
                        self.last_health_check = None;
                        self.session = Some(session);
                        self.note = Some((reason, RED));
                        self.reveal();
                    }
                    Ok(Event::Message(text)) => self.note = Some((text, TEAL)),
                    Ok(Event::Warning(text)) => self.note = Some((text, RED)),
                    Ok(Event::Connected(session)) => {
                        self.last_health_check = None;
                        self.session = Some(session);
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
            if !session.running() {
                let result = self.session.take().unwrap().disconnect();
                let message = match result {
                    Ok(()) => "Туннель остановился. VPN больше не активен.".into(),
                    Err(err) => format!("{err:#}"),
                };
                self.note = Some((message, RED));
            }
        }
    }

    fn update_page(&mut self, ui: &mut Ui) {
        if let Some(installer) = self.updates.show(ui, self.session.is_some()) {
            let session = self.session.take();
            self.lifecycle(
                ui.ctx(),
                "Подготовка к установке",
                move || {
                    installer.install(|| {
                        if let Some(session) = session {
                            session.disconnect()?;
                        }
                        Ok(())
                    })?;
                    Ok(Event::InstallerStarted)
                },
            );
        }
    }

    fn switch(&mut self, page: usize, ctx: &Context) {
        self.page = page;
        self.confirm_delete = false;
        self.confirm_forget = false;
        if !self.load_failed {
            self.note = None;
        }
        if page == 3 && self.session.is_none() && !self.load_failed {
            self.refresh(ctx);
        }
    }

    fn refresh(&mut self, ctx: &Context) {
        self.spawn(ctx, "Поиск процессов", || {
            Ok(Event::Processes(windows::processes()?))
        });
    }

    fn apply_profiles(&mut self, settings: Profiles) {
        self.confirm_forget = false;
        if self.settings.name() != settings.name() {
            self.profile_name.clear();
            self.confirm_delete = false;
            self.preview = None;
            self.query.clear();
            self.input.clear();
            self.list_name.clear();
            self.test_ip.clear();
        }
        self.settings = settings;
        self.switching = None;
    }

    fn reveal(&self) {
        if let Some(tray) = &self.tray {
            tray.reveal();
        }
    }

    fn select_profile(&mut self, ctx: &Context, index: usize) {
        if self.task.is_some()
            || self.load_failed
            || self.review.is_some()
            || self.delete_source.is_some()
            || index == self.settings.active
            || index >= self.settings.items.len()
        {
            return;
        }
        let mut next = self.settings.clone();
        let reconnect = self.session.is_some();
        self.switching = Some(index);
        self.lifecycle(ctx, "Подготовка профиля", move || {
            let message = next.select(index)?;
            if reconnect {
                let plan = engine::prepare(&next.rules())?.prepare_switch()?;
                Ok(Event::Review(Box::new(plan)))
            } else {
                store::save(&next)?;
                Ok(Event::Saved(next, message))
            }
        });
    }

    fn start_plan(&mut self, ctx: &Context, plan: engine::Plan) {
        let Some(index) = self.switching else {
            self.lifecycle(ctx, "Запуск туннеля", move || {
                Ok(Event::Connected(plan.connect()?))
            });
            return;
        };
        let mut next = self.settings.clone();
        let previous = self.settings.rules();
        let current = self.session.take();
        self.lifecycle(ctx, "Переключение туннеля", move || {
            next.select(index)?;
            let restore = current.as_ref().map(|session| session.recovery(previous));
            match handover(
                current,
                Session::disconnect,
                || plan.connect(),
                || store::save(&next),
                restore,
            )? {
                Change::Connected(session) => Ok(Event::Changed(next, session)),
                Change::Recovered(session, reason) => Ok(Event::Recovered(session, reason)),
            }
        });
    }

    fn run(&mut self, ctx: &Context, activate: bool) {
        let s = self.settings.rules();
        self.lifecycle(
            ctx,
            if activate && s.has_rules() {
                "Запуск туннеля"
            } else {
                "Проверка конфигурации"
            },
            move || {
                let plan = engine::prepare(&s)?;
                if !activate {
                    Ok(match (plan.profile_summary, plan.warning) {
                        (Some(summary), Some(_)) => Event::Warning(summary),
                        (Some(summary), None) => Event::Message(format!(
                            "Профиль проверен. Туннель не запускался.\n{summary}"
                        )),
                        (None, Some(warning)) => Event::Warning(warning.into()),
                        (None, None) => Event::Message(
                            "Профиль и правила проверены. Туннель не запускался.".into(),
                        ),
                    })
                } else if plan.profile_routes().is_some() {
                    Ok(Event::Review(Box::new(plan)))
                } else {
                    Ok(Event::Connected(plan.connect()?))
                }
            },
        );
    }

    fn review_routes(&mut self, ctx: &Context) {
        let Some(plan) = self.review.as_deref() else {
            return;
        };
        let Some(routes) = plan.profile_routes() else {
            return;
        };
        let response = Modal::new(Id::new("profile_routes")).show(ctx, |ui| {
            ui.set_width(440.);
            title(ui, "Подключиться по правилам профиля?");
            if let Some(index) = self.switching {
                label(ui, format!("Профиль «{}». До подтверждения действует прежний туннель.", self.settings.items[index].name));
            }
            label(ui, "Нет активных правил. Сети из AllowedIPs действуют для всех программ. Выключенные списки не исключают адреса из этих сетей.");
            if let Some(text) = &plan.profile_summary {
                ui.label(text);
            }
            if let Some(text) = plan.warning {
                ui.colored_label(RED, text);
            }
            show_nets(ui, routes);
            ui.horizontal(|ui| {
                if secondary(ui, "Отмена") {
                    ui.close();
                }
                primary(ui, "Подключить по профилю")
            }).inner
        });
        if response.inner {
            let plan = self.review.take().unwrap();
            self.start_plan(ctx, *plan);
        } else if response.should_close() {
            self.switching = None;
            self.review = None;
        }
    }

    fn profile_selector(&mut self, ui: &mut Ui) {
        let mut selected = self.settings.active;
        ui.horizontal(|ui| {
            label(ui, "Профиль");
            ui.add_enabled_ui(self.switching.is_none(), |ui| {
                ComboBox::from_id_salt("active-profile")
                    .selected_text(self.settings.name())
                    .width((ui.available_width() - 12.).clamp(150., 340.))
                    .truncate()
                    .show_ui(ui, |ui| {
                        for (i, p) in self.settings.items.iter().enumerate() {
                            let name = if p.mode == Mode::Exclude {
                                format!("{}  ·  Исключения", p.name)
                            } else {
                                p.name.clone()
                            };
                            ui.selectable_value(&mut selected, i, name);
                        }
                    });
            });
        });
        if selected != self.settings.active {
            self.select_profile(ui.ctx(), selected);
        }
        let current = self.settings.current().mode;
        let mut mode = current;
        ui.horizontal_wrapped(|ui| {
            label(ui, "Режим");
            ui.add_enabled_ui(self.session.is_none() && self.task.is_none(), |ui| {
                ui.selectable_value(&mut mode, Mode::Selective, "Выборочный");
                ui.selectable_value(&mut mode, Mode::Exclude, "Исключения");
            })
            .response
            .on_disabled_hover_text("Чтобы изменить режим, отключите VPN.");
        });
        if mode != current {
            self.edit(ui, move |p| {
                if mode == Mode::Exclude && p.items.iter().all(|item| item.mode.is_selective()) {
                    store::backup_before_exclusions()?;
                }
                p.current_mut().mode = mode;
                Ok(match mode {
                    Mode::Exclude => "Выбранные приложения и сети пойдут напрямую.",
                    Mode::Selective => "Выбранные приложения и сети пойдут через VPN.",
                }
                .into())
            });
        }
    }

    fn profiles(&mut self, ui: &mut Ui) {
        card(ui, |ui| {
            title(ui, "Активный профиль");
            self.profile_selector(ui);
            let name = self
                .settings
                .current()
                .profile
                .as_ref()
                .map(|config| filename(config.name()))
                .unwrap_or_else(|| "Файл .conf не выбран".into());
            label(
                ui,
                format!(
                    "{}  ·  Списков включено {} из {}  ·  Приложений {}",
                    name,
                    self.settings.current().enabled.len(),
                    self.settings.catalog.len(),
                    self.settings.current().apps.len()
                ),
            );
            label(
                ui,
                "Списки IP и серверы BGP общие. Конфигурация WireGuard и приложения у каждого профиля свои.",
            );
        });
        self.shared_sources(ui, true, false);
        if self.session.is_some() {
            return;
        }
        card(ui, |ui| {
            title(ui, "Настройка профилей");
            ui.add(
                TextEdit::singleline(&mut self.profile_name)
                    .char_limit(48)
                    .desired_width(355.)
                    .hint_text("Название, например «Работа»"),
            );
            ui.add_enabled_ui(!self.profile_name.trim().is_empty(), |ui| {
                ui.horizontal_wrapped(|ui| {
                    if primary(ui, "Создать") {
                        let name = self.profile_name.clone();
                        self.edit(ui, move |p| p.create(&name, false));
                    }
                    if secondary(ui, "Копировать текущий") {
                        let name = self.profile_name.clone();
                        self.edit(ui, move |p| p.create(&name, true));
                    }
                    if secondary(ui, "Переименовать") {
                        let name = self.profile_name.clone();
                        self.edit(ui, move |p| p.rename(&name));
                    }
                });
            });
            label(
                ui,
                "Новый профиль наследует конфигурацию WireGuard. При копировании сохраняются также режим, списки и приложения.",
            );
            if self.settings.items.len() > 1 {
                ui.separator();
                if self.confirm_delete {
                    label(
                        ui,
                        format!(
                            "Удалить профиль «{}» вместе с его копией конфигурации? Исходный .conf и другие профили сохранятся.",
                            self.settings.name()
                        ),
                    );
                    ui.horizontal(|ui| {
                        if secondary(ui, "Отмена") {
                            self.confirm_delete = false;
                        }
                        if ui
                            .button(RichText::new("Удалить профиль").color(RED))
                            .clicked()
                        {
                            self.confirm_delete = false;
                            self.edit(ui, Profiles::remove_current);
                        }
                    });
                } else if secondary(ui, "Удалить текущий профиль…") {
                    self.confirm_delete = true;
                }
            }
        });
    }

    fn dashboard(&mut self, ui: &mut Ui) {
        let active = self.session.is_some();
        let inverse = self.settings.current().mode == Mode::Exclude;
        card(ui, |ui| {
            ui.horizontal(|ui| {
                title(ui, "WireGuard");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if !active && self.settings.current().profile.is_some() && secondary(ui, "Убрать…") {
                        self.confirm_forget = true;
                    }
                    if !active
                        && secondary(
                            ui,
                            if self.settings.current().profile.is_some() {
                                "Сменить .conf"
                            } else {
                                "Выбрать .conf"
                            },
                        )
                        && let Some(path) = rfd::FileDialog::new()
                            .add_filter("WireGuard", &["conf"])
                            .pick_file()
                    {
                        self.edit(ui, move |s| {
                            s.current_mut().profile = Some(Config::import(&path)?);
                            Ok("Конфигурация сохранена. Исходный файл больше не нужен для подключения.".into())
                        });
                    }
                });
            });
            self.profile_selector(ui);
            match &self.settings.current().profile {
                Some(Config::Saved { filename, .. }) => {
                    limited(
                        ui,
                        ui.available_width(),
                        &format!("Сохранено в приложении  ·  {}", filename.display()),
                    );
                }
                Some(Config::Legacy(path)) => {
                    limited(ui, ui.available_width(), &path.to_string_lossy());
                    ui.colored_label(RED, "Не удалось сохранить копию. Выберите доступный .conf через «Сменить .conf».");
                }
                None => label(ui, "Выберите файл .conf с одним сервером WireGuard."),
            }
            if self.confirm_forget && !active {
                label(
                    ui,
                    "Убрать конфигурацию только из этого профиля? Если исходного файла больше нет, восстановить её из этого профиля не получится.",
                );
                ui.horizontal(|ui| {
                    if secondary(ui, "Отмена") {
                        self.confirm_forget = false;
                    }
                    if ui
                        .button(RichText::new("Убрать из профиля").color(RED))
                        .clicked()
                    {
                        self.confirm_forget = false;
                        self.edit(ui, |s| {
                            s.current_mut().profile = None;
                            Ok("Конфигурация убрана из профиля. Исходный файл не изменён.".into())
                        });
                    }
                });
                return;
            }
            ui.separator();
            ui.horizontal(|ui| {
                if active {
                    if primary(ui, "Отключить") {
                        let session = self.session.take();
                        self.lifecycle(ui.ctx(), "Отключение WireGuardNT", move || {
                            if let Some(session) = session {
                                session.disconnect()?;
                            }
                            Ok(Event::Message("Туннель остановлен.".into()))
                        });
                    }
                } else {
                    ui.add_enabled_ui(self.settings.current().profile.is_some(), |ui| {
                        if primary(ui, "Подключить") {
                            self.run(ui.ctx(), true);
                        }
                        if secondary(ui, "Проверить") {
                            self.run(ui.ctx(), false);
                        }
                    });
                }
            });
            if let Some(session) = &self.session {
                ui.separator();
                traffic(ui, session.stats());
                if let Some(text) = session.warning {
                    ui.colored_label(RED, text);
                }
            } else {
                label(ui, "Для запуска нужны права администратора.");
            }
        });
        ui.add_space(4.);
        card(ui, |ui| {
            ui.horizontal(|ui| {
                title(
                    ui,
                    if inverse {
                        "Напрямую, в обход VPN"
                    } else {
                        "Через VPN"
                    },
                );
                if !active {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if secondary(ui, "Re:filter и BGP") {
                            self.source = Source::Refilter;
                            self.preview = None;
                            self.switch(2, ui.ctx());
                        }
                    });
                }
            });
            label(
                ui,
                if let Some(summary) = self
                    .session
                    .as_ref()
                    .and_then(|s| s.profile_summary.as_deref())
                {
                    summary
                } else if !self.settings.has_rules() {
                    "Нет активных правил. При подключении потребуется подтверждение сетей из AllowedIPs."
                } else if inverse {
                    "Совпадение по IP или приложению отправит соединение напрямую. Остальные адреса из AllowedIPs пойдут через VPN."
                } else {
                    "Достаточно совпадения IP или приложения. Остальной трафик идёт напрямую. DNS остаётся системным."
                },
            );
            for (page, name, n) in [
                (
                    1,
                    "Активные списки IP и сетей",
                    self.settings.current().enabled.len(),
                ),
                (
                    3,
                    "Выбранные приложения",
                    self.settings.current().apps.len(),
                ),
            ] {
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("{n:02}")).color(TEAL).size(20.));
                    ui.label(name);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if secondary(ui, "Открыть") {
                            self.switch(page, ui.ctx());
                        }
                    });
                });
            }
        });
        if !self.settings.has_rules() {
            return;
        }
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
                        Ok(ip) if inverse && self.settings.matches_ip(ip) => "Напрямую",
                        Ok(_) if inverse => "По AllowedIPs, если приложение не исключено",
                        Ok(ip) if self.settings.matches_ip(ip) => "Через VPN",
                        Ok(_) => "Напрямую, если приложение не выбрано",
                        Err(_) => "Введите IPv4 или IPv6",
                    };
                    ui.label(RichText::new(result).color(TEAL));
                }
            });
        });
    }

    fn files(&mut self, ui: &mut Ui) {
        if let Some(files) = rfd::FileDialog::new()
            .add_filter("Списки IP", &["txt", "csv", "list", "cidr"])
            .add_filter("Все файлы", &["*"])
            .pick_files()
        {
            self.edit(ui, move |s| {
                let count = files.len();
                for path in files {
                    let name = filename(&path);
                    let reader = BufReader::new(
                        File::open(&path).with_context(|| format!("Не удалось открыть {name}"))?,
                    );
                    s.add_list(routes::import(reader, name.clone()).context(name)?)?;
                }
                Ok(format!("Загружено файлов — {count}"))
            });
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
                        self.switch(2, ui.ctx());
                    }
                });
            });
        }
        ui.add_space(4.);
        self.shared_sources(ui, false, false);
    }

    fn shared_sources(&mut self, ui: &mut Ui, compact: bool, servers_only: bool) {
        let editable = self.session.is_none();
        let heading = if servers_only {
            "Общие BGP-серверы"
        } else if compact {
            "Источники профиля"
        } else {
            "Общие списки и серверы"
        };
        title(ui, heading);
        if self.settings.current().mode == Mode::Exclude {
            label(
                ui,
                "Исключения. Включённые сети доступны напрямую из любых программ.",
            );
        }
        label(
            ui,
            format!(
                "Переключатели действуют только в профиле «{}». Обновление меняет сети для всех профилей.",
                self.settings.name()
            ),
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
                        let mut enabled = self.settings.enabled(id);
                        let caption = if enabled { "Вкл." } else { "Выкл." };
                        if ui
                            .add_enabled(editable && !pending, Checkbox::new(&mut enabled, caption))
                            .changed()
                        {
                            self.edit(ui, move |s| s.toggle(id, enabled));
                        }
                        let refresh = entry.query.is_some() && (!compact || pending) && editable;
                        let delete = editable && !compact;
                        let reserve =
                            if refresh { 117. } else { 0. } + if delete { 90. } else { 0. };
                        limited(ui, (ui.available_width() - reserve).max(64.), &entry.name);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if delete && remove(ui) {
                                self.delete_source = Some(id);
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
                    if pending {
                        label(
                            ui,
                            "Нет снимка. Первая загрузка включит сервер в текущем профиле.",
                        );
                    } else if !compact {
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

    fn confirm_source_removal(&mut self, ctx: &Context) {
        let Some(id) = self.delete_source else { return };
        let Some(entry) = self.settings.catalog.iter().find(|s| s.id == id).cloned() else {
            self.delete_source = None;
            return;
        };
        let count = self
            .settings
            .items
            .iter()
            .filter(|p| p.enabled.contains(&id))
            .count();
        let response=Modal::new(Id::new("remove_shared_source")).show(ctx,|ui|{
            ui.set_width(420.);
            title(ui,"Удалить источник из всех профилей?");
            label(ui,&entry.name);
            label(ui,format!("Используется в профилях — {count}. Чтобы отключить его только здесь, отмените удаление и снимите флажок."));
            ui.horizontal(|ui|{
                if secondary(ui,"Отмена"){ui.close();}
                if ui.button(RichText::new("Удалить у всех").color(RED)).clicked(){
                    self.preview=None;
                    self.edit(ui,move |s|s.delete_source(id));
                    self.delete_source=None;
                }
            });
        });
        if response.should_close() {
            self.delete_source = None;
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
            label(
                ui,
                format!(
                    "{}  ·  {} сетей  ·  {}",
                    list.name,
                    list.nets.len(),
                    if !self.settings.enabled(list.id) {
                        "выключен"
                    } else {
                        "включён"
                    }
                ),
            );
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
        if self.settings.current().mode == Mode::Exclude {
            label(
                ui,
                "Исключения. Адреса из включённых источников пойдут напрямую.",
            );
        }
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
            let mut connect = false;
            card(ui, |ui| {
                title(ui, &list.name);
                if let Some(reason) = &result.notice {
                    ui.colored_label(MUTED, "BGP недоступен. Получен резервный список с GitHub.")
                        .on_hover_text(reason);
                }
                label(ui, format!("Сетей после объединения — {}", list.nets.len()));
                if previous.is_some_and(|l| !l.nets.is_empty() && !self.settings.enabled(l.id)) {
                    label(
                        ui,
                        "Список выключен. После обновления его можно включить на вкладке «Списки IP».",
                    );
                }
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
                        if self.settings.current().profile.is_some()
                            && !previous
                                .is_some_and(|l| !l.nets.is_empty() && !self.settings.enabled(l.id))
                        {
                            connect = secondary(ui, "Сохранить и подключить VPN");
                        } else {
                            label(ui, "Далее — настройки VPN");
                        }
                    });
                }
                ui.collapsing("Посмотреть сети", |ui| show_nets(ui, list));
            });
            if add || connect {
                let list = list.clone();
                let mut s = self.settings.clone();
                self.lifecycle(ui.ctx(), "Сохраняем сети", move || {
                    let message = format!("Сохранено сетей — {}. {}", list.nets.len(), list.name);
                    s.upsert_bgp(list)?;
                    store::save(&s)?;
                    Ok(Event::Imported(s, message, connect))
                });
            }
        }
        self.shared_sources(ui, false, true);
    }

    fn add_exe(&mut self, ui: &Ui, path: PathBuf) {
        self.edit(ui, move |s| {
            let path = path.to_str().context("Некорректный путь к приложению")?;
            if !s
                .current()
                .apps
                .iter()
                .any(|p| p.eq_ignore_ascii_case(path))
            {
                s.current_mut().apps.push(path.to_owned());
            }
            Ok("Правило для приложения сохранено.".into())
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
        } else if self.settings.current().apps.is_empty() {
            label(
                ui,
                "Приложения не выбраны. Чтобы установить ProtonVPN Callout или добавить программу, сначала отключите VPN на вкладке «Подключение».",
            );
        }
        card(ui, |ui| {
            ui.horizontal(|ui| {
                title(
                    ui,
                    if self.settings.current().mode == Mode::Exclude {
                        "Напрямую, в обход VPN"
                    } else {
                        "Через WireGuard"
                    },
                );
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
            for (i, path) in self.settings.current().apps.clone().iter().enumerate() {
                ui.horizontal(|ui| {
                    limited(ui, ui.available_width() - 90., path);
                    if editable && remove(ui) {
                        self.edit(ui, move |s| {
                            s.current_mut().apps.remove(i);
                            Ok("Приложение удалено.".into())
                        });
                    }
                });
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
                            .current()
                            .apps
                            .iter()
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

fn show_nets(ui: &mut Ui, list: &List) {
    show_prefixes(ui, &list.nets);
}
fn show_prefixes(ui: &mut Ui, nets: &[ipnet::IpNet]) {
    ScrollArea::vertical()
        .id_salt("nets")
        .max_height(190.)
        .show_rows(ui, 18., nets.len(), |ui, range| {
            for net in &nets[range] {
                ui.monospace(net.to_string());
            }
        });
}

impl eframe::App for App {
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if let Err(err) = self.shutdown() {
            use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MessageBoxW};
            let text: Vec<_> = format!("Ошибка при выходе из VPN Aggregator.\n{err:#}")
                .encode_utf16()
                .chain([0])
                .collect();
            // SAFETY: both UTF-16 strings outlive the modal dialog.
            unsafe {
                MessageBoxW(
                    std::ptr::null_mut(),
                    text.as_ptr(),
                    windows_sys::w!("VPN Aggregator"),
                    MB_ICONERROR,
                );
            }
        }
    }

    fn update(&mut self, ctx: &Context, _: &mut eframe::Frame) {
        if self.exit_frame(ctx) {
            return;
        }
        self.poll(ctx);
        if self.exiting.is_some() {
            self.exit_frame(ctx);
            return;
        }
        if let Some(index) = self.tray.as_ref().and_then(tray::Tray::take_request) {
            self.select_profile(ctx, index);
        }
        SidePanel::left("nav")
            .exact_width(212.)
            .resizable(false)
            .frame(Frame::new().fill(NAV).inner_margin(14))
            .show(ctx, |ui| {
                ui.add_space(5.);
                brand(ui);
                ui.add_space(28.);
                ui.add_enabled_ui(self.task.is_none(), |ui| {
                    for (i, name) in TABS.iter().enumerate() {
                        if nav(ui, i, name, self.page == i) {
                            self.switch(i, ctx);
                        }
                    }
                });
                ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                    ui.add_space(7.);
                    if let Some(tray) = &self.tray
                        && ui
                            .button(RichText::new("Свернуть в трей").color(INK))
                            .clicked()
                        && !tray.hide()
                    {
                        self.note = Some(("Не удалось добавить значок в трей.".into(), RED));
                    }
                    ui.add_space(6.);
                    ui.label(
                        RichText::new(concat!("WireGuard   /   v", env!("CARGO_PKG_VERSION")))
                            .size(13.)
                            .color(Color32::from_rgb(146, 168, 190)),
                    );
                });
            });
        CentralPanel::default()
            .frame(Frame::new().fill(CANVAS).inner_margin(26))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(TABS[self.page]).size(28.).strong());
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        status(
                            ui,
                            self.session.is_some(),
                            self.session.as_ref().and_then(Session::stats),
                        )
                    });
                });
                ui.add_space(5.);
                if let Some(task) = &self.task {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(task.label);
                    });
                } else if let Some((note, color)) = &self.note {
                    ui.colored_label(*color, note);
                }
                if (1..=4).contains(&self.page) && self.session.is_some() {
                    label(
                        ui,
                        "Для изменения правил отключите туннель на вкладке «Подключение».",
                    );
                }
                ui.add_enabled_ui(self.task.is_none() && !self.load_failed, |ui| {
                    ScrollArea::vertical()
                        .id_salt(self.page)
                        .auto_shrink([false, false])
                        .show(ui, |ui| match self.page {
                            0 => self.dashboard(ui),
                            1 => self.lists(ui),
                            2 => self.bgp(ui),
                            3 => self.apps(ui),
                            4 => self.profiles(ui),
                            _ => self.update_page(ui),
                        });
                });
            });
        if self.confirm_exit {
            self.confirm_exit_without_tray(ctx);
        } else {
            self.review_routes(ctx);
            self.confirm_source_removal(ctx);
        }
        if let Some(tray) = &self.tray {
            tray.update(
                &self.settings,
                self.task.is_some()
                    || self.confirm_exit
                    || self.exiting.is_some()
                    || self.load_failed
                    || self.review.is_some()
                    || self.delete_source.is_some()
                    || self.switching.is_some(),
            );
        }
    }
}

#[test]
fn exclusion_screens_show_the_direct_path_and_ip_match() {
    let ctx = Context::default();
    theme(&ctx);
    let mut app = App::default();
    app.settings.current_mut().mode = Mode::Exclude;
    app.settings
        .add_list(routes::import(&b"192.0.2.0/24"[..], "test".into()).unwrap())
        .unwrap();
    app.test_ip = "192.0.2.3".into();
    for (page, caption) in [
        (0, "Напрямую"),
        (1, "Исключения. Включённые сети"),
        (2, "Исключения. Адреса"),
        (3, "Напрямую, в обход VPN"),
        (4, "Исключения"),
    ] {
        let output = ctx.run(
            RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(720., 1200.))),
                ..Default::default()
            },
            |ctx| {
                CentralPanel::default().show(ctx, |ui| match page {
                    0 => app.dashboard(ui),
                    1 => app.lists(ui),
                    2 => app.bgp(ui),
                    3 => app.apps(ui),
                    _ => app.profiles(ui),
                });
            },
        );
        let visible = output.shapes.iter().any(|s| match &s.shape {
            Shape::Text(t) if page == 0 => t.galley.text() == caption,
            Shape::Text(t) => t.galley.text().starts_with(caption),
            _ => false,
        });
        assert!(visible, "page {page}");
    }
}

#[cfg(test)]
fn click_test_button(ctx: &Context, caption: &str, mut draw: impl FnMut(&Context)) {
    let mut frame = |events| {
        ctx.run(
            RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(960., 680.))),
                events,
                ..Default::default()
            },
            &mut draw,
        )
    };
    // A modal needs a sizing pass before its buttons can be located.
    frame(vec![]);
    let output = frame(vec![]);
    let pos = output
        .shapes
        .iter()
        .find_map(|s| match &s.shape {
            Shape::Text(t) if t.galley.text() == caption => Some(t.visual_bounding_rect().center()),
            _ => None,
        })
        .unwrap();
    for pressed in [true, false] {
        frame(vec![
            eframe::egui::Event::PointerMoved(pos),
            eframe::egui::Event::PointerButton {
                pos,
                button: PointerButton::Primary,
                pressed,
                modifiers: Modifiers::NONE,
            },
        ]);
    }
}

#[test]
fn dashboard_actions_only_need_a_profile() {
    // Click the rendered buttons using a missing test file so no tunnel can start.
    let temp = tempfile::tempdir().unwrap();
    for selected in [false, true] {
        for caption in ["Подключить", "Проверить"] {
            let ctx = Context::default();
            theme(&ctx);
            let mut app = App::default();
            app.settings.current_mut().profile =
                selected.then(|| Config::Legacy(temp.path().join("missing.conf")));
            click_test_button(&ctx, caption, |ctx| {
                CentralPanel::default().show(ctx, |ui| app.dashboard(ui));
            });
            assert_eq!(app.task.is_some(), selected, "{caption}");
        }
    }
}

#[cfg(test)]
fn close_input() -> RawInput {
    let mut input = RawInput::default();
    input
        .viewports
        .get_mut(&ViewportId::ROOT)
        .unwrap()
        .events
        .push(ViewportEvent::Close);
    input
}

#[cfg(test)]
fn queued_task(event: Event) -> Task {
    let (tx, rx) = mpsc::channel();
    tx.send(Ok(event)).unwrap();
    Task {
        label: "test",
        wait_on_exit: true,
        rx,
    }
}

#[test]
fn closing_to_tray_keeps_the_pending_result() {
    let ctx = Context::default();
    let mut app = App {
        task: Some(queued_task(Event::Message("Готово".into()))),
        ..Default::default()
    };
    let mut hidden = false;
    let output = ctx.run(close_input(), |ctx| {
        assert!(!app.handle_exit(ctx, false, |_| {
            hidden = true;
            true
        }));
        assert!(app.task.is_some());
        app.poll(ctx);
    });
    assert!(hidden && !app.confirm_exit && app.exiting.is_none());
    assert!(
        output.viewport_output[&ViewportId::ROOT]
            .commands
            .contains(&ViewportCommand::CancelClose)
    );
    assert_eq!(app.note.unwrap().0, "Готово");
}

#[test]
fn unavailable_tray_requires_explicit_exit() {
    for (simulate_failure, caption) in [(false, "Отмена"), (true, "Отключить и выйти")]
    {
        let ctx = Context::default();
        theme(&ctx);
        let mut app = App {
            task: Some(queued_task(Event::Message("Готово".into()))),
            ..Default::default()
        };
        let output = ctx.run(close_input(), |ctx| {
            if simulate_failure {
                assert!(!app.handle_exit(ctx, false, |_| false));
            } else {
                assert!(!app.exit_frame(ctx));
            }
        });
        assert!(
            output.viewport_output[&ViewportId::ROOT]
                .commands
                .contains(&ViewportCommand::CancelClose)
        );
        assert!(app.confirm_exit && app.exiting.is_none() && app.task.is_some());
        click_test_button(&ctx, caption, |ctx| app.confirm_exit_without_tray(ctx));
        assert!(!app.confirm_exit, "{caption}");
        let exiting = caption == "Отключить и выйти";
        assert_eq!(app.exiting.is_some(), exiting);
        assert_eq!(app.task.is_none(), exiting);
        app.shutdown().unwrap();
    }
}

#[test]
fn installer_started_still_closes_the_window() {
    let ctx = Context::default();
    let mut app = App {
        task: Some(queued_task(Event::InstallerStarted)),
        ..Default::default()
    };
    app.poll(&ctx);
    let start = Instant::now();
    while !app.exiting.as_ref().unwrap().is_finished() {
        assert!(start.elapsed() < Duration::from_secs(5));
        std::thread::yield_now();
    }
    let output = ctx.run(RawInput::default(), |ctx| assert!(app.exit_frame(ctx)));
    assert!(
        output.viewport_output[&ViewportId::ROOT]
            .commands
            .contains(&ViewportCommand::Close)
    );
    app.shutdown().unwrap();
}

#[test]
fn closing_defers_window_destruction_until_the_pending_job_finishes() {
    let ctx = Context::default();
    let mut app = App::default();
    let (release, wait) = mpsc::channel();
    app.lifecycle(&ctx, "test", move || {
        wait.recv()?;
        Ok(Event::Message(String::new()))
    });
    let mut worker = None;
    for tray_exit in [true, false] {
        let output = ctx.run(close_input(), |ctx| {
            assert!(app.handle_exit(ctx, tray_exit, |_| panic!("unexpected hide")));
        });
        let id = app.exiting.as_ref().unwrap().thread().id();
        assert_eq!(*worker.get_or_insert(id), id);
        assert!(
            output.viewport_output[&ViewportId::ROOT]
                .commands
                .contains(&ViewportCommand::CancelClose)
        );
        assert!(app.task.is_none());
    }
    release.send(()).unwrap();
    app.shutdown().unwrap();
    assert!(app.exiting.is_none());
}

#[test]
fn exit_waits_for_inflight_lifecycle_and_drops_queued_result() {
    use std::sync::Arc;
    let ctx = Context::default();
    let mut app = App::default();
    let nets: Arc<[ipnet::IpNet]> = vec!["192.0.2.0/24".parse().unwrap()].into();
    let queued = nets.clone();
    app.lifecycle(&ctx, "test", move || {
        std::thread::sleep(Duration::from_millis(20));
        let mut p = Profiles::default();
        p.add_list(List {
            name: "mock".into(),
            nets: queued,
            disabled: false,
            query: None,
        })?;
        Ok(Event::Load(p))
    });
    eframe::App::on_exit(&mut app, None);
    assert!(app.task.is_none() && app.session.is_none());
    assert_eq!(Arc::strong_count(&nets), 1);
}

#[test]
fn profile_handover_orders_cleanup_and_recovers_failures() {
    use std::cell::RefCell;
    struct Tunnel<'a>(&'a RefCell<Vec<&'static str>>, &'static str);
    impl Drop for Tunnel<'_> {
        fn drop(&mut self) {
            self.0.borrow_mut().push(self.1);
        }
    }
    for failure in ["none", "start", "save", "restore"] {
        let log = RefCell::new(Vec::new());
        let change = handover(
            Some(Tunnel(&log, "close old")),
            |tunnel| {
                drop(tunnel);
                Ok(())
            },
            || {
                log.borrow_mut().push("start");
                anyhow::ensure!(!matches!(failure, "start" | "restore"), "start failed");
                Ok(Tunnel(&log, "close new"))
            },
            || {
                log.borrow_mut().push("save");
                anyhow::ensure!(failure != "save", "save failed");
                Ok(())
            },
            Some(|| {
                log.borrow_mut().push("restore");
                anyhow::ensure!(failure != "restore", "restore failed");
                Ok(Tunnel(&log, "close restored"))
            }),
        );
        match failure {
            "none" => {
                assert!(matches!(change, Ok(Change::Connected(_))));
                assert_eq!(&*log.borrow(), &["close old", "start", "save"]);
            }
            "save" => {
                assert!(matches!(change, Ok(Change::Recovered(_, _))));
                assert_eq!(
                    &*log.borrow(),
                    &["close old", "start", "save", "close new", "restore"]
                );
            }
            _ => {
                assert_eq!(change.is_err(), failure == "restore");
                assert_eq!(&*log.borrow(), &["close old", "start", "restore"]);
            }
        }
    }
}
