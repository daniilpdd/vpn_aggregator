#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod catalog_ui;
mod instance;
mod profile_ui;
mod profiles;
#[cfg(test)]
mod workflow_tests;
use catalog_ui::Section;
use profiles::{Profiles, Resource};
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

const EXIT_LABEL: &str = "Отключить и выйти";

fn main() -> eframe::Result {
    launch(
        std::env::args_os().skip(1),
        "",
        || std::process::exit(install_driver_from_setup()),
        run_ui,
        instance::Key::activate,
    )
}

fn launch(
    args: impl Iterator<Item = std::ffi::OsString>,
    scope: &str,
    install: impl FnOnce() -> eframe::Result,
    open: impl FnOnce(&instance::Key) -> eframe::Result,
    activate: impl FnOnce(&instance::Key) -> std::io::Result<()>,
) -> eframe::Result {
    if args.eq(["--install-wfp"]) {
        return install();
    }
    let startup_error = |err: std::io::Error| eframe::Error::AppCreation(err.into());
    let key = instance::Key::new(scope).map_err(startup_error)?;
    match key.reserve().map_err(startup_error)? {
        Some(_guard) => open(&key),
        None => activate(&key).map_err(startup_error),
    }
}

#[test]
fn launch_routes_before_opening_settings() {
    use std::cell::Cell;
    let scope = format!(".dispatch.{}", std::process::id());
    let installed = Cell::new(false);
    let activated = Cell::new(false);
    launch(
        std::iter::empty(),
        &scope,
        || unreachable!(),
        |_| {
            launch(
                std::iter::empty(),
                &scope,
                || unreachable!(),
                |_| unreachable!(),
                |_| {
                    activated.set(true);
                    Ok(())
                },
            )?;
            assert!(
                launch(
                    std::iter::empty(),
                    &scope,
                    || unreachable!(),
                    |_| unreachable!(),
                    |_| Err(std::io::ErrorKind::TimedOut.into()),
                )
                .is_err()
            );
            launch(
                std::iter::once("--install-wfp".into()),
                &scope,
                || {
                    installed.set(true);
                    Ok(())
                },
                |_| unreachable!(),
                |_| unreachable!(),
            )
        },
        |_| unreachable!(),
    )
    .unwrap();
    assert!(installed.get() && activated.get());
}

fn run_ui(key: &instance::Key) -> eframe::Result {
    let opts = eframe::NativeOptions {
        #[cfg(test)]
        event_loop_builder: Some(Box::new(|builder| {
            use winit::platform::windows::EventLoopBuilderExtWindows;
            builder.with_any_thread(true);
        })),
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
            let hwnd = key.attach(cc)?;
            let mut app = App {
                tray: tray::Tray::attach(hwnd),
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
                "Не удалось установить ProtonVPN Callout.\n{error:#}\n\nПовторить установку можно в разделе «Каталог» → «Приложения»."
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

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Page {
    #[default]
    Connection,
    Profiles,
    Catalog,
    Updates,
}
impl Page {
    const ALL: [Self; 4] = [
        Self::Connection,
        Self::Profiles,
        Self::Catalog,
        Self::Updates,
    ];
    fn title(self) -> &'static str {
        match self {
            Self::Connection => "Подключение",
            Self::Profiles => "Профили",
            Self::Catalog => "Каталог",
            Self::Updates => "Обновления",
        }
    }
}

struct Running {
    profile_id: u64,
    tunnel: Session,
}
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

    editing: Option<u64>,
    deleting: Option<Resource>,
    section: Section,
    page: Page,
    task: Option<Task>,
    session: Option<Running>,
    last_health_check: Option<Instant>,
    review: Option<Box<engine::Plan>>,
    switching: Option<u64>,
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
        instance::begin_exit();
        self.confirm_exit = false;
        if let Some(tray) = &self.tray {
            tray.update(&self.settings, true);
        }
        let session = self.session.take().map(|s| s.tunnel);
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
                if ui.button(RichText::new(EXIT_LABEL).color(RED)).clicked() {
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
            finish_shutdown(self.session.take().map(|s| s.tunnel), self.task.take())
        };
        self.tray = None;
        result
    }

    fn edit(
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

    fn update_page(&mut self, ui: &mut Ui) {
        if let Some(installer) = self.updates.show(ui, self.session.is_some()) {
            let session = self.session.take().map(|s| s.tunnel);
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

    fn attach(&mut self, tunnel: Session) {
        self.session = Some(Running {
            profile_id: self.settings.selected.expect("Запущен выбранный профиль"),
            tunnel,
        });
        self.last_health_check = None;
    }
    fn switch(&mut self, page: Page, ctx: &Context) {
        self.page = page;
        self.confirm_delete = false;
        if !self.load_failed {
            self.note = None;
        }
        if page == Page::Catalog
            && self.section == Section::Apps
            && self.session.is_none()
            && !self.load_failed
        {
            self.refresh(ctx);
        }
    }
    fn refresh(&mut self, ctx: &Context) {
        self.spawn(ctx, "Поиск процессов", || {
            Ok(Event::Processes(windows::processes()?))
        });
    }

    fn apply_profiles(&mut self, settings: Profiles) {
        let created = settings.items.len() > self.settings.items.len();
        if created || self.editing.is_none_or(|id| settings.get(id).is_err()) {
            let id = if created && self.page == Page::Profiles {
                settings.items.last().map(|p| p.id)
            } else {
                settings.selected
            };
            self.editing = id;
            self.profile_name.clear();
            self.test_ip.clear();
        }
        if settings.items.is_empty() && !self.settings.items.is_empty() {
            self.page = Page::Profiles;
        }
        self.settings = settings;
        self.confirm_delete = false;
        self.switching = None;
    }
    fn reveal(&self) {
        if let Some(tray) = &self.tray {
            tray.reveal();
        }
    }

    fn select_profile(&mut self, ctx: &Context, id: u64) {
        self.request_selection(ctx, id, store::save);
    }
    fn request_selection(
        &mut self,
        ctx: &Context,
        id: u64,
        save: impl FnOnce(&Profiles) -> Result<()> + Send + 'static,
    ) {
        if self.task.is_some()
            || self.confirm_exit
            || self.load_failed
            || self.review.is_some()
            || self.deleting.is_some()
            || self.confirm_delete
            || Some(id) == self.settings.selected
            || self.settings.get(id).is_err()
        {
            return;
        }
        let mut next = self.settings.clone();
        let reconnect = self.session.is_some();
        self.switching = Some(id);
        self.lifecycle(ctx, "Подготовка профиля", move || {
            let message = next.select(id)?;
            if reconnect {
                let plan = engine::prepare(&next.rules_for(id)?)?.prepare_switch()?;
                Ok(Event::Review(Box::new(plan)))
            } else {
                save(&next)?;
                Ok(Event::Saved(next, message))
            }
        });
    }

    fn start_plan(&mut self, ctx: &Context, plan: engine::Plan) {
        let Some(id) = self.switching else {
            self.lifecycle(ctx, "Запуск туннеля", move || {
                Ok(Event::Connected(plan.connect()?))
            });
            return;
        };
        let mut next = self.settings.clone();
        let current = self.session.take();
        self.lifecycle(ctx, "Переключение туннеля", move || {
            next.select(id)?;
            let Some(current) = current else {
                anyhow::bail!("Прежнее подключение завершилось")
            };
            let previous = match next.rules_for(current.profile_id) {
                Ok(rules) => rules,
                Err(e) => return Ok(Event::Recovered(current.tunnel, e.to_string())),
            };
            let restore = Some(current.tunnel.recovery(previous));
            match handover(
                Some(current.tunnel),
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

    fn run(&mut self, ctx: &Context, id: u64, activate: bool) {
        let settings = self.settings.clone();
        self.lifecycle(
            ctx,
            if activate {
                "Запуск туннеля"
            } else {
                "Проверка конфигурации"
            },
            move || {
                let plan = engine::prepare(&settings.rules_for(id)?)?;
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
            if let Some(id) = self.switching {
                label(ui, format!("Профиль «{}». До подтверждения действует прежний туннель.", self.settings.get(id).unwrap().name));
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
        if let Some(id) = self.tray.as_ref().and_then(tray::Tray::take_request) {
            self.select_profile(ctx, id);
        }
        self.draw(ctx);
    }
}
impl App {
    fn draw(&mut self, ctx: &Context) {
        let enabled = self.task.is_none()
            && self.review.is_none()
            && self.deleting.is_none()
            && !self.confirm_exit;
        SidePanel::left("nav")
            .exact_width(212.)
            .resizable(false)
            .frame(Frame::new().fill(NAV).inner_margin(14))
            .show(ctx, |ui| {
                ui.add_space(5.);
                brand(ui);
                ui.add_space(28.);
                ui.add_enabled_ui(enabled, |ui| {
                    for (i, page) in Page::ALL.into_iter().enumerate() {
                        if nav(ui, i, page.title(), self.page == page) {
                            self.switch(page, ctx);
                        }
                    }
                });
                ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                    ui.add_space(7.);
                    if ui
                        .button(RichText::new(EXIT_LABEL).color(RED))
                        .on_hover_text("Отключить VPN и выйти из приложения")
                        .clicked()
                    {
                        self.begin_exit();
                        ctx.request_repaint();
                    }
                    ui.add_space(6.);
                    ui.label(
                        RichText::new(concat!("WireGuard   /   v", env!("CARGO_PKG_VERSION")))
                            .size(13.)
                            .color(Color32::from_rgb(146, 168, 190)),
                    );
                });
            });
        if self.exiting.is_some() {
            return;
        }
        CentralPanel::default()
            .frame(Frame::new().fill(CANVAS).inner_margin(26))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(self.page.title()).size(28.).strong());
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        status(
                            ui,
                            self.session.is_some(),
                            self.session.as_ref().and_then(|s| s.tunnel.stats()),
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
                if matches!(self.page, Page::Profiles | Page::Catalog) && self.session.is_some() {
                    label(
                        ui,
                        "Для изменения правил отключите туннель на вкладке «Подключение».",
                    );
                }
                ui.add_enabled_ui(enabled && !self.load_failed, |ui| {
                    ScrollArea::vertical()
                        .id_salt(self.page)
                        .auto_shrink([false, false])
                        .show(ui, |ui| match self.page {
                            Page::Connection => self.dashboard(ui),
                            Page::Profiles => self.profiles(ui),
                            Page::Catalog => self.catalog(ui),
                            Page::Updates => self.update_page(ui),
                        });
                });
            });
        if self.confirm_exit {
            self.confirm_exit_without_tray(ctx);
        } else {
            self.review_routes(ctx);
            self.confirm_resource_removal(ctx);
        }
        if let Some(tray) = &self.tray {
            tray.update(
                &self.settings,
                self.task.is_some()
                    || self.confirm_exit
                    || self.exiting.is_some()
                    || self.load_failed
                    || self.review.is_some()
                    || self.deleting.is_some()
                    || self.confirm_delete
                    || self.switching.is_some(),
            );
        }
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
fn focus_input(focused: bool) -> RawInput {
    RawInput {
        focused,
        events: vec![eframe::egui::Event::WindowFocused(focused)],
        ..Default::default()
    }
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
    });
    assert!(hidden && !app.confirm_exit && app.exiting.is_none());
    assert!(
        output.viewport_output[&ViewportId::ROOT]
            .commands
            .contains(&ViewportCommand::CancelClose)
    );
    let _ = ctx.run(focus_input(true), |ctx| {
        assert!(!app.exit_frame(ctx));
        app.poll(ctx);
    });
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
        assert_eq!(instance::exiting(), exiting);
        assert_eq!(app.exiting.is_some(), exiting);
        assert_eq!(app.task.is_none(), exiting);
        app.shutdown().unwrap();
    }
}

#[cfg(test)]
fn assert_exit_completes(app: &mut App, ctx: &Context) {
    assert!(instance::exiting());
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
fn installer_started_still_closes_the_window() {
    let ctx = Context::default();
    let mut app = App {
        task: Some(queued_task(Event::InstallerStarted)),
        ..Default::default()
    };
    app.poll(&ctx);
    assert_exit_completes(&mut app, &ctx);
}

#[test]
fn sidebar_exit_without_tray_or_profiles() {
    for page in Page::ALL {
        let ctx = Context::default();
        theme(&ctx);
        let mut app = App {
            page,
            ..Default::default()
        };
        let output = ctx.run(
            RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(810., 560.))),
                ..Default::default()
            },
            |ctx| app.draw(ctx),
        );
        let label = |text: &str| {
            output.shapes.iter().find_map(|s| match &s.shape {
                Shape::Text(t) if t.galley.text() == text => Some(t.visual_bounding_rect()),
                _ => None,
            })
        };
        let version = label(concat!("WireGuard   /   v", env!("CARGO_PKG_VERSION"))).unwrap();
        let button = label("Отключить и выйти").unwrap();
        assert!(
            button.top() > version.bottom() && button.right() < 212.,
            "{page:?}"
        );
        assert!(label("Свернуть в трей").is_none());
        click_test_button(&ctx, "Отключить и выйти", |ctx| {
            app.draw(ctx)
        });
        assert!(!app.confirm_exit && app.exiting.is_some());
        assert_exit_completes(&mut app, &ctx);
    }
}

#[test]
fn sidebar_exit_waits_for_operation_and_ignores_repeated_exit() {
    let ctx = Context::default();
    theme(&ctx);
    let mut app = App::default();
    let (release, wait) = mpsc::channel();
    app.lifecycle(&ctx, "test", move || {
        wait.recv()?;
        Ok(Event::Message(String::new()))
    });
    click_test_button(&ctx, "Отключить и выйти", |ctx| {
        app.draw(ctx)
    });
    let worker = app.exiting.as_ref().unwrap().thread().id();
    assert!(app.task.is_none() && !app.confirm_exit);
    let output = ctx.run(close_input(), |ctx| {
        assert!(app.handle_exit(ctx, true, |_| panic!("unexpected hide")));
    });
    assert!(
        output.viewport_output[&ViewportId::ROOT]
            .commands
            .contains(&ViewportCommand::CancelClose)
    );
    let job = app.exiting.as_ref().unwrap();
    assert_eq!(job.thread().id(), worker);
    assert!(!job.is_finished());
    release.send(()).unwrap();
    assert_exit_completes(&mut app, &ctx);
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
