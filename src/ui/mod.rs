//! Состояние окна, навигация и запуск egui.

mod catalog;
mod connection;
mod exit;
mod jobs;
mod profiles;
mod style;
#[cfg(test)]
mod tests;
mod updates;

use crate::{
    app::{
        catalog::filename,
        connection::Running,
        profiles::{Profiles, Resource},
        store,
        task::{Event, Operation, Task},
    },
    desktop::{instance, tray},
};
use anyhow::Result;
use catalog::Section;
use eframe::egui::*;
use std::time::Instant;
use style::*;
use vpn_aggregator::{bgp, engine, routes::List};

const EXIT_LABEL: &str = "Отключить и выйти";

pub(crate) fn run(key: &instance::Key) -> eframe::Result {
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
            app.spawn(&cc.egui_ctx, Operation::Load, || {
                Ok(Event::Load(store::load()?))
            });
            Ok(Box::new(app))
        }),
    )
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
    updates: crate::app::updates::Updates,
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
                        ui.label(match task.operation() {
                            Operation::Load => "Загрузка настроек",
                            Operation::Background(label) | Operation::Lifecycle(label) => label,
                        });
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
