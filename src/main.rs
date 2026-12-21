#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod profiles;
use profiles::Profiles;
mod store;
mod style;
mod tray;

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
    engine::{self, Session},
    routes::{self, List},
    windows,
};

fn main() -> eframe::Result {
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

enum Event {
    Load(Profiles),
    Saved(Profiles, String),
    Processes(Vec<String>),
    Review(Box<engine::Plan>),
    Message(String),
    Connected(Session),
    Warning(&'static str),
    Preview(bgp::Download),
    Imported(Profiles, String, bool),
}

struct Task {
    wait_on_exit: bool,
    label: &'static str,
    rx: mpsc::Receiver<Result<Event>>,
}

const TABS: [&str; 5] = [
    "Подключение",
    "Списки IP",
    "Сети BGP",
    "Приложения",
    "Профили",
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
    tray: Option<tray::Tray>,
    settings: Profiles,
    profile_name: String,
    confirm_delete: bool,
    page: usize,
    task: Option<Task>,
    session: Option<Session>,
    last_health_check: Option<Instant>,
    review: Option<Box<engine::Plan>>,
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
        std::thread::spawn(move || {
            let _ = tx.send(action());
            ctx.request_repaint();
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

    fn shutdown(&mut self) {
        drop(self.session.take());
        // A connection may have completed after the last UI poll. Await its
        // result and drop any new Session before allowing the process to exit.
        if let Some(task) = self.task.take()
            && task.wait_on_exit
        {
            drop(task.rx.recv());
        }
        self.tray = None;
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
                    Ok(Event::Load(s)) => self.settings = s,
                    Ok(Event::Saved(s, message)) => {
                        if self.settings.name() != s.name() {
                            self.profile_name.clear();
                            self.confirm_delete = false;
                            self.preview = None;
                            self.query.clear();
                            self.input.clear();
                            self.list_name.clear();
                            self.test_ip.clear();
                        }
                        self.settings = s;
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
                    Ok(Event::Review(plan)) => self.review = Some(plan),
                    Ok(Event::Message(text)) => self.note = Some((text, TEAL)),
                    Ok(Event::Warning(text)) => self.note = Some((text.into(), RED)),
                    Ok(Event::Connected(session)) => {
                        self.last_health_check = None;
                        self.session = Some(session);
                    }
                    Err(e) => {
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
                self.session = None;
                self.note = Some(("Туннель остановился. VPN больше не активен.".into(), RED));
            }
        }
    }

    fn switch(&mut self, page: usize, ctx: &Context) {
        self.page = page;
        self.confirm_delete = false;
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

    fn run(&mut self, ctx: &Context, activate: bool) {
        let s = self.settings.items[self.settings.active].rules.clone();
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
                    Ok(if let Some(warning) = plan.warning {
                        Event::Warning(warning)
                    } else {
                        Event::Message("Профиль и правила проверены. Туннель не запускался.".into())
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
        let Some(routes) = self
            .review
            .as_deref()
            .and_then(engine::Plan::profile_routes)
        else {
            return;
        };
        let response = Modal::new(Id::new("profile_routes")).show(ctx, |ui| {
            ui.set_width(440.);
            title(ui, "Подключиться по правилам профиля?");
            label(ui, "Нет активных правил. Через VPN пойдёт трафик всех приложений к этим сетям из AllowedIPs, в том числе адреса из выключенных списков.");
            if let Some(text)=self.review.as_ref().and_then(|p|p.warning){
                ui.colored_label(RED,text);
            }
            for net in routes.nets.iter().filter(|n| n.prefix_len() == 0) {
                let warning = if net.addr().is_ipv4() {
                    "Включён весь IPv4-трафик."
                } else {
                    "Включён весь IPv6-трафик."
                };
                ui.colored_label(RED, warning);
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
            self.lifecycle(ctx, "Запуск туннеля", move || {
                Ok(Event::Connected(plan.connect()?))
            });
        } else if response.should_close() {
            self.review = None;
        }
    }

    fn profile_selector(&mut self, ui: &mut Ui) {
        let mut selected = self.settings.active;
        ui.horizontal(|ui| {
            label(ui, "Профиль");
            ui.add_enabled_ui(self.session.is_none(), |ui| {
                ComboBox::from_id_salt("active-profile")
                    .selected_text(self.settings.name())
                    .width((ui.available_width() - 12.).clamp(150., 340.))
                    .truncate()
                    .show_ui(ui, |ui| {
                        for (i, p) in self.settings.items.iter().enumerate() {
                            ui.selectable_value(&mut selected, i, &p.name);
                        }
                    });
            });
        });
        if selected != self.settings.active {
            self.edit(ui, move |p| p.select(selected));
        }
    }

    fn profiles(&mut self, ui: &mut Ui) {
        card(ui, |ui| {
            title(ui, "Активный профиль");
            self.profile_selector(ui);
            let name = self
                .settings
                .profile
                .as_deref()
                .map(filename)
                .unwrap_or_else(|| "Файл .conf не выбран".into());
            label(
                ui,
                format!(
                    "{}  ·  Списков включено {} из {}  ·  Приложений {}",
                    name,
                    self.settings.enabled_lists().count(),
                    self.settings.lists.len(),
                    self.settings.apps.len()
                ),
            );
            label(
                ui,
                "Изменения на вкладках подключения, списков, BGP и приложений сохраняются для выбранного профиля.",
            );
        });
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
                "Новый профиль использует тот же файл WireGuard и пустой набор правил. Копия также сохраняет списки, их переключатели и выбор приложений.",
            );
            if self.settings.items.len() > 1 {
                ui.separator();
                if self.confirm_delete {
                    label(
                        ui,
                        format!(
                            "Удалить «{}» вместе с его правилами? Файл .conf останется на диске.",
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
        card(ui, |ui| {
            ui.horizontal(|ui| {
                title(ui, "WireGuard");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if !active
                        && secondary(
                            ui,
                            if self.settings.profile.is_some() {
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
                            s.profile = Some(path);
                            Ok("Профиль выбран. Ключи остаются в исходном файле.".into())
                        });
                    }
                });
            });
            self.profile_selector(ui);
            if let Some(path) = &self.settings.profile {
                limited(ui, ui.available_width(), &path.to_string_lossy());
            } else {
                label(ui, "Выберите файл .conf с одним сервером WireGuard.");
            }
            ui.separator();
            ui.horizontal(|ui| {
                if active {
                    if primary(ui, "Отключить") {
                        let session = self.session.take();
                        self.lifecycle(ui.ctx(), "Отключение WireGuardNT", move || {
                            drop(session);
                            Ok(Event::Message("Туннель остановлен.".into()))
                        });
                    }
                } else {
                    ui.add_enabled_ui(self.settings.profile.is_some(), |ui| {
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
                label(
                    ui,
                    "Для запуска нужны права администратора. DNS остаётся системным.",
                );
            }
        });
        ui.add_space(4.);
        card(ui, |ui| {
            ui.horizontal(|ui| {
                title(ui, "Через VPN");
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
                if self.settings.has_rules() {
                    "Достаточно совпадения IP или приложения. Остальной трафик идёт напрямую."
                } else if active {
                    "Используются сети из AllowedIPs профиля WireGuard."
                } else {
                    "Нет активных правил. Включите список, добавьте приложение или подтвердите сети из AllowedIPs при подключении."
                },
            );
            for (page, name, n) in [
                (
                    1,
                    "Активные списки IP и сетей",
                    self.settings.enabled_lists().count(),
                ),
                (3, "Выбранные приложения", self.settings.apps.len()),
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
                    s.lists
                        .push(routes::import(reader, name.clone()).context(name)?);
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
                            format!("Список {}", self.settings.lists.len() + 1)
                        } else {
                            self.list_name.trim().to_owned()
                        };
                        let input = self.input.clone();
                        self.clear_input = true;
                        self.edit(ui, move |s| {
                            let list = routes::import(input.as_bytes(), name)?;
                            let message =
                                format!("Добавлено сетей после объединения — {}", list.nets.len());
                            s.lists.push(list);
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
        title(ui, "Сохранённые списки");
        if self.settings.lists.is_empty() {
            label(
                ui,
                "Добавьте текст, загрузите файл или найдите сеть по BGP.",
            );
        }
        for (i, list) in self.settings.lists.clone().into_iter().enumerate() {
            ui.push_id(i, |ui| {
                card(ui, |ui| {
                    ui.horizontal(|ui| {
                        let mut enabled = !list.disabled;
                        if ui
                            .add_enabled(
                                editable,
                                Checkbox::new(
                                    &mut enabled,
                                    if list.disabled {
                                        "Выкл."
                                    } else {
                                        "Вкл."
                                    },
                                ),
                            )
                            .changed()
                        {
                            self.edit(ui, move |s| {
                                s.lists[i].disabled = !enabled;
                                Ok(if enabled {
                                    "Список включён."
                                } else {
                                    "Список выключен."
                                }
                                .into())
                            });
                        }
                        let reserved = match (editable, list.query.is_some()) {
                            (true, true) => 203.,
                            (true, false) => 90.,
                            _ => 0.,
                        };
                        let width = ui.available_width() - reserved;
                        limited(ui, width, &list.name);
                        if editable {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if remove(ui) {
                                    self.edit(ui, move |s| {
                                        s.lists.remove(i);
                                        Ok("Список удалён.".into())
                                    });
                                }
                                if let Some(q) = list.query.clone()
                                    && secondary(ui, "Обновить")
                                {
                                    self.edit(ui, move |s| {
                                        let result = bgp::download(&q)?;
                                        let message = format!(
                                            "Обновлено сетей — {}. {}",
                                            result.list.nets.len(),
                                            result.notice.unwrap_or_default()
                                        );
                                        s.upsert_bgp(result.list);
                                        Ok(message)
                                    });
                                }
                            });
                        }
                    });
                    ui.collapsing(
                        format!("Сети после объединения ({})", list.nets.len()),
                        |ui| show_nets(ui, &list),
                    );
                });
            });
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
            .lists
            .iter()
            .find(|list| list.query.as_deref() == Some(bgp::REFILTER_ID));
        if let Some(list) = saved {
            label(
                ui,
                format!(
                    "{}  ·  {} сетей  ·  {}",
                    list.name,
                    list.nets.len(),
                    if list.disabled {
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
                .lists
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
                if previous.is_some_and(|l| l.disabled) {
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
                        if self.settings.profile.is_some() && !previous.is_some_and(|l| l.disabled)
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
                    s.upsert_bgp(list);
                    store::save(&s)?;
                    Ok(Event::Imported(s, message, connect))
                });
            }
        }
    }

    fn add_exe(&mut self, ui: &Ui, path: PathBuf) {
        self.edit(ui, move |s| {
            let path = path.to_str().context("Некорректный путь к приложению")?;
            s.add_app(path.to_owned());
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
        }
        card(ui, |ui| {
            ui.horizontal(|ui| {
                title(ui, "Через WireGuard");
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
            for (i, path) in self.settings.apps.clone().iter().enumerate() {
                ui.horizontal(|ui| {
                    limited(ui, ui.available_width() - 90., path);
                    if editable && remove(ui) {
                        self.edit(ui, move |s| {
                            s.apps.remove(i);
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
    ScrollArea::vertical()
        .id_salt("nets")
        .max_height(190.)
        .show_rows(ui, 18., list.nets.len(), |ui, range| {
            for net in &list.nets[range] {
                ui.monospace(net.to_string());
            }
        });
}

impl eframe::App for App {
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.shutdown();
    }

    fn update(&mut self, ctx: &Context, _: &mut eframe::Frame) {
        self.poll(ctx);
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
                if self.page != 0 && self.session.is_some() {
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
                            _ => self.profiles(ui),
                        });
                });
            });
        self.review_routes(ctx);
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
            app.settings.profile = selected.then(|| temp.path().join("missing.conf"));
            let mut frame = |events| {
                let input = RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(720., 680.))),
                    events,
                    ..Default::default()
                };
                ctx.run(input, |ctx| {
                    CentralPanel::default().show(ctx, |ui| app.dashboard(ui));
                })
            };
            let output = frame(vec![]);
            let pos = output
                .shapes
                .iter()
                .find_map(|s| match &s.shape {
                    Shape::Text(t) if t.galley.text() == caption => {
                        Some(t.visual_bounding_rect().center())
                    }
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
            assert_eq!(app.task.is_some(), selected, "{caption}");
        }
    }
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
        p.lists.push(List {
            name: "mock".into(),
            nets: queued,
            disabled: false,
            query: None,
        });
        Ok(Event::Load(p))
    });
    eframe::App::on_exit(&mut app, None);
    assert!(app.task.is_none() && app.session.is_none());
    assert_eq!(Arc::strong_count(&nets), 1);
}
