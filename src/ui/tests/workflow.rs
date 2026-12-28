use super::*;
use vpn_aggregator::{
    config::Config,
    routes::{self, Mode},
};

// Launch this test twice from the same Windows account, once via an ordinary
// shortcut and once elevated. No settings are read or written in either process.
#[test]
#[ignore = "requires two interactive launches with different integrity levels"]
fn desktop_shortcut() {
    use std::{cell::Cell, rc::Rc};
    use windows_sys::Win32::{Foundation::HWND, UI::WindowsAndMessaging::*};
    use winit::platform::windows::EventLoopBuilderExtWindows;

    struct Editor {
        app: App,
        hwnd: HWND,
        selected: u64,
        editing: u64,
        passed: Rc<Cell<bool>>,
        start: Instant,
    }
    impl eframe::App for Editor {
        fn update(&mut self, ctx: &Context, _: &mut eframe::Frame) {
            CentralPanel::default().show(ctx, |ui| {
                ui.disable();
                self.app.profiles(ui);
            });
            if instance::ACTIVATED.get() {
                assert!(unsafe { IsWindowVisible(self.hwnd) != 0 && IsIconic(self.hwnd) == 0 });
                assert_eq!(self.app.page, Page::Profiles);
                assert_eq!(self.app.settings.selected, Some(self.selected));
                assert_eq!(self.app.editing, Some(self.editing));
                assert_eq!(self.app.profile_name, "Черновик");
                self.passed.set(true);
            }
            if self.passed.get() || self.start.elapsed() > Duration::from_secs(60) {
                ctx.send_viewport_cmd(ViewportCommand::Close);
            }
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }
    crate::desktop::launch(
        std::iter::empty(),
        ".test.shortcut",
        || unreachable!(),
        |key| {
            let passed = Rc::new(Cell::new(false));
            let opts = eframe::NativeOptions {
                event_loop_builder: Some(Box::new(|builder| {
                    builder.with_any_thread(true);
                })),
                ..Default::default()
            };
            eframe::run_native(
                "VPN Aggregator — проверка ярлыка",
                opts,
                Box::new(|cc| {
                    theme(&cc.egui_ctx);
                    let hwnd = key.attach(cc)?;
                    let mut app = App::default();
                    let selected = app.settings.create("Дом", None)?;
                    let editing = app.settings.create("Работа", None)?;
                    app.settings.selected = Some(selected);
                    app.editing = Some(editing);
                    app.page = Page::Profiles;
                    app.profile_name = "Черновик".into();
                    Ok(Box::new(Editor {
                        app,
                        hwnd,
                        selected,
                        editing,
                        passed: passed.clone(),
                        start: Instant::now(),
                    }))
                }),
            )?;
            assert!(passed.get(), "Владелец не получил запрос показа");
            Ok(())
        },
        instance::Key::activate,
    )
    .unwrap();
}

fn output(ctx: &Context, mut draw: impl FnMut(&Context)) -> String {
    let mut render = || {
        ctx.run(
            RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(960., 1500.))),
                ..Default::default()
            },
            &mut draw,
        )
    };
    render();
    render()
        .shapes
        .iter()
        .filter_map(|s| match &s.shape {
            Shape::Text(t) => Some(t.galley.text()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn delivered(app: &mut App, ctx: &Context, event: Event) {
    app.task = Some(queued_task(event));
    app.poll(ctx);
}

fn wait_for_task(app: &mut App, ctx: &Context) {
    let start = Instant::now();
    while app.task.is_some() {
        assert!(start.elapsed() < Duration::from_secs(5));
        app.poll(ctx);
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn first_run_to_dashboard_has_no_automatic_connection() -> Result<()> {
    let ctx = Context::default();
    theme(&ctx);
    let mut app = App::default();
    delivered(&mut app, &ctx, Event::Load(Profiles::default()));
    assert_eq!(app.page, Page::Profiles);
    let text = output(&ctx, |ctx| app.draw(ctx));
    assert!(text.contains("Создайте первый профиль") && text.contains("Обновления"));
    let mut s = app.settings.clone();
    let id = s.create("Work", None)?;
    delivered(&mut app, &ctx, Event::Saved(s.clone(), String::new()));
    assert_eq!(app.editing, Some(id));
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("test.conf");
    std::fs::write(&path, store::sample_config())?;
    let config = s.add_config(Config::import(&path)?)?;
    let second = s.add_config(Config::import(&path)?)?;
    delivered(&mut app, &ctx, Event::Saved(s.clone(), String::new()));
    assert!(app.settings.get(id)?.config.is_none());
    app.switch(Page::Catalog, &ctx);
    let text = output(&ctx, |ctx| app.draw(ctx));
    assert!(text.contains(&format!("№{config}")) && text.contains(&format!("№{second}")));
    s.bind(id, Resource::WireGuard(config), true)?;
    delivered(&mut app, &ctx, Event::Saved(s.clone(), String::new()));
    assert!(app.settings.delete(Resource::WireGuard(config)).is_err());
    app.switch(Page::Profiles, &ctx);
    click_test_button(&ctx, "К подключению", |ctx| {
        CentralPanel::default().show(ctx, |ui| app.profiles(ui));
    });
    assert_eq!(app.page, Page::Connection);
    assert!(app.session.is_none() && app.task.is_none());
    let text = output(&ctx, |ctx| app.draw(ctx));
    for label in [
        "Подключить",
        "Получено",
        "Отправлено",
        "Последний handshake",
        "Отключено",
    ] {
        assert!(text.contains(label), "{label}");
    }
    for label in [
        "Добавить .conf",
        "Проверить",
        "Проверка IP",
        "Списки IP",
        "Выборочный",
        "Установить драйвер",
    ] {
        assert!(!text.contains(label), "{label}");
    }
    delivered(&mut app, &ctx, Event::Load(s));
    assert_eq!(app.page, Page::Connection);
    Ok(())
}

#[test]
fn catalog_import_and_cancel_removal() -> Result<()> {
    let ctx = Context::default();
    theme(&ctx);
    let mut app = App::default();
    let dir = tempfile::tempdir()?;
    let good = dir.path().join("list.txt");
    let bad = dir.path().join("broken.txt");
    std::fs::write(&good, "192.0.2.1")?;
    std::fs::write(&bad, "invalid")?;
    let mut s = Profiles::default();
    assert!(crate::app::catalog::add_files(&mut s, vec![good.clone(), bad]).is_err());
    assert!(s.catalog.is_empty());
    crate::app::catalog::add_files(&mut s, vec![good])?;
    delivered(&mut app, &ctx, Event::Saved(s.clone(), String::new()));
    assert!(app.settings.items.is_empty() && app.session.is_none());
    app.page = Page::Catalog;
    app.section = Section::Apps;
    assert!(output(&ctx, |ctx| app.draw(ctx)).contains("Установить драйвер WFP"));
    assert!(app.task.is_none());
    let id = s.create("Home", None)?;
    let r = Resource::Source(s.catalog[0].id);
    assert!(!s.get(id)?.uses(r));
    s.bind(id, r, true)?;
    delivered(&mut app, &ctx, Event::Saved(s, String::new()));
    app.deleting = Some(r);
    assert!(output(&ctx, |ctx| app.confirm_resource_removal(ctx)).contains("останется без правил"));
    click_test_button(&ctx, "Отмена", |ctx| {
        app.confirm_resource_removal(ctx)
    });
    assert!(app.deleting.is_none() && app.settings.get(id)?.uses(r));
    Ok(())
}

#[test]
fn exclusion_screens_show_the_direct_path_and_ip_match() -> Result<()> {
    let ctx = Context::default();
    theme(&ctx);
    let mut app = App::default();
    let mut s = Profiles::default();
    let a = s.create("Home", None)?;
    let b = s.create("Office", None)?;
    s.get_mut(b)?.mode = Mode::Exclude;
    s.get_mut(b)?.kill_switch = true;
    let list = s.add_list(routes::import(&b"192.0.2.0/24"[..], "test".into())?)?;
    s.bind(b, Resource::Source(list), true)?;
    delivered(&mut app, &ctx, Event::Load(s));
    app.switch(Page::Profiles, &ctx);
    app.editing = Some(b);
    app.test_ip = "192.0.2.3".into();
    let text = output(&ctx, |ctx| app.draw(ctx));
    assert!(text.lines().any(|line| line == "Напрямую"));
    assert!(text.contains("Kill Switch") && text.contains("Защита действует"));
    app.editing = Some(a);
    let text = output(&ctx, |ctx| app.draw(ctx));
    assert!(text.contains("Kill Switch") && !text.contains("Защита действует"));
    assert_eq!(app.settings.selected, Some(a));
    Ok(())
}

#[test]
fn dashboard_actions_only_need_a_profile() -> Result<()> {
    let temp = tempfile::tempdir()?;
    for (ready, caption) in [
        (true, "Подключить"),
        (false, "Подключить"),
        (true, "Проверить"),
        (false, "Проверить"),
    ] {
        let ctx = Context::default();
        theme(&ctx);
        let mut app = App::default();
        let a = app.settings.create("Home", None)?;
        let b = app.settings.create("Office", None)?;
        app.editing = Some(b);
        let config = app
            .settings
            .add_config(Config::Legacy(temp.path().join("missing.conf")))?;
        let dashboard = caption == "Подключить";
        app.settings.bind(
            if dashboard == ready { a } else { b },
            Resource::WireGuard(config),
            true,
        )?;
        click_test_button(&ctx, caption, |ctx| {
            CentralPanel::default().show(ctx, |ui| {
                if dashboard {
                    app.dashboard(ui)
                } else {
                    app.profiles(ui)
                }
            });
        });
        assert_eq!(app.task.is_some(), ready);
        wait_for_task(&mut app, &ctx);
        if ready {
            assert!(app.note.as_ref().unwrap().0.contains("недоступна"));
        }
        assert!(app.session.is_none());
        assert_eq!(app.settings.selected, Some(a));
    }
    Ok(())
}

#[test]
fn selection_is_separate_from_editor_and_session() -> Result<()> {
    let ctx = Context::default();
    let mut app = App::default();
    let a = app.settings.create("A", None)?;
    let b = app.settings.create("B", None)?;
    app.editing = Some(a);
    app.request_selection(&ctx, b, move |s| {
        assert_eq!(s.selected, Some(b));
        Ok(())
    });
    wait_for_task(&mut app, &ctx);
    assert_eq!(app.editing, Some(a));
    assert_eq!(app.settings.selected, Some(b));
    assert!(app.session.is_none());
    app.request_selection(&ctx, a, |_| anyhow::bail!("save failed"));
    wait_for_task(&mut app, &ctx);
    assert_eq!(app.settings.selected, Some(b));
    app.settings.remove(a)?;
    app.select_profile(&ctx, a);
    assert!(app.task.is_none());
    app.load_failed = true;
    app.select_profile(&ctx, b);
    assert!(app.task.is_none());
    Ok(())
}

#[test]
#[ignore = "requires packaged native files in target/release, no adapter"]
fn cancel_profile_review() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("example.conf");
    std::fs::write(&path, store::sample_config())?;
    for (mode, kill_switch) in [
        (Mode::Selective, false),
        (Mode::Selective, true),
        (Mode::Exclude, false),
        (Mode::Exclude, true),
    ] {
        let ctx = Context::default();
        theme(&ctx);
        let mut app = App::default();
        let a = app.settings.create("A", None)?;
        let b = app.settings.create("B", None)?;
        assert!(engine::prepare(&app.settings.rules_for(b)?).is_err());
        let c = app.settings.add_config(Config::import(&path)?)?;
        app.settings.bind(b, Resource::WireGuard(c), true)?;
        app.settings.get_mut(b)?.mode = mode;
        app.settings.get_mut(b)?.kill_switch = kill_switch;
        let plan = engine::prepare(&app.settings.rules_for(b)?)?;
        assert!(plan.profile_routes().is_some());
        assert_eq!(
            plan.profile_summary
                .as_deref()
                .unwrap()
                .contains("Kill Switch"),
            kill_switch
        );
        app.switching = Some(b);
        delivered(&mut app, &ctx, Event::Review(Box::new(plan)));
        for focused in [false, true] {
            let _ = ctx.run(focus_input(focused), |ctx| app.review_routes(ctx));
        }
        assert!(app.review.is_some() && app.task.is_none() && app.switching == Some(b));
        click_test_button(&ctx, "Отмена", |ctx| app.review_routes(ctx));
        assert!(app.review.is_none() && app.task.is_none() && app.switching.is_none());
        assert_eq!(app.settings.selected, Some(a));
    }
    Ok(())
}

#[test]
fn failed_load_blocks_changes_and_keeps_diagnostic() {
    let ctx = Context::default();
    theme(&ctx);
    let mut app = App {
        task: Some(Task::completed(
            Operation::Load,
            Err(anyhow::anyhow!("Ошибка чтения")),
        )),
        ..Default::default()
    };
    app.poll(&ctx);
    assert!(app.load_failed);
    app.switch(Page::Profiles, &ctx);
    click_test_button(&ctx, "Создать", |ctx| app.draw(ctx));
    assert!(app.task.is_none() && app.settings.items.is_empty());
    assert!(output(&ctx, |ctx| app.draw(ctx)).contains("Ошибка чтения"));
}

#[test]
fn background_failure_does_not_lock_loaded_profiles() {
    let mut app = App {
        task: Some(Task::completed(
            Operation::Background("Загрузка настроек"),
            Err(anyhow::anyhow!("Ошибка фоновой операции")),
        )),
        ..Default::default()
    };
    app.poll(&Context::default());
    assert!(!app.load_failed && app.task.is_none());
    assert_eq!(app.note.unwrap().0, "Ошибка фоновой операции");
}

#[test]
fn viewing_another_profile_during_connection_is_read_only() -> Result<()> {
    let ctx = Context::default();
    theme(&ctx);
    let mut app = App::default();
    let a = app.settings.create("Home", None)?;
    let b = app.settings.create("Office", None)?;
    app.editing = Some(b);
    let text = output(&ctx, |ctx| {
        CentralPanel::default().show(ctx, |ui| app.profile_editor(ui, false));
    });
    assert!(
        text.contains("Office") && !text.contains("Клонировать") && !text.contains("К подключению")
    );
    assert_eq!(app.settings.selected, Some(a));
    assert!(app.task.is_none() && app.switching.is_none());
    Ok(())
}

#[test]
fn in_use_config_cannot_be_removed_from_catalog() -> Result<()> {
    let ctx = Context::default();
    theme(&ctx);
    let mut app = App::default();
    let a = app.settings.create("Home", None)?;
    let c = app
        .settings
        .add_config(Config::Legacy("example.conf".into()))?;
    app.settings.bind(a, Resource::WireGuard(c), true)?;
    click_test_button(&ctx, "Убрать", |ctx| {
        CentralPanel::default().show(ctx, |ui| app.catalog(ui));
    });
    assert!(app.deleting.is_none());
    app.settings.bind(a, Resource::WireGuard(c), false)?;
    click_test_button(&ctx, "Убрать", |ctx| {
        CentralPanel::default().show(ctx, |ui| app.catalog(ui));
    });
    assert_eq!(app.deleting, Some(Resource::WireGuard(c)));
    Ok(())
}

#[test]
fn traffic_replaces_old_counters_with_fresh_session_only() {
    use vpn_aggregator::stats::{State, Stats};
    let ctx = Context::default();
    theme(&ctx);
    let render = |stats| {
        output(&ctx, |ctx| {
            CentralPanel::default().show(ctx, |ui| traffic(ui, stats));
        })
    };
    let first = Stats {
        rx: 12345,
        tx: 67890,
        state: State::Established,
        handshake: Some(1700000000),
    };
    assert!(render(Some(first)).contains("12345 байт"));
    let empty = render(None);
    assert!(empty.contains("Нет данных") && !empty.contains("12345 байт"));
    let next = render(Some(Stats {
        rx: 10,
        tx: 0,
        state: State::Idle,
        handshake: None,
    }));
    assert!(
        next.contains("10 байт") && !next.contains("67890 байт") && next.contains("Ещё не было")
    );
}
