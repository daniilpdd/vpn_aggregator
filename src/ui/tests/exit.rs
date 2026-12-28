use super::*;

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
