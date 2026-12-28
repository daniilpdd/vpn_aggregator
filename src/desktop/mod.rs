//! Запуск в Windows, активация существующего окна и режим установщика.

pub(crate) mod instance;
pub(crate) mod tray;

use vpn_aggregator::engine;

pub(crate) fn launch(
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

// Only the opt-in action on the last page of Setup uses this mode.
// Avoid opening the UI or accessing the elevated account's profiles.
pub(crate) fn install_driver_from_setup() -> i32 {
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
