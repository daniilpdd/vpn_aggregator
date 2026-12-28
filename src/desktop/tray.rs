//! The eframe window and notification icon share the Win32 UI thread.
//! No second event loop or pointer into the movable App is needed.
use crate::app::profiles::Profiles;
use std::{cell::RefCell, ptr};
use vpn_aggregator::routes::Mode;
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM},
    UI::{Shell::*, WindowsAndMessaging::*},
};

const ID: usize = 0x5641;
const CALLBACK: u32 = WM_APP + 0x711;
const PROFILE_BASE: usize = 100;

#[derive(Clone, Default)]
struct Menu {
    names: Vec<(u64, String, Mode)>,
    active: Option<u64>,
    busy: bool,
}

impl Menu {
    fn selection(&self, command: usize) -> Option<u64> {
        let index = command.checked_sub(PROFILE_BASE)?;
        let id = self.names.get(index)?.0;
        (!self.busy && Some(id) != self.active).then_some(id)
    }
}

// The subclass and egui update run on the same thread. Never hold a borrow
// while opening a popup: TrackPopupMenu pumps nested window messages.
struct State {
    menu: Menu,
    request: Option<u64>,
    exit: bool,
}
thread_local! {
    static STATE:RefCell<Option<State>>=const{RefCell::new(None)};
}

pub struct Tray(HWND);

impl Tray {
    pub fn attach(hwnd: HWND) -> Option<Self> {
        // SAFETY: the live top-level HWND belongs to this thread. The callback
        // only carries the registered message ID, never a borrowed Rust pointer.
        unsafe {
            let restart = RegisterWindowMessageW(windows_sys::w!("TaskbarCreated"));
            if SetWindowSubclass(hwnd, Some(callback), ID, restart as usize) == 0 {
                return None;
            }
            if !publish(hwnd, NIM_ADD) {
                RemoveWindowSubclass(hwnd, Some(callback), ID);
                return None;
            }
        }
        STATE.with_borrow_mut(|slot| {
            *slot = Some(State {
                menu: Menu::default(),
                request: None,
                exit: false,
            })
        });
        Some(Self(hwnd))
    }

    pub fn update(&self, profiles: &Profiles, busy: bool) {
        STATE.with_borrow_mut(|slot| {
            if let Some(state) = slot {
                state.menu.active = profiles.selected;
                state.menu.busy = busy;
                if !state
                    .menu
                    .names
                    .iter()
                    .map(|(id, name, mode)| (*id, name, *mode))
                    .eq(profiles.items.iter().map(|p| (p.id, &p.name, p.mode)))
                {
                    state.menu.names = profiles
                        .items
                        .iter()
                        .map(|p| (p.id, p.name.clone(), p.mode))
                        .collect();
                }
            }
        });
    }

    pub fn take_request(&self) -> Option<u64> {
        STATE.with_borrow_mut(|slot| slot.as_mut()?.request.take())
    }

    pub fn exit_requested(&self) -> bool {
        STATE.with_borrow(|slot| slot.as_ref().is_some_and(|state| state.exit))
    }

    pub fn reveal(&self) {
        show(self.0)
    }

    // A hidden window does not reliably get the redraw requested by eframe.
    // Wake its native event loop once per completed job, without polling.
    pub fn completion(&self) -> impl FnOnce() + Send + use<> {
        let address = self.0 as usize;
        move || unsafe {
            let hwnd = address as HWND;
            let mut pid = 0;
            GetWindowThreadProcessId(hwnd, &mut pid);
            if pid == std::process::id() && IsWindowVisible(hwnd) == 0 {
                PostMessageW(hwnd, WM_PAINT, 0, 0);
            }
        }
    }

    pub fn hide(&self) -> bool {
        hide(self.0)
    }
}
impl Drop for Tray {
    fn drop(&mut self) {
        STATE.with_borrow_mut(|slot| *slot = None);
        unsafe {
            if RemoveWindowSubclass(self.0, Some(callback), ID) != 0 {
                remove(self.0);
            }
        }
    }
}

fn data(hwnd: HWND) -> NOTIFYICONDATAW {
    NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: ID as u32,
        ..Default::default()
    }
}

fn remove(hwnd: HWND) {
    unsafe {
        Shell_NotifyIconW(NIM_DELETE, &data(hwnd));
    }
}

fn publish(hwnd: HWND, op: NOTIFY_ICON_MESSAGE) -> bool {
    let mut icon = data(hwnd);
    icon.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    icon.uCallbackMessage = CALLBACK;
    for (out, ch) in icon.szTip.iter_mut().zip("VPN Aggregator".encode_utf16()) {
        *out = ch;
    }
    // WM_GETICON returns a borrowed icon owned by winit. The fallback is shared.
    unsafe {
        icon.hIcon = SendMessageW(hwnd, WM_GETICON, ICON_SMALL as usize, 0) as HICON;
        if icon.hIcon.is_null() {
            icon.hIcon = LoadIconW(ptr::null_mut(), IDI_APPLICATION);
        }
        Shell_NotifyIconW(op, &icon) != 0
    }
}

fn hide(hwnd: HWND) -> bool {
    // Never hide the window if Explorer cannot show a way back.
    if !publish(hwnd, NIM_MODIFY) && !publish(hwnd, NIM_ADD) {
        return false;
    }
    unsafe {
        ShowWindow(hwnd, SW_HIDE);
    }
    true
}

pub(crate) fn show(hwnd: HWND) {
    unsafe {
        if IsWindowVisible(hwnd) == 0 {
            ShowWindow(hwnd, SW_SHOW);
        }
        if IsIconic(hwnd) != 0 {
            ShowWindow(hwnd, SW_RESTORE);
        }
        if GetForegroundWindow() != hwnd {
            foreground_or_flash(
                || SetForegroundWindow(hwnd) != 0,
                || {
                    FlashWindowEx(&FLASHWINFO {
                        cbSize: size_of::<FLASHWINFO>() as u32,
                        hwnd,
                        dwFlags: FLASHW_TRAY,
                        uCount: 3,
                        dwTimeout: 0,
                    });
                },
            );
        }
    }
}

fn foreground_or_flash(focus: impl FnOnce() -> bool, flash: impl FnOnce()) {
    if !focus() {
        flash();
    }
}

#[test]
fn flash_only_when_foreground_denied() {
    for allowed in [true, false] {
        let mut flashed = false;
        foreground_or_flash(|| allowed, || flashed = true);
        assert_eq!(flashed, !allowed);
    }
}

fn menu(hwnd: HWND) {
    let profiles = STATE
        .with_borrow(|slot| slot.as_ref().map(|s| s.menu.clone()))
        .unwrap_or_default();
    unsafe {
        let mut at = POINT::default();
        if GetCursorPos(&mut at) == 0 {
            return;
        }
        let popup = CreatePopupMenu();
        if popup.is_null() {
            return;
        }
        AppendMenuW(
            popup,
            MF_STRING,
            1,
            windows_sys::w!("&Открыть VPN Aggregator"),
        );
        AppendMenuW(popup, MF_SEPARATOR, 0, ptr::null());
        if !profiles.names.is_empty() {
            AppendMenuW(popup, MF_STRING | MF_GRAYED, 0, windows_sys::w!("Профили"));
            for (i, (id, name, mode)) in profiles.names.iter().enumerate() {
                let mut flags = MF_STRING;
                if Some(*id) == profiles.active {
                    flags |= MF_CHECKED;
                }
                if profiles.busy {
                    flags |= MF_GRAYED;
                }
                let mut name = name.replace('&', "&&");
                if *mode == Mode::Exclude {
                    name.push_str("  ·  Исключения");
                }
                let label = if i < 9 {
                    format!("&{}   {name}", i + 1)
                } else {
                    format!("{}   {name}", i + 1)
                };
                let text: Vec<_> = label.encode_utf16().chain([0]).collect();
                AppendMenuW(popup, flags, PROFILE_BASE + i, text.as_ptr());
            }
            AppendMenuW(popup, MF_SEPARATOR, 0, ptr::null());
        }
        AppendMenuW(popup, MF_STRING, 2, windows_sys::w!("Отключить и &выйти"));
        SetForegroundWindow(hwnd);
        let choice = TrackPopupMenu(
            popup,
            TPM_RETURNCMD | TPM_RIGHTBUTTON,
            at.x,
            at.y,
            0,
            hwnd,
            ptr::null(),
        );
        DestroyMenu(popup);
        PostMessageW(hwnd, WM_NULL, 0, 0);
        if let Some(id) = profiles.selection(choice as usize) {
            let queued = STATE.with_borrow_mut(|slot| {
                let state = slot.as_mut()?;
                if state.menu.busy
                    || state.menu.names != profiles.names
                    || state.menu.active != profiles.active
                {
                    return None;
                }
                state.request = Some(id);
                state.menu.busy = true;
                Some(())
            });
            if queued.is_some() {
                PostMessageW(hwnd, WM_PAINT, 0, 0);
            }
        }
        if choice == 1 {
            show(hwnd);
        }
        if choice == 2 {
            super::instance::begin_exit();
            // Record exit before waking the hidden window. A pending profile
            // command must not race shutdown or reconnect on the next frame.
            STATE.with_borrow_mut(|slot| {
                if let Some(state) = slot {
                    state.exit = true;
                    state.request = None;
                    state.menu.busy = true;
                }
            });
            show(hwnd);
            PostMessageW(hwnd, WM_PAINT, 0, 0);
        }
    }
}

unsafe extern "system" fn callback(
    hwnd: HWND,
    msg: u32,
    w: WPARAM,
    l: LPARAM,
    id: usize,
    restart: usize,
) -> LRESULT {
    match msg {
        CALLBACK if w == ID => {
            match l as u32 {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK | NIN_SELECT => show(hwnd),
                WM_RBUTTONUP | WM_CONTEXTMENU => menu(hwnd),
                _ => {}
            }
            return 0;
        }
        WM_SYSCOMMAND if (w as u32 & 0xfff0) == SC_MINIMIZE && hide(hwnd) => return 0,
        WM_NCDESTROY => unsafe {
            remove(hwnd);
            RemoveWindowSubclass(hwnd, Some(callback), id);
        },
        _ if restart != 0
            && msg as usize == restart
            && !publish(hwnd, NIM_ADD)
            && !publish(hwnd, NIM_MODIFY) =>
        {
            show(hwnd)
        }
        _ => {}
    }
    unsafe { DefSubclassProc(hwnd, msg, w, l) }
}

pub fn icon() -> eframe::egui::IconData {
    let mut rgba = Vec::with_capacity(32 * 32 * 4);
    for y in 0i32..32 {
        for x in 0i32..32 {
            let dx = (2 * x - 31).abs();
            let dy = (2 * y - 31).abs();
            let offset = 2 * y + dx / 2;
            let pixel = if (dx - 16).max(0).pow(2) + (dy - 16).max(0).pow(2) > 225 {
                [0, 0, 0, 0]
            } else if dx <= 19 && ((26..=32).contains(&offset) || (41..=47).contains(&offset)) {
                [20, 33, 49, 255]
            } else {
                [84, 226, 198, 255]
            };
            rgba.extend(pixel);
        }
    }
    eframe::egui::IconData {
        rgba,
        width: 32,
        height: 32,
    }
}

#[test]
#[ignore = "child of desktop_tray_and_close"]
fn desktop_child() {
    let Ok(scope) = std::env::var("VPN_AGGREGATOR_TEST_SCOPE") else {
        return;
    };
    super::launch(
        std::iter::empty(),
        &format!(".desktop.{scope}"),
        || unreachable!(),
        crate::ui::run,
        super::instance::Key::activate,
    )
    .unwrap();
}

#[test]
#[ignore = "opens isolated windows with two profiles and no VPN configuration"]
fn desktop_tray_and_close() {
    use std::{
        process::{Child, Command},
        thread,
        time::{Duration, Instant},
    };
    struct Isolated(Child);
    impl Drop for Isolated {
        fn drop(&mut self) {
            if self.0.try_wait().ok().flatten().is_none() {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }
    #[track_caller]
    fn until(mut condition: impl FnMut() -> bool) {
        let start = Instant::now();
        while !condition() {
            assert!(
                start.elapsed() < Duration::from_secs(12),
                "Windows event timed out"
            );
            thread::sleep(Duration::from_millis(50));
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("VpnAggregator");
    std::fs::create_dir(&folder).unwrap();
    let settings = folder.join("settings.json");
    let mut profiles = Profiles::default();
    profiles.create("Основной", None).unwrap();
    let office = profiles.create("Home & Office", None).unwrap();
    profiles.get_mut(office).unwrap().mode = Mode::Exclude;
    std::fs::write(&settings, serde_json::to_vec(&profiles).unwrap()).unwrap();
    // The test entry point and the scope override don't exist in the product.
    let spawn = |root: &std::path::Path| {
        Isolated(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "desktop::tray::desktop_child",
                    "--nocapture",
                ])
                .env("VPN_AGGREGATOR_TEST_SCOPE", root.file_name().unwrap())
                .env("LOCALAPPDATA", root)
                .spawn()
                .unwrap(),
        )
    };
    let finish = |mut client: Isolated| {
        until(|| client.0.try_wait().unwrap().is_some());
        assert!(client.0.wait().unwrap().success());
    };
    let mut clients = (0..3).map(|_| spawn(dir.path())).collect::<Vec<_>>();
    // Only the owner survives the initial race.
    until(|| {
        clients
            .iter_mut()
            .filter_map(|c| c.0.try_wait().unwrap())
            .count()
            == 2
    });
    let owner = clients
        .iter_mut()
        .position(|c| c.0.try_wait().unwrap().is_none())
        .unwrap();
    let mut child = clients.swap_remove(owner);
    for client in clients {
        finish(client);
    }
    unsafe {
        let find = |pid: u32| {
            let mut hwnd = ptr::null_mut();
            until(|| {
                let mut cursor = ptr::null_mut();
                loop {
                    cursor = FindWindowExW(
                        ptr::null_mut(),
                        cursor,
                        ptr::null(),
                        windows_sys::w!("VPN Aggregator"),
                    );
                    if cursor.is_null() {
                        return false;
                    }
                    let mut actual = 0;
                    GetWindowThreadProcessId(cursor, &mut actual);
                    if actual == pid && IsWindowVisible(cursor) != 0 {
                        hwnd = cursor;
                        return true;
                    }
                }
            });
            hwnd
        };
        let hwnd = find(child.0.id());
        let icon_present = |hwnd| {
            let icon = NOTIFYICONIDENTIFIER {
                cbSize: size_of::<NOTIFYICONIDENTIFIER>() as u32,
                hWnd: hwnd,
                uID: ID as u32,
                ..Default::default()
            };
            Shell_NotifyIconGetRect(&icon, &mut Default::default()) >= 0
        };
        until(|| icon_present(hwnd));
        thread::sleep(Duration::from_millis(450));
        assert_ne!(
            PostMessageW(hwnd, WM_SYSCOMMAND, SC_MINIMIZE as usize, 0),
            0
        );
        until(|| IsWindowVisible(hwnd) == 0);
        assert!(child.0.try_wait().unwrap().is_none());
        let restored = || IsWindowVisible(hwnd) != 0 && IsIconic(hwnd) == 0;
        let other_dir = tempfile::tempdir().unwrap();
        let other = spawn(other_dir.path());
        let other_hwnd = find(other.0.id());
        assert_eq!(IsWindowVisible(hwnd), 0);
        finish(spawn(dir.path()));
        until(restored);
        let mut pid = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        assert_eq!(pid, child.0.id());
        assert!(icon_present(hwnd));
        assert_ne!(PostMessageW(hwnd, WM_CLOSE, 0, 0), 0);
        until(|| IsWindowVisible(hwnd) == 0);
        finish(spawn(other_dir.path()));
        assert_ne!(IsWindowVisible(other_hwnd), 0);
        assert_eq!(IsWindowVisible(hwnd), 0);
        let open_menu = |hwnd| {
            let ui_thread = GetWindowThreadProcessId(hwnd, ptr::null_mut());
            assert_ne!(PostMessageW(hwnd, CALLBACK, ID, WM_RBUTTONUP as isize), 0);
            until(|| {
                let mut info = GUITHREADINFO {
                    cbSize: size_of::<GUITHREADINFO>() as u32,
                    ..Default::default()
                };
                GetGUIThreadInfo(ui_thread, &mut info) != 0 && info.hwndMenuOwner == hwnd
            });
        };
        let exit = |hwnd, client| {
            open_menu(hwnd);
            assert_ne!(PostMessageW(hwnd, WM_CHAR, 'в' as usize, 1), 0);
            finish(client);
        };
        exit(other_hwnd, other);
        for index in [1, 0] {
            open_menu(hwnd);
            // Send the menu mnemonic only to our child, not the current desktop focus.
            assert_ne!(PostMessageW(hwnd, WM_CHAR, b'1' as usize + index, 1), 0);
            until(|| {
                if let Some(status) = child.0.try_wait().unwrap() {
                    panic!("Child exited while switching: {status}")
                }
                std::fs::read(&settings)
                    .ok()
                    .and_then(|b| serde_json::from_slice::<Profiles>(&b).ok())
                    .is_some_and(|s| {
                        s.selected == Some(profiles.items[index].id)
                            && s.selected().unwrap().mode == profiles.items[index].mode
                    })
            });
            assert_eq!(IsWindowVisible(hwnd), 0);
            thread::sleep(Duration::from_millis(150));
        }
        assert_ne!(PostMessageW(hwnd, CALLBACK, ID, WM_LBUTTONUP as isize), 0);
        until(restored);
        for (msg, command) in [(WM_CLOSE, 0), (WM_SYSCOMMAND, SC_CLOSE as usize)] {
            assert_ne!(PostMessageW(hwnd, msg, command, 0), 0);
            until(|| IsWindowVisible(hwnd) == 0);
            assert!(child.0.try_wait().unwrap().is_none());
            if msg == WM_CLOSE {
                assert_ne!(PostMessageW(hwnd, CALLBACK, ID, WM_LBUTTONUP as isize), 0);
            } else {
                open_menu(hwnd);
                assert_ne!(PostMessageW(hwnd, WM_CHAR, 'о' as usize, 1), 0);
            }
            until(restored);
            assert!(child.0.try_wait().unwrap().is_none());
        }
        assert_ne!(PostMessageW(hwnd, WM_CLOSE, 0, 0), 0);
        until(|| IsWindowVisible(hwnd) == 0);
        exit(hwnd, child);
        let restarted = spawn(dir.path());
        let hwnd = find(restarted.0.id());
        until(|| icon_present(hwnd));
        // Target only our child. Scale the button centre from the default
        // 960 × 680 layout without moving the system cursor.
        let mut client = Default::default();
        assert_ne!(GetClientRect(hwnd, &mut client), 0);
        let x = client.right * 90 / 960;
        let y = client.bottom * 642 / 680;
        let point = ((y << 16) | x) as isize;
        // Wait for the first layout before posting the whole click together.
        // A pause after WM_MOUSEMOVE lets Windows send WM_MOUSELEAVE.
        thread::sleep(Duration::from_millis(450));
        assert_ne!(PostMessageW(hwnd, WM_MOUSEMOVE, 0, point), 0);
        assert_ne!(PostMessageW(hwnd, WM_LBUTTONDOWN, 1, point), 0);
        assert_ne!(PostMessageW(hwnd, WM_LBUTTONUP, 0, point), 0);
        finish(restarted);
        until(|| !icon_present(hwnd));
    }
}

#[test]
fn menu_returns_stable_ids_only_when_available() {
    let mut m = Menu::default();
    assert_eq!(m.selection(PROFILE_BASE), None);
    m.names = vec![
        (20, "A".into(), Mode::Selective),
        (7, "B".into(), Mode::Exclude),
    ];
    m.active = Some(20);
    assert_eq!(m.selection(PROFILE_BASE), None);
    assert_eq!(m.selection(PROFILE_BASE + 1), Some(7));
    m.names.pop();
    assert_eq!(m.selection(PROFILE_BASE + 1), None);
    m.busy = true;
    m.active = None;
    assert_eq!(m.selection(PROFILE_BASE), None);
}
