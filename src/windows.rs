use anyhow::{Context, Result, ensure};
use std::{
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
};
use windows_sys::Win32::{
    Foundation::{ERROR_ALREADY_EXISTS, GetLastError, INVALID_HANDLE_VALUE},
    NetworkManagement::{
        IpHelper::{ConvertInterfaceAliasToLuid, GetIfEntry2, MIB_IF_ROW2},
        Ndis::{IfOperStatusUp, NET_LUID_LH},
    },
    System::{Diagnostics::ToolHelp::*, Threading::*},
};

pub(crate) fn reserve_tunnel() -> Result<OwnedHandle> {
    reserve_named(r"Global\VpnAggregator.WireGuardNT.Tunnel")
}

fn reserve_named(name: &str) -> Result<OwnedHandle> {
    let wide: Vec<_> = name.encode_utf16().chain([0]).collect();
    // The presence of the named object, not thread ownership, reserves the
    // tunnel. Windows releases the last handle even on abnormal process exit.
    unsafe {
        let raw = CreateMutexW(std::ptr::null(), 0, wide.as_ptr());
        let code = GetLastError();
        if raw.is_null() {
            return Err(io::Error::from_raw_os_error(code as i32))
                .context("Не удалось зарезервировать подключение WireGuardNT");
        }
        let guard = OwnedHandle::from_raw_handle(raw);
        ensure!(
            code != ERROR_ALREADY_EXISTS,
            "VPN Aggregator уже запускает, использует или отключает туннель. Дождитесь отключения."
        );
        Ok(guard)
    }
}

pub(crate) fn tunnel_up(luid: NET_LUID_LH) -> bool {
    // Never infer ownership or status from a display name. Only query the
    // interface returned by WireGuardGetAdapterLUID for this session.
    let mut row = MIB_IF_ROW2 {
        InterfaceLuid: luid,
        ..Default::default()
    };
    unsafe { GetIfEntry2(&mut row) == 0 && row.OperStatus == IfOperStatusUp }
}

pub fn processes() -> Result<Vec<String>> {
    let mut paths = Vec::new();
    // SAFETY: handles are uniquely owned until the end of their scope. Windows
    // writes to initialized structs and buffers of the lengths supplied.
    unsafe {
        let raw = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if raw == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error().into());
        }
        let snapshot = OwnedHandle::from_raw_handle(raw);
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut buf = vec![0u16; 32768];
        let mut ok = Process32FirstW(snapshot.as_raw_handle(), &mut entry);
        while ok != 0 {
            let raw = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, entry.th32ProcessID);
            if !raw.is_null() {
                let handle = OwnedHandle::from_raw_handle(raw);
                let mut len = buf.len() as u32;
                if QueryFullProcessImageNameW(handle.as_raw_handle(), 0, buf.as_mut_ptr(), &mut len)
                    != 0
                {
                    paths.push(String::from_utf16_lossy(&buf[..len as usize]));
                }
            }
            ok = Process32NextW(snapshot.as_raw_handle(), &mut entry);
        }
    }
    paths.sort_unstable();
    paths.dedup();
    paths.sort_by_cached_key(|s| s.rsplit('\\').next().unwrap().to_lowercase());
    Ok(paths)
}

fn alias_taken(alias: &str) -> bool {
    let name: Vec<_> = alias.encode_utf16().chain([0]).collect();
    unsafe { ConvertInterfaceAliasToLuid(name.as_ptr(), &mut Default::default()) == 0 }
}

pub(crate) fn adapter_name() -> Result<String> {
    choose_name(alias_taken)
}

fn choose_name(taken: impl Fn(&str) -> bool) -> Result<String> {
    // Older versions may have a persistent sing-tun interface named
    // VpnAggregator. Never open, reconfigure or remove an existing adapter.
    const BASE: &str = "VpnAggregator-WG";
    (1..=64)
        .map(|i| {
            if i == 1 {
                BASE.to_owned()
            } else {
                format!("{BASE}-{i}")
            }
        })
        .find(|name| !taken(name))
        .context("Нет свободного имени для адаптера VpnAggregator-WG")
}

#[test]
fn legacy_and_occupied_aliases_are_not_session_locks() {
    assert_eq!(
        choose_name(|n| n == "VpnAggregator").unwrap(),
        "VpnAggregator-WG"
    );
    let occupied = ["VpnAggregator", "VpnAggregator-WG", "VpnAggregator-WG-2"];
    assert_eq!(
        choose_name(|n| occupied.contains(&n)).unwrap(),
        "VpnAggregator-WG-3"
    );
    assert!(choose_name(|_| true).is_err());
}

#[test]
fn reservation_excludes_only_overlapping_sessions() {
    let name = format!(r"Local\VpnAggregator.test.{}", std::process::id());
    let first = reserve_named(&name).unwrap();
    assert!(reserve_named(&name).is_err());
    drop(first);
    drop(reserve_named(&name).unwrap());
}

#[test]
fn windows_selects_unused_wireguard_name() {
    let name = adapter_name().unwrap();
    println!(
        "Legacy alias present: {}, free alias: {name}",
        alias_taken("VpnAggregator")
    );
    assert_ne!(name, "VpnAggregator");
    assert!(!alias_taken(&name));
}

#[test]
fn own_process_is_visible() {
    let exe = std::env::current_exe().unwrap();
    assert!(
        processes()
            .unwrap()
            .iter()
            .any(|s| s.eq_ignore_ascii_case(exe.to_str().unwrap()))
    );
}
