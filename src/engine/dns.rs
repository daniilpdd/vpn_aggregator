//! Настройка DNS временного интерфейса WireGuard.

use super::win_code;
use anyhow::{Context, Result};
use std::net::IpAddr;
use windows_sys::{
    Win32::{
        NetworkManagement::{IpHelper::*, Ndis::NET_LUID_LH},
        System::LibraryLoader::{GetModuleHandleW, GetProcAddress},
    },
    core::GUID,
};

type Setter = unsafe extern "system" fn(GUID, *const DNS_INTERFACE_SETTINGS) -> u32;

// Older Windows 10 builds lack this export. IP Helper is already linked
// statically by the other interface APIs and remains loaded for our lifetime.
fn setter() -> Option<Setter> {
    unsafe {
        let module = GetModuleHandleW(windows_sys::w!("iphlpapi.dll"));
        if module.is_null() {
            return None;
        }
        let func = GetProcAddress(module, windows_sys::s!("SetInterfaceDnsSettings"))?;
        Some(std::mem::transmute::<
            unsafe extern "system" fn() -> isize,
            Setter,
        >(func))
    }
}

pub(super) fn supported() -> bool {
    setter().is_some()
}

pub(super) fn install(luid: NET_LUID_LH, servers: &[IpAddr]) -> Result<()> {
    if servers.is_empty() {
        return Ok(());
    }
    let set = setter().context("Windows не поддерживает настройку DNS адаптера")?;
    let mut guid = GUID::default();
    // Only the disposable WireGuardNT adapter created for this session.
    win_code(unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) })
        .context("Получение идентификатора адаптера для DNS")?;
    configure(servers, |flags, names| {
        let settings = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: flags.into(),
            NameServer: names.as_mut_ptr(),
            ..Default::default()
        };
        // The API consumes the NUL-terminated buffer synchronously.
        win_code(unsafe { set(guid, &settings) }).context("Установка DNS на адаптере WireGuard")
    })
}

fn configure(
    servers: &[IpAddr],
    mut apply: impl FnMut(u32, &mut [u16]) -> Result<()>,
) -> Result<()> {
    for v6 in [false, true] {
        let names = servers
            .iter()
            .filter(|ip| ip.is_ipv6() == v6)
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        if names.is_empty() {
            continue;
        }
        let mut wide: Vec<_> = names.encode_utf16().chain([0]).collect();
        let flags = DNS_SETTING_NAMESERVER | if v6 { DNS_SETTING_IPV6 } else { 0 };
        apply(flags, &mut wide)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_dns_per_family_without_writing_windows_settings() {
        let servers = ["192.0.2.1", "2001:db8::1", "192.0.2.2"].map(|s| s.parse().unwrap());
        let mut calls = 0;
        configure(&servers, |actual, wide| {
            let (flags, names) = [(2, "192.0.2.1,192.0.2.2"), (3, "2001:db8::1")][calls];
            assert_eq!(actual, flags);
            assert_eq!(wide, names.encode_utf16().chain([0]).collect::<Vec<_>>());
            calls += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(calls, 2);
        configure(&[], |_, _| panic!("unexpected DNS write")).unwrap();
        assert!(configure(&servers, |_, _| anyhow::bail!("write failed")).is_err());
    }
}
