//! Resolve the local source for app exclusions. Never add a route or change
//! metrics on another interface. Called on the worker, before creating our WG.
use super::interface::sockaddr;
use anyhow::{Context, Result, ensure};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use windows_sys::Win32::{
    NetworkManagement::{IpHelper::*, Ndis::IfOperStatusUp},
    Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_INET},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Binding {
    pub ip: IpAddr,
    pub luid: u64,
}

pub(super) type Bindings = [Option<Binding>; 2];

fn address(addr: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: IP Helper sets the discriminant and the matching address member.
    unsafe {
        match addr.si_family {
            AF_INET => Some(Ipv4Addr::from(addr.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into()),
            AF_INET6 => Some(Ipv6Addr::from(addr.Ipv6.sin6_addr.u.Byte).into()),
            _ => None,
        }
    }
}

fn source(route: &MIB_IPFORWARD_ROW2, gateway: IpAddr) -> Option<(u32, IpAddr)> {
    let mut link = MIB_IF_ROW2 {
        InterfaceLuid: route.InterfaceLuid,
        ..Default::default()
    };
    let mut iface = MIB_IPINTERFACE_ROW {
        Family: super::interface::family(gateway),
        InterfaceLuid: route.InterfaceLuid,
        ..Default::default()
    };
    if unsafe { GetIfEntry2(&mut link) } != 0
        || link.OperStatus != IfOperStatusUp
        || matches!(link.Type, IF_TYPE_SOFTWARE_LOOPBACK | IF_TYPE_TUNNEL)
        || unsafe { GetIpInterfaceEntry(&mut iface) } != 0
    {
        return None;
    }
    // Route lookup only. A global destination avoids choosing a link-local
    // IPv6 source for a link-local gateway. No packets are sent.
    let destination = sockaddr(if gateway.is_ipv4() {
        Ipv4Addr::new(192, 0, 2, 1).into()
    } else {
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into()
    });
    let mut best = MIB_IPFORWARD_ROW2::default();
    let mut local = SOCKADDR_INET::default();
    let status = unsafe {
        GetBestRoute2(
            &route.InterfaceLuid,
            0,
            std::ptr::null(),
            &destination,
            0,
            &mut best,
            &mut local,
        )
    };
    if status != 0 || unsafe { best.InterfaceLuid.Value != route.InterfaceLuid.Value } {
        return None;
    }
    Some((iface.Metric, address(&local)?))
}

fn choose(
    rows: &[MIB_IPFORWARD_ROW2],
    lookup: impl Fn(&MIB_IPFORWARD_ROW2, IpAddr) -> Option<(u32, IpAddr)>,
) -> Bindings {
    let mut result = [None; 2];
    let mut metrics = [u64::MAX; 2];
    for row in rows {
        if row.DestinationPrefix.PrefixLength != 0 {
            continue;
        }
        let Some(gateway) = address(&row.NextHop) else {
            continue;
        };
        // WireGuardNT and other on-link tunnel defaults have no next hop.
        if gateway.is_unspecified() || gateway.is_loopback() {
            continue;
        }
        let Some((cost, ip)) = lookup(row, gateway) else {
            continue;
        };
        if ip.is_ipv6() != gateway.is_ipv6()
            || ip.is_unspecified()
            || ip.is_loopback()
            || matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local())
        {
            continue;
        }
        let index = usize::from(ip.is_ipv6());
        let metric = u64::from(cost) + u64::from(row.Metric);
        if metric < metrics[index] {
            metrics[index] = metric;
            result[index] = Some(Binding {
                ip,
                luid: unsafe { row.InterfaceLuid.Value },
            });
        }
    }
    result
}

pub(super) fn gateways() -> Result<Bindings> {
    let bindings = crate::windows::with_routes(|rows| choose(rows, source))
        .context("Получение маршрутов для исключений")?;
    ensure!(
        bindings.iter().any(Option::is_some),
        "Не найден активный шлюз для приложений вне VPN. Проверьте подключение к сети."
    );
    Ok(bindings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "read-only IP Helper lookup, needs an active default gateway"]
    fn local_gateway_lookup() -> Result<()> {
        let links = gateways()?;
        for (index, link) in links.into_iter().enumerate() {
            if let Some(binding) = link {
                assert_ne!(binding.luid, 0);
                assert_eq!(index, usize::from(binding.ip.is_ipv6()));
                assert!(!binding.ip.is_unspecified() && !binding.ip.is_loopback());
            }
        }
        Ok(())
    }

    #[test]
    fn ignores_tunnel_defaults_and_picks_lowest_combined_cost_per_family() {
        let row = |id, metric, gateway: &str| {
            let mut r = MIB_IPFORWARD_ROW2::default();
            r.InterfaceLuid.Value = id;
            r.Metric = metric;
            r.NextHop = sockaddr(gateway.parse().unwrap());
            r
        };
        let mut specific = row(9, 0, "192.0.2.1");
        specific.DestinationPrefix.PrefixLength = 1;
        let rows = [
            specific,
            row(1, 0, "0.0.0.0"),
            row(2, 0, "::"),
            row(3, 10, "192.0.2.1"),
            row(4, 20, "192.0.2.2"),
            row(5, 0, "fe80::1"),
            row(6, 0, "192.0.2.3"),
        ];
        let bindings = choose(&rows, |r, _| match unsafe { r.InterfaceLuid.Value } {
            3 => Some((50, "192.0.2.7".parse().unwrap())),
            4 => Some((1, "192.0.2.8".parse().unwrap())),
            5 => Some((
                10,
                address(&sockaddr("2001:db8::7".parse().unwrap())).unwrap(),
            )),
            6 => None,
            _ => panic!("not a gateway"),
        });
        assert_eq!(bindings[0].unwrap().luid, 4);
        assert_eq!(bindings[1].unwrap().luid, 5);
        assert_eq!(choose(&[], |_, _| unreachable!()), [None; 2]);
    }
}
