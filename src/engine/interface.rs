//! Расчёт сетевой политики и применение маршрутов к адаптеру туннеля.

use super::{dns, win_code};
use anyhow::{Context, Result};
use ipnet::IpNet;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    thread,
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::ERROR_NOT_FOUND,
    NetworkManagement::{IpHelper::*, Ndis::NET_LUID_LH},
    Networking::WinSock::*,
};

const APP_ROUTE_METRIC: u32 = 60000;

#[derive(Default)]
pub(super) struct Policy {
    pub kill_switch: bool,
    pub routes: Vec<(IpNet, u32)>,
    pub unavailable: Vec<IpNet>,
    pub sources: [Option<IpAddr>; 2],
    automatic_source: [bool; 2],
    full: [bool; 2],
    pub dns: Vec<IpAddr>,
    pub restrict_dns: bool,
}

impl Policy {
    pub fn compile(addresses: &[IpNet], nets: &[IpNet], apps: bool) -> Self {
        let mut policy = Self::default();
        for ip in addresses.iter().map(IpNet::addr) {
            policy.sources[usize::from(ip.is_ipv6())].get_or_insert(ip);
        }
        for &net in nets {
            policy.push(net);
        }
        // A source-bound socket needs a route on its own interface even when
        // no global rule matches. Prefer the normal gateway for unbound sockets.
        if apps {
            for (index, addr) in policy.sources.iter().enumerate() {
                if let Some(ip) = addr
                    && !policy.full[index]
                {
                    policy
                        .routes
                        .push((IpNet::new(*ip, 0).unwrap().trunc(), APP_ROUTE_METRIC));
                }
            }
        }
        policy
    }

    // Маршрут привязанных сокетов не распространяет правило на другие программы.
    pub fn protected_networks(&self) -> impl Iterator<Item = IpNet> {
        self.routes.iter().filter_map(|&(net, metric)| {
            (self.kill_switch && metric != APP_ROUTE_METRIC).then_some(net)
        })
    }

    fn push(&mut self, net: IpNet) {
        let index = usize::from(net.addr().is_ipv6());
        if self.sources[index].is_none() {
            self.unavailable.push(net);
        } else {
            self.automatic_source[index] = true;
            self.full[index] |= net.prefix_len() == 0;
            self.routes.push((net, 0));
        }
    }

    pub fn excluding(addresses: &[IpNet], allowed: &[IpNet], excluded: &[IpNet]) -> Self {
        // Do not install an apps-only fallback route: it would recapture holes
        // when the ordinary gateway disappears. The peer's AllowedIPs stay intact.
        let mut policy = Self::compile(addresses, &[], false);
        crate::routes::difference(allowed, excluded, |net| policy.push(net));
        // Keep default-route DNS and metric for families split by exclusions.
        for net in allowed.iter().filter(|n| n.prefix_len() == 0) {
            let i = usize::from(net.addr().is_ipv6());
            policy.full[i] = policy.automatic_source[i];
        }
        policy
    }

    // Prepare settings for review. Only install() writes anything to Windows.
    pub fn profile_settings(
        &mut self,
        wg: &super::WireGuard,
        supported: bool,
        excluded: &[IpNet],
    ) -> String {
        let family = |index: usize| {
            if self.full[index] {
                if excluded.is_empty() {
                    "маршрут по умолчанию через VPN"
                } else {
                    "через VPN за вычетом исключений"
                }
            } else if self.automatic_source[index] {
                "через VPN только сети из AllowedIPs"
            } else if self
                .unavailable
                .iter()
                .any(|net| usize::from(net.addr().is_ipv6()) == index)
            {
                "сети из AllowedIPs заблокированы, нет Address"
            } else {
                "вне VPN"
            }
        };
        let mut summary = format!("IPv4 — {}.\nIPv6 — {}.", family(0), family(1));
        let dns = wg
            .dns
            .iter()
            .copied()
            .filter(|ip| {
                self.full[usize::from(ip.is_ipv6())]
                    && !wg.address.iter().any(|net| net.addr() == *ip)
                    && !crate::routes::contains(excluded, *ip)
            })
            .collect::<Vec<_>>();
        if !self.full.contains(&true) {
            summary.push_str("\nDNS — системный. Профиль охватывает только отдельные сети.");
        } else if dns.is_empty() {
            summary.push_str(
                "\nDNS — системный. В профиле нет подходящего DNS для маршрута по умолчанию.",
            );
        } else if !supported {
            summary.push_str(
                "\nDNS — системный. Эта версия Windows не поддерживает настройку DNS адаптера.",
            );
        } else {
            self.dns = dns;
            // Blocking off-tunnel port 53 must never block the tunnel itself.
            self.restrict_dns = wg.peer.port != 53;
            summary.push_str(if self.restrict_dns {
                "\nDNS — из профиля. Внешние запросы на порт 53 вне VPN блокируются."
            } else {
                "\nDNS — из профиля. Блокировка внешнего DNS отключена, сервер VPN использует порт 53."
            });
        }
        summary
    }

    pub fn install(&self, luid: NET_LUID_LH, addresses: &[IpNet], mtu: u16) -> Result<()> {
        for &ip in self.sources.iter().flatten() {
            setup(luid, ip, mtu, self.full[usize::from(ip.is_ipv6())])?;
        }
        for ip in addresses.iter().map(IpNet::addr) {
            let mut row = MIB_UNICASTIPADDRESS_ROW::default();
            // SAFETY: IP Helper receives initialized rows for our new LUID only.
            unsafe { InitializeUnicastIpAddressEntry(&mut row) };
            row.InterfaceLuid = luid;
            row.Address = sockaddr(ip);
            // Do not implicitly capture the whole subnet of Address.
            row.OnLinkPrefixLength = if ip.is_ipv4() { 32 } else { 128 };
            // In apps-only mode WFP explicitly binds the address. Do not let
            // Windows pick it for unrelated traffic without a physical gateway.
            row.SkipAsSource = !self.automatic_source[usize::from(ip.is_ipv6())];
            row.DadState = IpDadStatePreferred;
            win_code(unsafe { CreateUnicastIpAddressEntry(&row) })
                .context("Назначение Address адаптеру")?;
        }
        for &(net, metric) in &self.routes {
            if net.prefix_len() == net.max_prefix_len()
                && addresses.iter().any(|a| a.addr() == net.addr())
            {
                continue;
            }
            let row = route(luid, net, metric);
            win_code(unsafe { CreateIpForwardEntry2(&row) })
                .with_context(|| format!("Создание маршрута {net}"))?;
        }
        // A LAN prefix may otherwise win over /0 for a private VPN resolver.
        // Each resolver is already covered by its family's confirmed /0.
        for &ip in &self.dns {
            // Profile routes have no apps-only fallback, so remain ordered.
            if self
                .routes
                .binary_search_by_key(&IpNet::from(ip), |&(net, _)| net)
                .is_ok()
            {
                continue;
            }
            let row = route(luid, IpNet::from(ip), 0);
            win_code(unsafe { CreateIpForwardEntry2(&row) })
                .context("Создание маршрута к DNS WireGuard")?;
        }
        dns::install(luid, &self.dns)
    }
}

fn setup(luid: NET_LUID_LH, ip: IpAddr, mtu: u16, full: bool) -> Result<()> {
    let mut row = MIB_IPINTERFACE_ROW {
        Family: family(ip),
        InterfaceLuid: luid,
        ..Default::default()
    };
    // NDIS may report a new adapter just before TCP/IP binds to it.
    for attempt in 0..=50 {
        let result = unsafe { GetIpInterfaceEntry(&mut row) };
        if result == ERROR_NOT_FOUND && attempt < 50 {
            thread::sleep(Duration::from_millis(100));
            continue;
        }
        win_code(result).context("Получение интерфейса IP")?;
        break;
    }
    row.UseAutomaticMetric = false;
    row.Metric = if full { 0 } else { 1 };
    row.NlMtu = mtu.into();
    row.SitePrefixLength = 0;
    row.DadTransmits = 0;
    row.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
    row.WeakHostReceive = false;
    row.WeakHostSend = false;
    win_code(unsafe { SetIpInterfaceEntry(&mut row) })
        .context("Установка MTU и метрики WireGuardNT")
}

pub(super) fn family(ip: IpAddr) -> u16 {
    if ip.is_ipv4() { AF_INET } else { AF_INET6 }
}

pub(super) fn sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    let mut result = SOCKADDR_INET::default();
    match ip {
        IpAddr::V4(a) => {
            result.Ipv4.sin_family = AF_INET;
            result.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(a.octets());
        }
        IpAddr::V6(a) => {
            result.Ipv6.sin6_family = AF_INET6;
            result.Ipv6.sin6_addr.u.Byte = a.octets();
        }
    }
    result
}

fn route(luid: NET_LUID_LH, net: IpNet, metric: u32) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = luid;
    row.Metric = metric;
    row.DestinationPrefix.Prefix = sockaddr(net.network());
    row.DestinationPrefix.PrefixLength = net.prefix_len();
    row.NextHop = sockaddr(if net.addr().is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    });
    row
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn address_families_and_metrics() {
        let src = ["10.1.1.8/24".parse().unwrap()];
        let nets = [
            "192.0.2.0/24".parse().unwrap(),
            "2001:db8::/32".parse().unwrap(),
        ];
        let p = Policy::compile(&src, &nets, true);
        assert_eq!(p.automatic_source, [true, false]);
        assert_eq!(
            Policy::compile(&src, &[], true).automatic_source,
            [false, false]
        );
        assert_eq!(p.unavailable, [nets[1]]);
        assert_eq!(
            p.routes,
            [(nets[0], 0), ("0.0.0.0/0".parse().unwrap(), 60000)]
        );
        let row = route(Default::default(), nets[0], 0);
        assert_eq!(row.DestinationPrefix.PrefixLength, 24);
        unsafe {
            assert_eq!(row.NextHop.si_family, AF_INET);
            assert_eq!(
                row.DestinationPrefix
                    .Prefix
                    .Ipv4
                    .sin_addr
                    .S_un
                    .S_addr
                    .to_ne_bytes(),
                [192, 0, 2, 0]
            );
        }
        assert_eq!(
            Policy::compile(&src, &[p.routes[1].0], true).routes,
            [(p.routes[1].0, 0)]
        );
    }
}
