//! Проверка настроек и подготовка плана подключения WireGuard.

mod direct;
mod dns;
mod drivers;
mod interface;
mod pins;
mod session;
#[cfg(test)]
mod tests;

use crate::{
    config::wireguard::{self, WireGuard},
    routes::{List, Mode, Settings},
    windows,
};
use anyhow::{Context, Result, ensure};
pub use drivers::callout::install as install_wfp;
use drivers::{callout, wfp, wireguard_nt};
use interface::Policy;
pub use session::{KillSwitch, Session};
use sha2::{Digest, Sha256};
use std::{
    io,
    net::{SocketAddr, ToSocketAddrs},
    thread,
    time::Duration,
};

fn win_code(code: u32) -> Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32).into())
    }
}

/// Проверенные настройки и маршруты для одного запуска туннеля.
pub struct Plan {
    profile_id: [u8; 32],
    resolved: Option<SocketAddr>,
    wg: WireGuard,
    apps: Vec<String>,
    direct_apps: bool,
    policy: Policy,
    profile_routes: Option<List>,
    pub profile_summary: Option<String>,
    pub warning: Option<&'static str>,
}

fn warning(policy: &Policy, wg: &WireGuard, apps: bool) -> Option<&'static str> {
    if !policy.unavailable.is_empty() || (apps && policy.sources.contains(&None)) {
        return Some(
            "В Address нет одного из семейств IP. Для него выбранные подключения будут заблокированы.",
        );
    }
    let allowed = &wg.peer.allowed_ips;
    for (net, _) in &policy.routes {
        let end = allowed.partition_point(|p| p.addr() <= net.addr());
        if end == 0 || !allowed[end - 1].contains(net) {
            return Some(
                "AllowedIPs покрывает только часть назначений. Вне AllowedIPs пир не передаёт трафик.",
            );
        }
    }
    None
}

fn compile(settings: &Settings, profile: &str) -> Result<Plan> {
    let wg = wireguard::parse(profile)?;
    let explicit = settings.has_rules();
    let inverse = explicit && settings.mode == Mode::Exclude;
    let selected = settings.networks();
    let apps = settings.apps.clone();
    let mut policy = if inverse {
        let policy = Policy::excluding(&wg.address, &wg.peer.allowed_ips, &selected);
        ensure!(
            !policy.routes.is_empty(),
            "После вычета исключений у VPN нет доступных сетей. Проверьте списки, Address и AllowedIPs."
        );
        policy
    } else if explicit {
        Policy::compile(&wg.address, &selected, !apps.is_empty())
    } else {
        Policy::compile(&wg.address, &wg.peer.allowed_ips, false)
    };
    ensure!(
        !policy.routes.is_empty(),
        "В Address нет семейства IP выбранных сетей. Проверьте профиль и списки."
    );
    policy.kill_switch = settings.kill_switch;
    let warning = if inverse {
        (!policy.unavailable.is_empty()).then_some(
            "В Address нет семейства IP для части сетей. В них доступны только исключения.",
        )
    } else {
        warning(&policy, &wg, !apps.is_empty())
    };
    let profile_summary = (!explicit || inverse).then(|| {
        let mut summary = policy.profile_settings(&wg, dns::supported(), &selected);
        if policy.kill_switch {
            summary.push_str("\nKill Switch запретит прямой выход для трафика VPN.");
        }
        if inverse {
            format!(
                "Исключения. Напрямую по приложению или IP. Маршрутов VPN — {}.\n{summary}",
                policy.routes.len()
            )
        } else {
            summary
        }
    });
    let profile_routes = (!explicit).then(|| List {
        name: "AllowedIPs".into(),
        nets: wg.peer.allowed_ips.clone().into(),
        disabled: false,
        query: None,
    });
    Ok(Plan {
        profile_id: Sha256::digest(profile.as_bytes()).into(),
        resolved: None,
        wg,
        direct_apps: inverse && !apps.is_empty(),
        apps,
        policy,
        profile_routes,
        profile_summary,
        warning,
    })
}

/// Проверяет профиль и компоненты без создания адаптера.
pub fn prepare(settings: &Settings) -> Result<Plan> {
    let profile = settings
        .profile
        .as_ref()
        .context("Выберите .conf WireGuard")?;
    let plan = profile.with_text(|text| compile(settings, text))?;
    wireguard_nt::check(&plan.wg)?;
    if !plan.apps.is_empty() {
        callout::package()?;
        wfp::check(&plan.apps)?;
    }
    Ok(plan)
}

impl Plan {
    fn endpoint(&self) -> Result<SocketAddr> {
        let p = &self.wg.peer;
        (p.address.as_str(), p.port)
            .to_socket_addrs()
            .context("Не удалось разрешить Endpoint")?
            .next()
            .context("Нет адреса Endpoint")
    }

    /// Проверяет доступность компонентов и разрешает адрес до смены профиля.
    pub fn prepare_switch(mut self) -> Result<Self> {
        if !self.apps.is_empty() {
            callout::check_installed()?;
        }
        if self.direct_apps {
            direct::gateways()?;
        }
        self.resolved = Some(self.endpoint()?);
        Ok(self)
    }

    /// Возвращает маршруты, требующие подтверждения при запуске без правил.
    pub fn profile_routes(&self) -> Option<&List> {
        self.profile_routes.as_ref()
    }

    /// Запускает туннель после подтверждения маршрутов пользователем, если оно требуется.
    pub fn connect(mut self) -> Result<Session> {
        let summary = self.profile_summary.take();
        let mut session = Session::launch(
            self.warning,
            self.profile_id,
            self.policy.kill_switch,
            move || self.activate(),
            |(filters, _, _)| {
                if let Some(f) = filters {
                    f.health()?;
                }
                Ok(())
            },
            |(_, adapter, _)| {
                ensure!(windows::tunnel_up(adapter.luid), "Адаптер недоступен");
                adapter.snapshot()
            },
            |(mut filters, mut adapter, reservation)| {
                // Stop transport first. Always release both native resources even
                // if one fails, holding the reservation through the LUID check.
                let down = adapter.down();
                let closed = adapter.close();
                let wfp = filters.as_mut().map(wfp::Filters::close).transpose();
                drop(reservation);
                closed?;
                down?;
                wfp?;
                Ok(())
            },
        )?;
        session.profile_summary = summary;
        Ok(session)
    }

    fn activate(
        self,
    ) -> Result<(
        Option<wfp::Filters>,
        wireguard_nt::Adapter,
        std::os::windows::io::OwnedHandle,
    )> {
        let reservation = windows::reserve_tunnel()?;
        let endpoint = match self.resolved {
            Some(addr) => addr,
            None => self.endpoint()?,
        };
        let direct = if self.direct_apps {
            Some(direct::gateways()?)
        } else {
            None
        };
        if !self.apps.is_empty() {
            callout::start()?;
        }
        let adapter = wireguard_nt::Adapter::create(&self.wg, endpoint)?;
        let filters = wfp::Filters::activate(
            &self.policy,
            &self.apps,
            adapter.luid,
            direct,
            endpoint,
            &self.wg.address,
        )
        .context("Не удалось применить правила WFP")?;
        self.policy
            .install(adapter.luid, &self.wg.address, self.wg.mtu)?;
        adapter.up()?;
        for _ in 0..50 {
            if windows::tunnel_up(adapter.luid) {
                // Tuple fields drop in order. Allow the next connection only
                // after WFP and the current adapter have both been released.
                return Ok((filters, adapter, reservation));
            }
            thread::sleep(Duration::from_millis(100));
        }
        anyhow::bail!("Интерфейс WireGuardNT не поднялся")
    }
}
