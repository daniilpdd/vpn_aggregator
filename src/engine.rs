mod direct;
mod dns;
mod driver;
mod interface;
mod nt;
mod pins;
mod wfp;

use crate::{
    routes::{List, Mode, Settings},
    stats::Stats,
    windows,
    wireguard::{self, WireGuard},
};
use anyhow::{Context, Result, ensure};
pub use driver::install as install_wfp;
use interface::Policy;
use sha2::{Digest, Sha256};
use std::{
    env, fs, io,
    net::{SocketAddr, ToSocketAddrs},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};

fn win_code(code: u32) -> Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32).into())
    }
}

fn win_bool(ok: i32) -> Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error().into())
    } else {
        Ok(())
    }
}

fn verify_hash(file: &Path, expected: &str) -> Result<()> {
    let bytes = fs::read(file).with_context(|| {
        format!(
            "Не удалось открыть {}. Проверьте комплект поставки",
            file.display()
        )
    })?;
    ensure!(
        format!("{:X}", Sha256::digest(bytes)) == expected,
        "Неверная контрольная сумма {}",
        file.display()
    );
    Ok(())
}

fn verified(name: &str, hash: &str) -> Result<PathBuf> {
    let exe = env::current_exe()?;
    let root = exe.parent().context("Нет каталога приложения")?;
    #[cfg(test)]
    let root = root.parent().unwrap();
    let file = root.join(name);
    verify_hash(&file, hash)?;
    Ok(file)
}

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
    let warning = if inverse {
        (!policy.unavailable.is_empty()).then_some(
            "В Address нет семейства IP для части сетей. В них доступны только исключения.",
        )
    } else {
        warning(&policy, &wg, !apps.is_empty())
    };
    let profile_summary = (!explicit || inverse).then(|| {
        let summary = policy.profile_settings(&wg, dns::supported(), &selected);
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

pub fn prepare(settings: &Settings) -> Result<Plan> {
    let profile = settings
        .profile
        .as_ref()
        .context("Выберите .conf WireGuard")?;
    let plan = profile.with_text(|text| compile(settings, text))?;
    nt::check(&plan.wg)?;
    if !plan.apps.is_empty() {
        driver::package()?;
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

    // Validate prerequisites before handing over a live adapter. The ordinary
    // offline profile check deliberately performs neither of these operations.
    pub fn prepare_switch(mut self) -> Result<Self> {
        if !self.apps.is_empty() {
            driver::check_installed()?;
        }
        if self.direct_apps {
            direct::gateways()?;
        }
        self.resolved = Some(self.endpoint()?);
        Ok(self)
    }

    pub fn profile_routes(&self) -> Option<&List> {
        self.profile_routes.as_ref()
    }

    pub fn connect(mut self) -> Result<Session> {
        let summary = self.profile_summary.take();
        let mut session = Session::launch(
            self.warning,
            self.profile_id,
            move || self.activate(),
            |(filters, adapter, _reservation)| {
                ensure!(windows::tunnel_up(adapter.luid), "Адаптер недоступен");
                if let Some(f) = filters {
                    f.health()?;
                }
                adapter.snapshot()
            },
            |(mut filters, mut adapter, reservation)| {
                // Stop transport first. Always release both native resources even
                // if one fails, holding the reservation through the LUID check.
                let down = adapter.down();
                let wfp = filters.as_mut().map(wfp::Filters::close).transpose();
                let closed = adapter.close();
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
        nt::Adapter,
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
            driver::start()?;
        }
        let adapter = nt::Adapter::create(&self.wg, endpoint)?;
        self.policy
            .install(adapter.luid, &self.wg.address, self.wg.mtu)?;
        let filters = wfp::Filters::activate(
            &self.policy,
            &self.apps,
            unsafe { adapter.luid.Value },
            direct,
        )
        .context("Не удалось применить правила WFP")?;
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

pub struct Session {
    profile_id: [u8; 32],
    pub profile_summary: Option<String>,
    pub warning: Option<&'static str>,
    stop: mpsc::Sender<()>,
    worker: Option<thread::JoinHandle<Result<()>>>,
    data: Arc<Mutex<Option<(Instant, Stats)>>>,
}

impl Session {
    // Keep only the identity of the confirmed file. A changed .conf must not
    // acquire broader AllowedIPs during automatic recovery.
    pub fn recovery(&self, previous: Settings) -> impl FnOnce() -> Result<Self> + use<> {
        let expected = self.profile_id;
        move || {
            let plan = prepare(&previous)?;
            ensure!(
                plan.profile_id == expected,
                "Прежний .conf изменился. Подтвердите его вручную."
            );
            plan.connect()
        }
    }
    // All native handles stay on the worker. Dropping the tuple releases the
    // dynamic filters before the WireGuard adapter, including on early errors.
    fn launch<T: 'static>(
        warning: Option<&'static str>,
        profile_id: [u8; 32],
        activate: impl FnOnce() -> Result<T> + Send + 'static,
        poll: fn(&T) -> Result<Stats>,
        shutdown: fn(T) -> Result<()>,
    ) -> Result<Self> {
        let (ready, started) = mpsc::sync_channel(0);
        let (stop, wait) = mpsc::channel();
        let data = Arc::new(Mutex::new(None));
        let shared = data.clone();
        let worker = thread::Builder::new()
            .name("WireGuardNT".into())
            .spawn(move || {
                let resources = match activate() {
                    Ok(pair) => pair,
                    Err(err) => {
                        let _ = ready.send(Err(err));
                        return Ok(());
                    }
                };
                let mut first = true;
                loop {
                    let snapshot = poll(&resources);
                    match snapshot {
                        Ok(stats) => *shared.lock().unwrap() = Some((Instant::now(), stats)),
                        Err(err) => {
                            if first {
                                let _ = ready.send(Err(err));
                            }
                            break;
                        }
                    }
                    if first {
                        if ready.send(Ok(())).is_err() {
                            break;
                        }
                        first = false;
                    }
                    if !matches!(
                        wait.recv_timeout(Duration::from_secs(1)),
                        Err(mpsc::RecvTimeoutError::Timeout)
                    ) {
                        break;
                    }
                }
                shutdown(resources)
            })?;
        let session = Session {
            profile_id,
            profile_summary: None,
            stop,
            worker: Some(worker),
            data,
            warning,
        };
        started.recv().context("Запуск WireGuardNT прерван")??;
        Ok(session)
    }

    pub fn running(&self) -> bool {
        self.worker.as_ref().is_some_and(|w| !w.is_finished())
    }

    pub fn disconnect(mut self) -> Result<()> {
        self.stop_and_join()
    }

    fn stop_and_join(&mut self) -> Result<()> {
        if let Some(worker) = self.worker.take() {
            let _ = self.stop.send(());
            worker
                .join()
                .map_err(|_| anyhow::anyhow!("Поток WireGuardNT аварийно завершился"))??;
        }
        Ok(())
    }

    pub fn stats(&self) -> Option<Stats> {
        let (when, stats) = (*self.data.lock().ok()?)?;
        (self.running() && when.elapsed() < Duration::from_secs(4)).then_some(stats)
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.stop_and_join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{routes::import, wireguard::SAMPLE};

    #[test]
    fn shutdown_waits_for_filters_and_adapter_even_on_startup_error() {
        use windows_sys::Win32::Foundation::HANDLE;
        static CALLS: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
        unsafe extern "system" fn filters(_: HANDLE) -> u32 {
            CALLS.lock().unwrap().push("FwpmEngineClose0");
            0
        }
        unsafe extern "system" fn state(_: HANDLE, up: i32) -> i32 {
            CALLS
                .lock()
                .unwrap()
                .push(if up == 0 { "DOWN" } else { "UP" });
            // Even when DOWN fails the adapter must still be closed.
            0
        }
        unsafe extern "system" fn close(_: HANDLE) {
            CALLS.lock().unwrap().push("WireGuardCloseAdapter");
        }
        for fail in [false, true] {
            CALLS.lock().unwrap().clear();
            let open = move || {
                Ok((
                    Some(wfp::Filters::mock(filters)),
                    nt::mock_handle(state, close),
                    fail,
                ))
            };
            let result = Session::launch(
                None,
                [0; 32],
                open,
                |(_, _, failed)| {
                    ensure!(!failed, "simulated startup error");
                    Ok(Stats::from_peer(0, 0, 0, 0))
                },
                |resources| {
                    drop(resources);
                    Ok(())
                },
            );
            assert_eq!(result.is_err(), fail);
            drop(result);
            assert_eq!(
                &*CALLS.lock().unwrap(),
                &["FwpmEngineClose0", "DOWN", "WireGuardCloseAdapter"]
            );
        }
    }

    #[test]
    fn disconnect_waits_for_shutdown_and_propagates_failure() {
        let session = Session::launch(
            None,
            [0; 32],
            || Ok(()),
            |_| Ok(Stats::from_peer(0, 0, 0, 0)),
            |_| anyhow::bail!("shutdown failed"),
        )
        .unwrap();
        assert_eq!(
            session.disconnect().unwrap_err().to_string(),
            "shutdown failed"
        );
    }

    #[test]
    fn profile_only_requires_review_and_preserves_allowed_ips() {
        let mut settings = Settings::default();
        let mut list = import(&b"192.0.2.0/24"[..], "disabled".into()).unwrap();
        list.disabled = true;
        settings.lists.push(list);
        for allowed in ["0.0.0.0/0, ::/0", "10.3.0.0/16", "fd12::/64"] {
            let profile = SAMPLE.replace("0.0.0.0/0, ::/0", allowed);
            let plan = compile(&settings, &profile).unwrap();
            let preview = plan.profile_routes().unwrap();
            assert_eq!(preview.nets.as_ref(), plan.wg.peer.allowed_ips);
            assert_eq!(
                preview
                    .nets
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", "),
                allowed
            );
            assert_eq!(plan.policy.routes.len(), preview.nets.len());
        }
    }

    #[test]
    fn profile_dns_follows_only_routable_defaults() {
        let dual = SAMPLE.replace("DNS=1.1.1.1", "DNS=1.1.1.1, 2001:db8::53");
        let test = |profile: &str, supported| {
            let wg = wireguard::parse(profile).unwrap();
            let mut policy = Policy::compile(&wg.address, &wg.peer.allowed_ips, false);
            let summary = policy.profile_settings(&wg, supported, &[]);
            (policy, summary)
        };
        let (both, _) = test(&dual, true);
        assert_eq!(both.dns.len(), 2);
        assert!(both.restrict_dns);
        let (v4, summary) = test(&dual.replace(", ::/0", ""), true);
        assert_eq!(v4.dns, ["1.1.1.1".parse::<std::net::IpAddr>().unwrap()]);
        assert!(summary.contains("IPv6 — вне VPN"));
        let (v6, _) = test(&dual.replace("0.0.0.0/0, ", ""), true);
        assert_eq!(v6.dns.len(), 1);
        assert!(v6.dns[0].is_ipv6());
        let (missing, summary) = test(&dual.replace(", fd21::2/128", ""), true);
        assert_eq!(missing.dns, v4.dns);
        assert!(summary.contains("заблокированы"));
        let (reserved, _) = test(&dual.replace(":51820", ":53"), true);
        assert!(!reserved.restrict_dns);
        assert_eq!(reserved.dns, both.dns);
        for (policy, summary) in [
            test(&dual, false),
            test(&dual.replace("0.0.0.0/0, ::/0", "10.0.0.0/8"), true),
            test(&SAMPLE.replace("DNS=1.1.1.1", ""), true),
            test(&SAMPLE.replace("1.1.1.1", "10.4.0.7"), true),
        ] {
            assert!(policy.dns.is_empty());
            assert!(!policy.restrict_dns);
            assert!(summary.contains("системный"));
        }
    }

    #[test]
    fn disabled_lists_restore_profile_dns_but_explicit_defaults_do_not_change_it() {
        let mut settings = Settings::default();
        settings
            .lists
            .push(import(&b"0.0.0.0/0"[..], "all".into()).unwrap());
        let list = compile(&settings, SAMPLE).unwrap();
        assert!(list.policy.dns.is_empty() && !list.policy.restrict_dns);
        assert!(list.profile_summary.is_none());
        settings.lists[0].disabled = true;
        let profile = compile(&settings, SAMPLE).unwrap();
        assert_eq!(profile.policy.restrict_dns, dns::supported());
        assert_eq!(profile.policy.dns.len(), usize::from(dns::supported()));
        assert!(profile.profile_summary.is_some());
        settings.add_app(r"C:\Test.exe".into());
        let apps = compile(&settings, SAMPLE).unwrap();
        assert!(apps.policy.dns.is_empty() && !apps.policy.restrict_dns);
    }

    #[test]
    fn exclusions_combine_app_text_and_bgp_without_widening_allowed_ips() {
        let mut settings = Settings {
            mode: Mode::Exclude,
            ..Default::default()
        };
        assert!(
            compile(&settings, SAMPLE)
                .unwrap()
                .profile_routes()
                .is_some()
        );
        settings
            .lists
            .push(import(&b"192.0.2.0/25 2001:db8::1"[..], "text".into()).unwrap());
        let mut bgp = import(&b"192.0.2.200"[..], "peer".into()).unwrap();
        bgp.query = Some("refilter".into());
        settings.upsert_bgp(bgp);
        let only_ips = compile(&settings, SAMPLE).unwrap();
        assert!(!only_ips.direct_apps && only_ips.apps.is_empty());
        assert!(only_ips.profile_routes().is_none());
        settings.add_app(r"C:\Test.exe".into());
        let plan = compile(&settings, SAMPLE).unwrap();
        assert!(plan.direct_apps);
        assert_eq!(plan.policy.routes, only_ips.policy.routes);
        assert_eq!(
            plan.wg.peer.allowed_ips,
            wireguard::parse(SAMPLE).unwrap().peer.allowed_ips
        );
        assert!(plan.policy.routes.iter().all(|(_, cost)| *cost == 0));
        assert_eq!(plan.policy.restrict_dns, dns::supported());
        let via = |p: &Plan, ip: &str| {
            let ip = ip.parse::<std::net::IpAddr>().unwrap();
            p.policy.routes.iter().any(|(net, _)| net.contains(&ip))
        };
        for ip in ["192.0.2.127", "192.0.2.200", "2001:db8::1"] {
            assert!(!via(&plan, ip));
        }
        for ip in ["192.0.2.128", "192.0.2.201", "2001:db8::2", "1.1.1.1"] {
            assert!(via(&plan, ip));
        }
        settings.lists[1].disabled = true;
        let partial = SAMPLE.replace("0.0.0.0/0, ::/0", "192.0.2.0/24");
        let plan = compile(&settings, &partial).unwrap();
        assert!(via(&plan, "192.0.2.200"));
        assert!(!via(&plan, "192.0.2.7") && !via(&plan, "192.0.3.1"));
        assert!(plan.policy.dns.is_empty());
        settings.lists[0].disabled = true;
        let apps = compile(&settings, SAMPLE).unwrap();
        assert!(apps.direct_apps);
        assert_eq!(apps.policy.routes.len(), 2);
        assert!(
            apps.policy
                .routes
                .iter()
                .all(|(net, m)| net.prefix_len() == 0 && *m == 0)
        );
    }

    #[test]
    fn exclusions_do_not_restore_excluded_dns_or_block_excluded_unavailable_ips() {
        let mut s = Settings {
            mode: Mode::Exclude,
            ..Default::default()
        };
        s.lists
            .push(import(&b"1.1.1.1 2001:db8::/32"[..], "exceptions".into()).unwrap());
        let v4 = SAMPLE.replace(", fd21::2/128", "");
        let plan = compile(&s, &v4).unwrap();
        assert!(plan.policy.dns.is_empty() && !plan.policy.restrict_dns);
        assert!(!plan.policy.unavailable.is_empty());
        assert!(!crate::routes::contains(
            &plan.policy.unavailable,
            "2001:db8::1".parse().unwrap()
        ));
        assert!(crate::routes::contains(
            &plan.policy.unavailable,
            "2001:db9::1".parse().unwrap()
        ));
        s.lists
            .push(import(&b"0.0.0.0/0"[..], "all v4".into()).unwrap());
        assert!(compile(&s, &v4).is_err());
        assert!(
            compile(&s, SAMPLE)
                .unwrap()
                .policy
                .routes
                .iter()
                .all(|(net, _)| net.addr().is_ipv6())
        );
    }

    #[test]
    fn separate_or_rules_and_default_direct() {
        let mut settings = Settings::default();
        settings
            .lists
            .push(import(&b"192.0.2.0/24"[..], "test".into()).unwrap());
        let profile = SAMPLE.replace("0.0.0.0/0, ::/0", "10.0.0.0/8");
        let ip = compile(&settings, &profile).unwrap();
        assert!(ip.warning.is_some());
        assert_eq!(ip.policy.routes, [("192.0.2.0/24".parse().unwrap(), 0)]);
        assert_eq!(
            ip.wg.peer.allowed_ips,
            ["10.0.0.0/8".parse::<ipnet::IpNet>().unwrap()]
        );
        settings.add_app(r"C:\Test.exe".into());
        let both = compile(&settings, SAMPLE).unwrap();
        assert!(both.warning.is_none());
        assert!(both.profile_routes().is_none());
        assert_eq!(both.policy.routes[0], ip.policy.routes[0]);
        assert_eq!(both.policy.routes.len(), 3);
        settings.lists[0].disabled = true;
        let apps = compile(&settings, SAMPLE).unwrap();
        assert!(apps.profile_routes().is_none());
        assert_eq!(apps.policy.routes.len(), 2);
        assert!(
            apps.policy
                .routes
                .iter()
                .all(|(net, metric)| net.prefix_len() == 0 && *metric == 60000)
        );
    }

    #[test]
    #[ignore = "requires packaged native files in target/release"]
    fn check_binary() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let profile = temp.path().join("sample.conf");
        fs::write(&profile, SAMPLE)?;
        let mut settings = Settings {
            profile: Some(crate::config::Config::import(&profile)?),
            ..Default::default()
        };
        fs::remove_file(profile)?;
        assert!(prepare(&settings)?.profile_routes().is_some());
        settings.add_app(env::current_exe()?.to_string_lossy().into_owned());
        assert!(prepare(&settings)?.profile_routes().is_none());
        settings.mode = Mode::Exclude;
        assert!(prepare(&settings)?.direct_apps);
        Ok(())
    }

    #[test]
    #[ignore = "downloads public HTTPS snapshot, compiles rules without networking changes"]
    fn live_refilter_config() -> Result<()> {
        let mut settings = Settings::default();
        settings.upsert_bgp(crate::bgp::refilter_https()?.list);
        let plan = compile(&settings, SAMPLE)?;
        assert!(!plan.policy.routes.is_empty() && plan.profile_routes().is_none());
        assert!(
            plan.policy
                .routes
                .iter()
                .all(|(net, metric)| net.prefix_len() > 0 && *metric == 0)
        );
        println!("Re:filter: {} prefixes", plan.policy.routes.len());
        Ok(())
    }
}
