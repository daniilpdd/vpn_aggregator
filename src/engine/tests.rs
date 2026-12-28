use super::*;
use crate::stats::Stats;
use crate::{config::wireguard::SAMPLE, routes::import};
use std::{env, fs, sync::Mutex};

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
                wireguard_nt::mock_handle(state, close),
                fail,
            ))
        };
        let result = Session::launch(
            None,
            [0; 32],
            true,
            open,
            |_| Ok(()),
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
        false,
        || Ok(()),
        |_| Ok(()),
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
fn kill_switch_survives_adapter_loss_and_reports_filter_failure_until_recovery() -> Result<()> {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering::SeqCst},
        },
        time::Instant,
    };

    #[derive(Default)]
    struct Mock {
        adapter_down: AtomicBool,
        filters_lost: AtomicBool,
        closed: AtomicBool,
    }

    let state = Arc::new(Mock::default());
    let worker = state.clone();
    let session = Session::launch(
        None,
        [0; 32],
        true,
        move || Ok(worker),
        |s| {
            ensure!(!s.filters_lost.load(SeqCst), "WFP");
            Ok(())
        },
        |s| {
            ensure!(!s.adapter_down.load(SeqCst), "WireGuardNT");
            Ok(Stats::from_peer(0, 1, 2, 0))
        },
        |s| {
            s.closed.store(true, SeqCst);
            Ok(())
        },
    )?;
    let wait = |expected| {
        let start = Instant::now();
        while session.kill_switch() != expected && start.elapsed() < Duration::from_secs(5) {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(session.kill_switch(), expected);
        assert!(session.running() && !state.closed.load(SeqCst));
        assert_eq!(session.stats().is_some(), expected == KillSwitch::Active);
    };
    wait(KillSwitch::Active);
    state.adapter_down.store(true, SeqCst);
    wait(KillSwitch::NoTunnel);
    state.filters_lost.store(true, SeqCst);
    wait(KillSwitch::Unverified);
    state.adapter_down.store(false, SeqCst);
    state.filters_lost.store(false, SeqCst);
    wait(KillSwitch::Active);
    state.adapter_down.store(true, SeqCst);
    wait(KillSwitch::NoTunnel);
    session.disconnect()?;
    assert!(state.closed.load(SeqCst));
    Ok(())
}

#[test]
fn kill_switch_follows_vpn_networks_without_app_fallback() -> Result<()> {
    let mut settings = Settings::default();
    let protected = |s: &Settings| -> Result<Vec<ipnet::IpNet>> {
        Ok(compile(s, SAMPLE)?.policy.protected_networks().collect())
    };
    assert!(protected(&settings)?.is_empty());
    settings.kill_switch = true;
    assert_eq!(
        protected(&settings)?,
        wireguard::parse(SAMPLE)?.peer.allowed_ips
    );
    settings.add_app(r"C:\Test.exe".into());
    assert!(protected(&settings)?.is_empty());
    settings
        .lists
        .push(import(&b"192.0.2.0/24 2001:db8::/32"[..], "Сети".into())?);
    assert_eq!(protected(&settings)?, settings.networks());
    settings.mode = Mode::Exclude;
    let nets = protected(&settings)?;
    for (ip, expected) in [
        ("192.0.2.255", false),
        ("192.0.3.0", true),
        ("2001:db8::7", false),
        ("2001:db9::1", true),
    ] {
        assert_eq!(crate::routes::contains(&nets, ip.parse()?), expected);
    }
    Ok(())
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
    settings.kill_switch = true;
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
