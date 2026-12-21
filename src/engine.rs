use crate::{
    routes::{List, Settings},
    stats::{Monitor, Stats},
    windows, wireguard,
};
use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Write},
    os::windows::{io::OwnedHandle, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
use zeroize::Zeroizing;

const ENGINE_HASH: &str = "edda5b361af73fbf62b0b70a9730dcfa01c9452f89591f964732552e8c9d23d8";
const SMALL_TABLE: usize = 256;

#[derive(Serialize)]
struct Config<'a> {
    log: Value,
    dns: Value,
    inbounds: [Value; 1],
    endpoints: [wireguard::WireGuard<'a>; 1],
    outbounds: [Value; 1],
    route: Route<'a>,
}

#[derive(Serialize)]
struct Route<'a> {
    auto_detect_interface: bool,
    default_domain_resolver: &'static str,
    rules: Vec<Rule<'a>>,
    #[serde(rename = "final")]
    fallback: &'static str,
}

#[derive(Serialize)]
struct Rule<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    ip_cidr: Option<&'a [IpNet]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    process_path_regex: Option<Vec<String>>,
    action: &'static str,
    outbound: &'static str,
}

fn path_pattern(path: &str) -> String {
    let mut pattern = String::from("(?i)^");
    for c in path.chars() {
        if r"\.+*?()|[]{}^$".contains(c) {
            pattern.push('\\');
        }
        pattern.push(c);
    }
    pattern.push('$');
    pattern
}

pub struct Plan {
    config: Zeroizing<Vec<u8>>,
    profile_routes: Option<List>,
}

fn compile(settings: &Settings, profile: &str) -> Result<Plan> {
    let wg = wireguard::parse(profile)?;
    let nets = if settings.has_rules() {
        settings.networks()
    } else {
        wg.allowed_ips().to_vec()
    };
    ensure!(
        !nets.is_empty() || !settings.apps.is_empty(),
        "Добавьте хотя бы один список или приложение"
    );
    let mut tun = json!({"type":"tun","tag":"capture","interface_name":windows::TUN_NAME,
        "address":["172.29.254.1/30","fd8a:9a1f:2c3b::1/126"],"auto_route":true,"stack":"system",
        "mtu":wg.mtu, "dns_mode":"disabled"});
    let mut rules = Vec::new();
    if !nets.is_empty() {
        if settings.apps.is_empty() && nets.len() <= SMALL_TABLE {
            // Leave unrelated traffic in the Windows network stack.
            tun["route_address"] = json!(nets);
            if nets.iter().all(|n| n.addr().is_ipv4()) {
                tun["address"] = json!(["172.29.254.1/30"]);
            } else if nets.iter().all(|n| n.addr().is_ipv6()) {
                tun["address"] = json!(["fd8a:9a1f:2c3b::1/126"]);
            }
        }
        rules.push(Rule {
            ip_cidr: Some(&nets),
            process_path_regex: None,
            action: "route",
            outbound: "vpn",
        });
    }
    if !settings.apps.is_empty() {
        let patterns = settings.apps.iter().map(|s| path_pattern(s)).collect();
        rules.push(Rule {
            ip_cidr: None,
            process_path_regex: Some(patterns),
            action: "route",
            outbound: "vpn",
        });
    }
    let config = Config {
        log: json!({"disabled":true}),
        dns: json!({"servers":[{"type":"local","tag":"system-dns"}]}),
        inbounds: [tun],
        endpoints: [wg],
        outbounds: [json!({"type":"direct","tag":"direct"})],
        route: Route {
            auto_detect_interface: true,
            default_domain_resolver: "system-dns",
            rules,
            fallback: "direct",
        },
    };
    let config = Zeroizing::new(serde_json::to_vec(&config)?);
    let profile_routes = (!settings.has_rules()).then(|| List {
        name: "AllowedIPs".into(),
        nets: nets.into(),
        disabled: false,
        query: None,
    });
    Ok(Plan {
        config,
        profile_routes,
    })
}

fn binary() -> Result<PathBuf> {
    let exe = std::env::current_exe()?.with_file_name("vpn-engine.exe");
    let mut file = File::open(&exe).context("Поместите vpn-engine.exe рядом с приложением")?;
    let mut digest = Sha256::new();
    io::copy(&mut file, &mut digest)?;
    ensure!(
        format!("{:x}", digest.finalize()) == ENGINE_HASH,
        "Нужен vpn-engine.exe из комплекта приложения. См. README"
    );
    Ok(exe)
}

pub struct Session {
    child: Child,
    _job: OwnedHandle,
    monitor: Monitor,
}

impl Session {
    fn launch(exe: &Path, mode: &str, config: &[u8]) -> Result<Self> {
        let mut child = Command::new(exe)
            .args([mode, "-c", "stdin"])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .env(
                "VPN_AGGREGATOR_STATS",
                if mode == "run" { "1" } else { "0" },
            )
            .stdout(if mode == "run" {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stderr(Stdio::null())
            .spawn()
            .context("Не удалось запустить sing-box")?;
        let job = windows::bind_lifetime(&child).inspect_err(|_| {
            let _ = child.kill();
            let _ = child.wait();
        })?;
        let mut session = Self {
            child,
            _job: job,
            monitor: Monitor::default(),
        };
        if let Some(pipe) = session.child.stdout.take() {
            session.monitor.start(pipe)?;
        }
        let mut stdin = session.child.stdin.take().context("Нет stdin у sing-box")?;
        stdin
            .write_all(config)
            .context("Движок не принял конфигурацию")?;
        Ok(session)
    }

    pub fn running(&mut self) -> Result<bool> {
        Ok(self.child.try_wait()?.is_none())
    }

    pub fn stats(&self) -> Option<Stats> {
        self.monitor.latest()
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn prepare(settings: &Settings) -> Result<Plan> {
    let path = settings
        .profile
        .as_deref()
        .context("Выберите .conf WireGuard")?;
    let profile =
        Zeroizing::new(fs::read_to_string(path).context("Не удалось прочитать .conf WireGuard")?);
    let plan = compile(settings, &profile)?;
    let exe = binary()?;
    let mut check = Session::launch(&exe, "check", &plan.config)?;
    ensure!(
        check.child.wait()?.success(),
        "sing-box отклонил профиль или правила"
    );
    Ok(plan)
}

impl Plan {
    pub fn profile_routes(&self) -> Option<&List> {
        self.profile_routes.as_ref()
    }

    // Start the exact configuration the user reviewed, even if the file changed.
    pub fn connect(self) -> Result<Session> {
        let exe = binary()?;
        ensure!(
            !windows::tunnel_up(),
            "Интерфейс VpnAggregator уже используется"
        );
        let mut session = Session::launch(&exe, "run", &self.config)?;
        let start = std::time::Instant::now();
        loop {
            std::thread::sleep(Duration::from_millis(150));
            ensure!(
                session.running()?,
                "Не удалось запустить туннель. Проверьте права администратора и Endpoint"
            );
            if windows::tunnel_up() {
                return Ok(session);
            }
            ensure!(
                start.elapsed() < Duration::from_secs(30),
                "Windows не активировала интерфейс за 30 с"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{routes::import, wireguard::SAMPLE};

    fn settings() -> Settings {
        Settings {
            lists: vec![import(&b"192.0.2.0/24"[..], "test".into()).unwrap()],
            ..Default::default()
        }
    }

    #[test]
    fn separate_or_rules_and_default_direct() {
        let mut s = settings();
        let small: Value = serde_json::from_slice(&compile(&s, SAMPLE).unwrap().config).unwrap();
        assert_eq!(small["inbounds"][0]["route_address"][0], "192.0.2.0/24");
        s.add_app(r"C:\Tools (x64)\my.app.exe".into());
        let v: Value = serde_json::from_slice(&compile(&s, SAMPLE).unwrap().config).unwrap();
        assert_eq!(v["route"]["rules"][0]["ip_cidr"][0], "192.0.2.0/24");
        assert_eq!(
            v["route"]["rules"][1]["process_path_regex"][0],
            r"(?i)^C:\\Tools \(x64\)\\my\.app\.exe$"
        );
        assert_eq!(v["route"]["final"], "direct");
        assert!(v["inbounds"][0].get("route_address").is_none());
        s.lists.clear();
        let plan = compile(&s, SAMPLE).unwrap();
        assert!(plan.profile_routes().is_none());
        let v: Value = serde_json::from_slice(&plan.config).unwrap();
        assert_eq!(v["route"]["rules"].as_array().unwrap().len(), 1);
        assert!(v["route"]["rules"][0].get("ip_cidr").is_none());
    }
    #[test]
    fn profile_only_uses_exact_allowed_ips_and_requires_review() {
        let s = Settings::default();
        for allowed in ["0.0.0.0/0, ::/0", "10.3.0.0/16", "fd12::/64"] {
            let profile = SAMPLE.replace("0.0.0.0/0, ::/0", allowed);
            let plan = compile(&s, &profile).unwrap();
            let preview = plan.profile_routes().unwrap();
            let v: Value = serde_json::from_slice(&plan.config).unwrap();
            let expected = json!(allowed.split(", ").collect::<Vec<_>>());
            assert_eq!(json!(preview.nets), expected);
            assert_eq!(v["route"]["rules"][0]["ip_cidr"], expected);
            assert_eq!(v["inbounds"][0]["route_address"], expected);
            assert_eq!(v["route"]["final"], "direct");
        }
        assert!(!s.has_rules());
        assert!(compile(&s, "").is_err());
    }
    #[test]
    fn never_expand_peer_permissions() {
        let profile = SAMPLE.replace("0.0.0.0/0, ::/0", "10.0.0.0/8");
        let v: Value =
            serde_json::from_slice(&compile(&settings(), &profile).unwrap().config).unwrap();
        assert_eq!(
            v["endpoints"][0]["peers"][0]["allowed_ips"],
            json!(["10.0.0.0/8"])
        );
    }
    #[test]
    #[ignore = "checks a real Re:filter snapshot with a synthetic WireGuard profile, no TUN"]
    fn live_refilter_config() -> Result<()> {
        let exe = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/release/vpn-engine.exe");
        let mut settings = Settings::default();
        let feed = crate::bgp::refilter_https()?;
        let count = feed.list.nets.len();
        settings.upsert_bgp(feed.list);
        let plan = compile(&settings, SAMPLE)?;
        assert!(plan.profile_routes().is_none());
        let mut session = Session::launch(&exe, "check", &plan.config)?;
        assert!(session.child.wait()?.success());
        println!("Accepted {count} Re:filter networks");
        Ok(())
    }

    #[test]
    #[ignore = "requires target/release/vpn-engine.exe"]
    fn check_binary() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/release/vpn-engine.exe");
        let mut s = Settings::default();
        for host in ["[2001:db8::1]", "vpn.example.org", "192.0.2.100"] {
            let profile = SAMPLE.replace("[2001:db8::1]", host);
            let config = compile(&s, &profile).unwrap().config;
            let mut session = Session::launch(&path, "check", &config).unwrap();
            assert!(session.child.wait().unwrap().success());
            if s.has_rules() {
                s.add_app(r"C:\Program Files (x86)\Browser\app.exe".into());
            } else {
                s = settings();
            }
        }
    }

    #[test]
    #[ignore = "two real WireGuard peers with synthetic keys and loopback UDP only"]
    fn loopback_handshake() -> Result<()> {
        use crate::stats::State;
        use base64::{Engine, engine::general_purpose::STANDARD};
        use std::{net::UdpSocket, time::Instant};
        let exe = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/release/vpn-engine.exe");
        // A loopback relay learns the ephemeral ports without exposing a fixed listener.
        let relay = UdpSocket::bind("127.0.0.1:0")?;
        relay.set_read_timeout(Some(Duration::from_millis(100)))?;
        let launch = |id: u8, remote_public: &str| -> Result<Session> {
            let mut cfg: Value = serde_json::from_slice(&compile(&settings(), SAMPLE)?.config)?;
            cfg["inbounds"] = json!([]);
            cfg["route"]["auto_detect_interface"] = json!(false);
            let ep = &mut cfg["endpoints"][0];
            ep["private_key"] = json!(STANDARD.encode([id; 32]));
            ep["address"] = json!([format!("10.88.0.{id}/32")]);
            ep["peers"][0] = json!({"address":"127.0.0.1","port":relay.local_addr()?.port(),
                "public_key":remote_public,"allowed_ips":["10.88.0.0/24"],"persistent_keepalive_interval":1});
            Session::launch(&exe, "run", &serde_json::to_vec(&cfg)?)
        };
        let mut a = launch(1, "zo060cy2M+x7cMF4FKXHbs0CloUFDTRHRboFhw5YfVk=")?;
        let mut b = launch(2, "pOCSkrZRwni5dyxWn1+puxPZBrRqtoyd+dwrRAn4ogk=")?;
        let mut first = None;
        let mut second = None;
        let mut packet = [0u8; 2048];
        let start = Instant::now();
        loop {
            ensure!(a.running()? && b.running()?, "Local engine exited");
            ensure!(
                start.elapsed() < Duration::from_secs(12),
                "No confirmed handshake: {:?} / {:?}",
                a.stats(),
                b.stats()
            );
            match relay.recv_from(&mut packet) {
                Ok((size, source)) => {
                    if *first.get_or_insert(source) != source {
                        second.get_or_insert(source);
                    }
                    if let Some(other) = if Some(source) == first { second } else { first } {
                        relay.send_to(&packet[..size], other)?;
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
                Err(e) => return Err(e.into()),
            }
            if let (Some(left), Some(right)) = (a.stats(), b.stats())
                && [left, right].iter().all(|s| {
                    s.state == State::Established && s.handshake.is_some() && s.rx > 0 && s.tx > 0
                })
            {
                println!("Local WireGuard sessions: {left:?} / {right:?}");
                break;
            }
        }
        Ok(())
    }

    #[test]
    #[ignore = "uses sing-box and loopback sockets, without TUN or system route changes"]
    fn loopback_routes() -> Result<()> {
        use std::{
            io::Read,
            net::{TcpListener, TcpStream, UdpSocket},
            time::Instant,
        };
        let exe = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/release/vpn-engine.exe");
        let peer = UdpSocket::bind("127.0.0.1:0")?;
        peer.set_read_timeout(Some(Duration::from_secs(3)))?;
        let profile = SAMPLE
            .replace("[2001:db8::1]:51820", &peer.local_addr()?.to_string())
            .replace("PersistentKeepalive=25", "PersistentKeepalive=0");
        for mode in ["direct", "ip", "process", "profile"] {
            let mut s = settings();
            if mode == "profile" {
                s = Settings::default();
            } else if mode == "ip" {
                s.lists = vec![import(&b"127.0.0.1"[..], "local".into())?];
            } else if mode == "process" {
                s.add_app(std::env::current_exe()?.to_string_lossy().into_owned());
            }
            let sink = TcpListener::bind("127.0.0.1:0")?;
            sink.set_nonblocking(true)?;
            let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
            let mut v: Value = serde_json::from_slice(&compile(&s, &profile)?.config)?;
            // Replace only the capture mechanism. Both routes end on localhost.
            v["inbounds"] = json!([{"type":"direct","tag":"capture","listen":"127.0.0.1",
                "listen_port":port,"network":"tcp","override_address":"127.0.0.1",
                "override_port":sink.local_addr()?.port()}]);
            v["route"]["auto_detect_interface"] = json!(false);
            let mut session = Session::launch(&exe, "run", &serde_json::to_vec(&v)?)?;
            let start = Instant::now();
            let mut client = loop {
                if let Ok(stream) = TcpStream::connect_timeout(
                    &([127, 0, 0, 1], port).into(),
                    Duration::from_millis(100),
                ) {
                    break stream;
                }
                ensure!(
                    session.running()? && start.elapsed() < Duration::from_secs(5),
                    "Не удалось запустить локальный стенд"
                );
            };
            client.write_all(b"test")?;
            if mode == "direct" {
                let mut stream = loop {
                    if let Ok((stream, _)) = sink.accept() {
                        break stream;
                    }
                    ensure!(
                        start.elapsed() < Duration::from_secs(6),
                        "Direct connection missing"
                    );
                    std::thread::sleep(Duration::from_millis(10));
                };
                stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                let mut bytes = [0u8; 4];
                stream.read_exact(&mut bytes)?;
                assert_eq!(&bytes, b"test");
            } else {
                let mut packet = [0u8; 256];
                let n = peer
                    .recv(&mut packet)
                    .with_context(|| format!("{mode} rule did not initiate WireGuard"))?;
                assert_eq!(n, 148);
                assert_eq!(packet[..4], [1, 0, 0, 0]);
                assert!(sink.accept().is_err());
            }
            println!("{mode}: OK");
        }
        Ok(())
    }
}
