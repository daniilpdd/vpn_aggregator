use crate::{cargo, copy_runtime, native};
use anyhow::{Context, Result, ensure};
use std::{path::Path, process::Stdio};

#[derive(clap::Subcommand)]
pub enum Group {
    /// Проверить комплект и отмену подключения без создания адаптера
    Native,
    /// Проверить окна, трей и один экземпляр на рабочем столе Windows
    Desktop,
    /// Проверить шлюз, RIPEstat, Re:filter, BGP и метаданные GitHub
    Network,
    /// Измерить импорт миллиона IP-адресов
    Performance,
    /// Загрузить и проверить зависимости в пустом временном кеше
    Deps,
    /// Запустить все пять групп, включая окна и внешнюю сеть
    All,
}

pub fn run(group: Group) -> Result<()> {
    use Group::*;
    match group {
        Native => {
            let stage = native::prepare(&native::sign_tool()?)?;
            let release = Path::new("target/release");
            copy_runtime(&stage, release)?;
            copy_runtime(&stage, &release.join("deps"))?;
            ignored(Target::Lib, &["engine::tests::check_binary"])?;
            ignored(
                Target::Window,
                &["ui::tests::workflow::cancel_profile_review"],
            )
        }
        Desktop => ignored(
            Target::Window,
            &[
                "desktop::tray::desktop_tray_and_close",
                "desktop::instance::desktop_window_without_tray",
            ],
        ),
        Network => ignored(
            Target::Lib,
            &[
                "engine::direct::tests::local_gateway_lookup",
                "bgp::tests::live_ripe",
                "bgp::tests::live_refilter",
                "engine::tests::live_refilter_config",
                "bgp::peer::tests::live_peer",
                "updates::tests::live_updates",
            ],
        ),
        Performance => ignored(Target::Lib, &["routes::tests::million_ips"]),
        Deps => ignored(Target::Xtask, &["native::tests::live_dependencies"]),
        All => {
            for next in [Native, Desktop, Performance, Deps, Network] {
                run(next)?;
            }
            Ok(())
        }
    }
}

pub enum Target {
    Lib,
    Window,
    Xtask,
}

pub fn confirm_verification(test: &str, report: &str) -> Result<()> {
    // Cargo возвращает успех и при пустой выборке тестов.
    // Дочерние процессы оконных тестов могут разорвать строку «test ... ok».
    // --show-output перечисляет успешные тесты после завершения всех процессов.
    let successes = report
        .rsplit_once("\nsuccesses:")
        .map_or("", |(_, tail)| tail);
    ensure!(
        successes
            .lines()
            .any(|line| line.strip_prefix("    ") == Some(test)),
        "Нет подтверждения, что тест {test} пройден"
    );
    Ok(())
}

pub fn ignored(target: Target, tests: &[&str]) -> Result<()> {
    let mut command = cargo();
    command.args(["test", "--locked", "--target-dir", "target"]);
    match target {
        Target::Lib => command.args(["--release", "-p", "vpn_aggregator", "--lib"]),
        Target::Window => command.args([
            "--release",
            "-p",
            "vpn_aggregator",
            "--bin",
            "vpn_aggregator",
        ]),
        Target::Xtask => command.args(["-p", "xtask", "--bin", "xtask"]),
    };
    eprintln!("> {}", tests.join(", "));
    let result = command
        .args([
            "--",
            "--ignored",
            "--exact",
            "--format=pretty",
            "--color=never",
            "--test-threads=1",
            "--show-output",
        ])
        .args(tests)
        .stderr(Stdio::inherit())
        .output()
        .context("Не удалось запустить тесты Cargo")?;
    let report = String::from_utf8_lossy(&result.stdout);
    print!("{report}");
    ensure!(
        result.status.success(),
        "Ошибка запуска тестов ({})",
        result.status
    );
    for test in tests {
        confirm_verification(test, &report)?;
    }
    Ok(())
}
