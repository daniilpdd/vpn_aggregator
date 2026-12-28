mod clean;
mod doctor;
mod files;
mod installer;
#[path = "../../src/updates/manifest.rs"]
mod manifest;
mod native;
#[path = "../../src/engine/pins.rs"]
mod pins;
mod reference;
mod release;
mod suites;
mod version;

use anyhow::{Context, Result, ensure};
use clap::Parser;
use sha2::{Digest, Sha256};
use std::{
    env, fs, io,
    path::{Path, PathBuf},
    process::Command,
};

const TARGET: &str = "x86_64-pc-windows-msvc";
const DEFAULT_ISCC: &str = "target/innosetup/ISCC.exe";
const DIST: &str = "dist";
const EXE: &str = "vpn_aggregator.exe";
const NATIVE: [&str; 4] = [
    "wireguard.dll",
    "wfp/ProtonVPN.CalloutDriver.sys",
    "wfp/protonvpn.calloutdriver.cat",
    "wfp/ProtonVPN.CalloutDriver.inf",
];
const EXTRA: [&str; 4] = [
    "LICENSE-WireGuardNT.txt",
    "LICENSE-Proton.txt",
    "ProtonVPN.CalloutDriver-source.zip",
    "README.md",
];

#[derive(Parser)]
#[command(
    name = "cargo xtask",
    bin_name = "cargo xtask",
    about = "Сборка VPN Aggregator для Windows x64"
)]
enum Task {
    /// Проверить инструменты разработки и упаковки Windows
    Doctor {
        /// Путь к компилятору Inno Setup 7
        #[arg(long, default_value = DEFAULT_ISCC)]
        iscc: PathBuf,
    },
    /// Запустить дополнительные проверки по группам
    #[command(subcommand)]
    Test(suites::Group),
    /// Показать текущую и предыдущую версии или подготовить следующий выпуск
    Version {
        #[command(subcommand)]
        action: Option<version::Action>,
        /// Показать план без записи файлов
        #[arg(long, global = true)]
        dry_run: bool,
    },
    /// Проверить XTASK.md, OpenSpec и код проекта перед слиянием
    Check,
    /// Очистить промежуточные файлы xtask и остатки тестов установщика
    Clean(clean::Options),
    /// Подготовить выпуск, управлять ключом издателя и подписывать метаданные
    #[command(subcommand)]
    Release(release::Action),
    /// Скачать и проверить зависимости Windows
    Deps {
        #[command(subcommand)]
        action: Option<native::Action>,
    },
    /// Собрать переносную версию
    Package {
        /// Каталог переносной сборки
        #[arg(long, default_value = DIST)]
        output_dir: PathBuf,
    },
    /// Собрать установщик и файл SHA-256
    Installer {
        /// Проверить изолированную установку и удаление перед сборкой
        #[arg(long)]
        smoke_test: bool,
        /// Каталог установщика и переносной сборки с номером версии
        #[arg(long, default_value = DIST)]
        output_dir: PathBuf,
        /// Путь к компилятору Inno Setup 7
        #[arg(long, default_value = DEFAULT_ISCC)]
        iscc: PathBuf,
    },
}

fn main() -> Result<()> {
    let task = Task::parse();
    env::set_current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap())?;
    execute(task)
}

fn execute(task: Task) -> Result<()> {
    match task {
        Task::Doctor { iscc } => doctor::run(&iscc),
        Task::Test(group) => suites::run(group),
        Task::Version { action, dry_run } => version::run(action, dry_run),
        Task::Check => check(),
        Task::Clean(options) => clean::run(options),
        Task::Release(action) => release::run(action),
        Task::Deps { action } => native::deps(action),
        Task::Package { output_dir } => package(&output_dir, &native::sign_tool()?),
        Task::Installer {
            smoke_test,
            output_dir,
            iscc,
        } => installer::build(&output_dir, &iscc, &native::sign_tool()?, smoke_test),
    }
}

fn run(cmd: &mut Command) -> Result<()> {
    let status = cmd
        .status()
        .with_context(|| format!("Не удалось запустить {cmd:?}"))?;
    ensure!(status.success(), "Ошибка {status} при выполнении {cmd:?}");
    Ok(())
}

fn sha256(mut file: impl io::Read) -> Result<String> {
    let mut hash = Sha256::new();
    io::copy(&mut file, &mut hash)?;
    Ok(format!("{:X}", hash.finalize()))
}

fn gh() -> Command {
    let mut cmd = Command::new(env::var_os("XTASK_GH").unwrap_or_else(|| "gh".into()));
    cmd.env("GH_HOST", "github.com")
        .env("GH_PROMPT_DISABLED", "1")
        .env("GH_NO_UPDATE_NOTIFIER", "1");
    cmd
}

fn cargo() -> Command {
    Command::new(env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
}

fn output(cmd: &mut Command) -> Result<String> {
    let result = cmd
        .output()
        .with_context(|| format!("Не удалось запустить {cmd:?}"))?;
    ensure!(
        result.status.success(),
        "Ошибка {cmd:?} ({}): {}",
        result.status,
        String::from_utf8_lossy(&result.stderr).trim()
    );
    Ok(String::from_utf8(result.stdout)?.trim().to_owned())
}

fn check() -> Result<()> {
    eprintln!("> Проверка XTASK.md по командам и параметрам clap");
    reference::check()?;

    let validate = ["validate", "--all", "--strict"];
    eprintln!("> openspec {}", validate.join(" "));
    run(Command::new("openspec").args(validate))?;

    let step = |args: &[&str]| {
        eprintln!("> cargo {}", args.join(" "));
        run(cargo().args(args))
    };
    step(&["fmt", "--all", "--check"])?;
    step(&[
        "clippy",
        "--locked",
        "--workspace",
        "--all-targets",
        "--",
        "-D",
        "warnings",
    ])?;
    step(&["test", "--locked", "--workspace"])?;
    step(&[
        "build",
        "--locked",
        "--release",
        "--package",
        "vpn_aggregator",
    ])?;
    println!("Все проверки перед слиянием пройдены.");
    Ok(())
}

fn package(out: &Path, sign_tool: &Path) -> Result<()> {
    let stage = native::prepare(sign_tool)?;
    let mut build = cargo();
    build.args([
        "build",
        "--locked",
        "--release",
        "--package",
        "vpn_aggregator",
        "--target",
        TARGET,
        "--target-dir",
        "target",
    ]);
    // Учитываем приоритет переменных Cargo только для вложенной сборки.
    let flags = ["CARGO_ENCODED_RUSTFLAGS", "RUSTFLAGS"]
        .into_iter()
        .find(|key| env::var_os(key).is_some())
        .unwrap_or("CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS");
    let mut value = env::var_os(flags).unwrap_or_default();
    let separator = if flags == "CARGO_ENCODED_RUSTFLAGS" {
        "\x1f"
    } else {
        " "
    };
    if !value.is_empty() {
        value.push(separator);
    }
    value.push("-C");
    value.push(separator);
    value.push("target-feature=+crt-static");
    build.env(flags, value);
    run(&mut build)?;

    fs::create_dir_all(out)?;
    // Сначала проверяем, что старая копия приложения не занята.
    fs::copy(
        Path::new("target").join(TARGET).join("release").join(EXE),
        out.join(EXE),
    )?;
    copy_runtime(&stage, out)?;
    copy_runtime(&stage, Path::new("target/release"))?;
    for file in EXTRA {
        fs::copy(stage.join(file), out.join(file))?;
    }
    println!("Готово: {}", out.join(EXE).display());
    Ok(())
}

fn copy_runtime(stage: &Path, dest: &Path) -> Result<()> {
    fs::create_dir_all(dest.join("wfp"))?;
    for file in NATIVE {
        fs::copy(stage.join(file), dest.join(file))?;
    }
    Ok(())
}
