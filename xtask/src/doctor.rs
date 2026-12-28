use crate::{TARGET, cargo, native, output};
use anyhow::{Context, Result, ensure};
use std::{path::Path, process::Command};

pub fn run(iscc: &Path) -> Result<()> {
    let mut failures = 0;
    let mut check = |label: &str, result: Result<String>| match result {
        Ok(info) => println!("[OK] {label} — {info}"),
        Err(err) => {
            eprintln!("[ОШИБКА] {label} — {err:#}");
            failures += 1;
        }
    };
    for tool in ["rustc", "rustfmt", "git", "openspec"] {
        check(tool, output(Command::new(tool).arg("--version")));
    }
    check("Cargo", output(cargo().arg("--version")));
    check("Clippy", output(cargo().args(["clippy", "--version"])));
    check(TARGET, target_libs());
    check(
        "MSVC",
        find_msvc_tools::find_tool(TARGET, "cl.exe")
            .filter(|tool| tool.path().is_file())
            .map(|tool| tool.path().display().to_string())
            .context("Установите инструменты MSVC x64"),
    );
    check(
        "Windows SDK",
        find_msvc_tools::find_windows_sdk("x64")
            .map(|sdk| sdk.sdk_version().to_owned())
            .context("Windows SDK не найден"),
    );
    check(
        "SignTool",
        native::sign_tool().map(|path| path.display().to_string()),
    );
    check("Inno Setup", inno_version(iscc));
    match output(crate::gh().arg("--version")) {
        Ok(info) => println!(
            "[OK] GitHub CLI — {}",
            info.lines().next().unwrap_or_default()
        ),
        Err(_) => println!(
            "[Дополнительно] Укажите путь к gh.exe в XTASK_GH или добавьте его в PATH для draft и publish."
        ),
    }
    ensure!(failures == 0, "Не пройдено проверок окружения: {failures}");
    Ok(())
}

fn target_libs() -> Result<String> {
    let path =
        output(Command::new("rustc").args(["--print", "target-libdir", "--target", TARGET]))?;
    ensure!(
        Path::new(&path).is_dir(),
        "Выполните rustup target add {TARGET}"
    );
    Ok(path)
}

fn inno_version(path: &Path) -> Result<String> {
    let version =
        output(Command::new(path).arg("--version")).context("Укажите --iscc с путём к ISCC.exe")?;
    ensure!(
        version.starts_with("7."),
        "Ожидается Inno Setup 7, получено {version}"
    );
    Ok(format!("{version} ({})", path.display()))
}
