use crate::{EXE, EXTRA, NATIVE, package, release, run, sha256};
use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, File},
    path::{self, Path},
    process::Command,
    thread,
    time::{Duration, Instant},
};

pub fn build(out: &Path, iscc: &Path, sign_tool: &Path, smoke: bool) -> Result<()> {
    ensure!(
        iscc.is_file(),
        "Установите Inno Setup 7 и укажите --iscc с путём к ISCC.exe"
    );
    let version = release::app_version()?;
    let out = path::absolute(out)?;
    let base = format!("VPN-Aggregator-{version}-x64");
    let bundle = out.join(&base);
    package(&bundle, sign_tool)?;
    for file in [
        "wireguard.dll",
        "wfp/ProtonVPN.CalloutDriver.sys",
        "wfp/protonvpn.calloutdriver.cat",
    ] {
        run(Command::new(sign_tool)
            .args(["verify", "/pa"])
            .arg(bundle.join(file)))?;
    }

    let compile = |dir: &Path, name: &str, test: bool| {
        let mut cmd = Command::new(iscc);
        cmd.args(["--quiet", "--messages-jsonl"])
            .arg(format!("--define=AppVersion={version}"))
            .arg(format!("--define=Bundle={}", bundle.display()))
            .arg(format!("--output-dir={}", dir.display()))
            .arg(format!("--output-filename={name}"));
        if test {
            cmd.arg("--define=SmokeTest");
        }
        run(cmd.arg("installer/vpn-aggregator.iss"))
    };
    if smoke {
        let work = tempfile::Builder::new()
            .prefix("setup-test-")
            .tempdir_in(path::absolute("target")?)?;
        compile(work.path(), "test", true)?;
        smoke_test(work.path(), &bundle)?;
    }

    let name = format!("{base}-Setup");
    compile(&out, &name, false)?;
    let setup = out.join(format!("{name}.exe"));
    let hash = sha256(File::open(&setup)?)?;
    fs::write(
        out.join(format!("{name}.exe.sha256")),
        format!("{hash}  {name}.exe\r\n"),
    )?;
    println!("Готово: {}  SHA-256 {hash}", setup.display());
    Ok(())
}

fn smoke_test(work: &Path, bundle: &Path) -> Result<()> {
    let app = work.join("VPN Aggregator");
    let silent = ["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/SP-"];
    run(Command::new(work.join("test.exe"))
        .args(silent)
        .arg(format!("/DIR={}", app.display())))?;
    verify_install(&app, bundle, Path::new("installer"))?;
    run(Command::new(app.join("unins000.exe")).args(silent))?;
    // Inno Setup завершает удаление из временной копии деинсталлятора.
    let deadline = Instant::now() + Duration::from_secs(30);
    while app.try_exists()? {
        ensure!(
            Instant::now() < deadline,
            "После удаления остался каталог {}",
            app.display()
        );
        thread::sleep(Duration::from_millis(100));
    }
    println!("Проверены установка, состав файлов, SHA-256 и удаление");
    Ok(())
}

fn verify_install(app: &Path, bundle: &Path, installer: &Path) -> Result<()> {
    let files = [EXE, "app.ico"].into_iter().chain(NATIVE).chain(EXTRA);
    for name in files.clone() {
        let origin = if name == "app.ico" { installer } else { bundle };
        let installed =
            File::open(app.join(name)).with_context(|| format!("Не установлен {name}"))?;
        ensure!(
            sha256(File::open(origin.join(name))?)? == sha256(installed)?,
            "После установки изменился файл {name}"
        );
    }
    for name in ["unins000.exe", "unins000.dat"] {
        ensure!(app.join(name).is_file(), "Нет файла удаления {name}");
    }
    let expected = files
        .chain(["wfp", "unins000.exe", "unins000.dat"])
        .map(|name| app.join(name))
        .collect::<Vec<_>>();
    for entry in fs::read_dir(app)?.chain(fs::read_dir(app.join("wfp"))?) {
        let path = entry?.path();
        ensure!(
            expected.contains(&path),
            "Лишний файл или каталог {}",
            path.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installation_must_match_the_bundle_exactly() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let app = temp.path().join("VPN Aggregator");
        let bundle = temp.path().join("bundle");
        fs::create_dir_all(app.join("wfp"))?;
        fs::create_dir_all(bundle.join("wfp"))?;
        for name in [EXE].into_iter().chain(NATIVE).chain(EXTRA) {
            fs::write(bundle.join(name), name)?;
            fs::write(app.join(name), name)?;
        }
        fs::write(temp.path().join("app.ico"), "icon")?;
        fs::write(app.join("app.ico"), "icon")?;
        fs::write(app.join("unins000.exe"), "")?;
        let check = || verify_install(&app, &bundle, temp.path());
        assert!(check().is_err());
        fs::write(app.join("unins000.dat"), "")?;
        check()?;
        fs::write(app.join(EXE), "changed")?;
        assert!(check().is_err());
        fs::write(app.join(EXE), EXE)?;
        fs::write(app.join("wfp/extra.sys"), "")?;
        assert!(check().is_err());
        Ok(())
    }
}
