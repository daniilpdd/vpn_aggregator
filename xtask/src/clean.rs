use crate::{DIST, EXE, EXTRA, NATIVE, manifest::Manifest, native, release};
use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeSet,
    fs,
    io::ErrorKind,
    os::windows::fs::MetadataExt,
    path::{Component, Path, PathBuf},
};

#[derive(clap::Args, Default)]
pub struct Options {
    /// Показать план без удаления
    #[arg(long)]
    dry_run: bool,
    /// Также удалить загрузки xtask из target/native
    #[arg(long, visible_alias = "cache")]
    native: bool,
    /// Также удалить переносную сборку и выпуск текущей версии в dist
    #[arg(long)]
    dist: bool,
    /// Включить --native и --dist
    #[arg(long)]
    all: bool,
}

pub fn run(options: Options) -> Result<()> {
    execute(Path::new("."), &release::app_version()?, options)
}

// Не разрешаем переход через ссылку или junction ни на одном уровне.
fn exists(root: &Path, relative: &Path, directory: bool) -> Result<bool> {
    let mut path = root.to_owned();
    for component in relative.components() {
        ensure!(
            matches!(component, Component::Normal(_)),
            "Недопустимый путь {}",
            relative.display()
        );
        path.push(component);
        let meta = match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            result => result?,
        };
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        ensure!(
            meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "Очистка через ссылку запрещена: {}",
            path.display()
        );
        ensure!(
            if directory || path != root.join(relative) {
                meta.is_dir()
            } else {
                meta.is_file()
            },
            "Неожиданный тип файла {}",
            path.display()
        );
    }
    Ok(true)
}

// tempfile создаёт суффикс из шести символов, старый скрипт использовал GUID.
fn smoke_id(id: &str) -> bool {
    (id.len() == 6 && id.bytes().all(|b| b.is_ascii_alphanumeric()))
        || (id.len() == 36
            && id.bytes().enumerate().all(|(i, b)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }
            }))
}

fn plan(root: &Path, version: &str, options: &Options) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    let cache = Path::new("target/native");
    let bundle = cache.join("bundle");
    paths.extend(
        NATIVE
            .into_iter()
            .chain(EXTRA)
            .map(|name| bundle.join(name)),
    );
    for dir in ["target/release", "target/release/deps"] {
        paths.extend(NATIVE.map(|name| Path::new(dir).join(name)));
    }
    if exists(root, Path::new("target"), true)? {
        for entry in fs::read_dir(root.join("target"))? {
            let name = entry?.file_name();
            if let Some(id) = name.to_str().and_then(|n| n.strip_prefix("setup-test-"))
                && smoke_id(id)
            {
                paths.push(Path::new("target").join(name).join("test.exe"));
            }
        }
    }
    if options.native || options.all {
        paths.extend(["wg.zip", "LICENSE-Proton"].map(|name| cache.join(name)));
        for (name, _) in native::DRIVER_FILES {
            paths.push(cache.join(name));
        }
        for (_, name) in native::source_files()? {
            paths.push(cache.join("driver-source").join(name));
        }
    }
    if options.dist || options.all {
        let dist = Path::new(DIST);
        let base = format!("VPN-Aggregator-{version}-x64");
        for dir in [dist.to_owned(), dist.join(&base)] {
            paths.extend(
                [EXE]
                    .into_iter()
                    .chain(NATIVE)
                    .chain(EXTRA)
                    .map(|name| dir.join(name)),
            );
        }
        paths.push(dist.join(format!("{base}-Setup.exe")));
        paths.push(dist.join(format!("{base}-Setup.exe.sha256")));
        let update = dist.join("update.json");
        if exists(root, &update, false)?
            && let Ok(manifest) = serde_json::from_slice::<Manifest>(&fs::read(root.join(&update))?)
            && manifest.version == version
        {
            paths.push(update);
        }
    }
    let mut found = Vec::new();
    for file in paths {
        if exists(root, &file, false)? {
            found.push(file);
        }
    }
    Ok(found)
}

fn execute(root: &Path, version: &str, options: Options) -> Result<()> {
    let files = plan(root, version, &options)?;
    for file in &files {
        println!("  {}", file.display());
    }
    if options.dry_run {
        println!("Предпросмотр. Файлов к удалению: {}", files.len());
        return Ok(());
    }
    let mut dirs = BTreeSet::new();
    for file in &files {
        if exists(root, file, false)? {
            fs::remove_file(root.join(file))
                .with_context(|| format!("Не удалось удалить {}", file.display()))?;
        }
        for dir in file.ancestors().skip(1) {
            if [
                "",
                "target",
                "target/native",
                "target/release",
                "target/release/deps",
                DIST,
            ]
            .iter()
            .any(|keep| dir == Path::new(keep))
            {
                break;
            }
            dirs.insert(dir);
        }
    }
    // Удаляем только опустевшие каталоги, начиная с вложенных.
    for dir in dirs.into_iter().rev() {
        if exists(root, dir, true)?
            && let Err(e) = fs::remove_dir(root.join(dir))
            && e.kind() != ErrorKind::DirectoryNotEmpty
        {
            return Err(e.into());
        }
    }
    println!("Удалено файлов: {}", files.len());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes_cleanup_to_known_files_and_current_release() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let generated = [
            "target/native/bundle/wireguard.dll",
            "target/setup-test-abc123/test.exe",
            "target/release/deps/wfp/ProtonVPN.CalloutDriver.inf",
        ];
        let extra = [
            "target/native/wg.zip",
            "target/native/driver-source/Resources/VersionInfo.rc",
            "dist/vpn_aggregator.exe",
            "dist/VPN-Aggregator-1.0.0-x64-Setup.exe",
        ];
        let keep = [
            "target/native/custom.txt",
            "dist/other.key",
            "target/github-cli/bin/gh.exe",
            "target/setup-test-abc123/other",
            "target/setup-test-private/test.exe",
            "dist/VPN-Aggregator-0.9.0-x64-Setup.exe",
        ];
        let all = || Options {
            all: true,
            ..Default::default()
        };
        for file in generated.into_iter().chain(extra).chain(keep) {
            let path = root.join(file);
            fs::create_dir_all(path.parent().unwrap())?;
            fs::write(path, b"sample")?;
        }
        let manifest = root.join("dist/update.json");
        fs::write(
            &manifest,
            r#"{"version":"0.9.0","size":1,"sha256":"","public_key":"","signature":""}"#,
        )?;
        execute(
            root,
            "1.0.0",
            Options {
                dry_run: true,
                ..all()
            },
        )?;
        assert_eq!(
            plan(root, "1.0.0", &all())?.len(),
            generated.len() + extra.len()
        );
        execute(root, "1.0.0", Options::default())?;
        assert!(generated.iter().all(|p| !root.join(p).exists()));
        assert!(extra.iter().all(|p| root.join(p).exists()));
        execute(root, "1.0.0", all())?;
        assert!(extra.iter().all(|p| !root.join(p).exists()));
        assert!(keep.iter().all(|p| root.join(p).exists()));
        assert!(manifest.exists());
        assert_eq!(plan(root, "0.9.0", &all())?.len(), 2);
        Ok(())
    }

    #[test]
    fn refuses_unsafe_paths_before_deletion() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        assert!(exists(root, Path::new("../test"), false).is_err());
        let target = root.join("target");
        fs::create_dir_all(target.join("native/bundle"))?;
        let dll = target.join("native/bundle/wireguard.dll");
        fs::write(&dll, b"sample")?;
        let outside = tempfile::tempdir()?;
        fs::write(outside.path().join(EXE), b"sample")?;
        if let Err(e) = std::os::windows::fs::symlink_dir(outside.path(), root.join(DIST)) {
            // Без права создания ссылок проверяем отказ на каталоге вместо файла.
            ensure!(e.raw_os_error() == Some(1314), "{e}");
            fs::create_dir_all(root.join(DIST).join(EXE))?;
        }
        assert!(
            execute(
                root,
                "1.0.0",
                Options {
                    dist: true,
                    ..Default::default()
                }
            )
            .is_err()
        );
        assert!(dll.exists() && outside.path().join(EXE).exists());
        Ok(())
    }
}
