use super::{
    CAT, INF, INF_LF, LICENSE, PROTON, SYS, WG_URL, WG_ZIP, download, signed_inf, source_files,
    verify, verify_catalog, verify_signatures,
};
use crate::{
    files::{Change, apply},
    pins, sha256,
};
use anyhow::{Context, Result, ensure};
use std::{
    fs,
    io::{Cursor, Read},
    path::Path,
};
use zip::ZipArchive;

#[derive(clap::Args, Default)]
pub struct Options {
    /// Версия WireGuardNT, например 1.1
    #[arg(long, requires = "wireguard_sha256")]
    wireguard: Option<String>,
    /// Ожидаемая SHA-256 архива WireGuardNT из доверенного источника
    #[arg(long, requires = "wireguard")]
    wireguard_sha256: Option<String>,
    /// Полный идентификатор коммита ProtonVPN/win-app
    #[arg(long, visible_alias = "proton-commit")]
    proton: Option<String>,
    /// Показать план без записи (по умолчанию)
    #[arg(long, conflicts_with = "apply")]
    dry_run: bool,
    /// Записать изменения версий и SHA-256 после проверки
    #[arg(long)]
    apply: bool,
}

struct Selection {
    wg_url: String,
    wg_zip: String,
    proton: String,
}

impl Selection {
    fn new(options: &Options) -> Result<Self> {
        let mut selected = Self {
            wg_url: WG_URL.into(),
            wg_zip: WG_ZIP.into(),
            proton: PROTON.into(),
        };
        if let Some(version) = &options.wireguard {
            ensure!(
                (2..=3).contains(&version.split('.').count())
                    && version
                        .split('.')
                        .all(|s| s.parse::<u32>().is_ok_and(|v| v.to_string() == s)),
                "Ожидается версия WireGuardNT X.Y или X.Y.Z"
            );
            let hash = options
                .wireguard_sha256
                .as_ref()
                .context("Укажите --wireguard-sha256")?;
            ensure!(
                hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()),
                "Неверная SHA-256 архива WireGuardNT"
            );
            selected.wg_url =
                format!("https://download.wireguard.com/wireguard-nt/wireguard-nt-{version}.zip");
            selected.wg_zip = hash.to_ascii_uppercase();
            ensure!(
                selected.wg_url != WG_URL || selected.wg_zip == WG_ZIP,
                "Нельзя менять SHA-256 той же версии WireGuardNT"
            );
        }
        if let Some(commit) = &options.proton {
            ensure!(
                commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit()),
                "Ожидается 40 шестнадцатеричных цифр коммита ProtonVPN"
            );
            selected.proton = format!(
                "https://raw.githubusercontent.com/ProtonVPN/win-app/{}",
                commit.to_ascii_lowercase()
            );
        }
        Ok(selected)
    }
}

fn read(root: &Path, name: &str) -> Result<Change> {
    let path = root.join(name);
    let before = fs::read_to_string(&path)?;
    Ok(Change {
        path,
        after: before.clone(),
        before,
    })
}

fn edit(file: &mut Change, old: &str, new: &str) -> Result<()> {
    ensure!(
        file.before.matches(old).count() == 1 && file.after.matches(old).count() == 1,
        "Проверьте закреплённое значение {old} в {}",
        file.path.display()
    );
    if old != new {
        println!("{}  {old} → {new}", file.path.display());
        file.after = file.after.replacen(old, new, 1);
    }
    Ok(())
}

fn checked_hash(name: &str, data: &[u8], old: &str, updating: bool) -> Result<String> {
    let digest = sha256(data)?;
    ensure!(
        updating || digest == old,
        "Изменился {name} по закреплённому адресу. Обновление остановлено"
    );
    Ok(digest)
}

fn plan(
    root: &Path,
    selection: &Selection,
    stage: &Path,
    fetch: impl Fn(&str) -> Result<Vec<u8>>,
) -> Result<Vec<Change>> {
    let mut native = read(root, "xtask/src/native.rs")?;
    let mut shared = read(root, "src/engine/pins.rs")?;
    let mut sources = read(root, "installer/driver-source.sha256")?;
    let Selection {
        wg_url,
        wg_zip,
        proton,
    } = selection;
    edit(&mut native, WG_URL, wg_url)?;
    edit(&mut native, WG_ZIP, wg_zip)?;
    edit(&mut native, PROTON, proton)?;

    let bytes = fetch(wg_url)?;
    verify(Path::new("wg.zip"), &bytes, wg_zip)?;
    let mut zip = ZipArchive::new(Cursor::new(bytes))?;
    let mut dll = Vec::new();
    zip.by_name("wireguard-nt/bin/amd64/wireguard.dll")?
        .read_to_end(&mut dll)?;
    ensure!(
        zip.by_name("wireguard-nt/LICENSE.txt")?.size() > 0,
        "Нет лицензии WireGuardNT"
    );
    let hash = checked_hash("wireguard.dll", &dll, pins::DLL_HASH, wg_url != WG_URL)?;
    edit(&mut shared, pins::DLL_HASH, &hash)?;
    fs::write(stage.join("wireguard.dll"), dll)?;

    let updating = proton != PROTON;
    let wfp = stage.join("wfp");
    fs::create_dir(&wfp)?;
    for (name, old) in [(SYS, pins::SYS), (CAT, pins::CAT), (INF, pins::INF)] {
        let mut data = fetch(&format!("{proton}/Setup/Native/x64/{name}"))?;
        if name == INF {
            let hash = checked_hash(name, &data, INF_LF, updating)?;
            edit(&mut native, INF_LF, &hash)?;
            data = signed_inf(data)?;
        }
        let hash = checked_hash(name, &data, old, updating)?;
        edit(&mut shared, old, &hash)?;
        fs::write(wfp.join(name), data)?;
    }
    let license = fetch(&format!("{proton}/LICENSE"))?;
    ensure!(!license.is_empty(), "Нет лицензии ProtonVPN");
    edit(
        &mut native,
        LICENSE,
        &checked_hash("LICENSE", &license, LICENSE, updating)?,
    )?;
    for (old, name) in source_files()? {
        let data = fetch(&format!("{proton}/src/ProtonVPN.CalloutDriver/{name}"))?;
        let hash = checked_hash(name, &data, old, updating)?;
        edit(
            &mut sources,
            &format!("{old}  {name}"),
            &format!("{hash}  {name}"),
        )?;
    }
    Ok(vec![native, shared, sources])
}

pub(super) fn run(options: Options, tool: &Path) -> Result<()> {
    let selection = Selection::new(&options)?;
    println!(
        "WireGuardNT  {}\nProtonVPN  {}",
        selection.wg_url, selection.proton
    );
    let stage = tempfile::tempdir()?;
    let changes = plan(Path::new("."), &selection, stage.path(), download)?;
    finish(changes, options.apply, || {
        verify_catalog(&stage.path().join("wfp"), tool)?;
        verify_signatures(stage.path(), tool)
    })
}

fn finish(mut changes: Vec<Change>, write: bool, check: impl FnOnce() -> Result<()>) -> Result<()> {
    check()?;
    changes.retain(|file| file.before != file.after);
    if changes.is_empty() {
        println!("Все закреплённые версии и SHA-256 совпадают. Файлы не изменены.");
    } else if write {
        apply(&changes, || Ok(()))?;
        println!(
            "Проверьте git diff. Для обновления кеша выполните cargo xtask clean --native и cargo xtask deps."
        );
    } else {
        println!("Предпросмотр. Проверьте изменения и повторите команду с --apply для записи.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::{ZipWriter, write::SimpleFileOptions};

    #[test]
    fn refuses_ambiguous_sources_or_unexpected_changes() {
        for value in ["master", "../driver", "abcdef"] {
            assert!(
                Selection::new(&Options {
                    proton: Some(value.into()),
                    ..Default::default()
                })
                .is_err()
            );
        }
        for value in ["1", "1.2/../a", "1.01", "1.0.zip"] {
            assert!(
                Selection::new(&Options {
                    wireguard: Some(value.into()),
                    wireguard_sha256: Some(WG_ZIP.into()),
                    ..Default::default()
                })
                .is_err()
            );
        }
        assert!(checked_hash("wg", b"modified", pins::DLL_HASH, false).is_err());
        assert!(
            Selection::new(&Options {
                wireguard: Some("1.2".into()),
                ..Default::default()
            })
            .is_err()
        );
    }

    #[test]
    fn only_writes_three_files_after_successful_checks_and_explicit_apply() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        for (path, contents) in [
            ("xtask/src/native.rs", include_str!("../native.rs")),
            (
                "src/engine/pins.rs",
                include_str!("../../../src/engine/pins.rs"),
            ),
            ("installer/driver-source.sha256", super::super::SOURCES),
        ] {
            let file = root.join(path);
            fs::create_dir_all(file.parent().unwrap())?;
            fs::write(file, contents)?;
        }
        let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
        for name in [
            "wireguard-nt/bin/amd64/wireguard.dll",
            "wireguard-nt/LICENSE.txt",
        ] {
            archive.start_file(name, SimpleFileOptions::default())?;
            archive.write_all(b"example")?;
        }
        let zip = archive.finish()?.into_inner();
        let selected = Selection::new(&Options {
            wireguard: Some("99.98".into()),
            wireguard_sha256: Some(sha256(zip.as_slice())?),
            proton: Some("a".repeat(40)),
            ..Default::default()
        })?;
        let candidate = || {
            let stage = tempfile::tempdir()?;
            let changes = plan(root, &selected, stage.path(), |url| {
                if url == selected.wg_url {
                    Ok(zip.clone())
                } else if url.ends_with(INF) {
                    Ok(b"inf\n".to_vec())
                } else {
                    Ok(url.as_bytes().to_vec())
                }
            })?;
            assert_eq!(fs::read(stage.path().join("wfp").join(INF))?, b"inf\r\n");
            Ok::<_, anyhow::Error>(changes)
        };
        let expected = candidate()?;
        finish(candidate()?, false, || Ok(()))?;
        assert!(
            finish(candidate()?, true, || anyhow::bail!(
                "Подпись не прошла проверку"
            ))
            .is_err()
        );
        for file in &expected {
            assert_eq!(fs::read_to_string(&file.path)?, file.before);
            assert_ne!(file.before, file.after);
        }
        finish(candidate()?, true, || Ok(()))?;
        for file in &expected {
            assert_eq!(fs::read_to_string(&file.path)?, file.after);
        }
        assert!(expected[0].after.contains(&selected.wg_url));
        assert!(expected[0].after.contains(&selected.proton));
        assert!(expected[1].after.contains(&sha256(&b"inf\r\n"[..])?));
        assert_eq!(expected[2].after.lines().count(), source_files()?.len());
        Ok(())
    }
}
