use crate::{manifest::version, release::app_version};
use anyhow::{Context, Result, ensure};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

const PREVIOUS: &str = "const PREVIOUS_RELEASE: &str = \"";

#[derive(clap::Subcommand)]
pub enum Action {
    /// Повысить номер версии на один шаг
    Bump { part: Part },
    /// Задать следующую версию в формате X.Y.Z
    Set { version: String },
}

#[derive(clap::ValueEnum, Clone, Copy)]
pub enum Part {
    Major,
    Minor,
    Patch,
}

fn next(current: &str, action: Action) -> Result<String> {
    let mut numbers = version(current)?;
    match action {
        Action::Set { version: new } => {
            ensure!(
                version(&new)? > numbers,
                "Новая версия должна быть выше {current}"
            );
            Ok(new)
        }
        Action::Bump { part } => {
            let index = match part {
                Part::Major => 0,
                Part::Minor => 1,
                Part::Patch => 2,
            };
            numbers[index] = numbers[index]
                .checked_add(1)
                .context("Переполнение версии")?;
            numbers[index + 1..].fill(0);
            let [major, minor, patch] = numbers;
            Ok(format!("{major}.{minor}.{patch}"))
        }
    }
}

fn previous_in(source: &str) -> Result<&str> {
    let mut found = source
        .lines()
        .filter_map(|line| line.trim().strip_prefix(PREVIOUS)?.strip_suffix("\";"));
    let previous = found
        .next()
        .context("Нет PREVIOUS_RELEASE в src/updates.rs")?;
    ensure!(found.next().is_none(), "Несколько PREVIOUS_RELEASE");
    version(previous)?;
    Ok(previous)
}

pub fn previous() -> Result<String> {
    Ok(previous_in(&fs::read_to_string("src/updates.rs")?)?.to_owned())
}

// Пустой первый раздел допустим сразу после повышения версии.
fn section<'a>(log: &'a str, current: &str) -> Result<&'a str> {
    let mut headings = log.match_indices("\n## ");
    let (start, _) = headings.next().context("Нет разделов в CHANGELOG.md")?;
    let end = headings.next().map_or(log.len(), |(pos, _)| pos);
    let text = &log[start + 4..end];
    let (heading, body) = text.split_once('\n').unwrap_or((text, ""));
    ensure!(
        heading.trim() == current,
        "Первый раздел CHANGELOG.md должен быть ## {current}"
    );
    ensure!(
        log.lines()
            .filter(|l| l.strip_prefix("## ") == Some(current))
            .count()
            == 1,
        "Повтор версии {current} в CHANGELOG.md"
    );
    Ok(body.trim())
}

pub fn notes(current: &str) -> Result<String> {
    let log = fs::read_to_string("CHANGELOG.md")?;
    let body = section(&log, current)?;
    ensure!(
        !body.is_empty(),
        "Заполните раздел ## {current} в CHANGELOG.md"
    );
    Ok(body.to_owned())
}

pub fn run(action: Option<Action>, dry_run: bool) -> Result<()> {
    let current = app_version()?;
    let Some(action) = action else {
        println!(
            "Текущая версия {current}\nПредыдущий выпуск {}",
            previous()?
        );
        return Ok(());
    };
    let new = next(&current, action)?;
    let changes = plan(Path::new("."), &current, &new)?;
    println!("{current} → {new}");
    for change in &changes {
        println!("  {}", change.path.display());
    }
    if dry_run {
        println!("Предпросмотр. Файлы не изменены.");
    } else {
        apply(&changes, || {
            ensure!(app_version()? == new, "Cargo не подтвердил версию {new}");
            Ok(())
        })?;
        println!("Заполните раздел ## {new} в CHANGELOG.md.");
    }
    Ok(())
}

struct Change {
    path: PathBuf,
    before: String,
    after: String,
}

fn plan(root: &Path, current: &str, new: &str) -> Result<Vec<Change>> {
    ensure!(version(new)? > version(current)?, "Версия не повышена");
    let mut changes = Vec::new();
    for file in ["Cargo.toml", "Cargo.lock", "src/updates.rs", "CHANGELOG.md"] {
        let path = root.join(file);
        let before =
            fs::read_to_string(&path).with_context(|| format!("Не удалось прочитать {file}"))?;
        let nl = if before.contains("\r\n") {
            "\r\n"
        } else {
            "\n"
        };
        let (from, to) = match file {
            "Cargo.toml" | "Cargo.lock" => {
                let header = if file == "Cargo.toml" {
                    "[package]"
                } else {
                    "[[package]]"
                };
                let package =
                    |v: &str| format!("{header}{nl}name = \"vpn_aggregator\"{nl}version = \"{v}\"");
                (package(current), package(new))
            }
            "src/updates.rs" => {
                let old = previous_in(&before)?;
                ensure!(
                    version(old)? < version(current)?,
                    "Проверьте PREVIOUS_RELEASE"
                );
                (
                    format!("{PREVIOUS}{old}\";"),
                    format!("{PREVIOUS}{current}\";"),
                )
            }
            _ => {
                ensure!(
                    !section(&before, current)?.is_empty(),
                    "Заполните описание {current} перед созданием следующего раздела"
                );
                ensure!(
                    !before.lines().any(|s| s.strip_prefix("## ") == Some(new)),
                    "Раздел {new} уже существует"
                );
                let heading = format!("{nl}## {current}{nl}");
                (heading.clone(), format!("{nl}## {new}{nl}{heading}"))
            }
        };
        ensure!(
            before.matches(&from).count() == 1,
            "Не удалось однозначно определить версию в {file}"
        );
        let after = before.replacen(&from, &to, 1);
        changes.push(Change {
            path,
            before,
            after,
        });
    }
    Ok(changes)
}

fn replace(path: &Path, data: &str) -> Result<()> {
    let mut temp = tempfile::NamedTempFile::new_in(path.parent().context("Нет каталога файла")?)?;
    temp.write_all(data.as_bytes())?;
    temp.as_file().sync_all()?;
    temp.persist(path)?;
    Ok(())
}

fn apply(changes: &[Change], validate: impl FnOnce() -> Result<()>) -> Result<()> {
    let mut written = 0;
    let result = (|| {
        for c in changes {
            ensure!(
                fs::read_to_string(&c.path)? == c.before,
                "Файл изменился: {}",
                c.path.display()
            );
            replace(&c.path, &c.after)?;
            written += 1;
        }
        validate()
    })();
    if let Err(err) = result {
        let mut failed = Vec::new();
        for c in changes[..written].iter().rev() {
            if fs::read_to_string(&c.path).ok().as_ref() != Some(&c.after)
                || replace(&c.path, &c.before).is_err()
            {
                failed.push(&c.path);
            }
        }
        ensure!(
            failed.is_empty(),
            "{err:#}. Проверьте файлы после неполного отката: {failed:?}"
        );
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bumps_reset_lower_components_and_reject_invalid_versions() -> Result<()> {
        for (part, expected) in [
            (Part::Major, "2.0.0"),
            (Part::Minor, "1.10.0"),
            (Part::Patch, "1.9.4"),
        ] {
            assert_eq!(next("1.9.3", Action::Bump { part })?, expected);
        }
        let set = |v: &str| next("1.9.3", Action::Set { version: v.into() });
        assert_eq!(set("1.11.0")?, "1.11.0");
        for v in ["1.9.3", "1.2.0", "01.10.0", "2.0.0-dev"] {
            assert!(set(v).is_err());
        }
        assert!(next("1.2.4294967295", Action::Bump { part: Part::Patch }).is_err());
        Ok(())
    }

    #[test]
    fn only_first_unique_release_section_is_used() -> Result<()> {
        let log = "# История\n\n## 1.0.0\n\n### Окно\n\n- Текст\n\n## 0.9.0\n\n- Старое";
        assert_eq!(section(log, "1.0.0")?, "### Окно\n\n- Текст");
        assert!(section(log, "0.9.0").is_err());
        assert!(section(&format!("{log}\n## 1.0.0\n"), "1.0.0").is_err());
        Ok(())
    }

    #[test]
    fn edits_four_files_together_and_rolls_back_failed_validation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        fs::create_dir(root.join("src"))?;
        let package = "name = \"vpn_aggregator\"\nversion = \"1.2.3\"\n";
        fs::write(root.join("Cargo.toml"), format!("[package]\n{package}"))?;
        let other = "[[package]]\nname = \"xtask\"\nversion = \"1.2.3\"\n";
        fs::write(
            root.join("Cargo.lock"),
            format!("[[package]]\n{package}\n{other}"),
        )?;
        fs::write(
            root.join("src/updates.rs"),
            format!("    {PREVIOUS}1.2.2\";\r\n"),
        )?;
        let log = root.join("CHANGELOG.md");
        fs::write(&log, "# История\r\n\r\n## 1.2.3\r\n\r\n- Текст\r\n")?;
        let changes = plan(root, "1.2.3", "1.3.0")?;
        assert!(apply(&changes, || anyhow::bail!("Сбой")).is_err());
        for c in &changes {
            assert_eq!(fs::read_to_string(&c.path)?, c.before);
        }
        apply(&changes, || Ok(()))?;
        for file in ["Cargo.toml", "Cargo.lock"] {
            assert!(fs::read_to_string(root.join(file))?.contains("version = \"1.3.0\""));
        }
        assert!(fs::read_to_string(root.join("Cargo.lock"))?.ends_with(other));
        assert_eq!(
            previous_in(&fs::read_to_string(root.join("src/updates.rs"))?)?,
            "1.2.3"
        );
        assert_eq!(
            fs::read_to_string(log)?,
            "# История\r\n\r\n## 1.3.0\r\n\r\n## 1.2.3\r\n\r\n- Текст\r\n"
        );
        assert!(plan(root, "1.3.0", "1.4.0").is_err());
        Ok(())
    }
}
