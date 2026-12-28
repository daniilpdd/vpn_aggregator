//! Сверка записей XTASK.md с тем же описанием clap, которое разбирает командную строку.
use crate::Task;
use anyhow::{Context, Result, ensure};
use clap::{Arg, ArgAction, Command, CommandFactory};
use std::{collections::BTreeSet, fs};

pub fn check() -> Result<()> {
    let doc = fs::read_to_string("XTASK.md").context("Не удалось прочитать XTASK.md")?;
    validate(Task::command(), &doc)
}

fn argument(arg: &Arg) -> String {
    // Display у clap включает имя значения, обязательность позиционного аргумента и кратность.
    let mut text = arg.to_string();
    let mut names = Vec::new();
    if let Some(short) = arg.get_short() {
        names.push(format!("-{short}"));
    }
    if let Some(shorts) = arg.get_visible_short_aliases() {
        names.extend(shorts.into_iter().map(|name| format!("-{name}")));
    }
    if let Some(long) = arg.get_long() {
        names.push(format!("--{long}"));
    }
    if let Some(aliases) = arg.get_visible_aliases() {
        names.extend(aliases.into_iter().map(|name| format!("--{name}")));
    }
    if names.len() > 1 {
        let primary = arg
            .get_long()
            .map_or_else(|| names[0].len(), |s| s.len() + 2);
        text.replace_range(..primary, &names.join("/"));
    }
    let values = arg.get_possible_values();
    let visible = values
        .iter()
        .filter(|v| !v.is_hide_set())
        .map(|v| v.get_name())
        .collect::<Vec<_>>();
    if !visible.is_empty() {
        text.push_str(&format!(" {{{}}}", visible.join(", ")));
    }
    if arg.is_positional() || arg.is_required_set() {
        text
    } else {
        format!("[{text}]")
    }
}

fn collect(cmd: &Command, path: &str, root: bool, entries: &mut BTreeSet<String>) {
    let mut syntax = path.to_owned();
    for arg in cmd.get_arguments() {
        if arg.is_hide_set() || (!root && matches!(arg.get_action(), ArgAction::Help)) {
            continue;
        }
        syntax.push(' ');
        syntax.push_str(&argument(arg));
    }

    let mut group = false;
    for child in cmd.get_subcommands().filter(|c| !c.is_hide_set()) {
        // clap строит отдельное дерево help для каждой группы. Описываем справку один раз.
        if child.get_name() == "help" {
            if root {
                entries.insert(format!("{path} help"));
            }
            continue;
        }
        group = true;
        let mut name = format!("{path} {}", child.get_name());
        for alias in child.get_visible_aliases() {
            name.push('/');
            name.push_str(alias);
        }
        collect(child, &name, false, entries);
    }
    if group {
        syntax.push_str(if cmd.is_subcommand_required_set() {
            " <COMMAND>"
        } else {
            " [COMMAND]"
        });
    }
    entries.insert(syntax);
}

fn validate(mut cli: Command, doc: &str) -> Result<()> {
    cli.build();
    let mut missing = BTreeSet::new();
    collect(&cli, cli.get_name(), true, &mut missing);

    let mut errors = Vec::new();
    let mut fence = None;
    for (index, line) in doc.lines().enumerate() {
        let line = line.trim();
        if let Some(end) = fence {
            if line == end {
                fence = None;
            }
            continue;
        }
        if let Some(start) = ["```", "~~~"].into_iter().find(|s| line.starts_with(s)) {
            fence = Some(start);
            continue;
        }
        // Запись — отдельная строка синтаксиса или первая ячейка таблицы.
        let cell = match line.strip_prefix('|') {
            Some(row) => row.split('|').next().unwrap_or_default().trim(),
            None => line,
        };
        let Some(syntax) = cell.strip_prefix('`').and_then(|s| s.strip_suffix('`')) else {
            continue;
        };
        if syntax.starts_with("cargo xtask ") && !syntax.contains('`') && !missing.remove(syntax) {
            errors.push(format!(
                "XTASK.md:{} — лишняя или повторная запись `{syntax}`",
                index + 1
            ));
        }
    }
    for syntax in missing {
        errors.push(format!("Нет записи `{syntax}`"));
    }
    ensure!(
        errors.is_empty(),
        "Обновите синтаксис команд в XTASK.md\n{}",
        errors.join("\n")
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_reference_matches_the_public_cli() -> Result<()> {
        validate(Task::command(), include_str!("../../XTASK.md"))
    }

    fn cli() -> Command {
        let dry_run = Arg::new("dry-run")
            .long("dry-run")
            .action(ArgAction::SetTrue);
        Command::new("cargo xtask")
            .subcommand_required(true)
            .subcommand(
                Command::new("release")
                    .subcommand_required(true)
                    .subcommand(Command::new("draft").arg(dry_run.clone()))
                    .subcommand(Command::new("publish").arg(dry_run)),
            )
    }

    const DOC: &str = "`cargo xtask [-h/--help] <COMMAND>`
`cargo xtask help`
`cargo xtask release <COMMAND>`
| `cargo xtask release draft [--dry-run]` | Черновик |
| `cargo xtask release publish [--dry-run]` | Публикация |";

    #[test]
    fn new_nested_command_and_parameter_are_reported_together() {
        let updated = cli().mut_subcommand("release", |release| {
            release
                .subcommand(Command::new("status"))
                .mut_subcommand("draft", |draft| {
                    draft.arg(
                        Arg::new("name")
                            .short('n')
                            .long("name")
                            .visible_alias("title")
                            .value_name("NAME"),
                    )
                })
        });
        let error = validate(updated, DOC).unwrap_err().to_string();
        assert!(error.contains("cargo xtask release status"), "{error}");
        assert!(
            error.contains("cargo xtask release draft [--dry-run] [-n/--name/--title <NAME>]"),
            "{error}"
        );
        assert!(!error.contains("release publish"));
    }

    #[test]
    fn shared_flags_must_be_documented_on_each_command() -> Result<()> {
        let mut doc = DOC.replace("publish [--dry-run]", "publish");
        doc.push_str("\nПример `cargo xtask release publish [--dry-run]`\n```powershell\n`cargo xtask release publish [--dry-run]`\n```");
        let error = validate(cli(), &doc).unwrap_err().to_string();
        assert!(
            error.contains("Нет записи `cargo xtask release publish [--dry-run]`"),
            "{error}"
        );
        assert!(error.contains("XTASK.md:5"), "{error}");
        validate(cli(), &DOC.replace('\n', "\r\n"))
    }

    #[test]
    fn stale_and_duplicate_entries_are_rejected() {
        let doc =
            format!("{DOC}\n`cargo xtask release old`\n`cargo xtask release draft [--dry-run]`");
        let error = validate(cli(), &doc).unwrap_err().to_string();
        assert!(
            error.contains("XTASK.md:6") && error.contains("release old"),
            "{error}"
        );
        assert!(
            error.contains("XTASK.md:7") && error.contains("release draft"),
            "{error}"
        );
    }

    #[test]
    fn positional_choices_and_visible_aliases_are_part_of_the_syntax() {
        let command = cli().subcommand(
            Command::new("mode")
                .visible_alias("select")
                .arg(
                    Arg::new("kind")
                        .value_name("KIND")
                        .required(true)
                        .value_parser(["one", "two"]),
                )
                .arg(Arg::new("internal").long("internal").hide(true)),
        );
        let error = validate(command, DOC).unwrap_err().to_string();
        assert!(
            error.contains("cargo xtask mode/select <KIND> {one, two}"),
            "{error}"
        );
        assert!(!error.contains("internal"));
    }
}
