use super::{DIST, LOCAL_TEST, app_version, verify};
use crate::{
    gh,
    manifest::{REPOSITORY, version},
    output, sha256,
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    cmp::Ordering,
    fs::{self, File},
    io::Write,
    path::Path,
    process::Command,
    time::Duration,
};

#[derive(Deserialize)]
struct Release {
    id: u64,
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    state: String,
    size: u64,
    digest: Option<String>,
}

fn compare(current: &str, latest: &Release) -> Result<Ordering> {
    ensure!(
        !latest.draft && !latest.prerelease,
        "Latest должен быть стабильным выпуском"
    );
    let published = latest
        .tag_name
        .strip_prefix('v')
        .context("Нужен тег vX.Y.Z")?;
    Ok(version(current)?.cmp(&version(published)?))
}

fn latest() -> Result<Release> {
    let mut response = ureq::get(format!(
        "https://api.github.com/repos/{REPOSITORY}/releases/latest"
    ))
    .header("User-Agent", "vpn-aggregator-xtask")
    .config()
    .https_only(true)
    .timeout_global(Some(Duration::from_secs(30)))
    .build()
    .call()
    .context("Не удалось получить Latest с GitHub")?;
    let data = response
        .body_mut()
        .with_config()
        .limit(2 * 1024 * 1024)
        .read_to_vec()?;
    Ok(serde_json::from_slice(&data)?)
}

pub fn status() -> Result<()> {
    let current = app_version()?;
    let latest = latest()?;
    let relation = match compare(&current, &latest)? {
        Ordering::Less => "Локальная версия старее.",
        Ordering::Equal => "Версии совпадают.",
        Ordering::Greater => "Локальная версия новее.",
    };
    println!(
        "Локально v{current}\nGitHub Latest {}\n{relation}",
        latest.tag_name
    );
    Ok(())
}

pub enum Operation {
    Draft,
    Publish,
}

struct Attachment {
    name: String,
    size: u64,
    digest: String,
}

fn attachments(dist: &Path, current: &str) -> Result<Vec<Attachment>> {
    version(current)?;
    let installer = format!("VPN-Aggregator-{current}-x64-Setup.exe");
    let checksum = format!("{installer}.sha256");
    let mut names = vec![installer, "update.json".into()];
    if dist.join(&checksum).try_exists()? {
        names.push(checksum);
    }
    let mut files = Vec::new();
    for name in names {
        let path = dist.join(&name);
        let file = File::open(&path).with_context(|| format!("Нет файла {}", path.display()))?;
        let size = file.metadata()?.len();
        let digest = sha256(file)?.to_ascii_lowercase();
        files.push(Attachment { name, size, digest });
    }
    if let Some(sidecar) = files.get(2) {
        let content = fs::read_to_string(dist.join(&sidecar.name))?;
        ensure!(
            content
                .trim()
                .eq_ignore_ascii_case(&format!("{}  {}", files[0].digest, files[0].name)),
            "Проверьте {}",
            sidecar.name
        );
    }
    Ok(files)
}

fn check_draft(draft: &Release, files: &[Attachment]) -> Result<()> {
    ensure!(
        draft.draft && !draft.prerelease,
        "Ожидается черновик стабильного выпуска"
    );
    ensure!(
        draft.assets.len() == files.len(),
        "Состав вложений черновика отличается от локального"
    );
    for file in files {
        let remote = draft
            .assets
            .iter()
            .find(|asset| asset.name == file.name)
            .with_context(|| format!("В черновике нет {}", file.name))?;
        let digest = format!("sha256:{}", file.digest);
        ensure!(
            remote.state == "uploaded"
                && remote.size == file.size
                && remote.digest.as_deref() == Some(&digest),
            "Не удалось подтвердить размер и SHA-256 вложения {}",
            file.name
        );
    }
    Ok(())
}

fn api(route: &str) -> Command {
    let mut cmd = gh();
    cmd.args([
        "api",
        "--hostname",
        "github.com",
        &format!("repos/{REPOSITORY}/{route}"),
    ]);
    cmd
}

fn find_release(tag: &str) -> Result<Option<Release>> {
    // Поиск по списку включает черновики для авторизованного издателя.
    let json = output(api("releases?per_page=100").args(["--paginate", "--slurp"]))?;
    select_release(tag, &json)
}

fn select_release(tag: &str, json: &str) -> Result<Option<Release>> {
    let pages: Vec<Vec<Release>> = serde_json::from_str(json)?;
    let mut matches = pages.into_iter().flatten().filter(|r| r.tag_name == tag);
    let release = matches.next();
    ensure!(matches.next().is_none(), "Несколько выпусков с тегом {tag}");
    Ok(release)
}

fn create_command(tag: &str, notes: &Path, files: &[Attachment]) -> Command {
    let mut cmd = gh();
    cmd.args([
        "release",
        "create",
        tag,
        "--repo",
        &format!("github.com/{REPOSITORY}"),
        "--draft",
        "--verify-tag",
        "--title",
        &format!("VPN Aggregator {tag}"),
        "--notes-file",
    ])
    .arg(notes)
    .args(files.iter().map(|file| Path::new(DIST).join(&file.name)));
    cmd
}

fn publish_command(id: u64) -> Command {
    let mut cmd = api(&format!("releases/{id}"));
    cmd.args([
        "--method",
        "PATCH",
        "-F",
        "draft=false",
        "-f",
        "make_latest=true",
        "--jq",
        ".html_url",
    ]);
    cmd
}

pub fn release(operation: Operation, dry_run: bool) -> Result<()> {
    let current = app_version()?;
    let tag = format!("v{current}");
    let notes = crate::version::notes(&current)?;
    verify(LOCAL_TEST, "в dist")?;
    let files = attachments(Path::new(DIST), &current)?;
    let action = match operation {
        Operation::Draft => "Создание черновика",
        Operation::Publish => "Публикация черновика как Latest",
    };
    println!("{action} в {REPOSITORY} для {tag}");
    for file in &files {
        println!(
            "  {} ({} байт)  SHA-256 {}",
            file.name, file.size, file.digest
        );
    }
    if dry_run {
        println!(
            "Предпросмотр. Удалённый тег и черновик не проверялись. Запросов к GitHub не было."
        );
        return Ok(());
    }

    let existing =
        find_release(&tag).context("Проверьте установку GitHub CLI и доступ к репозиторию")?;
    match operation {
        Operation::Draft => {
            ensure!(existing.is_none(), "Выпуск {tag} уже существует");
            let mut body = tempfile::NamedTempFile::new()?;
            body.write_all(
                notes
                    .replace(
                        "](README.md",
                        &format!("](https://github.com/{REPOSITORY}/blob/{tag}/README.md"),
                    )
                    .as_bytes(),
            )?;
            let path = body.into_temp_path();
            crate::run(&mut create_command(&tag, &path, &files))
        }
        Operation::Publish => {
            let draft = existing.with_context(|| format!("Нет черновика {tag}"))?;
            check_draft(&draft, &files)?;
            ensure!(
                compare(&current, &latest()?)? == Ordering::Greater,
                "Версия {current} должна быть новее Latest"
            );
            output(api(&format!("git/ref/tags/{tag}")).arg("--silent"))
                .context("Проверьте существование тега в GitHub")?;
            crate::run(&mut publish_command(draft.id))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn example() -> serde_json::Value {
        json!({"tag_name":"v1.9.0", "id":42, "draft":true, "prerelease":false, "assets":[]})
    }

    #[test]
    fn finds_one_draft_across_pages_and_compares_stable_versions() -> Result<()> {
        let response = json!([[], [example()]]).to_string();
        assert!(select_release("v1.9.1", &response)?.is_none());
        assert!(select_release("v1.9.0", &json!([[example()], [example()]]).to_string()).is_err());
        let mut release = select_release("v1.9.0", &response)?.unwrap();
        assert!(compare("1.10.0", &release).is_err());
        release.draft = false;
        assert_eq!(compare("1.10.0", &release)?, Ordering::Greater);
        assert_eq!(compare("1.9.0", &release)?, Ordering::Equal);
        assert_eq!(compare("1.8.0", &release)?, Ordering::Less);
        release.prerelease = true;
        assert!(compare("1.10.0", &release).is_err());
        Ok(())
    }

    #[test]
    fn only_a_complete_matching_draft_can_be_published() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let dist = dir.path();
        let name = "VPN-Aggregator-1.9.0-x64-Setup.exe";
        fs::write(dist.join("update.json"), b"metadata")?;
        fs::write(dist.join(name), b"setup")?;
        fs::write(dist.join("unrelated"), b"ignore")?;
        let files = attachments(dist, "1.9.0")?;
        assert_eq!(files.len(), 2);
        let checksum = dist.join(format!("{name}.sha256"));
        fs::write(&checksum, "wrong")?;
        assert!(attachments(dist, "1.9.0").is_err());
        fs::write(&checksum, format!("{}  {name}\n", files[0].digest))?;
        let files = attachments(dist, "1.9.0")?;
        assert_eq!(files.len(), 3);
        let mut valid = example();
        valid["assets"] = files
            .iter()
            .rev()
            .map(|file| {
                json!({"name":file.name, "size":file.size,
            "state":"uploaded","digest":format!("sha256:{}",file.digest)})
            })
            .collect();
        let check = |data| check_draft(&serde_json::from_value(data)?, &files);
        check(valid.clone())?;
        for (key, value) in [
            ("size", json!(0)),
            ("state", json!("open")),
            ("name", json!("other")),
            ("digest", json!(null)),
            ("digest", json!("sha256:bad")),
        ] {
            let mut bad = valid.clone();
            bad["assets"][0][key] = value;
            assert!(check(bad).is_err());
        }
        for (key, value) in [
            ("draft", json!(false)),
            ("prerelease", json!(true)),
            ("assets", json!([])),
        ] {
            let mut bad = valid.clone();
            bad[key] = value;
            assert!(check(bad).is_err());
        }
        let create = create_command("v1.9.0", Path::new("notes.md"), &files);
        for expected in [
            "--draft",
            "--verify-tag",
            "--repo",
            "github.com/daniilpdd/vpn_aggregator",
            "--notes-file",
            "v1.9.0",
        ] {
            assert!(create.get_args().any(|arg| arg == expected));
        }
        for file in files {
            assert!(
                create
                    .get_args()
                    .any(|arg| arg == Path::new(DIST).join(&file.name))
            );
        }
        let publish = publish_command(42);
        for expected in [
            "PATCH",
            "repos/daniilpdd/vpn_aggregator/releases/42",
            "draft=false",
            "make_latest=true",
        ] {
            assert!(publish.get_args().any(|arg| arg == expected));
        }
        Ok(())
    }
}
