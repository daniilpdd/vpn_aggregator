//! Согласованная запись версий и контрольных сумм с откатом при ошибке.
use anyhow::{Context, Result, ensure};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

pub struct Change {
    pub path: PathBuf,
    pub before: String,
    pub after: String,
}

fn replace(path: &Path, data: &str) -> Result<()> {
    let mut temp = tempfile::NamedTempFile::new_in(path.parent().context("Нет каталога файла")?)?;
    temp.write_all(data.as_bytes())?;
    temp.as_file().sync_all()?;
    temp.persist(path)?;
    Ok(())
}

pub fn apply(changes: &[Change], validate: impl FnOnce() -> Result<()>) -> Result<()> {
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
