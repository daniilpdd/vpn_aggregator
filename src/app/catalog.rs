//! Импорт конфигураций, приложений и сетей в общий каталог.

use super::profiles::Profiles;
use anyhow::{Context, Result};
use std::{
    fs::File,
    io::BufReader,
    path::{Path, PathBuf},
};
use vpn_aggregator::{bgp, config::Config, routes};

pub(crate) fn filename(path: &Path) -> String {
    path.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

/// Сначала разбирает все файлы. При ошибке чтения каталог остаётся прежним.
pub(crate) fn add_files(s: &mut Profiles, files: Vec<PathBuf>) -> Result<String> {
    let mut lists = Vec::new();
    for path in files {
        let name = filename(&path);
        let reader = BufReader::new(
            File::open(&path).with_context(|| format!("Не удалось открыть {name}"))?,
        );
        lists.push(routes::import(reader, name.clone()).context(name)?);
    }
    let count = lists.len();
    for list in lists {
        s.add_list(list)?;
    }
    Ok(format!("Загружено файлов — {count}"))
}

impl Profiles {
    pub(crate) fn import_config(&mut self, path: &Path) -> Result<String> {
        let id = self.add_config(Config::import(path)?)?;
        Ok(format!(
            "Конфигурация №{id} сохранена в каталоге. Выберите её в профиле."
        ))
    }

    pub(crate) fn import_program(&mut self, path: &Path) -> Result<String> {
        let path = path.to_str().context("Некорректный путь к приложению")?;
        self.add_program(path.to_owned())?;
        Ok("Программа сохранена в каталоге.".into())
    }

    pub(crate) fn import_text(&mut self, input: &str, name: String) -> Result<String> {
        let list = routes::import(input.as_bytes(), name)?;
        let message = format!("Добавлено сетей после объединения — {}", list.nets.len());
        self.add_list(list)?;
        Ok(message)
    }

    pub(crate) fn refresh_source(&mut self, query: &str) -> Result<String> {
        let result = bgp::download(query)?;
        let message = format!(
            "Общий снимок обновлён. Сетей — {}. {}",
            result.list.nets.len(),
            result.notice.unwrap_or_default()
        );
        self.upsert_bgp(result.list)?;
        Ok(message)
    }

    pub(crate) fn save_source(&mut self, list: routes::List) -> Result<String> {
        let message = format!("Сохранено сетей — {}. {}", list.nets.len(), list.name);
        self.upsert_bgp(list)?;
        Ok(message)
    }
}
