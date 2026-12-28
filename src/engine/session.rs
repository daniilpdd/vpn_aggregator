//! Владение ресурсами туннеля, сбор статистики и ожидание отключения.

use super::prepare;
use crate::{routes::Settings, stats::Stats};
use anyhow::{Context, Result, ensure};
use std::{
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};

/// Результат последней проверки защиты от обхода VPN.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KillSwitch {
    /// Профиль не запрашивал защиту.
    Off,
    /// Сессия WFP и адаптер доступны. Связь с пиром проверяется отдельно.
    Active,
    /// Нет данных адаптера, но сессия WFP остаётся доступной.
    NoTunnel,
    /// Нет свежего подтверждения работы WFP.
    Unverified,
}

#[derive(Clone, Copy)]
struct Snapshot {
    at: Instant,
    stats: Option<Stats>,
    protection: KillSwitch,
}

/// Сессия туннеля и фильтров. При уничтожении дожидается освобождения ресурсов.
pub struct Session {
    profile_id: [u8; 32],
    pub profile_summary: Option<String>,
    pub warning: Option<&'static str>,
    stop: mpsc::Sender<()>,
    worker: Option<thread::JoinHandle<Result<()>>>,
    data: Arc<Mutex<Snapshot>>,
}

impl Session {
    /// Подготавливает восстановление сессии, если файл профиля не изменился.
    pub fn recovery(&self, previous: Settings) -> impl FnOnce() -> Result<Self> + use<> {
        let expected = self.profile_id;
        move || {
            let plan = prepare(&previous)?;
            ensure!(
                plan.profile_id == expected,
                "Прежний .conf изменился. Подтвердите его вручную."
            );
            plan.connect()
        }
    }
    // All native handles stay on the worker. Dropping the tuple releases the
    // dynamic filters before the WireGuard adapter, including on early errors.
    pub(super) fn launch<T: 'static>(
        warning: Option<&'static str>,
        profile_id: [u8; 32],
        kill_switch: bool,
        activate: impl FnOnce() -> Result<T> + Send + 'static,
        check_filters: fn(&T) -> Result<()>,
        poll: fn(&T) -> Result<Stats>,
        shutdown: fn(T) -> Result<()>,
    ) -> Result<Self> {
        let (ready, started) = mpsc::sync_channel(0);
        let (stop, wait) = mpsc::channel();
        let data = Arc::new(Mutex::new(Snapshot {
            at: Instant::now(),
            stats: None,
            protection: KillSwitch::Off,
        }));
        let shared = data.clone();
        let worker = thread::Builder::new()
            .name("WireGuardNT".into())
            .spawn(move || {
                let resources = match activate() {
                    Ok(pair) => pair,
                    Err(err) => {
                        let _ = ready.send(Err(err));
                        return Ok(());
                    }
                };
                let mut first = true;
                loop {
                    // При обрыве не уничтожаем динамические фильтры. Продолжаем
                    // проверять их даже при недоступном адаптере.
                    let filters = check_filters(&resources);
                    let verified = filters.is_ok();
                    let result = filters.and_then(|()| poll(&resources));
                    let (stats, protection) = match result {
                        Ok(stats) if kill_switch => (Some(stats), KillSwitch::Active),
                        Ok(stats) => (Some(stats), KillSwitch::Off),
                        Err(err) if first => {
                            let _ = ready.send(Err(err));
                            break;
                        }
                        Err(_) if !kill_switch => break,
                        Err(_) if verified => (None, KillSwitch::NoTunnel),
                        Err(_) => (None, KillSwitch::Unverified),
                    };
                    *shared.lock().unwrap() = Snapshot {
                        at: Instant::now(),
                        stats,
                        protection,
                    };
                    if first {
                        if ready.send(Ok(())).is_err() {
                            break;
                        }
                        first = false;
                    }
                    if !matches!(
                        wait.recv_timeout(Duration::from_secs(1)),
                        Err(mpsc::RecvTimeoutError::Timeout)
                    ) {
                        break;
                    }
                }
                shutdown(resources)
            })?;
        let session = Session {
            profile_id,
            profile_summary: None,
            stop,
            worker: Some(worker),
            data,
            warning,
        };
        started.recv().context("Запуск WireGuardNT прерван")??;
        Ok(session)
    }

    /// Проверяет, работает ли поток адаптера. Связь с пиром проверяется отдельно.
    pub fn running(&self) -> bool {
        self.worker.as_ref().is_some_and(|w| !w.is_finished())
    }

    /// Останавливает туннель и возвращает возможную ошибку освобождения ресурсов.
    pub fn disconnect(mut self) -> Result<()> {
        self.stop_and_join()
    }

    fn stop_and_join(&mut self) -> Result<()> {
        if let Some(worker) = self.worker.take() {
            let _ = self.stop.send(());
            worker
                .join()
                .map_err(|_| anyhow::anyhow!("Поток WireGuardNT аварийно завершился"))??;
        }
        Ok(())
    }

    fn snapshot(&self) -> Snapshot {
        let mut data = *self.data.lock().unwrap();
        if !self.running() || data.at.elapsed() >= Duration::from_secs(4) {
            data.stats = None;
            if data.protection != KillSwitch::Off {
                data.protection = KillSwitch::Unverified;
            }
        }
        data
    }

    /// Возвращает состояние защиты запущенной сессии.
    pub fn kill_switch(&self) -> KillSwitch {
        self.snapshot().protection
    }

    /// Возвращает данные активной сессии не старше четырёх секунд.
    pub fn stats(&self) -> Option<Stats> {
        self.snapshot().stats
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.stop_and_join();
    }
}
