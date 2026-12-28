//! Проверка профиля, подключение и восстановление прежней сессии.

use super::{profiles::Profiles, store, task::Event};
use anyhow::{Context, Result};
use vpn_aggregator::engine::{self, Session};

pub(crate) struct Running {
    pub(crate) profile_id: u64,
    pub(crate) tunnel: Session,
}

/// При активном туннеле откладывает сохранение выбора до успешного запуска.
pub(crate) fn select(
    mut next: Profiles,
    id: u64,
    reconnect: bool,
    save: impl FnOnce(&Profiles) -> Result<()>,
) -> Result<Event> {
    let message = next.select(id)?;
    if reconnect {
        let plan = engine::prepare(&next.rules_for(id)?)?.prepare_switch()?;
        Ok(Event::Review(Box::new(plan)))
    } else {
        save(&next)?;
        Ok(Event::Saved(next, message))
    }
}

/// Меняет туннель после проверки плана и необходимых подтверждений.
pub(crate) fn switch(
    mut next: Profiles,
    id: u64,
    current: Option<Running>,
    plan: engine::Plan,
) -> Result<Event> {
    next.select(id)?;
    let Some(current) = current else {
        anyhow::bail!("Прежнее подключение завершилось")
    };
    let previous = match next.rules_for(current.profile_id) {
        Ok(rules) => rules,
        Err(e) => return Ok(Event::Recovered(current.tunnel, e.to_string())),
    };
    let restore = Some(current.tunnel.recovery(previous));
    match handover(
        Some(current.tunnel),
        Session::disconnect,
        || plan.connect(),
        || store::save(&next),
        restore,
    )? {
        Change::Connected(session) => Ok(Event::Changed(next, session)),
        Change::Recovered(session, reason) => Ok(Event::Recovered(session, reason)),
    }
}

/// Без активных правил возвращает план на подтверждение перед подключением.
pub(crate) fn run(settings: &Profiles, id: u64, activate: bool) -> Result<Event> {
    let plan = engine::prepare(&settings.rules_for(id)?)?;
    if !activate {
        Ok(match (plan.profile_summary, plan.warning) {
            (Some(summary), Some(_)) => Event::Warning(summary),
            (Some(summary), None) => Event::Message(format!(
                "Профиль проверен. Туннель не запускался.\n{summary}"
            )),
            (None, Some(warning)) => Event::Warning(warning.into()),
            (None, None) => {
                Event::Message("Профиль и правила проверены. Туннель не запускался.".into())
            }
        })
    } else if plan.profile_routes().is_some() {
        Ok(Event::Review(Box::new(plan)))
    } else {
        Ok(Event::Connected(plan.connect()?))
    }
}

enum Change<T> {
    Connected(T),
    Recovered(T, String),
}

// Both adapters use one global reservation. Close the old session before
// connecting. On a failed save also close the new one before recovering.
fn handover<T>(
    current: Option<T>,
    disconnect: impl Fn(T) -> Result<()>,
    connect: impl FnOnce() -> Result<T>,
    persist: impl FnOnce() -> Result<()>,
    restore: Option<impl FnOnce() -> Result<T>>,
) -> Result<Change<T>> {
    if let Some(old) = current {
        disconnect(old)?;
    }
    let result = connect().and_then(|next| {
        if let Err(error) = persist() {
            disconnect(next)?;
            return Err(error);
        }
        Ok(next)
    });
    match result {
        Ok(next) => Ok(Change::Connected(next)),
        Err(error) => {
            if let Some(restore) = restore {
                let previous = restore().with_context(|| {
                    format!("Переключение не удалось ({error:#}). Прежний туннель не восстановлен")
                })?;
                Ok(Change::Recovered(
                    previous,
                    format!("Восстановлен прежний туннель. Ошибка переключения — {error:#}"),
                ))
            } else {
                Err(error)
            }
        }
    }
}

#[test]
fn profile_handover_orders_cleanup_and_recovers_failures() {
    use std::cell::RefCell;
    struct Tunnel<'a>(&'a RefCell<Vec<&'static str>>, &'static str);
    impl Drop for Tunnel<'_> {
        fn drop(&mut self) {
            self.0.borrow_mut().push(self.1);
        }
    }
    for failure in ["none", "start", "save", "restore"] {
        let log = RefCell::new(Vec::new());
        let change = handover(
            Some(Tunnel(&log, "close old")),
            |tunnel| {
                drop(tunnel);
                Ok(())
            },
            || {
                log.borrow_mut().push("start");
                anyhow::ensure!(!matches!(failure, "start" | "restore"), "start failed");
                Ok(Tunnel(&log, "close new"))
            },
            || {
                log.borrow_mut().push("save");
                anyhow::ensure!(failure != "save", "save failed");
                Ok(())
            },
            Some(|| {
                log.borrow_mut().push("restore");
                anyhow::ensure!(failure != "restore", "restore failed");
                Ok(Tunnel(&log, "close restored"))
            }),
        );
        match failure {
            "none" => {
                assert!(matches!(change, Ok(Change::Connected(_))));
                assert_eq!(&*log.borrow(), &["close old", "start", "save"]);
            }
            "save" => {
                assert!(matches!(change, Ok(Change::Recovered(_, _))));
                assert_eq!(
                    &*log.borrow(),
                    &["close old", "start", "save", "close new", "restore"]
                );
            }
            _ => {
                assert_eq!(change.is_err(), failure == "restore");
                assert_eq!(&*log.borrow(), &["close old", "start", "restore"]);
            }
        }
    }
}
