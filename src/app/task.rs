//! Результаты фоновых операций и завершение работы при выходе.

use super::profiles::Profiles;
use anyhow::{Context, Result};
use std::sync::mpsc;
use vpn_aggregator::{
    bgp,
    engine::{self, Session},
};

pub(crate) enum Event {
    InstallerStarted,
    Load(Profiles),
    Saved(Profiles, String),
    Processes(Vec<String>),
    Review(Box<engine::Plan>),
    Message(String),
    Connected(Session),
    Changed(Profiles, Session),
    Recovered(Session, String),
    Warning(String),
    Preview(bgp::Download),
}

/// Тип операции определяет обработку ошибки загрузки и порядок выхода.
#[derive(Clone, Copy)]
pub(crate) enum Operation {
    Load,
    Background(&'static str),
    Lifecycle(&'static str),
}

pub(crate) struct Task {
    operation: Operation,
    rx: mpsc::Receiver<Result<Event>>,
}

impl Task {
    pub(crate) fn spawn(
        operation: Operation,
        action: impl FnOnce() -> Result<Event> + Send + 'static,
        notify: impl FnOnce() + Send + 'static,
    ) -> Self {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            if tx.send(action()).is_ok() {
                notify();
            }
        });
        Self { operation, rx }
    }

    pub(crate) fn operation(&self) -> Operation {
        self.operation
    }

    pub(crate) fn poll(&self) -> Option<Result<Event>> {
        match self.rx.try_recv() {
            Ok(result) => Some(result),
            Err(mpsc::TryRecvError::Disconnected) => {
                Some(Err(anyhow::anyhow!("Фоновая операция прервана")))
            }
            Err(mpsc::TryRecvError::Empty) => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn completed(operation: Operation, result: Result<Event>) -> Self {
        let (tx, rx) = mpsc::channel();
        tx.send(result).unwrap();
        Self { operation, rx }
    }
}

// On exit do not process UI actions such as automatically connecting after
// an import. A worker can still return a live session after the last frame.
pub(crate) fn finish_shutdown(session: Option<Session>, task: Option<Task>) -> Result<()> {
    let active = session.map(Session::disconnect).transpose();
    if let Some(task) = task.filter(|t| matches!(t.operation, Operation::Lifecycle(_))) {
        match task
            .rx
            .recv()
            .context("Фоновая операция прервана при выходе")??
        {
            Event::Connected(s) | Event::Changed(_, s) | Event::Recovered(s, _) => {
                s.disconnect()?
            }
            _ => {}
        }
    }
    active?;
    Ok(())
}
