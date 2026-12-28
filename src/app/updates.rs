//! Фоновая проверка и загрузка обновлений. Отмена сохраняет предыдущее состояние.

use super::task::Event;
use anyhow::Result;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
};
use vpn_aggregator::{
    engine::Session,
    updates::{Feed, Installer, Release},
};

#[derive(Default)]
pub(crate) enum State {
    #[default]
    Idle,
    Current,
    Available(Release),
    Ready(Installer),
    Failed(String),
}

#[derive(Default)]
struct Progress {
    bytes: AtomicU64,
    cancelled: AtomicBool,
}

pub(crate) struct Job {
    handle: thread::JoinHandle<Result<State>>,
    progress: Arc<Progress>,
    size: Option<u64>,
}

#[derive(Default)]
pub(crate) struct Updates {
    pub(crate) state: State,
    pub(crate) job: Option<Job>,
}

impl Updates {
    fn start(
        &mut self,
        size: Option<u64>,
        work: impl FnOnce(&Progress) -> Result<State> + Send + 'static,
    ) {
        let progress = Arc::<Progress>::default();
        let shared = progress.clone();
        self.job = Some(Job {
            handle: thread::spawn(move || work(&shared)),
            progress,
            size,
        });
    }

    pub(crate) fn poll(&mut self) {
        if self
            .job
            .as_ref()
            .is_some_and(|job| job.handle.is_finished())
        {
            let job = self.job.take().unwrap();
            let result = job.handle.join();
            if !job.progress.cancelled.load(Ordering::Relaxed) {
                self.state = match result {
                    Ok(Ok(state)) => state,
                    Ok(Err(err)) => State::Failed(format!("{err:#}")),
                    Err(_) => State::Failed("Проверка обновлений прервана.".into()),
                };
            }
        }
    }

    pub(crate) fn check(&mut self) {
        self.start(None, move |_| {
            Ok(match Feed::configured().check()? {
                Some(release) => State::Available(release),
                None => State::Current,
            })
        });
    }

    pub(crate) fn download(&mut self, release: Release) {
        self.start(Some(release.size()), move |progress| {
            release
                .download(|bytes| {
                    progress.bytes.store(bytes, Ordering::Relaxed);
                    !progress.cancelled.load(Ordering::Relaxed)
                })
                .map(State::Ready)
        });
    }
}

impl Job {
    pub(crate) fn downloaded(&self) -> Option<(u64, u64)> {
        Some((self.progress.bytes.load(Ordering::Relaxed), self.size?))
    }

    pub(crate) fn cancelled(&self) -> bool {
        self.progress.cancelled.load(Ordering::Relaxed)
    }

    pub(crate) fn cancel(&self) {
        self.progress.cancelled.store(true, Ordering::Relaxed);
    }
}

pub(crate) fn install(installer: Installer, session: Option<Session>) -> Result<Event> {
    installer.install(|| {
        if let Some(session) = session {
            session.disconnect()?;
        }
        Ok(())
    })?;
    Ok(Event::InstallerStarted)
}

#[test]
fn cancel_discards_results() {
    let mut updates = Updates::default();
    updates.start(None, |_| Ok(State::Current));
    let job = updates.job.as_ref().unwrap();
    job.cancel();
    while !job.handle.is_finished() {
        thread::yield_now();
    }
    updates.poll();
    assert!(updates.job.is_none() && matches!(updates.state, State::Idle));
}
