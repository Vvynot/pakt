//! A single, coalesced progress value for one file open. The worker owns
//! publication. Observers can cancel without holding an SQLite connection.
use crate::sqlite::{Db, Result};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex,
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ImportPhase {
    #[default]
    Preparing,
    WaitingForCache,
    Copying {
        bytes: u64,
        total: u64,
    },
    Reading {
        frames: u64,
        bytes: u64,
        total: u64,
    },
    Addresses,
    Time,
    Protocol,
    Verifying,
}

#[derive(Default)]
pub struct ImportControl {
    phase: Mutex<ImportPhase>,
    cancelled: AtomicBool,
}

impl ImportControl {
    pub fn phase(&self) -> ImportPhase {
        *self.phase.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub(crate) fn check(&self) -> Result<()> {
        if self.is_cancelled() {
            return Err("opening the recording was cancelled".into());
        }
        Ok(())
    }

    pub(crate) fn update(&self, phase: ImportPhase) -> Result<()> {
        self.check()?;
        *self.phase.lock().unwrap_or_else(|e| e.into_inner()) = phase;
        Ok(())
    }

    pub(crate) fn run<T>(
        &self,
        db: &Db,
        phase: ImportPhase,
        op: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        self.update(phase)?;
        db.interruptible(&self.cancelled, op)
    }
}
