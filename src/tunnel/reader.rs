//! Lifetime guard for the single blocking Windows reader. Kept platform neutral
//! so cancellation can be tested without loading a kernel driver.
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};

use anyhow::{Context, Result};
use tokio::sync::oneshot;
use tracing::warn;

pub(super) struct ReaderThread {
    stop: Arc<AtomicBool>,
    wake: Box<dyn Fn() -> Result<()> + Send>,
    thread: Option<thread::JoinHandle<()>>,
}

impl ReaderThread {
    pub(super) fn spawn(
        read: impl FnOnce(&AtomicBool) -> Result<()> + Send + 'static,
        wake: impl Fn() -> Result<()> + Send + 'static,
    ) -> Result<(Self, oneshot::Receiver<Result<()>>)> {
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = stop.clone();
        let (done, result) = oneshot::channel();
        let thread = thread::Builder::new()
            .name("miki-wintun".into())
            .spawn(move || {
                let _ = done.send(read(&worker_stop));
            })
            .context("start Wintun reader")?;
        Ok((
            Self {
                stop,
                wake: Box::new(wake),
                thread: Some(thread),
            },
            result,
        ))
    }
}

impl Drop for ReaderThread {
    fn drop(&mut self) {
        // Check this flag between packets too: a continuously busy ring may
        // never wait on the shutdown event.
        self.stop.store(true, Ordering::Relaxed);
        if let Err(error) = (self.wake)() {
            warn!(%error, "stop Wintun reader");
        }
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            warn!("Wintun reader panicked");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Condvar, Mutex, mpsc};
    use std::time::Duration;

    #[test]
    fn dropping_reader_wakes_and_joins_a_blocked_worker() {
        let event = Arc::new((Mutex::new(false), Condvar::new()));
        let worker_event = event.clone();
        let (started, ready) = mpsc::channel();
        let (reader, mut result) = ReaderThread::spawn(
            move |_| {
                let (lock, changed) = &*worker_event;
                let signalled = lock.lock().unwrap();
                started.send(()).unwrap();
                let (signalled, timeout) = changed
                    .wait_timeout_while(signalled, Duration::from_secs(5), |signalled| !*signalled)
                    .unwrap();
                assert!(
                    !timeout.timed_out() && *signalled,
                    "shutdown did not wake the reader"
                );
                Ok(())
            },
            move || {
                let (lock, changed) = &*event;
                *lock.lock().unwrap() = true;
                changed.notify_all();
                Ok(())
            },
        )
        .unwrap();
        ready.recv_timeout(Duration::from_secs(5)).unwrap();
        drop(reader);
        // Drop joins the thread, so completion must already be available.
        result.try_recv().unwrap().unwrap();
    }

    #[test]
    fn dropping_reader_stops_a_continuously_busy_worker() {
        let (started, ready) = mpsc::channel();
        let (reader, mut result) = ReaderThread::spawn(
            move |stop| {
                started.send(()).unwrap();
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                while !stop.load(Ordering::Relaxed) {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "reader ignored cancellation"
                    );
                    std::thread::yield_now();
                }
                Ok(())
            },
            || Ok(()),
        )
        .unwrap();
        ready.recv_timeout(Duration::from_secs(5)).unwrap();
        drop(reader);
        result.try_recv().unwrap().unwrap();
    }
}
