//! Session-local counters. No periodic polling or packet contents are retained.
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};

#[derive(Default)]
pub(crate) struct QueueStats {
    accepted: AtomicU64,
    dropped: AtomicU64,
    high_water: AtomicUsize,
}

impl QueueStats {
    pub(crate) fn accepted(&self, depth: usize) {
        self.accepted.fetch_add(1, Relaxed);
        if depth > self.high_water.load(Relaxed) {
            self.high_water.fetch_max(depth, Relaxed);
        }
    }

    pub(crate) fn dropped(&self) {
        self.dropped.fetch_add(1, Relaxed);
    }

    fn snapshot(&self) -> serde_json::Value {
        serde_json::json!({
            "accepted": self.accepted.load(Relaxed),
            "dropped": self.dropped.load(Relaxed),
            "highWater": self.high_water.load(Relaxed),
        })
    }
}

#[derive(Default)]
pub(crate) struct Stats {
    pub(crate) outbound: QueueStats,
    pub(crate) inbound: QueueStats,
    pub(crate) fragmented: AtomicU64,
    pub(crate) sent_frames: AtomicU64,
    pub(crate) send_failures: AtomicU64,
}

impl Stats {
    pub(crate) fn snapshot(&self) -> serde_json::Value {
        serde_json::json!({
            "outbound": self.outbound.snapshot(),
            "inbound": self.inbound.snapshot(),
            "fragmentedPackets": self.fragmented.load(Relaxed),
            "submittedFrames": self.sent_frames.load(Relaxed),
            "sendFailures": self.send_failures.load(Relaxed),
        })
    }
}

impl Drop for Stats {
    fn drop(&mut self) {
        tracing::debug!(stats = %self.snapshot(), "tunnel session counters");
    }
}
