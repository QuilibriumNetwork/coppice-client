//! Optional local timing counters. Labels are fixed protocol operations, never identities/keys.
#[cfg(feature = "metrics")]
use std::{collections::BTreeMap, sync::Mutex, time::Instant};
/// Inclusive elapsed timing for one fixed library operation, when metrics are enabled.
#[cfg(feature = "metrics")]
pub struct ProtocolMetric {
    /// Fixed operation label. No protocol bytes or endpoint identifiers are collected.
    pub operation: &'static str,
    /// Number of completed calls.
    pub calls: u64,
    /// Sum of inclusive elapsed nanoseconds, including nested operations.
    pub nanos: u128,
    /// Longest inclusive call, in nanoseconds.
    pub max_nanos: u128,
}
#[cfg(feature = "metrics")]
static TIMINGS: Mutex<BTreeMap<&'static str, (u64, u128, u128)>> = Mutex::new(BTreeMap::new());
/// Drain process-local operation timings. Enabled explicitly; no logging/network output occurs.
#[cfg(feature = "metrics")]
pub fn take_protocol_metrics() -> Vec<ProtocolMetric> {
    TIMINGS
        .lock()
        .map(|mut m| {
            std::mem::take(&mut *m)
                .into_iter()
                .map(|(operation, (calls, nanos, max_nanos))| ProtocolMetric {
                    operation,
                    calls,
                    nanos,
                    max_nanos,
                })
                .collect()
        })
        .unwrap_or_default()
}
pub(crate) struct Span {
    #[cfg(feature = "metrics")]
    start: Instant,
    #[cfg(feature = "metrics")]
    operation: &'static str,
}
impl Span {
    #[inline]
    pub(crate) fn new(_operation: &'static str) -> Self {
        Self {
            #[cfg(feature = "metrics")]
            start: Instant::now(),
            #[cfg(feature = "metrics")]
            operation: _operation,
        }
    }
}
#[cfg(feature = "metrics")]
impl Drop for Span {
    fn drop(&mut self) {
        let n = self.start.elapsed().as_nanos();
        if let Ok(mut m) = TIMINGS.lock() {
            let e = m.entry(self.operation).or_default();
            e.0 = e.0.saturating_add(1);
            e.1 = e.1.saturating_add(n);
            e.2 = e.2.max(n);
        }
    }
}
