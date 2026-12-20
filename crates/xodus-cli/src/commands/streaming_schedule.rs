//! Adjust admission only: never cancel or restart an active file to shrink the window.
use futures_util::{StreamExt, stream::FuturesUnordered};
use msixvc::streaming_http::range_retries;
use std::{cell::Cell, future::Future, time::Duration};
use tokio::time::Instant;

#[derive(Default)]
pub(super) struct Signals {
    bytes: Cell<u64>,
    blocked: Cell<bool>,
}

impl Signals {
    pub(super) fn advance(&self, n: u64) {
        self.bytes.set(self.bytes.get().saturating_add(n));
    }

    pub(super) fn disk_busy(&self) {
        self.blocked.set(true);
    }
}

struct Window {
    limit: usize,
    previous_rate: Option<f64>,
    cooldown: u8,
}

impl Window {
    fn sample(&mut self, rate: f64, pressure: bool) {
        if pressure {
            self.limit = (self.limit / 2).max(1);
            self.cooldown = 2;
            self.previous_rate = None;
        } else if rate > 0.0 {
            let previous = self.previous_rate.replace(rate);
            if self.cooldown > 0 {
                self.cooldown -= 1;
                // A single stream may have stable throughput even after the
                // bottleneck clears. Probe back towards the initial window.
                if self.cooldown == 0 && self.limit < 4 {
                    self.previous_rate = None;
                }
            } else if previous.is_some_and(|old| rate < old * 0.75) {
                self.limit = (self.limit * 3 / 4).max(1);
                self.cooldown = 1;
            } else if previous.is_none_or(|old| rate > old * 1.08) {
                self.limit = (self.limit * 2).min(32);
            } else {
                // Hold a plateau rather than racing towards the maximum.
                self.cooldown = 3;
            }
        }
    }
}

pub(super) async fn run<I, F, Fut>(
    mut jobs: I,
    fixed: Option<usize>,
    signals: &Signals,
    mut start: F,
) where
    I: Iterator,
    F: FnMut(I::Item) -> Fut,
    Fut: Future<Output = ()>,
{
    let mut active = FuturesUnordered::new();
    let fixed = fixed.filter(|&limit| limit != 0);
    let mut window = Window {
        limit: fixed.unwrap_or(4),
        previous_rate: None,
        cooldown: 0,
    };
    let mut last = Instant::now();
    let mut retries = range_retries();
    loop {
        while active.len() < window.limit {
            let Some(job) = jobs.next() else {
                drop(jobs);
                while active.next().await.is_some() {}
                return;
            };
            active.push(start(job));
        }
        if fixed.is_some() {
            active.next().await;
            continue;
        }
        // A large file may not finish for minutes. Keep one deadline across
        // completions, and poll active jobs even when the window has shrunk.
        let deadline = last + Duration::from_secs(1);
        tokio::select! {
            biased;
            _ = active.next() => {},
            _ = tokio::time::sleep_until(deadline) => {},
        }
        let sampled = Instant::now();
        if sampled < deadline {
            continue;
        }
        let elapsed = sampled - last;
        let now = range_retries();
        let pressure = signals.blocked.replace(false) || now != retries;
        let rate = signals.bytes.replace(0) as f64 / elapsed.as_secs_f64();
        window.sample(rate, pressure);
        retries = now;
        last = sampled;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_schedule_bounds_growth_and_backs_off_on_pressure() {
        let mut w = Window {
            limit: 4,
            previous_rate: None,
            cooldown: 0,
        };
        for rate in [10., 20., 40., 80.] {
            w.sample(rate, false);
        }
        assert_eq!(w.limit, 32);
        w.sample(80., false);
        assert_eq!(w.limit, 32);
        w.sample(80., true);
        assert_eq!(w.limit, 16);
        for _ in 0..8 {
            w.sample(0., true);
        }
        assert_eq!(w.limit, 1);
        for _ in 0..3 {
            w.sample(10., false);
        }
        assert_eq!(w.limit, 2);
        w.sample(4., false);
        assert_eq!(w.limit, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn streaming_schedule_recovers_during_a_long_file_without_restarting_it() {
        let signals = Signals::default();
        let start = Instant::now();
        let second = Cell::new(None);
        let finished = Cell::new(0);
        run(0..6, None, &signals, |id| {
            let (signals, second, finished) = (&signals, &second, &finished);
            async move {
                if id == 5 { second.set(Some(start.elapsed())); }
                for _ in 0..if id < 4 { 2 } else { 30 } {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    signals.advance(1 << 20);
                    if id < 4 { signals.disk_busy(); }
                }
                finished.set(finished.get() + 1);
            }
        }).await;
        // Two pressure samples force 4 -> 2 -> 1. No new admission until
        // the cooldown expires, but no need to wait for the 30s job either.
        assert!((5..=7).contains(&second.get().unwrap().as_secs()));
        assert_eq!(finished.get(), 6);
    }

    #[tokio::test(start_paused = true)]
    async fn streaming_schedule_respects_manual_limits_and_drains_all_jobs() {
        for fixed in [None, Some(0), Some(1), Some(4), Some(9)] {
            let signals = Signals::default();
            let active = Cell::new(0);
            let peak = Cell::new(0);
            let done = Cell::new(0);
            run(0..100, fixed, &signals, |_| async {
                active.set(active.get() + 1);
                peak.set(peak.get().max(active.get()));
                tokio::time::sleep(Duration::from_millis(300)).await;
                signals.advance(8192);
                active.set(active.get() - 1);
                done.set(done.get() + 1);
            })
            .await;
            assert_eq!(done.get(), 100);
            assert_eq!(active.get(), 0);
            if let Some(n @ 1..) = fixed {
                assert_eq!(peak.get(), n);
            } else {
                assert!((8..=32).contains(&peak.get()));
            }
        }
    }
}
