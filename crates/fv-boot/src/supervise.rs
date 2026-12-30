//! Restart policy for the management VM (ADR-042).
//!
//! Pure and clock-free: the supervisor in `hv/src/services/supervisor.rs` feeds it the stop events
//! and obeys the answer. A stop is *planned* when the management VM asked for it with
//! `HV_RESTART_MGMT`; everything else (guest panic or reboot, triple fault, halt) is *unexpected*.
//! Unexpected stops back off 0, 1, 2, 4 ... 60 s; the fifth within ten minutes is followed by a pause of ten minutes, then
//! it starts over: a cause that goes away by itself (a switch that was off) must not leave the control plane down for good.

/// Failures within `WINDOW_US` that make the supervisor pause.
pub const MAX_FAILURES: usize = 5;
pub const WINDOW_US: u64 = 600 * 1_000_000;
/// The pause after [`MAX_FAILURES`]: as long as the window, so all of them are forgotten afterwards.
pub const PAUSE_US: u64 = WINDOW_US;
pub const MAX_DELAY_US: u64 = 60 * 1_000_000;
/// A planned restart less than this after the previous start counts as a failure (bounds a daemon
/// that asks for a restart in a loop).
pub const MIN_PLANNED_UPTIME_US: u64 = 5 * 1_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// launch again after `delay_us`; `failures` unexpected stops are in the window now
    Restart { delay_us: u64, failures: usize },
    /// too many failures: launch again after `delay_us`, a long time
    Pause { delay_us: u64, failures: usize },
}

#[derive(Clone, Debug, Default)]
pub struct Policy {
    /// times (µs) of the failures still inside the window, oldest first
    failures: [u64; MAX_FAILURES],
    n: usize,
}

impl Policy {
    pub const fn new() -> Policy {
        Policy {
            failures: [0; MAX_FAILURES],
            n: 0,
        }
    }

    /// The management VM stopped at `now_us` after running `uptime_us`.
    pub fn on_stop(&mut self, now_us: u64, uptime_us: u64, planned: bool) -> Decision {
        // forget failures that left the window
        let keep: [u64; MAX_FAILURES] = {
            let mut k = [0u64; MAX_FAILURES];
            let mut m = 0;
            for &t in &self.failures[..self.n] {
                if now_us.saturating_sub(t) < WINDOW_US {
                    k[m] = t;
                    m += 1;
                }
            }
            self.n = m;
            k
        };
        self.failures = keep;
        if planned && uptime_us >= MIN_PLANNED_UPTIME_US {
            return Decision::Restart {
                delay_us: 0,
                failures: self.n,
            };
        }
        if self.n == MAX_FAILURES {
            // the pause is as long as the window, so this needs a caller that did not wait; keep the answer stable
            return Decision::Pause {
                delay_us: PAUSE_US,
                failures: self.n,
            };
        }
        self.failures[self.n] = now_us;
        self.n += 1;
        if self.n >= MAX_FAILURES {
            return Decision::Pause {
                delay_us: PAUSE_US,
                failures: self.n,
            };
        }
        // 1st failure: at once; then 1 s, 2 s, 4 s, ... capped
        let delay_us = if self.n == 1 {
            0
        } else {
            (1_000_000u64 << (self.n - 2).min(20)).min(MAX_DELAY_US)
        };
        Decision::Restart {
            delay_us,
            failures: self.n,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const S: u64 = 1_000_000;

    #[test]
    fn unexpected_stops_back_off_pause_at_five_and_start_over() {
        let mut p = Policy::new();
        let mut t = 100 * S;
        let mut delays = std::vec::Vec::new();
        let mut last = None;
        for _ in 0..5 {
            last = Some(p.on_stop(t, 30 * S, false));
            if let Some(Decision::Restart { delay_us, .. }) = last {
                delays.push(delay_us / S);
                t += delay_us + 30 * S;
            }
        }
        assert_eq!(delays, [0, 1, 2, 4]);
        let pause = Decision::Pause {
            delay_us: PAUSE_US,
            failures: 5,
        };
        assert_eq!(last, Some(pause));
        // after the pause the next failure is a first one again
        assert_eq!(
            p.on_stop(t + PAUSE_US + 30 * S, 30 * S, false),
            Decision::Restart {
                delay_us: 0,
                failures: 1
            }
        );
    }

    #[test]
    fn planned_restarts_do_not_count() {
        let mut p = Policy::new();
        for i in 0..20 {
            let d = p.on_stop(100 * S + i * 10 * S, 10 * S, true);
            assert_eq!(
                d,
                Decision::Restart {
                    delay_us: 0,
                    failures: 0
                }
            );
        }
    }

    #[test]
    fn a_planned_restart_in_a_loop_counts_as_failure() {
        let mut p = Policy::new();
        let mut gave_up = false;
        for i in 0..6 {
            // asks for a restart 1 s after each start
            if let Decision::Pause { .. } = p.on_stop(100 * S + i * 2 * S, S, true) {
                gave_up = true;
                break;
            }
        }
        assert!(gave_up);
    }

    #[test]
    fn failures_leave_the_window() {
        let mut p = Policy::new();
        for i in 0..4 {
            assert!(matches!(
                p.on_stop(i * 100 * S, 30 * S, false),
                Decision::Restart { .. }
            ));
        }
        // 10 minutes after the first failure the early ones are forgotten
        match p.on_stop(4 * 100 * S + 400 * S, 30 * S, false) {
            Decision::Restart { failures, .. } => assert!(failures < 5),
            d => panic!("{d:?}"),
        }
        // one long quiet stretch later the history is empty again
        match p.on_stop(10_000 * S, 30 * S, false) {
            Decision::Restart { delay_us, failures } => {
                assert_eq!((delay_us, failures), (0, 1))
            }
            d => panic!("{d:?}"),
        }
    }

    // with five failures the longest delay is 4 s: the 60 s cap only matters if MAX_FAILURES grows
    const _: () = assert!(MAX_DELAY_US >= 4_000_000);
}
