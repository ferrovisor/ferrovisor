//! Software watchdog. The PCH TCO watchdog of the lab box cannot be used (its timer never counts,
//! bare-metal experiment `hw_wdt`), so every CPU stamps a heartbeat in its scheduler/idle loop and
//! checks the others; a CPU that made no progress for `wdt=N` seconds (hung exit handler, lock
//! deadlock, interrupts off) makes the checker log the fact and reset the machine. Idle CPUs wake
//! once per second to run the check. It cannot catch a machine-wide freeze (then the lab's power
//! plug is the last resort).

use crate::percpu::{self, PerCpu};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use fv_arch::regs;

static ENABLED: AtomicBool = AtomicBool::new(false);
static FIRED: AtomicBool = AtomicBool::new(false);
/// timeout in TSC ticks
static LIMIT: AtomicU64 = AtomicU64::new(0);

fn ticks_to_ms(t: u64) -> u64 {
    (t as u128 * 1000 / crate::time::tsc_hz().max(1) as u128) as u64
}

/// Arm the watchdog with `secs` seconds (needs the TSC frequency).
pub fn enable(secs: u32) {
    let hz = crate::time::tsc_hz();
    if secs == 0 || hz == 0 {
        return;
    }
    LIMIT.store(hz.saturating_mul(secs as u64), Ordering::Relaxed);
    // every CPU is considered alive "now"; CPUs that never run the loops stay unmonitored (0)
    ENABLED.store(true, Ordering::Release);
    log::info!("wdt: software watchdog armed, {secs} s");
}

/// The scenario ended: the exit path owns the timing from here (reset delay or halt).
pub fn disable() {
    ENABLED.store(false, Ordering::Release);
}

pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

/// Stamp this CPU's heartbeat and check everybody else's.
pub fn tick(me: &PerCpu) {
    if !enabled() {
        return;
    }
    let now = regs::rdtsc();
    me.heartbeat.store(now, Ordering::Relaxed);
    let limit = LIMIT.load(Ordering::Relaxed);
    // no copy of the CPU list per pass (B25); the stuck CPU is reported after the lock is gone
    let stuck = percpu::try_with_all(|cpus| {
        cpus.iter().find_map(|p| {
            let hb = p.heartbeat.load(Ordering::Relaxed);
            // signed: another CPU may have stamped a heartbeat just after our `now` was read
            let age = now.wrapping_sub(hb) as i64;
            (p.index != me.index && hb != 0 && age > limit as i64).then_some((p.index, age))
        })
    })
    .flatten();
    if let Some((index, age)) = stuck {
        if !FIRED.swap(true, Ordering::AcqRel) {
            let age_ms = ticks_to_ms(age as u64);
            crate::fatal!(
                "FV-WDT: cpu{} made no progress for {age_ms} ms (limit {} ms), cpu{} resets the machine",
                index,
                ticks_to_ms(limit),
                me.index
            );
            if !crate::fatal::armed() {
                // scenarios: reset soon (the log ring was flushed by the sinks); in QEMU this ends the run as FAIL
                if crate::reset::RESET_AFTER_S.load(Ordering::Relaxed) > 1 {
                    crate::reset::RESET_AFTER_S.store(1, Ordering::Relaxed);
                }
            }
            crate::fatal::fatal_stop(
                crate::fatal::Kind::Watchdog,
                None,
                format_args!("cpu{index} made no progress for {age_ms} ms"),
            );
        }
    }
}
