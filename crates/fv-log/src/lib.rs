//! fv-log — `log` facade backend with pluggable sinks (16550, debugcon, UEFI ConOut).
//! Line format: `[tsc_us] cpuN vmX.vcpuY LEVEL module: msg` (ADR-014).
#![no_std]

#[cfg(test)]
extern crate std;

pub mod uart;

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use log::{Level, LevelFilter, Log, Metadata, Record};

/// Output sink. Implementations must tolerate being called from any CPU while the
/// logger's lock is held.
pub trait Sink: Send + Sync {
    fn write_str(&self, s: &str);
    /// Whether the sink is usable (UEFI ConOut becomes unusable after ExitBootServices).
    fn enabled(&self) -> bool {
        true
    }
}

/// Who is logging: host CPU index and (optional) VM / vCPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Context {
    pub cpu: u32,
    pub vm: Option<u32>,
    pub vcpu: u32,
}

pub const MAX_SINKS: usize = 6;

static TSC_KHZ: AtomicU64 = AtomicU64::new(0);
static TSC_BASE: AtomicU64 = AtomicU64::new(0);
static CONTEXT_FN: AtomicU64 = AtomicU64::new(0);
static MAX_LEVEL: AtomicU32 = AtomicU32::new(LevelFilter::Info as u32);

/// Until the TSC frequency is known (P1.2) timestamps assume this many kHz.
pub const ASSUMED_TSC_KHZ: u64 = 2_000_000;

pub fn set_tsc_khz(khz: u64) {
    TSC_KHZ.store(khz, Ordering::Relaxed);
}

/// Install a function returning the current execution context (per-CPU data).
pub fn set_context_fn(f: fn() -> Context) {
    CONTEXT_FN.store(f as usize as u64, Ordering::Relaxed);
}

fn context() -> Context {
    let f = CONTEXT_FN.load(Ordering::Relaxed);
    if f == 0 {
        return Context {
            cpu: 0,
            vm: None,
            vcpu: 0,
        };
    }
    // SAFETY: only `set_context_fn` stores into CONTEXT_FN, always a valid `fn() -> Context`.
    let f: fn() -> Context = unsafe { core::mem::transmute::<usize, fn() -> Context>(f as usize) };
    f()
}

pub fn parse_level(s: &str) -> Option<LevelFilter> {
    match s {
        "off" => Some(LevelFilter::Off),
        "error" => Some(LevelFilter::Error),
        "warn" => Some(LevelFilter::Warn),
        "info" => Some(LevelFilter::Info),
        "debug" => Some(LevelFilter::Debug),
        "trace" => Some(LevelFilter::Trace),
        _ => None,
    }
}

pub fn set_max_level(l: LevelFilter) {
    MAX_LEVEL.store(l as u32, Ordering::Relaxed);
    log::set_max_level(l);
}

/// Format one log line (without the trailing newline). Pure; used by the logger and tests.
pub fn format_line(
    w: &mut dyn Write,
    tsc_us: u64,
    ctx: Context,
    level: Level,
    module: &str,
    args: fmt::Arguments,
) -> fmt::Result {
    write!(w, "[{:>10}] cpu{} ", tsc_us, ctx.cpu)?;
    match ctx.vm {
        Some(vm) => write!(w, "vm{}.vcpu{} ", vm, ctx.vcpu)?,
        None => w.write_str("hv ")?,
    }
    write!(w, "{:<5} {}: {}", level, module, args)
}

pub struct Logger {
    sinks: spin::Mutex<[Option<&'static dyn Sink>; MAX_SINKS]>,
}

struct Fanout<'a>(&'a [Option<&'static dyn Sink>; MAX_SINKS]);
impl Write for Fanout<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for sink in self.0.iter().flatten() {
            if sink.enabled() {
                sink.write_str(s);
            }
        }
        Ok(())
    }
}

impl Logger {
    pub const fn new() -> Self {
        Self {
            sinks: spin::Mutex::new([None; MAX_SINKS]),
        }
    }
    pub fn add_sink(&self, s: &'static dyn Sink) {
        let mut g = self.sinks.lock();
        if let Some(slot) = g.iter_mut().find(|x| x.is_none()) {
            *slot = Some(s);
        }
    }
    pub fn clear_sinks(&self) {
        *self.sinks.lock() = [None; MAX_SINKS];
    }
    /// Write raw text to all sinks (used by panic/exception dumps; no lock if contended).
    pub fn raw(&self, args: fmt::Arguments) {
        let g = match self.sinks.try_lock() {
            Some(g) => g,
            // SAFETY-free fallback: dumps from fault handlers must not deadlock.
            None => {
                // SAFETY: force_unlock is only used in fatal paths where the lock holder is
                // the faulting context itself or will never run again.
                unsafe { self.sinks.force_unlock() };
                self.sinks.lock()
            }
        };
        let _ = Fanout(&g).write_fmt(args);
    }

    pub fn init_clock(&self) {
        TSC_BASE.store(fv_arch::regs::rdtsc(), Ordering::Relaxed);
    }
}

impl Default for Logger {
    fn default() -> Self {
        Self::new()
    }
}

fn now_us() -> u64 {
    let khz = match TSC_KHZ.load(Ordering::Relaxed) {
        0 => ASSUMED_TSC_KHZ,
        k => k,
    };
    let t = fv_arch::regs::rdtsc().wrapping_sub(TSC_BASE.load(Ordering::Relaxed));
    ((t as u128 * 1000) / khz as u128) as u64
}

/// Per-source limit for log lines a guest can trigger (ADR-027): a token bucket of
/// `burst` lines refilled with `per_s` lines per second, so a booting kernel's burst of console
/// lines passes and a flood is held to `per_s`. The first allowed line after suppression reports
/// how many were dropped. `now_s` is any monotonic seconds counter.
pub struct RateLimit {
    /// (last refill second, tokens, suppressed since the last report)
    st: spin::Mutex<(u64, u32, u64)>,
}

/// Verdict of [`RateLimit::allow`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Allow {
    No,
    Yes,
    /// allowed; `n` earlier lines were suppressed (log a summary first)
    YesAfter(u64),
}

impl Default for RateLimit {
    fn default() -> Self {
        Self::new()
    }
}

impl RateLimit {
    /// Starts with no tokens; the first `allow` fills the bucket.
    pub const fn new() -> Self {
        RateLimit {
            st: spin::Mutex::new((u64::MAX, 0, 0)),
        }
    }

    pub fn allow(&self, now_s: u64, per_s: u32, burst: u32) -> Allow {
        let mut g = self.st.lock();
        let (last, tokens, suppressed) = &mut *g;
        if *last == u64::MAX {
            *tokens = burst;
        } else if now_s > *last {
            let add = (now_s - *last).saturating_mul(per_s as u64);
            *tokens = (*tokens as u64).saturating_add(add).min(burst as u64) as u32;
        }
        *last = now_s;
        if *tokens == 0 {
            *suppressed += 1;
            return Allow::No;
        }
        *tokens -= 1;
        match core::mem::take(suppressed) {
            0 => Allow::Yes,
            n => Allow::YesAfter(n),
        }
    }

    /// Lines suppressed and not yet reported.
    pub fn pending(&self) -> u64 {
        self.st.lock().2
    }
}

/// Log records written since boot (for tests that bound log flooding).
pub static LINES: AtomicU64 = AtomicU64::new(0);

/// Number of log records written since boot.
pub fn lines() -> u64 {
    LINES.load(Ordering::Relaxed)
}

impl Log for Logger {
    fn enabled(&self, m: &Metadata) -> bool {
        (m.level() as u32) <= MAX_LEVEL.load(Ordering::Relaxed)
    }
    fn log(&self, r: &Record) {
        if !self.enabled(r.metadata()) {
            return;
        }
        LINES.fetch_add(1, Ordering::Relaxed);
        let g = self.sinks.lock();
        let mut f = Fanout(&g);
        let _ = format_line(
            &mut f,
            now_us(),
            context(),
            r.level(),
            r.module_path().unwrap_or("?"),
            *r.args(),
        );
        let _ = f.write_str("\n");
    }
    fn flush(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;

    #[test]
    fn line_format() {
        let mut s = String::new();
        let ctx = Context {
            cpu: 2,
            vm: Some(1),
            vcpu: 3,
        };
        format_line(
            &mut s,
            1234,
            ctx,
            Level::Warn,
            "hv::mm",
            format_args!("hello {}", 5),
        )
        .unwrap();
        assert_eq!(s, "[      1234] cpu2 vm1.vcpu3 WARN  hv::mm: hello 5");
        let mut s = String::new();
        format_line(
            &mut s,
            0,
            Context {
                cpu: 0,
                vm: None,
                vcpu: 0,
            },
            Level::Info,
            "x",
            format_args!("m"),
        )
        .unwrap();
        assert!(s.contains("cpu0 hv INFO "));
    }

    #[test]
    fn rate_limit_burst_then_rate_with_summary() {
        let r = RateLimit::new();
        // burst of 3
        for _ in 0..3 {
            assert_eq!(r.allow(5, 2, 3), Allow::Yes);
        }
        assert_eq!(r.allow(5, 2, 3), Allow::No);
        assert_eq!(r.allow(5, 2, 3), Allow::No);
        assert_eq!(r.pending(), 2);
        // one second later: 2 new tokens; the first line carries the suppressed count
        assert_eq!(r.allow(6, 2, 3), Allow::YesAfter(2));
        assert_eq!(r.allow(6, 2, 3), Allow::Yes);
        assert_eq!(r.allow(6, 2, 3), Allow::No);
        // a long pause refills to the burst, not beyond
        for _ in 0..3 {
            assert!(matches!(
                r.allow(100, 2, 3),
                Allow::Yes | Allow::YesAfter(_)
            ));
        }
        assert_eq!(r.allow(100, 2, 3), Allow::No);
    }

    #[test]
    fn levels() {
        assert_eq!(parse_level("trace"), Some(LevelFilter::Trace));
        assert_eq!(parse_level("bogus"), None);
    }
}
