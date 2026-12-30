//! TSC frequency (CPUID 0x15 → HPET → ACPI PM timer → CPUID 0x16) and delays.

use crate::acpi::AcpiInfo;
use core::sync::atomic::{AtomicU64, Ordering};
use fv_arch::{port, regs, tsc};

static TSC_HZ: AtomicU64 = AtomicU64::new(0);

pub fn tsc_hz() -> u64 {
    TSC_HZ.load(Ordering::Relaxed)
}

pub fn delay_us(us: u64) {
    let end = regs::rdtsc().wrapping_add(tsc::us_to_ticks(us, tsc_hz().max(1_000_000_000)));
    while (end.wrapping_sub(regs::rdtsc()) as i64) > 0 {
        core::hint::spin_loop();
    }
}

pub fn now_us() -> u64 {
    (regs::rdtsc() as u128 * 1_000_000 / tsc_hz().max(1) as u128) as u64
}

fn hpet_rd(base: u64, off: u64) -> u64 {
    // SAFETY: the HPET register block is mapped UC (MMIO window or `map_mmio`).
    unsafe { core::ptr::read_volatile((base + off) as *const u64) }
}
fn hpet_wr(base: u64, off: u64, v: u64) {
    // SAFETY: see `hpet_rd`.
    unsafe { core::ptr::write_volatile((base + off) as *mut u64, v) }
}

/// Measure TSC Hz over ~20 ms against the HPET main counter.
fn from_hpet(base: u64) -> Option<(u64, u64)> {
    crate::mem::map_mmio(base, 0x1000).ok()?;
    let period = (hpet_rd(base, 0) >> 32) as u32;
    let hz = tsc::hpet_hz(period)?;
    hpet_wr(base, 0x10, hpet_rd(base, 0x10) | 1); // ENABLE_CNF
    let wait = hz / 50; // 20 ms
    let c0 = hpet_rd(base, 0xF0);
    let t0 = regs::rdtsc();
    let mut c1 = c0;
    for _ in 0..500_000_000u64 {
        c1 = hpet_rd(base, 0xF0);
        if c1.wrapping_sub(c0) >= wait {
            break;
        }
    }
    let t1 = regs::rdtsc();
    let d = c1.wrapping_sub(c0);
    if d < wait {
        return None;
    }
    Some((tsc::from_reference(t1 - t0, d, hz)?, hz))
}

/// ACPI PM timer (24-bit unless FADT says 32-bit), ~10 ms.
fn from_pm_timer(port_no: u16, wide: bool) -> Option<u64> {
    let mask: u32 = if wide { 0xFFFF_FFFF } else { 0xFF_FFFF };
    let rd = || port::inl(port_no) & mask;
    let want = (tsc::PM_TIMER_HZ / 100) as u32;
    let c0 = rd();
    let t0 = regs::rdtsc();
    let mut d = 0;
    for _ in 0..100_000_000u32 {
        d = rd().wrapping_sub(c0) & mask;
        if d >= want {
            break;
        }
    }
    let t1 = regs::rdtsc();
    if d < want {
        return None;
    }
    tsc::from_reference(t1 - t0, d as u64, tsc::PM_TIMER_HZ)
}

pub fn init(acpi: &AcpiInfo) {
    let (a, b, c, _) = regs::cpuid(0x15, 0);
    let max_leaf = regs::cpuid(0, 0).0;
    let c15 = if max_leaf >= 0x15 {
        tsc::from_cpuid15(a, b, c, 0)
    } else {
        None
    };
    let c16 = if max_leaf >= 0x16 {
        tsc::from_cpuid16(regs::cpuid(0x16, 0).0)
    } else {
        None
    };
    let hpet = acpi.hpet.and_then(|h| from_hpet(h.base));
    let pm = acpi
        .fadt
        .filter(|f| f.pm_tmr_blk != 0)
        .and_then(|f| from_pm_timer(f.pm_tmr_blk as u16, f.flags & (1 << 8) != 0));
    log::info!(
        "tsc candidates: cpuid15={:?} cpuid16={:?} hpet={:?} pm={:?}",
        c15,
        c16,
        hpet.map(|h| h.0),
        pm
    );
    let (hz, src) = if let Some(h) = c15 {
        (h, "cpuid15")
    } else if let Some((h, _)) = hpet {
        (h, "hpet")
    } else if let Some(h) = pm {
        (h, "pm-timer")
    } else if let Some(h) = c16 {
        (h, "cpuid16")
    } else {
        log::error!("no TSC frequency source; assuming 2 GHz");
        (2_000_000_000, "assumed")
    };
    // Sanity cross-check against an independent reference if we used CPUID.
    if let Some((h, _)) = hpet {
        let diff = h.abs_diff(hz) * 1000 / hz;
        if diff > 20 {
            log::warn!(
                "tsc: {src} says {hz} Hz but HPET measurement says {h} Hz ({}‰ off)",
                diff
            );
        }
    }
    TSC_HZ.store(hz, Ordering::SeqCst);
    fv_log::set_tsc_khz(hz / 1000);
    log::info!("tsc: {} MHz (source: {src})", hz / 1_000_000);
}
