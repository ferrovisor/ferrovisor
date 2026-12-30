//! Local APIC in x2APIC mode (ADR-005) and legacy PIC shutdown.

use fv_arch::apic::*;
use fv_arch::{msr, port, regs};

pub const TIMER_VECTOR: u8 = 0x40;
pub const CALL_VECTOR: u8 = 0x41;
pub const ERROR_VECTOR: u8 = 0xFE;
pub const SPURIOUS_VECTOR: u8 = 0xFF;
/// Host IPI that only forces a VM exit / wakes a halted pCPU (vCPU wake-up, stop requests).
pub const KICK_VECTOR: u8 = 0x42;

pub fn supported() -> (bool, bool) {
    let ecx = regs::cpuid(1, 0).2;
    (
        ecx & CPUID1_ECX_X2APIC != 0,
        ecx & CPUID1_ECX_TSC_DEADLINE != 0,
    )
}

/// Mask the 8259s so no legacy interrupt can arrive on vectors we do not handle.
pub fn disable_pic() {
    port::outb(0x21, 0xFF);
    port::outb(0xA1, 0xFF);
}

fn wr(reg: u32, v: u64) {
    // SAFETY: x2APIC register write; x2APIC mode is enabled by `enable_local` first.
    unsafe { msr::wrmsr(reg, v) };
}

/// Enable this CPU's local APIC in x2APIC mode with all LVTs masked.
pub fn enable_local() {
    let base = msr::rdmsr(msr::IA32_APIC_BASE);
    // SAFETY: setting EN|EXTD on a CPU that reports x2APIC support (checked by caller).
    unsafe {
        msr::wrmsr(
            msr::IA32_APIC_BASE,
            base | APIC_BASE_ENABLE | APIC_BASE_X2APIC,
        )
    };
    wr(REG_TPR, 0);
    mask_optional_lvts();
    wr(REG_LVT_ERROR, ERROR_VECTOR as u64);
    wr(REG_LVT_LINT0, LVT_MASKED as u64);
    wr(REG_LVT_LINT1, LVT_MASKED as u64);
    wr(REG_LVT_TIMER, LVT_MASKED as u64);
    wr(REG_SVR, (SVR_ENABLE | SPURIOUS_VECTOR as u32) as u64);
    wr(REG_ESR, 0);
}

/// Firmware may leave the thermal, performance-counter and CMCI LVT entries unmasked with
/// vectors we never handle (bare metal showed endless "APIC error, ESR=0x40" = illegal vector
/// received). Mask the ones this CPU implements and log what was found.
fn mask_optional_lvts() {
    let max_lvt = (msr::rdmsr(REG_VERSION) >> 16) as u32 & 0xFF; // index of the last LVT entry
    let mut found = [None::<(&str, u32)>; 3];
    let entries = [
        ("perf", REG_LVT_PERF, 4u32),
        ("thermal", REG_LVT_THERMAL, 5),
        ("cmci", REG_LVT_CMCI, 6),
    ];
    for (slot, (name, reg, idx)) in found.iter_mut().zip(entries) {
        if max_lvt >= idx {
            let v = msr::rdmsr(reg) as u32;
            if v & LVT_MASKED == 0 {
                *slot = Some((name, v));
            }
            wr(reg, LVT_MASKED as u64 | (v & 0xFF) as u64);
        }
    }
    if found.iter().any(Option::is_some) {
        log::warn!(
            "apic: firmware left LVT entries unmasked (masked now): {:x?}",
            found
        );
    }
}

/// Mask every IOAPIC pin: the hypervisor takes no legacy device interrupts, and firmware may
/// have left pins routed to vectors we do not handle. Logs pins that were live.
pub fn mask_ioapics(ioapics: &[(u8, u32, u32)]) {
    for &(id, base, gsi) in ioapics {
        let base = base as u64;
        if crate::mem::map_mmio(base, 0x1000).is_err() {
            log::warn!("ioapic {id}: cannot map {base:#x}");
            continue;
        }
        let rd = |idx: u32| -> u32 {
            // SAFETY: IOREGSEL/IOWIN of a mapped (UC) IOAPIC register window.
            unsafe {
                core::ptr::write_volatile(base as *mut u32, idx);
                core::ptr::read_volatile((base + 0x10) as *const u32)
            }
        };
        let wr_io = |idx: u32, v: u32| {
            // SAFETY: as above.
            unsafe {
                core::ptr::write_volatile(base as *mut u32, idx);
                core::ptr::write_volatile((base + 0x10) as *mut u32, v);
            }
        };
        let pins = ((rd(1) >> 16) & 0xFF) + 1;
        let mut live = 0u32;
        for pin in 0..pins.min(120) {
            let lo = rd(0x10 + 2 * pin);
            if lo & (1 << 16) == 0 {
                live += 1;
                log::info!(
                    "ioapic {id}: gsi {} was routed to vector {:#x} (delivery {}), masking",
                    gsi + pin,
                    lo & 0xFF,
                    (lo >> 8) & 7
                );
                wr_io(0x10 + 2 * pin, lo | (1 << 16));
            }
        }
        log::info!("ioapic {id}: {pins} pins, {live} were unmasked");
    }
}

pub fn id() -> u32 {
    msr::rdmsr(REG_ID) as u32
}

pub fn eoi() {
    wr(REG_EOI, 0);
}

pub fn send_ipi(dest: u32, vector: u8, delivery: Delivery, shorthand: Shorthand) {
    wr(REG_ICR, icr(dest, vector, delivery, true, shorthand));
}

pub fn read_esr() -> u32 {
    wr(REG_ESR, 0);
    msr::rdmsr(REG_ESR) as u32
}

/// Program the TSC-deadline timer `ticks` TSC ticks from now (one-shot).
pub fn arm_deadline(ticks: u64) {
    wr(
        REG_LVT_TIMER,
        (LVT_TIMER_TSC_DEADLINE | TIMER_VECTOR as u32) as u64,
    );
    // SAFETY: TSC_DEADLINE is architectural when CPUID.1:ECX[24] is set (checked at boot).
    unsafe { msr::wrmsr(msr::IA32_TSC_DEADLINE, regs::rdtsc().wrapping_add(ticks)) };
}

/// Mask the timer LVT but keep a *legal* vector and the TSC-deadline mode. Masking with a bare
/// `LVT_MASKED` (vector 0) made every host timer interrupt set ESR "received illegal vector" on
/// a Core i5 test box (one APIC error per timer irq, bare-metal experiment #8); with this value the
/// errors are gone.
pub fn mask_timer() {
    wr(
        REG_LVT_TIMER,
        (LVT_MASKED | LVT_TIMER_TSC_DEADLINE | TIMER_VECTOR as u32) as u64,
    );
}
