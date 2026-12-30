//! Machine reset (warm reboot): ACPI FADT reset register, then the classic PCI reset port 0xCF9,
//! then the keyboard controller, and as the last resort a triple fault.

use core::sync::atomic::{AtomicU32, Ordering};
use fv_arch::port;

/// `reset=N` boot argument (seconds); `u32::MAX` = never reset on its own.
pub static RESET_AFTER_S: AtomicU32 = AtomicU32::new(u32::MAX);

/// FADT flag: the reset register is supported (ACPI 6.x table 5-35, bit 10).
const FADT_RESET_REG_SUP: u32 = 1 << 10;

fn pause_ms(ms: u64) {
    crate::time::delay_us(ms * 1000);
}

pub fn system_reset() -> ! {
    // Caches are not written back by a platform reset: flush so the RAM log ring is complete.
    // SAFETY: WBINVD is a privileged instruction we may execute (ring 0); no other effect.
    unsafe { core::arch::asm!("wbinvd", options(nomem, nostack)) };
    if let Some(f) = crate::acpi::INFO.get().and_then(|a| a.fadt.as_ref()) {
        // space id 1 = system I/O (the only kind worth supporting; memory-mapped resets are rare)
        if f.flags & FADT_RESET_REG_SUP != 0 && f.reset_space == 1 && f.reset_addr <= 0xFFFF {
            port::outb(f.reset_addr as u16, f.reset_value);
            pause_ms(200);
        }
    }
    // PCI reset control: SYS_RST|RST_CPU, then FULL_RST as well (PCH resets the whole platform)
    port::outb(0xCF9, 0x06);
    pause_ms(100);
    port::outb(0xCF9, 0x0E);
    pause_ms(200);
    // keyboard controller pulse of the reset line
    port::outb(0x64, 0xFE);
    pause_ms(200);
    triple_fault()
}

fn triple_fault() -> ! {
    // SAFETY: loading an empty IDT and raising an exception makes the CPU triple-fault, which
    // resets the machine; nothing runs afterwards, so no state needs to stay consistent.
    unsafe {
        let idt: [u8; 10] = [0; 10];
        core::arch::asm!("cli", "lidt [{0}]", "int3", in(reg) idt.as_ptr(), options(noreturn));
    }
}

/// Called when a scenario ended (or the hypervisor panicked): wait for the configured time, then
/// reset. Returns immediately if no reset was requested.
pub fn maybe_reset_after_exit() {
    let s = RESET_AFTER_S.load(Ordering::Relaxed);
    if s == u32::MAX {
        return;
    }
    crate::fatal!("FV-HW: resetting the machine in {s} s (reset={s})");
    for _ in 0..s {
        pause_ms(1000);
    }
    system_reset()
}
