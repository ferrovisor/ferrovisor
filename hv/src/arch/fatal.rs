//! Failure policy of the host (ADR-041).
//!
//! In the production image (`arm` was called) a fatal host error stops the other CPUs with an NMI,
//! writes a crash record into the log ring, shows the reason on the framebuffer and then resets the
//! machine (`on_panic=reset`, default) or halts it (`on_panic=halt`). Without `arm` (scenarios,
//! very early boot) it ends as before: `exit_qemu(false)`.

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use fv_arch::apic::{Delivery, Shorthand};
use fv_boot::args::OnPanic;

static ARMED: AtomicBool = AtomicBool::new(false);
static HALT: AtomicBool = AtomicBool::new(false);
static STOPPING: AtomicBool = AtomicBool::new(false);
/// CPUs that acknowledged the stop NMI by parking.
static PARKED: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy)]
pub enum Kind {
    Panic,
    Exception,
    Watchdog,
    Init,
    MachineCheck,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Panic => "panic",
            Kind::Exception => "exception",
            Kind::Watchdog => "watchdog",
            Kind::Init => "init",
            Kind::MachineCheck => "machine-check",
        }
    }
}

/// From now on fatal errors follow `on_panic`.
pub fn arm(p: OnPanic) {
    HALT.store(p == OnPanic::Halt, Ordering::Relaxed);
    ARMED.store(true, Ordering::SeqCst);
}

pub fn armed() -> bool {
    ARMED.load(Ordering::Relaxed)
}

/// Another CPU is shutting the machine down.
pub fn stopping() -> bool {
    STOPPING.load(Ordering::Acquire)
}

/// Called where an NMI is handled: park this CPU for good if a fatal stop is in progress.
pub fn park_if_stopping() {
    if stopping() {
        PARKED.fetch_add(1, Ordering::AcqRel);
        fv_arch::regs::halt_forever()
    }
}

/// Fixed buffer for the banner text (no heap in a dying machine).
struct Buf {
    b: [u8; 200],
    n: usize,
}

impl Write for Buf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let k = s.len().min(self.b.len() - self.n);
        self.b[self.n..self.n + k].copy_from_slice(&s.as_bytes()[..k]);
        self.n += k;
        Ok(())
    }
}

/// x2APIC mode is on (the only mode this hypervisor uses), so the ICR can be written.
fn apic_ready() -> bool {
    let v = fv_arch::msr::rdmsr(fv_arch::msr::IA32_APIC_BASE);
    crate::percpu::current().is_some() && v & (3 << 10) == (3 << 10)
}

fn other_cpus() -> usize {
    crate::percpu::try_with_all(|c| c.len().saturating_sub(1)).unwrap_or(0)
}

/// A machine check (#MC), taken in root mode or as an exit of a guest (`vm`): log the error banks and stop the host. See
/// `fv_arch::mce` for why it never stops only the VM. The banks keep their contents for the firmware.
pub fn machine_check(vm: Option<u32>, rip: u64) -> ! {
    // another CPU that got the same broadcast reports it already
    park_if_stopping();
    let (mcg, banks) = fv_arch::mce::read();
    let mut first = None;
    for b in banks {
        crate::fatal!("FV-MCE: {b}");
        first = first.or(Some(b));
    }
    let bank = |f: &mut fmt::Formatter<'_>| match first {
        Some(b) => write!(f, "{b}"),
        None => f.write_str("no bank has an error"),
    };
    fatal_stop(
        Kind::MachineCheck,
        Some(rip),
        format_args!(
            "MCG_STATUS={mcg:#x} vm={} {}",
            vm.unwrap_or(0),
            fmt::from_fn(bank)
        ),
    )
}

/// End the run: see the module doc. `rip` is the faulting address if there is one.
pub fn fatal_stop(kind: Kind, rip: Option<u64>, reason: fmt::Arguments) -> ! {
    if !armed() {
        if matches!(kind, Kind::Panic | Kind::Exception | Kind::MachineCheck) {
            crate::fatal!("FV-TEST: FAIL {}", kind.name());
        }
        crate::exit_qemu(false)
    }
    if STOPPING.swap(true, Ordering::AcqRel) {
        // a second fatal error (another CPU, or inside this path): the first one finishes the job
        fv_arch::regs::halt_forever()
    }
    let (cpu, lastvm) = crate::percpu::current()
        .map(|p| (p.index as i64, p.last_vm.load(Ordering::Relaxed)))
        .unwrap_or((-1, 0));
    // stop the others; bounded wait, a CPU that cannot take the NMI does not hold up the reset
    if apic_ready() {
        crate::apic::send_ipi(0, 0, Delivery::Nmi, Shorthand::AllExcludingSelf);
        let want = other_cpus() as u32;
        let end = crate::time::now_us() + 100_000;
        while PARKED.load(Ordering::Acquire) < want && crate::time::now_us() < end {
            core::hint::spin_loop();
        }
    }
    // a parked CPU may have held the ring lock for ever
    crate::logring::unlock_for_fatal();
    crate::wdt::disable();
    crate::fatal!(
        "FV-CRASH: kind={} cpu={} lastvm={} rip={:#x} parked={}/{} {}",
        kind.name(),
        cpu,
        lastvm,
        rip.unwrap_or(0),
        PARKED.load(Ordering::Relaxed),
        other_cpus(),
        reason
    );
    crate::logring::record_crash();
    let halt = HALT.load(Ordering::Relaxed);
    let mut b = Buf { b: [0; 200], n: 0 };
    let _ = write!(
        b,
        "FV-CRASH: {} on cpu{}: {} - {}",
        kind.name(),
        cpu,
        reason,
        if halt {
            "halted (on_panic=halt)"
        } else {
            "resetting"
        }
    );
    if let Ok(t) = core::str::from_utf8(&b.b[..b.n]) {
        crate::fbcon::status_banner(t, 0x00C0_2020);
    }
    if halt {
        crate::fatal!("FV-CRASH-ACTION: halted (on_panic=halt)");
        fv_arch::regs::halt_forever()
    }
    crate::fatal!("FV-CRASH-ACTION: resetting the machine in 1 s (on_panic=reset)");
    crate::time::delay_us(1_000_000);
    crate::reset::system_reset()
}
