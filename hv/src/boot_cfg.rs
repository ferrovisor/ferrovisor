//! Shared boot-time helpers used by production code (hypercalls, VM creation) and the test scenarios.

use crate::percpu::PerCpu;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

/// Make sure the application processors are running; returns the pCPUs that are online (BSP first).
pub fn all_cpus() -> Vec<&'static PerCpu> {
    use crate::{percpu, smp};
    let acpi = crate::acpi::INFO.get().expect("acpi");
    if !smp::aps_started() && percpu::all().len() < acpi.cpus.len() {
        smp::start_aps(smp::TRAMPOLINE.load(Ordering::SeqCst), &acpi.cpus);
    }
    // only CPUs that really checked in (an AP that failed to start still has per-CPU data)
    let mut v: Vec<_> = percpu::all()
        .into_iter()
        .filter(|p| p.index == 0 || p.online.load(Ordering::Acquire))
        .collect();
    v.sort_by_key(|p| p.index);
    v
}

/// `nokaslr`: the kernels are built without it, see docs/08-isolation.md.
pub(crate) const LINUX_CMDLINE: &str =
    "reboot=k panic=-1 acpi=off pci=off tsc=reliable no_timer_check nokaslr";
/// The default guest console is virtio-console (hvc0); the 16550 is a debugging fallback.
pub(crate) const CONSOLE_HVC: &str = "console=hvc0 8250.nr_uarts=0";
pub(crate) const CONSOLE_UART: &str =
    "console=ttyS0 earlyprintk=serial,ttyS0,115200 8250.nr_uarts=1";
