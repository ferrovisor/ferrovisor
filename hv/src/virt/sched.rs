//! Per-pCPU round-robin scheduler for vCPUs. Each pCPU owns the vCPUs queued on it (no
//! migration in Phase 1, so a VMCS is only ever touched by one CPU). Slices end through the
//! host APIC timer (external-interrupt exits); a halted vCPU blocks and the pCPU sleeps with
//! interrupts enabled until a timer or a kick IPI arrives.

use crate::percpu::PerCpu;
use crate::vm::{SliceEnd, Vcpu, VcpuState, SLICE_US};
use crate::{apic, time, vmm, vmx};
use alloc::boxed::Box;
use alloc::vec::Vec;
use fv_arch::regs;

/// Queue a vCPU on `p` and wake that pCPU.
pub fn enqueue(p: &PerCpu, v: Box<Vcpu>) {
    {
        // the queue outlives every VM: its growth is the hypervisor's, not the caller's
        let _hv = crate::account::charge_to(crate::account::HV);
        p.runq.lock().push_back(v);
    }
    if crate::percpu::current().map(|c| c.index) != Some(p.index) {
        apic::send_ipi(
            p.apic_id,
            apic::KICK_VECTOR,
            fv_arch::apic::Delivery::Fixed,
            fv_arch::apic::Shorthand::None,
        );
    }
}

pub fn has_work(p: &PerCpu) -> bool {
    !p.runq.lock().is_empty()
}

/// Run the scheduler of pCPU `p` (the caller). Returns when no vCPU is left on this pCPU
/// (`until` = `None`), or when `until` reports true (the boot CPU waiting for its VMs).
pub fn run(p: &'static PerCpu, until: Option<&dyn Fn() -> bool>) {
    run_loop(p, until, None, false)
}

/// Production scheduler of the boot CPU: never returns, also when no vCPU is left on this pCPU
/// (it idles then). `hook` runs once per pass (supervision of the management VM).
pub fn run_forever(p: &'static PerCpu, hook: &dyn Fn()) -> ! {
    run_loop(p, None, Some(hook), true);
    // VMX could not be enabled on this CPU: nothing left to do
    loop {
        // SAFETY: `hlt` stops this CPU until an interrupt; no memory is touched.
        unsafe { core::arch::asm!("hlt", options(nomem, nostack)) };
    }
}

fn run_loop(
    p: &'static PerCpu,
    until: Option<&dyn Fn() -> bool>,
    hook: Option<&dyn Fn()>,
    forever: bool,
) {
    let caps = match vmx::enable_this_cpu(p) {
        Ok(c) => c,
        Err(e) => {
            log::error!("cpu{}: VMX enable failed: {e:?}", p.index);
            return;
        }
    };
    let slice = fv_arch::tsc::us_to_ticks(SLICE_US, time::tsc_hz());
    let mut local: Vec<Box<Vcpu>> = Vec::new();
    let mut cursor = 0usize;
    loop {
        crate::wdt::tick(p);
        if let Some(h) = hook {
            h();
        }
        {
            let mut q = p.runq.lock();
            while let Some(v) = q.pop_front() {
                local.push(v);
            }
        }
        if let Some(u) = until {
            if u() {
                // keep this pCPU's vCPUs for the next `run` (they used to be dropped, so a VM
                // could not be stopped or destroyed after the scenario's wait)
                p.runq.lock().extend(local.drain(..));
                return;
            }
        } else if local.is_empty() && !forever {
            return;
        }
        let now = regs::rdtsc();
        let n = local.len();
        let mut picked = None;
        for k in 0..n {
            let i = (cursor + k) % n;
            if local[i].poll_runnable(p, caps, now) {
                picked = Some(i);
                break;
            }
        }
        match picked {
            Some(i) => {
                // alone on this pCPU: nobody to preempt for, so take 10x longer slices (fewer
                // timer exits; a newly queued vCPU waits at most 50 ms)
                let alone = local.len() == 1 && p.runq.lock().is_empty();
                let end = regs::rdtsc() + if alone { slice * 10 } else { slice };
                let r = local[i].run_slice(end);
                cursor = i + 1;
                if r == SliceEnd::Done {
                    local.swap_remove(i);
                    cursor = 0;
                }
            }
            None => {
                // nothing runnable: background-zero pool pages (one 2 MiB page, then look again), else sleep.
                // Every idle pCPU helps: pCPU 0 alone (it also runs the management VM) left the pool dirty, and
                // VM_CREATE then zeroed hundreds of MiB synchronously on the management VM's vCPU (62 s on a
                // loaded nested CI host)
                let busy = || {
                    // SAFETY: lets pending interrupts in (a kick IPI, the timer, a device of the management VM); interrupts are
                    // disabled again right after, as in the sleep below.
                    unsafe { core::arch::asm!("sti", "nop", "cli", options(nomem, nostack)) };
                    let now = regs::rdtsc();
                    !p.runq.lock().is_empty()
                        || local.iter_mut().any(|v| v.poll_runnable(p, caps, now))
                };
                if vmm::zero_some(busy) {
                    continue;
                }
                let wake = local
                    .iter()
                    .filter(|v| v.state == VcpuState::Blocked)
                    .filter_map(|v| v.wake_deadline())
                    .min();
                // bounded sleep so stop requests / SIPIs are never missed for long
                let max = regs::rdtsc() + slice * 20;
                let d = wake.map(|w| w.min(max)).unwrap_or(max);
                apic::arm_deadline(d.saturating_sub(regs::rdtsc()).max(1));
                // SAFETY: `sti; hlt` atomically enables interrupts and halts until the next one
                // (host timer, kick IPI); interrupts are disabled again right after.
                unsafe { core::arch::asm!("sti", "hlt", "cli", options(nomem, nostack)) };
            }
        }
    }
}
