//! Per-CPU data, reached through the GS base (`gs:0` holds a self pointer).

use crate::traps::CpuTables;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use fv_arch::msr;

#[repr(C, align(64))]
pub struct PerCpu {
    /// must stay the first field: `gs:[0]`
    pub self_ptr: u64,
    pub index: u32,
    pub apic_id: u32,
    pub tables: CpuTables,
    pub stack: (u64, u64),
    pub online: AtomicBool,
    pub timer_irqs: AtomicU32,
    pub timer_target: AtomicU32,
    pub timer_started: AtomicBool,
    pub call_func: AtomicU64,
    pub call_arg: AtomicU64,
    pub call_done: AtomicU32,
    pub calls_run: AtomicU32,
    /// VMXON region (0 = VMX not enabled on this CPU)
    pub vmxon_pa: AtomicU64,
    /// job to run from the idle loop (fn(u64) as usize) + argument + completion flag
    pub job_func: AtomicU64,
    pub job_arg: AtomicU64,
    pub job_done: AtomicU32,
    /// vCPUs queued for this pCPU's scheduler
    pub runq: spin::Mutex<alloc::collections::VecDeque<Box<crate::vm::Vcpu>>>,
    /// id of the VM whose vCPU ran last on this CPU (IBPB when it changes)
    pub last_vm: AtomicU32,
    /// TSC of the last scheduler/idle-loop pass (software watchdog; 0 = never ran)
    pub heartbeat: AtomicU64,
    /// heap account new allocations on this CPU are charged to (`mm::account`)
    pub charge: AtomicU32,
}

static ACTIVE: AtomicBool = AtomicBool::new(false);
static CPUS: spin::Mutex<Vec<&'static PerCpu>> = spin::Mutex::new(Vec::new());

/// Allocate (and leak) the per-CPU block and register it. `ist_tops`: IST1..3 stack tops.
pub fn create(index: u32, apic_id: u32, stack: (u64, u64), ist_tops: [u64; 3]) -> &'static PerCpu {
    let mut b = Box::new(PerCpu {
        self_ptr: 0,
        index,
        apic_id,
        tables: CpuTables::new(ist_tops),
        stack,
        online: AtomicBool::new(false),
        timer_irqs: AtomicU32::new(0),
        timer_target: AtomicU32::new(0),
        timer_started: AtomicBool::new(false),
        call_func: AtomicU64::new(0),
        call_arg: AtomicU64::new(0),
        call_done: AtomicU32::new(0),
        calls_run: AtomicU32::new(0),
        vmxon_pa: AtomicU64::new(0),
        job_func: AtomicU64::new(0),
        job_arg: AtomicU64::new(0),
        job_done: AtomicU32::new(0),
        last_vm: AtomicU32::new(0),
        heartbeat: AtomicU64::new(0),
        charge: AtomicU32::new(0),
        runq: spin::Mutex::new(alloc::collections::VecDeque::new()),
    });
    b.self_ptr = &*b as *const PerCpu as u64;
    b.tables.finalize();
    let r: &'static PerCpu = Box::leak(b);
    CPUS.lock().push(r);
    r
}

/// Load this CPU's descriptor tables and point GS at its block.
pub fn activate(p: &'static PerCpu) {
    crate::traps::load_cpu(&p.tables.gdt_ptr());
    // SAFETY: GS base is only used by this module (`gs:0` self pointer); `p` is leaked.
    unsafe { msr::wrmsr(msr::IA32_GS_BASE, p.self_ptr) };
    ACTIVE.store(true, Ordering::SeqCst);
}

pub fn current() -> Option<&'static PerCpu> {
    if !ACTIVE.load(Ordering::Relaxed) {
        return None;
    }
    let p: u64;
    // SAFETY: after `activate`, gs:0 holds a valid self pointer on every CPU that can run
    // this code (APs call `activate` before anything that logs).
    unsafe {
        core::arch::asm!("mov {}, gs:[0]", out(reg) p, options(nostack, readonly, preserves_flags))
    };
    // SAFETY: the pointer refers to a leaked PerCpu.
    Some(unsafe { &*(p as *const PerCpu) })
}

pub fn all() -> Vec<&'static PerCpu> {
    CPUS.lock().clone()
}

/// Look at the CPU list without copying it (no heap: watchdog tick, B25). `None` if the list is
/// being changed right now (only during bring-up).
pub fn try_with_all<R>(f: impl FnOnce(&[&'static PerCpu]) -> R) -> Option<R> {
    CPUS.try_lock().map(|g| f(&g))
}
