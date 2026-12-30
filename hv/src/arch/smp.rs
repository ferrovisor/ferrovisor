//! SMP bring-up (INIT-SIPI-SIPI + 16→32→64-bit trampoline), interrupt dispatch for the
//! timer / cross-CPU-call vectors, and the cross-CPU call primitive.

use crate::apic::{self, CALL_VECTOR, ERROR_VECTOR, KICK_VECTOR, SPURIOUS_VECTOR, TIMER_VECTOR};
use crate::percpu::{self, PerCpu};
use crate::{mem, time};
use core::arch::global_asm;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use fv_arch::apic::{Delivery, Shorthand};
use fv_arch::sync::TicketLock;
use fv_arch::{msr, regs};

// ---------------------------------------------------------------------------------------
// Trampoline. Copied to a page below 1 MiB (SIPI vector = page number). Everything is
// position independent: the AP derives its own base from CS, patches the GDTR and far
// pointers in its own page, and finds its mailbox at base+0x1000 and temporary identity
// page tables (PML4/PDPT/PD) at base+0x2000/0x3000/0x4000.
// Mailbox: +0 final CR3, +8 entry (win64 fn(arg)), +16 stack top, +24 arg, +32 progress marker
// (0 = SIPI never seen, 1 = real mode, 2 = protected mode, 3 = long mode; 3 and no check-in = died in ap_entry).
// ---------------------------------------------------------------------------------------
global_asm!(
    r#"
    .section .text.fv_tramp,"ax"
    .p2align 4
    .global fv_tramp_start
    .global fv_tramp_end
fv_tramp_start:
    .code16
    cli
    cld
    movw %cs, %ax
    movw %ax, %ds
    movl $1, 0x1020                      # progress 1: SIPI received (mailbox + 32)
    movzwl %ax, %ebx
    shll $4, %ebx                       # ebx = base physical address of this page
    leal (fv_tramp_gdt - fv_tramp_start)(%ebx), %eax
    movl %eax, (fv_tramp_gdtr + 2 - fv_tramp_start)
    leal (fv_tramp_pm - fv_tramp_start)(%ebx), %eax
    movl %eax, (fv_tramp_pmptr - fv_tramp_start)
    lgdtl (fv_tramp_gdtr - fv_tramp_start)
    movl %cr0, %eax
    andl $0x9FFFFFFF, %eax               # clear CD/NW (set by INIT)
    orl $1, %eax
    movl %eax, %cr0
    ljmpl *(fv_tramp_pmptr - fv_tramp_start)

    .code32
fv_tramp_pm:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movl $2, 0x1020(%ebx)                # progress 2: protected mode
    leal 0x1000(%ebx), %esp              # stack at the end of the code page
    movl %cr4, %eax
    orl $0x20, %eax                      # PAE
    movl %eax, %cr4
    leal 0x2000(%ebx), %eax              # temporary PML4
    movl %eax, %cr3
    movl $0xC0000080, %ecx
    rdmsr
    orl $0x900, %eax                     # LME | NXE
    wrmsr
    movl %cr0, %eax
    orl $0x80000000, %eax                # PG
    movl %eax, %cr0
    pushl $0x18
    leal (fv_tramp_lm - fv_tramp_start)(%ebx), %eax
    pushl %eax
    lretl

    .code64
fv_tramp_lm:
    leaq 0x1000(%rbx), %rbx              # mailbox (rbx upper half is zero-extended)
    movq 0(%rbx), %rax                   # final CR3
    movq 8(%rbx), %rdx                   # entry
    movq 16(%rbx), %rsp                  # stack top (not touched before the CR3 switch: the temporary
                                         # tables identity-map only the first GiB)
    movq 24(%rbx), %rcx                  # arg (win64 first argument)
    movl $3, 32(%rbx)                    # progress 3: long mode
    movq %rax, %cr3                      # switch to the hypervisor's page tables
    subq $64, %rsp
    xorl %ebp, %ebp
    pushq $0                             # fake return address
    jmpq *%rdx

    .p2align 3
fv_tramp_gdtr:
    .word 4*8 - 1
    .long 0
    .long 0
fv_tramp_pmptr:
    .long 0
    .word 0x08
    .word 0
    .p2align 4
fv_tramp_gdt:
    .quad 0
    .quad 0x00CF9B000000FFFF             # 0x08 code32
    .quad 0x00CF93000000FFFF             # 0x10 data32
    .quad 0x00AF9B000000FFFF             # 0x18 code64
fv_tramp_end:
    .code64
    .section .text
"#,
    options(att_syntax)
);

extern "C" {
    static fv_tramp_start: u8;
    static fv_tramp_end: u8;
}

/// Pages reserved below 1 MiB: [0] code, [1] mailbox, [2] PML4, [3] PDPT, [4] PD.
pub const TRAMP_PAGES: usize = 5;

/// Copy the trampoline blob into the code page (must run while it is still writable,
/// i.e. before `mem::build_and_switch` maps it RX).
pub fn install_trampoline(base: u64) {
    // SAFETY: the symbols delimit the blob emitted above.
    let (s, e) = unsafe { (&fv_tramp_start as *const u8, &fv_tramp_end as *const u8) };
    let len = e as usize - s as usize;
    assert!(len <= 0x1000, "trampoline too large");
    // SAFETY: `base` is a reserved, identity-mapped, writable page below 1 MiB.
    unsafe { core::ptr::copy_nonoverlapping(s, base as *mut u8, len) };
}

fn rd32(addr: u64) -> u32 {
    // SAFETY: trampoline data pages are reserved RW identity-mapped memory.
    unsafe { core::ptr::read_volatile(addr as *const u32) }
}

fn wr64(addr: u64, v: u64) {
    // SAFETY: trampoline data pages are reserved RW identity-mapped memory.
    unsafe { core::ptr::write_volatile(addr as *mut u64, v) }
}

fn build_temp_tables(base: u64) {
    let (pml4, pdpt, pd) = (base + 0x2000, base + 0x3000, base + 0x4000);
    wr64(pml4, pdpt | 3);
    wr64(pdpt, pd | 3);
    for i in 0..512u64 {
        wr64(pd + i * 8, (i << 21) | 0x83); // present, writable, 2 MiB
    }
}

const AP_STACK_PAGES: usize = 32;
const AP_IST_PAGES: usize = 8;

pub static TRAMPOLINE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static START_LOCK: TicketLock<()> = TicketLock::new(());

/// `smt=on`: also start sibling hyper-threads (ADR-038). Set before `start_aps`.
pub static SMT_ALLOWED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Sibling threads left in wait-for-SIPI, and whether `start_aps` already ran.
static PARKED: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static STARTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn parked_siblings() -> usize {
    PARKED.load(Ordering::Acquire)
}
pub fn aps_started() -> bool {
    STARTED.load(Ordering::Acquire)
}

/// Bits of the x2APIC id that select the thread within a core (0: no SMT).
fn smt_shift() -> u32 {
    let max = regs::cpuid(0, 0).0;
    if max < 0xB {
        return 0;
    }
    let (eax, _, ecx, _) = regs::cpuid(0xB, 0);
    fv_arch::mitigations::smt_shift(max, eax, ecx)
}

/// Bring up all enabled CPUs from the MADT. Returns the number of CPUs online (incl. BSP).
pub fn start_aps(tramp: u64, cpus: &[crate::acpi::CpuEntry]) -> usize {
    let _g = START_LOCK.lock();
    build_temp_tables(tramp);
    let cr3 = regs::read_cr3();
    let mailbox = tramp + 0x1000;
    let mut online = 1;
    let mut slowest = (0u64, 0u32);
    let mut failed = alloc::vec::Vec::new();
    // SMT policy: sibling threads share L1D and fill buffers with their core, so two VMs on
    // siblings are not isolated against L1TF/MDS; unless `smt=on` they are parked (I5)
    let shift = smt_shift();
    let smt = SMT_ALLOWED.load(Ordering::Acquire);
    let mut parked = 0usize;
    for c in cpus.iter().filter(|c| {
        c.enabled
            && c.apic_id != apic::id()
            && fv_arch::mitigations::is_secondary_thread(c.apic_id, shift)
    }) {
        if smt {
            continue;
        }
        // firmware may leave APs in a loop in memory it no longer owns: wait-for-SIPI is safe
        apic::send_ipi(c.apic_id, 0, Delivery::Init, Shorthand::None);
        parked += 1;
    }
    PARKED.store(parked, Ordering::Release);
    if parked > 0 {
        log::info!(
            "FV-SMT: {parked} sibling thread(s) parked (thread bits {shift}); smt=on starts them"
        );
    } else if smt && shift != 0 {
        log::warn!(
            "FV-SMT: sibling threads in use (smt=on): VMs on siblings of one core are not isolated against L1TF/MDS"
        );
    }
    for (next_index, c) in (1u32..).zip(cpus.iter().filter(|c| {
        c.enabled
            && c.apic_id != apic::id()
            && (smt || !fv_arch::mitigations::is_secondary_thread(c.apic_id, shift))
    })) {
        let (stack, ist) = {
            let mut g = mem::MM.lock();
            let fa = &mut g.as_mut().expect("MM").fa;
            let stack = fa.alloc_contiguous(AP_STACK_PAGES, 1).expect("ap stack");
            let ist = [(); 3].map(|_| fa.alloc_contiguous(AP_IST_PAGES, 1).expect("ap ist"));
            (stack, ist)
        };
        let stack_t = (stack, stack + AP_STACK_PAGES as u64 * 4096);
        let ist_t = ist.map(|b| (b, b + AP_IST_PAGES as u64 * 4096));
        mem::guard_page(stack_t.0);
        crate::traps::register_stack(stack_t.0, stack_t.1);
        for s in ist_t {
            mem::guard_page(s.0);
            crate::traps::register_stack(s.0, s.1);
        }
        let p = percpu::create(
            next_index,
            c.apic_id,
            stack_t,
            [ist_t[0].1, ist_t[1].1, ist_t[2].1],
        );
        wr64(mailbox, cr3);
        wr64(mailbox + 8, ap_entry as *const () as usize as u64);
        wr64(mailbox + 16, stack_t.1);
        wr64(mailbox + 24, p as *const PerCpu as u64);
        core::sync::atomic::fence(Ordering::SeqCst);

        let t0 = time::now_us();
        wr64(mailbox + 32, 0);
        AP_STAGE.store(0, Ordering::Release);
        let mut tries = 0;
        let ok = loop {
            apic::send_ipi(c.apic_id, 0, Delivery::Init, Shorthand::None);
            time::delay_us(10_000);
            let vec = (tramp >> 12) as u8;
            for _ in 0..2 {
                apic::send_ipi(c.apic_id, vec, Delivery::StartUp, Shorthand::None);
                time::delay_us(300);
            }
            let mut deadline = time::now_us() + 500_000;
            while !p.online.load(Ordering::Acquire) && time::now_us() < deadline {
                // the AP has started but is slow: give it more time before giving up
                if rd32(mailbox + 32) != 0 && deadline < t0 + 2_000_000 {
                    deadline = t0 + 2_000_000;
                }
                core::hint::spin_loop();
            }
            if p.online.load(Ordering::Acquire) {
                break true;
            }
            tries += 1;
            // never saw the SIPI: INIT + SIPI once more
            if tries >= 2 || rd32(mailbox + 32) != 0 {
                break false;
            }
        };
        let lat = time::now_us() - t0;
        if ok {
            online += 1;
            slowest = slowest.max((lat, c.apic_id));
        } else {
            let progress = rd32(mailbox + 32);
            log::error!(
                "smp: AP apic_id={} did not check in ({} ms, {} try, progress {progress} \
                 [0 no SIPI, 1 real, 2 prot, 3 long], ap stage {} [4 entry, 5 feat, 6 tables, 7 apic], \
                 stack top {:#x})",
                c.apic_id,
                lat / 1000,
                tries,
                AP_STAGE.load(Ordering::Acquire),
                stack_t.1
            );
            failed.push(c.apic_id);
            // park it (wait-for-SIPI) so it cannot wake up later and read the next AP's mailbox
            apic::send_ipi(c.apic_id, 0, Delivery::Init, Shorthand::None);
        }
    }
    log::info!(
        "FV-SMP: {online} of {} CPUs online ({parked} sibling thread(s) parked); slowest check-in {} ms (apic_id {}); not online: {failed:?}",
        cpus.iter().filter(|c| c.enabled).count(),
        slowest.0 / 1000,
        slowest.1
    );
    STARTED.store(true, Ordering::Release);
    online
}

/// Common per-CPU hardware setup shared by BSP and APs (CR0/CR4 policy, PAT).
pub fn cpu_features_init() {
    // SAFETY: same configuration the BSP applied in mem::build_and_switch (WP, SMEP, PAT).
    unsafe {
        msr::wrmsr(msr::IA32_PAT, crate::mem::HOST_PAT);
        regs::write_cr0((regs::read_cr0() | regs::CR0_WP) & !(regs::CR0_CD | regs::CR0_NW));
        if regs::cpuid(7, 0).1 & (1 << 7) != 0 {
            regs::write_cr4(regs::read_cr4() | regs::CR4_SMEP);
        }
        // XSETBV emulation for guests needs CR4.OSXSAVE on the host (XCR0 stays x87-only).
        if regs::cpuid(1, 0).2 & (1 << 26) != 0 {
            regs::write_cr4(regs::read_cr4() | regs::CR4_OSXSAVE);
        }
    }
    crate::xstate::init_cpu();
    // the hypervisor runs with IBRS (and BHI_DIS_S) against guest-trained branch targets (I12)
    crate::mitigations::apply_host_spec_ctrl();
}

pub static TIMER_TEST_GO: AtomicBool = AtomicBool::new(false);
pub const TIMER_PERIOD_US: u64 = 1000;

/// Progress of the AP that is being started (4 = ap_entry, 5 = features, 6 = tables, 7 = APIC).
static AP_STAGE: AtomicU32 = AtomicU32::new(0);

extern "C" fn ap_entry(p: &'static PerCpu) -> ! {
    AP_STAGE.store(4, Ordering::Release);
    cpu_features_init();
    AP_STAGE.store(5, Ordering::Release);
    percpu::activate(p);
    AP_STAGE.store(6, Ordering::Release);
    apic::enable_local();
    AP_STAGE.store(7, Ordering::Release);
    p.online.store(true, Ordering::Release);
    log::info!("AP online: apic_id={} index={}", p.apic_id, p.index);
    idle_loop(p)
}

/// Idle loop: starts the periodic test timer when requested, otherwise halts.
pub fn idle_loop(p: &'static PerCpu) -> ! {
    loop {
        maybe_start_timer(p);
        crate::wdt::tick(p);
        if crate::sched::has_work(p) {
            crate::sched::run(p, None);
        }
        let job = p.job_func.swap(0, Ordering::AcqRel);
        if job != 0 {
            // SAFETY: only `run_on` stores here, always a valid `fn(u64)`.
            let f: fn(u64) = unsafe { core::mem::transmute::<usize, fn(u64)>(job as usize) };
            f(p.job_arg.load(Ordering::Relaxed));
            p.job_done.store(1, Ordering::Release);
        }
        if crate::wdt::enabled() {
            // wake up once per second to run the watchdog check
            apic::arm_deadline(fv_arch::tsc::us_to_ticks(1_000_000, time::tsc_hz()));
        }
        // SAFETY: `sti; hlt` atomically enables interrupts and halts until the next one.
        unsafe { core::arch::asm!("sti", "hlt", "cli", options(nomem, nostack)) };
    }
}

/// Wake `p` out of `hlt` (no-op cross-CPU call) so it re-checks pending work.
pub fn kick(p: &PerCpu) -> bool {
    fn nop(_: u64) {}
    call_on(p, nop, 0, 1_000_000)
}

pub fn maybe_start_timer(p: &PerCpu) {
    if TIMER_TEST_GO.load(Ordering::Acquire) && !p.timer_started.swap(true, Ordering::AcqRel) {
        apic::arm_deadline(fv_arch::tsc::us_to_ticks(TIMER_PERIOD_US, time::tsc_hz()));
    }
}

// ------------------------------------------------------------ interrupt dispatch
/// APIC error interrupts seen (all CPUs) and the OR of their ESR values.
pub static APIC_ERRORS: AtomicU32 = AtomicU32::new(0);
pub static APIC_ERR_BITS: AtomicU32 = AtomicU32::new(0);

pub fn irq_dispatch(vector: u8) {
    let p = percpu::current().expect("irq without per-CPU data");
    match vector {
        TIMER_VECTOR => {
            let n = p.timer_irqs.fetch_add(1, Ordering::SeqCst) + 1;
            if n < p.timer_target.load(Ordering::Relaxed) {
                apic::arm_deadline(fv_arch::tsc::us_to_ticks(TIMER_PERIOD_US, time::tsc_hz()));
            } else {
                apic::mask_timer();
            }
            apic::eoi();
        }
        CALL_VECTOR => {
            let f = p.call_func.load(Ordering::Acquire);
            if f != 0 {
                // SAFETY: only `call_on` stores here, always a valid `fn(u64)`.
                let f: fn(u64) = unsafe { core::mem::transmute::<usize, fn(u64)>(f as usize) };
                f(p.call_arg.load(Ordering::Relaxed));
                p.calls_run.fetch_add(1, Ordering::SeqCst);
            }
            p.call_done.store(1, Ordering::Release);
            apic::eoi();
        }
        KICK_VECTOR => apic::eoi(),
        v if crate::passthrough::is_vector(v) => crate::passthrough::dispatch(v),
        SPURIOUS_VECTOR => {} // no EOI for spurious interrupts
        ERROR_VECTOR => {
            // Rate-limited: on a storm each log line (framebuffer!) would starve the CPU.
            let esr = apic::read_esr();
            APIC_ERR_BITS.fetch_or(esr, Ordering::Relaxed);
            let n = APIC_ERRORS.fetch_add(1, Ordering::Relaxed) + 1;
            if n <= 3 || n.is_power_of_two() {
                log::error!(
                    "APIC error #{n} on cpu{}, ESR={esr:#x} (all bits so far {:#x})",
                    p.index,
                    APIC_ERR_BITS.load(Ordering::Relaxed)
                );
            }
            apic::eoi();
        }
        v => {
            log::warn!("unexpected interrupt vector {v:#x}");
            apic::eoi();
        }
    }
}

static CALL_LOCK: TicketLock<()> = TicketLock::new(());

/// Run `f(arg)` on CPU `target` (IPI + mailbox) and wait for completion (≤ `timeout_us`).
pub fn call_on(target: &PerCpu, f: fn(u64), arg: u64, timeout_us: u64) -> bool {
    let _g = CALL_LOCK.lock();
    target.call_func.store(f as usize as u64, Ordering::Release);
    target.call_arg.store(arg, Ordering::Relaxed);
    target.call_done.store(0, Ordering::Release);
    apic::send_ipi(
        target.apic_id,
        CALL_VECTOR,
        Delivery::Fixed,
        Shorthand::None,
    );
    let deadline = time::now_us() + timeout_us;
    while target.call_done.load(Ordering::Acquire) == 0 {
        if time::now_us() > deadline {
            return false;
        }
        core::hint::spin_loop();
    }
    true
}

#[allow(dead_code)]
/// Run `f(arg)` from the idle loop of CPU `target` (normal context, not an interrupt
/// handler) and wait for it to finish.
pub fn run_on(target: &PerCpu, f: fn(u64), arg: u64, timeout_us: u64) -> bool {
    target.job_done.store(0, Ordering::Release);
    target.job_arg.store(arg, Ordering::Relaxed);
    target.job_func.store(f as usize as u64, Ordering::Release);
    kick(target);
    let deadline = time::now_us() + timeout_us;
    while target.job_done.load(Ordering::Acquire) == 0 {
        if time::now_us() > deadline {
            return false;
        }
        core::hint::spin_loop();
    }
    true
}
