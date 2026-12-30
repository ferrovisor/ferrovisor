//! Speculation mitigations around guest execution (policy in `fv_arch::mitigations`).
//! Every hardware action is guarded by CPUID enumeration: a CPU (or an outer hypervisor) that
//! hides a feature never sees an MSR access for it.

use core::sync::atomic::{AtomicU64, Ordering};
use fv_arch::mitigations::*;
use fv_arch::{msr, regs};

#[derive(Debug, Clone, Copy)]
pub struct State {
    pub features: Features,
    pub caps: ArchCaps,
    pub plan: Plan,
    pub ucode_rev: u32,
}

static STATE: spin::Once<State> = spin::Once::new();

/// How often each mitigation actually ran (reported by `mitigations_report`).
pub static IBPB: AtomicU64 = AtomicU64::new(0);
pub static L1D_FLUSH: AtomicU64 = AtomicU64::new(0);
pub static VERW: AtomicU64 = AtomicU64::new(0);
pub static RSB_STUFF: AtomicU64 = AtomicU64::new(0);
pub static SPEC_CTRL_SWITCH: AtomicU64 = AtomicU64::new(0);
pub static IBRS_ON_EXIT: AtomicU64 = AtomicU64::new(0);

/// Data segment selector VERW is pointed at (memory-operand form, required for MD_CLEAR).
static VERW_SEL: u16 = fv_arch::desc::SEL_DATA;

/// Detect features once and log them. Safe to call repeatedly.
pub fn init() -> &'static State {
    STATE.call_once(|| {
        let (_, _, _, edx7) = regs::cpuid(7, 0);
        let (max_ext, ..) = regs::cpuid(0x8000_0000, 0);
        let ebx_ext8 = if max_ext >= 0x8000_0008 {
            regs::cpuid(0x8000_0008, 0).1
        } else {
            0
        };
        let (max7, ..) = regs::cpuid(7, 0);
        let edx7_2 = if max7 >= 2 { regs::cpuid(7, 2).3 } else { 0 };
        let features = Features::from_cpuid(edx7, ebx_ext8).with_leaf7_2(edx7_2);
        // IA32_ARCH_CAPABILITIES exists only when enumerated
        let caps = if features.arch_caps {
            ArchCaps(msr::rdmsr(MSR_ARCH_CAPABILITIES))
        } else {
            ArchCaps(0)
        };
        // microcode revision: write 0, execute CPUID(1), read the high half (SDM Vol 3A 9.11.7)
        msr::wrmsr_checked(MSR_BIOS_SIGN_ID, 0);
        let _ = regs::cpuid(1, 0);
        let ucode_rev = (msr::rdmsr(MSR_BIOS_SIGN_ID) >> 32) as u32;
        let plan = plan(&features, caps);
        log::info!("mitigations: features {features:?}");
        log::info!(
            "mitigations: ARCH_CAPABILITIES {:#x} (RDCL_NO={} MDS_NO={} TAA_NO={} SSB_NO={} SKIP_L1DFL={}) microcode {:#x}",
            caps.0,
            caps.rdcl_no(),
            caps.mds_no(),
            caps.taa_no(),
            caps.ssb_no(),
            caps.skip_l1dfl_vmentry(),
            ucode_rev
        );
        log::info!("mitigations: plan {plan:?}");
        State {
            features,
            caps,
            plan,
            ucode_rev,
        }
    })
}

/// Microcode floor (ADR-038): warn about mitigations the microcode does not
/// provide and about a revision below the operator's `ucode_min`; with `ucode=strict` either one
/// stops the boot. Returns whether the floor is met.
pub fn check_floor(ucode_min: Option<u32>, strict: bool) -> bool {
    let st = init();
    let g = gaps(&st.features, st.caps);
    for n in g.names() {
        log::warn!(
            "FV-UCODE: microcode {:#x} lacks a mitigation this CPU needs: {n}",
            st.ucode_rev
        );
    }
    let below = ucode_min.filter(|&m| st.ucode_rev < m);
    if let Some(m) = below {
        log::warn!(
            "FV-UCODE: microcode {:#x} is below the operator floor ucode_min={m:#x}",
            st.ucode_rev
        );
    }
    let ok = !g.any() && below.is_none();
    if ok {
        log::info!("FV-UCODE: microcode {:#x}: floor met", st.ucode_rev);
    } else if strict {
        log::error!("FV-UCODE: refusing to run (ucode=strict); update the BIOS/microcode");
        crate::fatal::fatal_stop(
            crate::fatal::Kind::Init,
            None,
            format_args!("refusing to run (ucode=strict): update the BIOS/microcode"),
        );
    }
    ok
}

pub fn plan_now() -> &'static Plan {
    &init().plan
}

/// Host value of IA32_SPEC_CTRL on this CPU (I12): every CPU calls this once at bring-up.
pub fn apply_host_spec_ctrl() {
    let h = plan_now().host_spec_ctrl;
    if h != 0 {
        msr::wrmsr_checked(MSR_SPEC_CTRL, h);
    }
}

/// Before VM entry: flush what the plan asks for and install the guest's SPEC_CTRL.
#[inline]
pub fn on_entry(guest_spec_ctrl_written: u64) {
    let p = plan_now();
    if p.l1d_flush_on_entry {
        msr::wrmsr_checked(MSR_FLUSH_CMD, 1);
        L1D_FLUSH.fetch_add(1, Ordering::Relaxed);
    }
    if p.verw_on_entry {
        verw();
        VERW.fetch_add(1, Ordering::Relaxed);
    }
    if p.spec_ctrl_mask != 0 {
        let g = guest_spec_ctrl(p, guest_spec_ctrl_written);
        if g != p.host_spec_ctrl {
            msr::wrmsr_checked(MSR_SPEC_CTRL, g);
            SPEC_CTRL_SWITCH.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// After VM exit: restore the host's SPEC_CTRL and refill the return stack buffer. With legacy
/// IBRS the write itself is the barrier against guest-trained branch targets, so it happens on
/// every exit.
#[inline]
pub fn on_exit(guest_spec_ctrl_written: u64) {
    let p = plan_now();
    if p.spec_ctrl_mask != 0
        && (p.ibrs_rewrite_on_exit
            || guest_spec_ctrl(p, guest_spec_ctrl_written) != p.host_spec_ctrl)
    {
        msr::wrmsr_checked(MSR_SPEC_CTRL, p.host_spec_ctrl);
        IBRS_ON_EXIT.fetch_add(1, Ordering::Relaxed);
    }
    if p.rsb_stuff_on_exit {
        stuff_rsb();
        RSB_STUFF.fetch_add(1, Ordering::Relaxed);
    }
}

/// The pCPU is about to run a different VM than last time: flush indirect-branch predictions.
pub fn on_vm_switch() {
    if plan_now().ibpb_on_vm_switch {
        msr::wrmsr_checked(MSR_PRED_CMD, 1);
        IBPB.fetch_add(1, Ordering::Relaxed);
    }
}

/// Guest wrote IA32_PRED_CMD: perform the barrier for real if it exists.
pub fn guest_pred_cmd(v: u64) -> bool {
    if v & !1 != 0 {
        return false;
    }
    if v & 1 != 0 && plan_now().ibpb_on_vm_switch {
        msr::wrmsr_checked(MSR_PRED_CMD, 1);
        IBPB.fetch_add(1, Ordering::Relaxed);
    }
    true
}

/// Guest wrote IA32_FLUSH_CMD: flush L1D if the CPU can.
pub fn guest_flush_cmd(v: u64) -> bool {
    if v & !1 != 0 {
        return false;
    }
    if v & 1 != 0 && init().features.l1d_flush {
        msr::wrmsr_checked(MSR_FLUSH_CMD, 1);
        L1D_FLUSH.fetch_add(1, Ordering::Relaxed);
    }
    true
}

fn verw() {
    // SAFETY: VERW with a memory operand holding a valid data selector only sets ZF and, on CPUs
    // with MD_CLEAR, overwrites the CPU's store/fill buffers; no memory is modified.
    unsafe {
        core::arch::asm!("verw word ptr [{p}]", p = in(reg) &VERW_SEL, options(nostack));
    }
}

/// 32 calls without returns overwrite every RSB entry with a benign target, then drop them.
fn stuff_rsb() {
    // SAFETY: pushes 32 return addresses (256 bytes) and removes them again; the red zone is
    // disabled on this target, and the speculative `pause; lfence` loops are never architecturally
    // executed.
    unsafe {
        core::arch::asm!(
            ".rept 32",
            "call 2f",
            "3: pause",
            "lfence",
            "jmp 3b",
            "2:",
            ".endr",
            "add rsp, 256",
        );
    }
}
