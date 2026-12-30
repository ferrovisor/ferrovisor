//! Per-vCPU CPU state that is not part of the VMCS: extended (x87/SSE/AVX/AVX-512/MPX/PKRU/AMX)
//! registers, XCR0, CR2, DR0-DR3/DR6 and the syscall/swapgs MSRs. Every row of the isolation
//! contract (docs/08-isolation.md) that says "CpuState" is implemented here.
//!
//! The hypervisor itself is built soft-float (`-sse,-mmx`, see the UEFI target spec) and never
//! uses these registers, so the state is switched once per scheduling slice instead of on every
//! VM entry/exit: `load` right before the first entry of a slice, `save` after the last exit.
//!
//! Extended state is saved and restored with *every* user component the host supports, not just
//! the guest's XCR0: XRSTOR leaves components outside its mask untouched, so a narrower mask hands
//! the previous vCPU's YMM/ZMM/PKRU/bound registers to a guest that enables them later (B2), and a
//! guest that shrank its XCR0 would make the host's XRSTOR fault on its own stale XSTATE_BV.

use alloc::alloc::{alloc_zeroed, dealloc, handle_alloc_error, Layout};
use core::sync::atomic::{AtomicU64, Ordering};
use fv_arch::regs::DebugRegs;
use fv_arch::{msr, regs};

/// MSRs the guest owns through the MSR bitmap but that are not in the VMCS.
/// SDM Vol 4, Table 2-2 (syscall MSRs, KERNEL_GS_BASE, TSC_AUX).
pub const SWITCHED_MSRS: [u32; 6] = [
    0xC000_0081, // STAR
    0xC000_0082, // LSTAR
    0xC000_0083, // CSTAR
    0xC000_0084, // SFMASK
    0xC000_0102, // KERNEL_GS_BASE
    0xC000_0103, // TSC_AUX
];

/// Host XCR0: x87 only (the hypervisor does not use vector registers).
const HOST_XCR0: u64 = 1;
/// Always manage at least x87+SSE state, even if the guest XCR0 has not enabled SSE.
const XCR0_X87_SSE: u64 = 3;

fn has_xsave() -> bool {
    regs::read_cr4() & regs::CR4_OSXSAVE != 0
}

/// Every user state component the host supports (`CPUID.(EAX=0DH,ECX=0):EDX:EAX`), cached: CPUID
/// is a VM exit when the hypervisor itself runs nested. 0 = not read yet.
static HOST_XSTATE_MASK: AtomicU64 = AtomicU64::new(0);

/// The XCR0 used for XSAVE/XRSTOR: all host-supported user components. A valid XCR0 value by
/// construction (the CPU enumerates complete component groups), checked anyway.
fn full_mask() -> u64 {
    let m = HOST_XSTATE_MASK.load(Ordering::Relaxed);
    if m != 0 {
        return m;
    }
    let r = core::arch::x86_64::__cpuid_count(0xD, 0);
    let m = (((r.edx as u64) << 32) | r.eax as u64) & !fv_vmx::xcr0::SUPERVISOR;
    let m = if fv_vmx::xcr0::valid(0, m, m) {
        m
    } else {
        XCR0_X87_SSE
    };
    HOST_XSTATE_MASK.store(m, Ordering::Relaxed);
    m
}

/// Per-CPU setup: no debug register state from the firmware; between slices DR0-DR3/DR6 hold
/// their reset values (the invariant the lazy switch in [`CpuState`] relies on).
pub fn init_cpu() {
    if DebugRegs::read() != DebugRegs::RESET {
        // SAFETY: architectural reset values.
        unsafe { DebugRegs::RESET.write() };
    }
    if has_xsave() {
        full_mask();
    }
}

fn xsetbv(v: u64) {
    // SAFETY: only called with values that are architecturally valid (bit 0 set, AVX implies
    // SSE, only host-supported bits) while CR4.OSXSAVE is set (checked by `has_xsave`).
    unsafe {
        core::arch::asm!("xsetbv", in("ecx") 0u32, in("eax") v as u32, in("edx") (v >> 32) as u32,
            options(nomem, nostack, preserves_flags));
    }
}

/// Saved extended state, XCR0, CR2, debug registers and syscall MSRs of one vCPU.
pub struct CpuState {
    area: *mut u8,
    layout: Layout,
    /// the guest's XCR0 (reset value 1)
    pub xcr0: u64,
    msrs: [u64; SWITCHED_MSRS.len()],
    /// CR2 is not in the VMCS (B3)
    cr2: u64,
    /// DR0-DR3, DR6 (DR7 is in the VMCS) (B15)
    dr: DebugRegs,
}

// SAFETY: `area` is a uniquely owned heap allocation; a `CpuState` is used by one pCPU at a time.
unsafe impl Send for CpuState {}

impl CpuState {
    pub fn new() -> Self {
        let size = if has_xsave() {
            (regs::cpuid(0xD, 0).2 as usize).max(576)
        } else {
            512
        };
        let layout = Layout::from_size_align(size.next_multiple_of(64), 64).expect("xsave layout");
        // SAFETY: layout has non-zero size.
        let area = unsafe { alloc_zeroed(layout) };
        if area.is_null() {
            handle_alloc_error(layout);
        }
        // An all-zero area (XSTATE_BV = 0) restores the architectural init state, but the legacy
        // FXSAVE image needs a sane MXCSR for the no-XSAVE fallback.
        // SAFETY: area is at least 512 bytes; MXCSR lives at offset 24.
        unsafe { (area.add(24) as *mut u32).write(0x1F80) };
        Self {
            area,
            layout,
            xcr0: 1,
            msrs: [0; SWITCHED_MSRS.len()],
            cr2: 0,
            dr: DebugRegs::RESET,
        }
    }

    /// Deep copy (snapshot/fork): the XSAVE image, XCR0, CR2, debug registers and the MSRs.
    pub fn clone_state(&self) -> CpuState {
        let mut n = CpuState::new();
        // SAFETY: both areas have the same layout/size (same CPU); `n.area` is freshly allocated.
        unsafe { core::ptr::copy_nonoverlapping(self.area, n.area, self.layout.size()) };
        n.xcr0 = self.xcr0;
        n.msrs = self.msrs;
        n.cr2 = self.cr2;
        n.dr = self.dr;
        n
    }

    /// Install the guest's state on this CPU.
    pub fn load(&self) {
        // SAFETY: MSR numbers are architectural; values were read from the same MSRs earlier (or
        // are the reset value 0) so they are canonical where required. CR2 only feeds a #PF
        // handler and the hypervisor does not page-fault. The debug registers were read from the
        // CPU in `save` (DR6 bits 63:32 clear) or are the reset values; DR7 = 400H in root mode,
        // so no breakpoint is armed while the hypervisor runs.
        unsafe {
            for (m, v) in SWITCHED_MSRS.iter().zip(self.msrs.iter()) {
                msr::wrmsr(*m, *v);
            }
            regs::write_cr2(self.cr2);
            // the CPU holds the reset values between slices (`save`/`init_cpu`)
            if self.dr != DebugRegs::RESET {
                self.dr.write();
            }
        }
        self.xrstor();
    }

    /// Capture the guest's state and put the CPU back into the host configuration.
    pub fn save(&mut self) {
        for (m, v) in SWITCHED_MSRS.iter().zip(self.msrs.iter_mut()) {
            // SAFETY: architectural MSRs that exist on every CPU with long mode.
            *v = msr::rdmsr(*m);
        }
        self.cr2 = regs::read_cr2();
        self.dr = DebugRegs::read();
        if self.dr != DebugRegs::RESET {
            // SAFETY: architectural reset values; restores the between-slices invariant.
            unsafe { DebugRegs::RESET.write() };
        }
        self.xsave();
    }

    fn xrstor(&self) {
        if has_xsave() {
            xsetbv(full_mask());
            // SAFETY: `area` is 64-byte aligned, large enough for every supported component
            // (CPUID.0DH:ECX) and holds either zeros (init state) or an image written by `xsave`
            // with the same full mask, so XSTATE_BV only has bits that are enabled now. Every
            // component whose XSTATE_BV bit is clear is put into its init state: nothing of the
            // previous vCPU survives.
            unsafe {
                core::arch::asm!("xrstor64 [{}]", in(reg) self.area, in("eax") u32::MAX,
                    in("edx") u32::MAX, options(nostack, preserves_flags));
            }
            xsetbv(self.xcr0);
        } else {
            // SAFETY: 16-byte aligned 512-byte FXSAVE image.
            unsafe {
                core::arch::asm!("fxrstor64 [{}]", in(reg) self.area, options(nostack, preserves_flags));
            }
        }
    }

    fn xsave(&mut self) {
        if has_xsave() {
            // all components, also those outside the guest's XCR0 that it can still change
            // (PKRU through CR4.PKE, state left from an earlier, wider XCR0)
            xsetbv(full_mask());
            // SAFETY: see `xrstor`.
            unsafe {
                core::arch::asm!("xsave64 [{}]", in(reg) self.area, in("eax") u32::MAX,
                    in("edx") u32::MAX, options(nostack, preserves_flags));
            }
            xsetbv(HOST_XCR0);
        } else {
            // SAFETY: see `xrstor`.
            unsafe {
                core::arch::asm!("fxsave64 [{}]", in(reg) self.area, options(nostack, preserves_flags));
            }
        }
    }
}

impl Drop for CpuState {
    fn drop(&mut self) {
        // SAFETY: allocated in `new` with exactly this layout.
        unsafe { dealloc(self.area, self.layout) };
    }
}
