//! Control-register and misc instruction wrappers.

pub const CR0_PE: u64 = 1 << 0;
pub const CR0_WP: u64 = 1 << 16;
pub const CR0_NW: u64 = 1 << 29;
pub const CR0_CD: u64 = 1 << 30;
pub const CR0_PG: u64 = 1 << 31;
pub const CR4_PSE: u64 = 1 << 4;
pub const CR4_PAE: u64 = 1 << 5;
pub const CR4_PGE: u64 = 1 << 7;
pub const CR4_OSFXSR: u64 = 1 << 9;
pub const CR4_OSXMMEXCPT: u64 = 1 << 10;
pub const CR4_VMXE: u64 = 1 << 13;
pub const CR4_FSGSBASE: u64 = 1 << 16;
pub const CR4_OSXSAVE: u64 = 1 << 18;
pub const CR4_SMEP: u64 = 1 << 20;
pub const CR4_SMAP: u64 = 1 << 21;

macro_rules! cr_rw {
    ($rd:ident, $wr:ident, $name:literal) => {
        #[inline]
        pub fn $rd() -> u64 {
            let v: u64;
            // SAFETY: reading a control register has no side effects.
            unsafe { core::arch::asm!(concat!("mov {}, ", $name), out(reg) v, options(nomem, nostack, preserves_flags)) };
            v
        }
        /// # Safety
        /// Changes global CPU configuration; the caller guarantees the new value is valid
        /// for the current machine state (e.g. paging structures for CR3).
        #[inline]
        pub unsafe fn $wr(v: u64) {
            core::arch::asm!(concat!("mov ", $name, ", {}"), in(reg) v, options(nostack, preserves_flags));
        }
    };
}
cr_rw!(read_cr0, write_cr0, "cr0");
cr_rw!(read_cr3, write_cr3, "cr3");
cr_rw!(read_cr4, write_cr4, "cr4");

cr_rw!(read_cr2, write_cr2, "cr2");

/// Debug registers that are not part of the VMCS (DR7 is): DR0-DR3 and DR6.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DebugRegs {
    pub dr: [u64; 4],
    pub dr6: u64,
}

impl DebugRegs {
    /// Power-on/reset values (SDM Vol 3B, §18.2): DR0-3 = 0, DR6 = FFFF0FF0H.
    pub const RESET: DebugRegs = DebugRegs {
        dr: [0; 4],
        dr6: 0xFFFF_0FF0,
    };

    /// Read DR0-DR3 and DR6 of this CPU.
    #[inline]
    pub fn read() -> DebugRegs {
        let (a, b, c, d, s): (u64, u64, u64, u64, u64);
        // SAFETY: MOV from debug registers at CPL 0 has no side effects; the hypervisor never sets
        // DR7.GD (the VM exit loads DR7 = 400H), so it does not raise #DB.
        unsafe {
            core::arch::asm!("mov {}, dr0", "mov {}, dr1", "mov {}, dr2", "mov {}, dr3", "mov {}, dr6",
                out(reg) a, out(reg) b, out(reg) c, out(reg) d, out(reg) s,
                options(nomem, nostack, preserves_flags));
        }
        DebugRegs {
            dr: [a, b, c, d],
            dr6: s,
        }
    }

    /// Load DR0-DR3 and DR6 into this CPU.
    ///
    /// # Safety
    /// `dr6` must have bits 63:32 clear (else #GP). Values captured with [`DebugRegs::read`]
    /// (from this or a guest's context) satisfy this. With DR7 = 400H no breakpoint is armed, so
    /// the addresses have no effect on the hypervisor.
    #[inline]
    pub unsafe fn write(&self) {
        core::arch::asm!("mov dr0, {}", "mov dr1, {}", "mov dr2, {}", "mov dr3, {}", "mov dr6, {}",
            in(reg) self.dr[0], in(reg) self.dr[1], in(reg) self.dr[2], in(reg) self.dr[3],
            in(reg) self.dr6, options(nomem, nostack, preserves_flags));
    }
}

#[inline]
pub fn rdtsc() -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: rdtsc has no side effects (CR4.TSD is clear in the hypervisor).
    unsafe {
        core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags))
    };
    ((hi as u64) << 32) | lo as u64
}

#[inline]
pub fn cpuid(leaf: u32, sub: u32) -> (u32, u32, u32, u32) {
    let r = core::arch::x86_64::__cpuid_count(leaf, sub);
    (r.eax, r.ebx, r.ecx, r.edx)
}

#[inline]
pub fn read_rbp() -> u64 {
    let v: u64;
    // SAFETY: plain register read.
    unsafe {
        core::arch::asm!("mov {}, rbp", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

#[inline]
pub fn halt_forever() -> ! {
    loop {
        // SAFETY: `cli; hlt` is always legal at CPL0 and just parks the CPU.
        unsafe { core::arch::asm!("cli; hlt", options(nomem, nostack)) };
    }
}

#[inline]
pub fn invlpg(addr: u64) {
    // SAFETY: TLB maintenance only.
    unsafe { core::arch::asm!("invlpg [{}]", in(reg) addr, options(nostack, preserves_flags)) };
}
