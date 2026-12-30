//! MSR numbers (SDM Vol. 4) and accessors.

pub const IA32_APIC_BASE: u32 = 0x1B; // SDM Vol 4, Table 2-2
pub const IA32_FEATURE_CONTROL: u32 = 0x3A;
pub const IA32_PAT: u32 = 0x277;
pub const IA32_EFER: u32 = 0xC000_0080;
pub const IA32_FS_BASE: u32 = 0xC000_0100;
pub const IA32_GS_BASE: u32 = 0xC000_0101;
pub const IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;
pub const IA32_TSC_DEADLINE: u32 = 0x6E0;

pub const EFER_SCE: u64 = 1 << 0;
pub const EFER_LME: u64 = 1 << 8;
pub const EFER_LMA: u64 = 1 << 10;
pub const EFER_NXE: u64 = 1 << 11;

#[inline]
pub fn rdmsr(msr: u32) -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: caller passes an architecturally defined MSR; a bad MSR raises #GP (a
    // hypervisor bug that the exception handler reports).
    unsafe {
        core::arch::asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags))
    };
    ((hi as u64) << 32) | lo as u64
}

/// Write an MSR whose existence the caller has established (CPUID enumeration, Intel-only
/// BIOS_SIGN_ID); used by the speculation-mitigation code, which never touches an MSR the CPU does
/// not enumerate.
#[inline]
pub fn wrmsr_checked(msr: u32, val: u64) {
    // SAFETY: the caller guarantees the MSR exists and `val` is architecturally valid for it
    // (mitigation controls: 1 for the command MSRs, masked SPEC_CTRL bits).
    unsafe { wrmsr(msr, val) }
}

/// # Safety
/// Writing arbitrary MSRs can change fundamental machine behaviour; the caller must
/// make sure the value is valid for `msr` and that the change is intended.
#[inline]
pub unsafe fn wrmsr(msr: u32, val: u64) {
    core::arch::asm!("wrmsr", in("ecx") msr, in("eax") val as u32, in("edx") (val >> 32) as u32, options(nomem, nostack, preserves_flags));
}

/// MSRs that guests (Linux) routinely probe and that we deliberately answer with #GP on reads:
/// they expose host-only telemetry (SMI count, RAPL energy counters, PPERF). Expected, so the
/// "unhandled MSR" note for them is INFO; any other unhandled MSR stays a WARN.
// SDM Vol 4: MSR_SMI_COUNT 0x34; RAPL: MSR_RAPL_POWER_UNIT 0x606, MSR_PKG_ENERGY_STATUS 0x611,
// MSR_DRAM_ENERGY_STATUS 0x619, MSR_PP0_ENERGY_STATUS 0x639, MSR_PP1_ENERGY_STATUS 0x641,
// MSR_PLATFORM_ENERGY_COUNTER 0x64d, MSR_PPERF 0x64e.
pub fn is_known_guest_probe(msr: u32, write: bool) -> bool {
    !write
        && matches!(
            msr,
            0x34 | 0x606 | 0x611 | 0x619 | 0x639 | 0x641 | 0x64d | 0x64e
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_probes_are_reads_only() {
        assert!(is_known_guest_probe(0x639, false));
        assert!(!is_known_guest_probe(0x639, true));
        assert!(!is_known_guest_probe(0xC000_0100, false));
    }
}
