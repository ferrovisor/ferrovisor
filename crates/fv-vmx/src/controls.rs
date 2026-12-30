//! VM-execution / exit / entry control bits (SDM Vol. 3C §24.6–24.8) and the
//! capability-MSR adjustment algorithm (Appendix A.3–A.5, §31.5.1).

// IA32_VMX_* MSR numbers (SDM Vol. 4, Table 2-2 / Vol. 3C App. A)
pub const MSR_VMX_BASIC: u32 = 0x480;
pub const MSR_VMX_PINBASED: u32 = 0x481;
pub const MSR_VMX_PROCBASED: u32 = 0x482;
pub const MSR_VMX_EXIT: u32 = 0x483;
pub const MSR_VMX_ENTRY: u32 = 0x484;
pub const MSR_VMX_MISC: u32 = 0x485;
pub const MSR_VMX_CR0_FIXED0: u32 = 0x486;
pub const MSR_VMX_CR0_FIXED1: u32 = 0x487;
pub const MSR_VMX_CR4_FIXED0: u32 = 0x488;
pub const MSR_VMX_CR4_FIXED1: u32 = 0x489;
pub const MSR_VMX_PROCBASED2: u32 = 0x48B;
pub const MSR_VMX_EPT_VPID_CAP: u32 = 0x48C;
pub const MSR_VMX_TRUE_PINBASED: u32 = 0x48D;
pub const MSR_VMX_TRUE_PROCBASED: u32 = 0x48E;
pub const MSR_VMX_TRUE_EXIT: u32 = 0x48F;
pub const MSR_VMX_TRUE_ENTRY: u32 = 0x490;

pub mod pin {
    pub const EXT_INTR_EXITING: u32 = 1 << 0;
    pub const NMI_EXITING: u32 = 1 << 3;
    pub const VIRTUAL_NMIS: u32 = 1 << 5;
    pub const PREEMPTION_TIMER: u32 = 1 << 6;
}
pub mod proc {
    pub const INTR_WINDOW_EXITING: u32 = 1 << 2;
    /// RDTSC/RDTSCP/RDMSR(TSC) return the host TSC plus the VMCS TSC offset
    pub const USE_TSC_OFFSETTING: u32 = 1 << 3;
    pub const HLT_EXITING: u32 = 1 << 7;
    pub const MWAIT_EXITING: u32 = 1 << 10;
    pub const RDPMC_EXITING: u32 = 1 << 11;
    pub const UNCOND_IO_EXITING: u32 = 1 << 24;
    pub const USE_IO_BITMAPS: u32 = 1 << 25;
    pub const USE_MSR_BITMAPS: u32 = 1 << 28;
    pub const MONITOR_EXITING: u32 = 1 << 29;
    pub const SECONDARY: u32 = 1 << 31;
}
pub mod proc2 {
    pub const EPT: u32 = 1 << 1;
    pub const RDTSCP: u32 = 1 << 3;
    pub const VPID: u32 = 1 << 5;
    pub const WBINVD_EXITING: u32 = 1 << 6;
    pub const UNRESTRICTED_GUEST: u32 = 1 << 7;
    pub const INVPCID: u32 = 1 << 12;
    pub const XSAVES: u32 = 1 << 20;
}
pub mod exit {
    /// save guest DR7 and IA32_DEBUGCTL on exit (and load DR7 = 400H, DEBUGCTL = 0 for the host)
    pub const SAVE_DEBUG_CONTROLS: u32 = 1 << 2;
    pub const HOST_ADDR_SPACE_SIZE: u32 = 1 << 9;
    pub const ACK_INTR_ON_EXIT: u32 = 1 << 15;
    pub const SAVE_PAT: u32 = 1 << 18;
    pub const LOAD_PAT: u32 = 1 << 19;
    pub const SAVE_EFER: u32 = 1 << 20;
    pub const LOAD_EFER: u32 = 1 << 21;
}
pub mod entry {
    /// load guest DR7 and IA32_DEBUGCTL on entry
    pub const LOAD_DEBUG_CONTROLS: u32 = 1 << 2;
    pub const IA32E_MODE_GUEST: u32 = 1 << 9;
    pub const LOAD_PAT: u32 = 1 << 14;
    pub const LOAD_EFER: u32 = 1 << 15;
}

/// Why a desired control combination cannot be programmed.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Unsupported {
    /// bits that were requested but the CPU does not allow to be 1
    pub missing: u32,
}

/// Capability MSR layout: bits 31:0 = allowed-0 settings (a 1 there means the control
/// *must* be 1); bits 63:32 = allowed-1 settings (a 0 there means it *must* be 0).
/// Returns the value to write: requested bits plus mandatory ones, or the set of
/// requested bits the CPU cannot provide.
pub fn adjust_controls(desired: u32, cap: u64) -> Result<u32, Unsupported> {
    let must_be_1 = cap as u32;
    let may_be_1 = (cap >> 32) as u32;
    let missing = desired & !may_be_1;
    if missing != 0 {
        return Err(Unsupported { missing });
    }
    Ok(desired | must_be_1)
}

/// Bits the CPU lets us set (allowed-1) — for optional-feature detection.
pub const fn allowed1(cap: u64) -> u32 {
    (cap >> 32) as u32
}

/// Adjust a CR0/CR4 value to the VMX fixed bits (Appendix A.7/A.8).
pub const fn adjust_cr(value: u64, fixed0: u64, fixed1: u64) -> u64 {
    (value | fixed0) & fixed1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adjust_sets_mandatory_bits() {
        // must-be-1: bits 1,2 ; may-be-1: bits 0..=7
        let cap = (0xFFu64 << 32) | 0b110;
        assert_eq!(adjust_controls(0b1, cap), Ok(0b111));
        assert_eq!(adjust_controls(0, cap), Ok(0b110));
    }

    #[test]
    fn debug_controls_survive_true_msrs() {
        // TRUE exit/entry MSRs may report the default1 debug controls as allowed-0 (nested KVM):
        // asking for them keeps DR7/DEBUGCTL switched by the VMCS
        let truemsr = 0xFFFF_FFFFu64 << 32;
        let x = adjust_controls(exit::SAVE_DEBUG_CONTROLS, truemsr).unwrap();
        let e = adjust_controls(entry::LOAD_DEBUG_CONTROLS, truemsr).unwrap();
        assert_eq!((x & (1 << 2), e & (1 << 2)), (1 << 2, 1 << 2));
    }

    #[test]
    fn adjust_rejects_unsupported() {
        let cap = (0x0Fu64 << 32) | 0x1;
        assert_eq!(
            adjust_controls(1 << 7 | 1 << 1, cap),
            Err(Unsupported { missing: 1 << 7 })
        );
    }

    #[test]
    fn true_msr_vs_legacy_example() {
        // Legacy proc-based MSR forces default1 bits (1,4-6,8,13-16,26) to 1;
        // the TRUE variant leaves them clear. Both must adjust consistently.
        let legacy = (0xFFFF_FFFFu64 << 32) | 0x0401_E172;
        let truemsr = 0xFFFF_FFFFu64 << 32;
        assert_eq!(
            adjust_controls(proc::HLT_EXITING, legacy),
            Ok(0x0401_E172 | proc::HLT_EXITING)
        );
        assert_eq!(
            adjust_controls(proc::HLT_EXITING, truemsr),
            Ok(proc::HLT_EXITING)
        );
    }

    #[test]
    fn cr_fixed_bits() {
        let (f0, f1) = (0x8000_0021u64, 0xFFFF_FFFFu64);
        assert_eq!(adjust_cr(0, f0, f1), 0x8000_0021);
        assert_eq!(adjust_cr(1 << 40, f0, f1), 0x8000_0021); // bits outside fixed1 are cleared
    }
}
