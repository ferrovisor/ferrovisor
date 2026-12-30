//! Speculative-execution mitigation policy on VM transitions (docs/04-architecture.md §13).
//! Pure decision logic: CPU feature bits in, a [`Plan`] out; the hypervisor executes the plan.
//! References: Intel "Speculative Execution Side Channel Mitigations" (IBRS/IBPB/STIBP/SSBD,
//! L1D_FLUSH, MD_CLEAR), SDM Vol 4 (IA32_SPEC_CTRL 0x48, IA32_PRED_CMD 0x49,
//! IA32_ARCH_CAPABILITIES 0x10A, IA32_FLUSH_CMD 0x10B).

pub const MSR_SPEC_CTRL: u32 = 0x48;
pub const MSR_PRED_CMD: u32 = 0x49;
pub const MSR_ARCH_CAPABILITIES: u32 = 0x10A;
pub const MSR_FLUSH_CMD: u32 = 0x10B;
pub const MSR_BIOS_SIGN_ID: u32 = 0x8B;

pub const SPEC_CTRL_IBRS: u64 = 1 << 0;
pub const SPEC_CTRL_STIBP: u64 = 1 << 1;
pub const SPEC_CTRL_SSBD: u64 = 1 << 2;
/// BHI_DIS_S: branch history does not steer indirect branches in supervisor mode (SDM Vol 4,
/// IA32_SPEC_CTRL bit 10; enumerated by CPUID.(7,2):EDX[4] BHI_CTRL)
pub const SPEC_CTRL_BHI_DIS_S: u64 = 1 << 10;

/// CPUID bits relevant for the plan.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Features {
    /// CPUID.(7,0):EDX[26] IBRS/IBPB (enumerates IA32_SPEC_CTRL.IBRS and IA32_PRED_CMD.IBPB)
    pub ibrs_ibpb: bool,
    /// EDX[27]
    pub stibp: bool,
    /// EDX[31] (SSBD in IA32_SPEC_CTRL)
    pub ssbd: bool,
    /// EDX[28] IA32_FLUSH_CMD (L1D flush)
    pub l1d_flush: bool,
    /// EDX[10] MD_CLEAR: VERW clears CPU buffers
    pub md_clear: bool,
    /// EDX[29] IA32_ARCH_CAPABILITIES present
    pub arch_caps: bool,
    /// CPUID.80000008:EBX[12] IBPB only (AMD-style enumeration)
    pub ibpb_only: bool,
    /// CPUID.(7,2):EDX[4] BHI_CTRL (BHI_DIS_S in IA32_SPEC_CTRL)
    pub bhi_ctrl: bool,
}

impl Features {
    pub fn from_cpuid(leaf7_edx: u32, leaf80000008_ebx: u32) -> Features {
        Features {
            ibrs_ibpb: leaf7_edx & (1 << 26) != 0,
            stibp: leaf7_edx & (1 << 27) != 0,
            ssbd: leaf7_edx & (1 << 31) != 0,
            l1d_flush: leaf7_edx & (1 << 28) != 0,
            md_clear: leaf7_edx & (1 << 10) != 0,
            arch_caps: leaf7_edx & (1 << 29) != 0,
            ibpb_only: leaf80000008_ebx & (1 << 12) != 0,
            bhi_ctrl: false,
        }
    }

    /// Add CPUID.(7,2):EDX (only valid if leaf 7 reports subleaf 2).
    pub fn with_leaf7_2(mut self, edx: u32) -> Features {
        self.bhi_ctrl = edx & (1 << 4) != 0;
        self
    }
}

/// IA32_ARCH_CAPABILITIES: bits that say "this CPU is NOT affected" (or already mitigated).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ArchCaps(pub u64);

impl ArchCaps {
    /// not vulnerable to Meltdown/L1TF-class rogue data cache loads
    pub fn rdcl_no(&self) -> bool {
        self.0 & (1 << 0) != 0
    }
    pub fn ibrs_all(&self) -> bool {
        self.0 & (1 << 1) != 0
    }
    pub fn rsba(&self) -> bool {
        self.0 & (1 << 2) != 0
    }
    /// no L1D flush needed on VM entry (hardware does it / not affected)
    pub fn skip_l1dfl_vmentry(&self) -> bool {
        self.0 & (1 << 3) != 0
    }
    pub fn ssb_no(&self) -> bool {
        self.0 & (1 << 4) != 0
    }
    /// not vulnerable to MDS
    pub fn mds_no(&self) -> bool {
        self.0 & (1 << 5) != 0
    }
    pub fn taa_no(&self) -> bool {
        self.0 & (1 << 8) != 0
    }
}

/// IA32_ARCH_CAPABILITIES bits a guest may see (ADR-029): what the CPU is (not) vulnerable to and
/// how its speculation controls behave. Bits that announce MSRs or controls the hypervisor does
/// not emulate (TSX_CTRL 7, MCU_CONTROL 9, MISC_PACKAGE_CTLS 10, ENERGY_FILTERING_CTL 11, DOITM 12,
/// FB_CLEAR_CTRL 18, XAPIC_DISABLE 21, OVERCLOCKING_STATUS 23, ...) are dropped: a guest that
/// trusted them would write MSRs that raise #GP. SDM Vol 4, Table 2-2 (IA32_ARCH_CAPABILITIES).
pub const GUEST_ARCH_CAPS: u64 = (1 << 0) // RDCL_NO
    | (1 << 1) // IBRS_ALL
    | (1 << 2) // RSBA
    | (1 << 3) // SKIP_L1DFL_VMENTRY
    | (1 << 4) // SSB_NO
    | (1 << 5) // MDS_NO
    | (1 << 6) // PSCHANGE_MC_NO
    | (1 << 8) // TAA_NO
    | (1 << 13) // SBDR_SSDP_NO
    | (1 << 14) // FBSDP_NO
    | (1 << 15) // PSDP_NO
    | (1 << 17) // FB_CLEAR
    | (1 << 19) // RRSBA
    | (1 << 20) // BHI_NO
    | (1 << 24) // PBRSB_NO
    | (1 << 26) // GDS_NO
    | (1 << 27); // RFDS_NO

/// The value a guest reads from IA32_ARCH_CAPABILITIES.
pub fn guest_arch_caps(host: ArchCaps) -> u64 {
    host.0 & GUEST_ARCH_CAPS
}

/// What the hypervisor does around guest execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plan {
    /// IBPB when a pCPU switches from one VM to another
    pub ibpb_on_vm_switch: bool,
    /// write IA32_FLUSH_CMD.L1D_FLUSH before every VM entry
    pub l1d_flush_on_entry: bool,
    /// VERW before every VM entry
    pub verw_on_entry: bool,
    /// overwrite the return stack buffer after every VM exit (always: software only, cheap)
    pub rsb_stuff_on_exit: bool,
    /// IA32_SPEC_CTRL bits the hardware implements (what a guest may set)
    pub spec_ctrl_mask: u64,
    /// SSBD is on by default in guests (the host runs without)
    pub guest_default_ssbd: bool,
    /// IA32_SPEC_CTRL while the hypervisor runs (ADR-039): IBRS so that branch targets a
    /// guest trained cannot steer the hypervisor's indirect branches (Spectre v2; the toolchain
    /// offers no stable retpoline), BHI_DIS_S where it exists
    pub host_spec_ctrl: u64,
    /// IBRS without IBRS_ALL ("legacy IBRS") only acts as a barrier when written: rewrite it after
    /// every exit. With enhanced IBRS (IBRS_ALL) setting it once is enough.
    pub ibrs_rewrite_on_exit: bool,
}

pub fn plan(f: &Features, caps: ArchCaps) -> Plan {
    let mut mask = 0;
    if f.ibrs_ibpb {
        mask |= SPEC_CTRL_IBRS;
    }
    if f.stibp {
        mask |= SPEC_CTRL_STIBP;
    }
    if f.ssbd {
        mask |= SPEC_CTRL_SSBD;
    }
    Plan {
        ibpb_on_vm_switch: f.ibrs_ibpb || f.ibpb_only,
        // L1TF: affected unless RDCL_NO; hardware that flushes on entry sets SKIP_L1DFL_VMENTRY
        l1d_flush_on_entry: f.l1d_flush && !caps.rdcl_no() && !caps.skip_l1dfl_vmentry(),
        // MDS/TAA: VERW only helps (and is only needed) where MD_CLEAR is enumerated
        verw_on_entry: f.md_clear && !(caps.mds_no() && caps.taa_no()),
        rsb_stuff_on_exit: true,
        spec_ctrl_mask: mask,
        guest_default_ssbd: f.ssbd && !caps.ssb_no(),
        host_spec_ctrl: if f.ibrs_ibpb { SPEC_CTRL_IBRS } else { 0 }
            | if f.bhi_ctrl { SPEC_CTRL_BHI_DIS_S } else { 0 },
        ibrs_rewrite_on_exit: f.ibrs_ibpb && !caps.ibrs_all(),
    }
}

/// Microcode floor (ADR-038): vulnerabilities this CPU has (per ARCH_CAPABILITIES) whose
/// mitigation needs a microcode feature that is not enumerated. Functional instead of a per-model
/// revision table: the features are what the mitigations use.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Gaps {
    /// L1TF affected, no IA32_FLUSH_CMD (and no SKIP_L1DFL_VMENTRY)
    pub l1tf: bool,
    /// MDS/TAA affected, no MD_CLEAR (VERW does not clear buffers)
    pub mds: bool,
    /// no IBPB: indirect-branch predictions cross from one VM to the next
    pub ibpb: bool,
    /// speculative store bypass affected, no SSBD
    pub ssbd: bool,
}

impl Gaps {
    pub fn any(&self) -> bool {
        self.l1tf || self.mds || self.ibpb || self.ssbd
    }
    /// Names of the missing mitigations, for the boot log.
    pub fn names(&self) -> impl Iterator<Item = &'static str> {
        [
            (self.l1tf, "L1TF (no L1D_FLUSH)"),
            (self.mds, "MDS/TAA (no MD_CLEAR)"),
            (self.ibpb, "Spectre v2 between VMs (no IBPB)"),
            (self.ssbd, "SSB (no SSBD)"),
        ]
        .into_iter()
        .filter_map(|(b, n)| b.then_some(n))
    }
}

pub fn gaps(f: &Features, caps: ArchCaps) -> Gaps {
    Gaps {
        l1tf: !caps.rdcl_no() && !caps.skip_l1dfl_vmentry() && !f.l1d_flush,
        mds: !(caps.mds_no() && caps.taa_no()) && !f.md_clear,
        ibpb: !f.ibrs_ibpb && !f.ibpb_only,
        ssbd: !caps.ssb_no() && !f.ssbd,
    }
}

/// SMT topology (ADR-038): CPUID.(0BH,0):EAX[4:0] is the number of x2APIC id bits that
/// select the thread within a core (SDM Vol 2A, CPUID leaf 0BH). 0 if leaf 0BH is absent.
pub fn smt_shift(max_leaf: u32, leaf_b_eax: u32, leaf_b_ecx: u32) -> u32 {
    // level type 1 (SMT) at subleaf 0, else the leaf does not describe threads
    if max_leaf < 0xB || (leaf_b_ecx >> 8) & 0xFF != 1 {
        return 0;
    }
    leaf_b_eax & 0x1F
}

/// A logical processor that is not the first thread of its core.
pub fn is_secondary_thread(x2apic_id: u32, smt_shift: u32) -> bool {
    smt_shift != 0 && x2apic_id & ((1u32 << smt_shift.min(31)) - 1) != 0
}

/// The value IA32_SPEC_CTRL must hold while the guest runs: what the guest wrote (masked to what
/// exists) plus the default SSBD.
pub fn guest_spec_ctrl(plan: &Plan, written: u64) -> u64 {
    let v = written & plan.spec_ctrl_mask;
    if plan.guest_default_ssbd {
        v | SPEC_CTRL_SSBD
    } else {
        v
    }
}

/// May the guest write `value` to IA32_SPEC_CTRL? Reserved bits raise #GP like on hardware.
pub fn spec_ctrl_write_ok(plan: &Plan, value: u64) -> bool {
    value & !plan.spec_ctrl_mask == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_arch_caps_keeps_only_information() {
        // RDCL_NO IBRS_ALL SKIP_L1DFL MDS_NO kept; TSX_CTRL MCU_CONTROL FB_CLEAR_CTRL dropped
        let host =
            ArchCaps((1 << 0) | (1 << 1) | (1 << 3) | (1 << 5) | (1 << 7) | (1 << 9) | (1 << 18));
        assert_eq!(
            guest_arch_caps(host),
            (1 << 0) | (1 << 1) | (1 << 3) | (1 << 5)
        );
        assert_eq!(guest_arch_caps(ArchCaps(u64::MAX)), GUEST_ARCH_CAPS);
        for b in [7, 9, 10, 11, 12, 18, 21, 23] {
            assert_eq!(GUEST_ARCH_CAPS & (1 << b), 0, "bit {b}");
        }
    }

    #[test]
    fn skylake_like_server() {
        // IBRS/IBPB, STIBP, SSBD, L1D flush, MD_CLEAR, ARCH_CAPABILITIES; no *_NO bits
        let f = Features::from_cpuid(
            (1 << 26) | (1 << 27) | (1 << 31) | (1 << 28) | (1 << 10) | (1 << 29),
            0,
        );
        let p = plan(&f, ArchCaps(0));
        assert!(
            p.ibpb_on_vm_switch && p.l1d_flush_on_entry && p.verw_on_entry && p.rsb_stuff_on_exit
        );
        assert_eq!(p.spec_ctrl_mask, 7);
        assert!(p.guest_default_ssbd);
        assert_eq!(guest_spec_ctrl(&p, 1), 5);
    }

    #[test]
    fn modern_cpu_needs_less() {
        let f = Features::from_cpuid(
            (1 << 26) | (1 << 27) | (1 << 31) | (1 << 28) | (1 << 10) | (1 << 29),
            0,
        );
        // not affected by Meltdown/L1TF/MDS/TAA, no SSB
        let caps = ArchCaps((1 << 0) | (1 << 1) | (1 << 4) | (1 << 5) | (1 << 8));
        let p = plan(&f, caps);
        assert!(!p.l1d_flush_on_entry && !p.verw_on_entry);
        assert!(!p.guest_default_ssbd);
        assert!(p.ibpb_on_vm_switch && p.rsb_stuff_on_exit);
        // SKIP_L1DFL_VMENTRY alone also removes the explicit flush
        let p = plan(&f, ArchCaps(1 << 3));
        assert!(!p.l1d_flush_on_entry);
    }

    #[test]
    fn nothing_enumerated_nothing_executed() {
        // a CPU (or a hypervisor under us) that hides everything: no MSR may be touched
        let p = plan(&Features::default(), ArchCaps(0));
        assert!(!p.ibpb_on_vm_switch && !p.l1d_flush_on_entry && !p.verw_on_entry);
        assert_eq!(p.spec_ctrl_mask, 0);
        assert!(!p.guest_default_ssbd);
        assert!(
            p.rsb_stuff_on_exit,
            "software RSB stuffing needs no hardware support"
        );
        assert!(spec_ctrl_write_ok(&p, 0));
        assert!(!spec_ctrl_write_ok(&p, 1));
        assert_eq!(guest_spec_ctrl(&p, 7), 0);
    }

    #[test]
    fn ibpb_enumerated_separately() {
        let f = Features::from_cpuid(0, 1 << 12);
        assert!(plan(&f, ArchCaps(0)).ibpb_on_vm_switch);
    }

    #[test]
    fn reserved_spec_ctrl_bits_fault() {
        let f = Features::from_cpuid((1 << 26) | (1 << 31), 0);
        let p = plan(&f, ArchCaps(0));
        assert!(spec_ctrl_write_ok(&p, 1 | 4));
        assert!(!spec_ctrl_write_ok(&p, 2)); // STIBP not enumerated
        assert!(!spec_ctrl_write_ok(&p, 1 << 8));
    }

    #[test]
    fn microcode_gaps() {
        let all =
            Features::from_cpuid((1 << 10) | (1 << 26) | (1 << 28) | (1 << 29) | (1 << 31), 0);
        assert!(!gaps(&all, ArchCaps(0)).any());
        // old microcode: nothing enumerated, CPU affected by everything
        let none = Features::from_cpuid(0, 0);
        let g = gaps(&none, ArchCaps(0));
        assert!(g.l1tf && g.mds && g.ibpb && g.ssbd);
        assert_eq!(g.names().count(), 4);
        // a CPU that is not affected needs no feature: RDCL_NO, SSB_NO, MDS_NO, TAA_NO
        let g = gaps(&none, ArchCaps((1 << 0) | (1 << 4) | (1 << 5) | (1 << 8)));
        assert_eq!(
            g,
            Gaps {
                ibpb: true,
                ..Gaps::default()
            }
        );
    }

    #[test]
    fn smt_topology() {
        // leaf 0BH subleaf 0: SMT level (type 1), 1 bit of thread id
        assert_eq!(smt_shift(0x16, 1, 1 << 8), 1);
        assert_eq!(smt_shift(0x0A, 1, 1 << 8), 0); // no leaf 0BH
        assert_eq!(smt_shift(0x16, 1, 2 << 8), 0); // subleaf 0 is not the SMT level
        assert!(!is_secondary_thread(0, 1));
        assert!(is_secondary_thread(1, 1));
        assert!(!is_secondary_thread(2, 1));
        assert!(!is_secondary_thread(7, 0)); // no SMT: every CPU is a core
    }

    #[test]
    fn host_runs_with_ibrs() {
        let f = Features::from_cpuid((1 << 26) | (1 << 29), 0);
        // legacy IBRS: set and rewritten after every exit
        let p = plan(&f, ArchCaps(0));
        assert_eq!(p.host_spec_ctrl, SPEC_CTRL_IBRS);
        assert!(p.ibrs_rewrite_on_exit);
        // enhanced IBRS (IBRS_ALL) with BHI_CTRL: set once, plus BHI_DIS_S
        let p = plan(&f.with_leaf7_2(1 << 4), ArchCaps(1 << 1));
        assert_eq!(p.host_spec_ctrl, SPEC_CTRL_IBRS | SPEC_CTRL_BHI_DIS_S);
        assert!(!p.ibrs_rewrite_on_exit);
        // nothing enumerated: the MSR is never written
        let p = plan(&Features::default(), ArchCaps(0));
        assert_eq!(p.host_spec_ctrl, 0);
        assert!(!p.ibrs_rewrite_on_exit);
    }
}
