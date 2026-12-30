//! VMCS field encodings (SDM Vol. 3C, Appendix B). Encoding layout (App. B.1):
//! bit 0 access type, bits 9:1 index, bits 11:10 type (0 control, 1 read-only data,
//! 2 guest state, 3 host state), bits 14:13 width (0 16-bit, 1 64-bit, 2 32-bit, 3 natural).

// ---- 16-bit
pub const VPID: u32 = 0x0000;
pub const GUEST_ES_SEL: u32 = 0x0800;
pub const GUEST_CS_SEL: u32 = 0x0802;
pub const GUEST_SS_SEL: u32 = 0x0804;
pub const GUEST_DS_SEL: u32 = 0x0806;
pub const GUEST_FS_SEL: u32 = 0x0808;
pub const GUEST_GS_SEL: u32 = 0x080A;
pub const GUEST_LDTR_SEL: u32 = 0x080C;
pub const GUEST_TR_SEL: u32 = 0x080E;
pub const HOST_ES_SEL: u32 = 0x0C00;
pub const HOST_CS_SEL: u32 = 0x0C02;
pub const HOST_SS_SEL: u32 = 0x0C04;
pub const HOST_DS_SEL: u32 = 0x0C06;
pub const HOST_FS_SEL: u32 = 0x0C08;
pub const HOST_GS_SEL: u32 = 0x0C0A;
pub const HOST_TR_SEL: u32 = 0x0C0C;

// ---- 64-bit
pub const IO_BITMAP_A: u32 = 0x2000;
pub const IO_BITMAP_B: u32 = 0x2002;
pub const MSR_BITMAP: u32 = 0x2004;
pub const TSC_OFFSET: u32 = 0x2010;
pub const EPT_POINTER: u32 = 0x201A;
pub const GUEST_PHYS_ADDR: u32 = 0x2400; // read-only
pub const VMCS_LINK_POINTER: u32 = 0x2800;
pub const GUEST_DEBUGCTL: u32 = 0x2802;
pub const GUEST_PAT: u32 = 0x2804;
pub const GUEST_EFER: u32 = 0x2806;
/// guest PDPTEs (PAE paging with EPT: loaded on entry, saved on exit)
pub const GUEST_PDPTE0: u32 = 0x280A;
pub const GUEST_PDPTE1: u32 = 0x280C;
pub const GUEST_PDPTE2: u32 = 0x280E;
pub const GUEST_PDPTE3: u32 = 0x2810;
pub const HOST_PAT: u32 = 0x2C00;
pub const HOST_EFER: u32 = 0x2C02;

// ---- 32-bit control
pub const PIN_BASED_CTLS: u32 = 0x4000;
pub const PROC_BASED_CTLS: u32 = 0x4002;
pub const EXCEPTION_BITMAP: u32 = 0x4004;
pub const PF_ERROR_MASK: u32 = 0x4006;
pub const PF_ERROR_MATCH: u32 = 0x4008;
pub const CR3_TARGET_COUNT: u32 = 0x400A;
pub const EXIT_CTLS: u32 = 0x400C;
pub const EXIT_MSR_STORE_COUNT: u32 = 0x400E;
pub const EXIT_MSR_LOAD_COUNT: u32 = 0x4010;
pub const ENTRY_CTLS: u32 = 0x4012;
pub const ENTRY_MSR_LOAD_COUNT: u32 = 0x4014;
pub const ENTRY_INTR_INFO: u32 = 0x4016;
pub const ENTRY_EXC_ERROR_CODE: u32 = 0x4018;
pub const ENTRY_INSN_LEN: u32 = 0x401A;
pub const PROC_BASED_CTLS2: u32 = 0x401E;
// ---- 32-bit read-only
pub const VM_INSTRUCTION_ERROR: u32 = 0x4400;
pub const EXIT_REASON: u32 = 0x4402;
pub const EXIT_INTR_INFO: u32 = 0x4404;
pub const EXIT_INTR_ERROR_CODE: u32 = 0x4406;
pub const IDT_VECTORING_INFO: u32 = 0x4408;
pub const IDT_VECTORING_ERROR: u32 = 0x440A;
pub const EXIT_INSN_LEN: u32 = 0x440C;
pub const EXIT_INSN_INFO: u32 = 0x440E;
// ---- 32-bit guest state
pub const GUEST_ES_LIMIT: u32 = 0x4800;
pub const GUEST_CS_LIMIT: u32 = 0x4802;
pub const GUEST_SS_LIMIT: u32 = 0x4804;
pub const GUEST_DS_LIMIT: u32 = 0x4806;
pub const GUEST_FS_LIMIT: u32 = 0x4808;
pub const GUEST_GS_LIMIT: u32 = 0x480A;
pub const GUEST_LDTR_LIMIT: u32 = 0x480C;
pub const GUEST_TR_LIMIT: u32 = 0x480E;
pub const GUEST_GDTR_LIMIT: u32 = 0x4810;
pub const GUEST_IDTR_LIMIT: u32 = 0x4812;
pub const GUEST_ES_AR: u32 = 0x4814;
pub const GUEST_CS_AR: u32 = 0x4816;
pub const GUEST_SS_AR: u32 = 0x4818;
pub const GUEST_DS_AR: u32 = 0x481A;
pub const GUEST_FS_AR: u32 = 0x481C;
pub const GUEST_GS_AR: u32 = 0x481E;
pub const GUEST_LDTR_AR: u32 = 0x4820;
pub const GUEST_TR_AR: u32 = 0x4822;
pub const GUEST_INTERRUPTIBILITY: u32 = 0x4824;
pub const GUEST_ACTIVITY_STATE: u32 = 0x4826;
pub const GUEST_SYSENTER_CS: u32 = 0x482A;
pub const HOST_SYSENTER_CS: u32 = 0x4C00;

// ---- natural-width control / read-only
pub const CR0_GUEST_HOST_MASK: u32 = 0x6000;
pub const CR4_GUEST_HOST_MASK: u32 = 0x6002;
pub const CR0_READ_SHADOW: u32 = 0x6004;
pub const CR4_READ_SHADOW: u32 = 0x6006;
pub const EXIT_QUALIFICATION: u32 = 0x6400;
pub const GUEST_LINEAR_ADDR: u32 = 0x640A;
// ---- natural-width guest state
pub const GUEST_CR0: u32 = 0x6800;
pub const GUEST_CR3: u32 = 0x6802;
pub const GUEST_CR4: u32 = 0x6804;
pub const GUEST_ES_BASE: u32 = 0x6806;
pub const GUEST_CS_BASE: u32 = 0x6808;
pub const GUEST_SS_BASE: u32 = 0x680A;
pub const GUEST_DS_BASE: u32 = 0x680C;
pub const GUEST_FS_BASE: u32 = 0x680E;
pub const GUEST_GS_BASE: u32 = 0x6810;
pub const GUEST_LDTR_BASE: u32 = 0x6812;
pub const GUEST_TR_BASE: u32 = 0x6814;
pub const GUEST_GDTR_BASE: u32 = 0x6816;
pub const GUEST_IDTR_BASE: u32 = 0x6818;
pub const GUEST_DR7: u32 = 0x681A;
pub const GUEST_RSP: u32 = 0x681C;
pub const GUEST_RIP: u32 = 0x681E;
pub const GUEST_RFLAGS: u32 = 0x6820;
pub const GUEST_PENDING_DBG: u32 = 0x6822;
pub const GUEST_SYSENTER_ESP: u32 = 0x6824;
pub const GUEST_SYSENTER_EIP: u32 = 0x6826;
// ---- natural-width host state
pub const HOST_CR0: u32 = 0x6C00;
pub const HOST_CR3: u32 = 0x6C02;
pub const HOST_CR4: u32 = 0x6C04;
pub const HOST_FS_BASE: u32 = 0x6C06;
pub const HOST_GS_BASE: u32 = 0x6C08;
pub const HOST_TR_BASE: u32 = 0x6C0A;
pub const HOST_GDTR_BASE: u32 = 0x6C0C;
pub const HOST_IDTR_BASE: u32 = 0x6C0E;
pub const HOST_SYSENTER_ESP: u32 = 0x6C10;
pub const HOST_SYSENTER_EIP: u32 = 0x6C12;
pub const HOST_RSP: u32 = 0x6C14;
pub const HOST_RIP: u32 = 0x6C16;

/// Field width class from the encoding.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Width {
    W16,
    W64,
    W32,
    Natural,
}
pub const fn width(enc: u32) -> Width {
    match (enc >> 13) & 3 {
        0 => Width::W16,
        1 => Width::W64,
        2 => Width::W32,
        _ => Width::Natural,
    }
}
/// 0 control, 1 read-only data, 2 guest state, 3 host state
pub const fn kind(enc: u32) -> u32 {
    (enc >> 10) & 3
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_structure() {
        let guest16 = [
            GUEST_ES_SEL,
            GUEST_CS_SEL,
            GUEST_SS_SEL,
            GUEST_DS_SEL,
            GUEST_FS_SEL,
            GUEST_GS_SEL,
            GUEST_LDTR_SEL,
            GUEST_TR_SEL,
        ];
        for f in guest16 {
            assert_eq!((width(f), kind(f)), (Width::W16, 2));
        }
        let host16 = [
            HOST_ES_SEL,
            HOST_CS_SEL,
            HOST_SS_SEL,
            HOST_DS_SEL,
            HOST_FS_SEL,
            HOST_GS_SEL,
            HOST_TR_SEL,
        ];
        for f in host16 {
            assert_eq!((width(f), kind(f)), (Width::W16, 3));
        }
        for f in [
            IO_BITMAP_A,
            IO_BITMAP_B,
            MSR_BITMAP,
            EPT_POINTER,
            VMCS_LINK_POINTER,
        ] {
            assert_eq!(width(f), Width::W64);
        }
        for f in [GUEST_PAT, GUEST_EFER, GUEST_DEBUGCTL] {
            assert_eq!((width(f), kind(f)), (Width::W64, 2));
        }
        for f in [HOST_PAT, HOST_EFER] {
            assert_eq!((width(f), kind(f)), (Width::W64, 3));
        }
        assert_eq!(
            (width(GUEST_PHYS_ADDR), kind(GUEST_PHYS_ADDR)),
            (Width::W64, 1)
        );
        for f in [
            PIN_BASED_CTLS,
            PROC_BASED_CTLS,
            EXIT_CTLS,
            ENTRY_CTLS,
            PROC_BASED_CTLS2,
            EXCEPTION_BITMAP,
        ] {
            assert_eq!((width(f), kind(f)), (Width::W32, 0));
        }
        for f in [
            VM_INSTRUCTION_ERROR,
            EXIT_REASON,
            EXIT_INTR_INFO,
            EXIT_INSN_LEN,
            EXIT_INSN_INFO,
        ] {
            assert_eq!((width(f), kind(f)), (Width::W32, 1));
        }
        for f in [
            GUEST_CS_LIMIT,
            GUEST_CS_AR,
            GUEST_TR_AR,
            GUEST_GDTR_LIMIT,
            GUEST_INTERRUPTIBILITY,
            GUEST_ACTIVITY_STATE,
        ] {
            assert_eq!((width(f), kind(f)), (Width::W32, 2));
        }
        for f in [
            GUEST_CR0,
            GUEST_CR3,
            GUEST_CR4,
            GUEST_RSP,
            GUEST_RIP,
            GUEST_RFLAGS,
            GUEST_GDTR_BASE,
            GUEST_TR_BASE,
        ] {
            assert_eq!((width(f), kind(f)), (Width::Natural, 2));
        }
        for f in [
            HOST_CR0,
            HOST_CR3,
            HOST_CR4,
            HOST_RSP,
            HOST_RIP,
            HOST_GS_BASE,
            HOST_TR_BASE,
            HOST_GDTR_BASE,
        ] {
            assert_eq!((width(f), kind(f)), (Width::Natural, 3));
        }
        assert_eq!(
            (width(EXIT_QUALIFICATION), kind(EXIT_QUALIFICATION)),
            (Width::Natural, 1)
        );
        assert_eq!(kind(HOST_SYSENTER_CS), 3);
        assert_eq!(width(HOST_SYSENTER_CS), Width::W32);
    }

    #[test]
    fn segment_field_spacing() {
        // ES,CS,SS,DS,FS,GS,LDTR,TR are consecutive even encodings in every group
        assert_eq!(GUEST_TR_SEL - GUEST_ES_SEL, 14);
        assert_eq!(GUEST_TR_LIMIT - GUEST_ES_LIMIT, 14);
        assert_eq!(GUEST_TR_AR - GUEST_ES_AR, 14);
        assert_eq!(GUEST_TR_BASE - GUEST_ES_BASE, 14);
    }
}
