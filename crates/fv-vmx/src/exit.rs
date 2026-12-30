//! VM-exit decoding (SDM Vol. 3C ch. 27, App. C, §27.2.1).

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Basic {
    ExceptionOrNmi,
    ExternalInterrupt,
    TripleFault,
    InterruptWindow,
    Cpuid,
    Hlt,
    Invd,
    Rdpmc,
    Vmcall,
    /// VMX instructions other than VMCALL (VMCLEAR ... VMXON, INVEPT, INVVPID, VMFUNC)
    Vmx,
    CrAccess,
    Io,
    Rdmsr,
    Wrmsr,
    EntryFailGuestState,
    EntryFailMsrLoad,
    Mwait,
    Monitor,
    EntryFailMce,
    EptViolation,
    EptMisconfig,
    Rdtscp,
    PreemptionTimer,
    Wbinvd,
    Xsetbv,
    Other(u16),
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct ExitReason {
    pub basic: Basic,
    pub raw_basic: u16,
    /// bit 31: VM-entry failure
    pub entry_failure: bool,
}

pub fn decode_reason(raw: u32) -> ExitReason {
    let n = (raw & 0xFFFF) as u16;
    let basic = match n {
        0 => Basic::ExceptionOrNmi,
        1 => Basic::ExternalInterrupt,
        2 => Basic::TripleFault,
        7 => Basic::InterruptWindow,
        10 => Basic::Cpuid,
        12 => Basic::Hlt,
        13 => Basic::Invd,
        15 => Basic::Rdpmc,
        18 => Basic::Vmcall,
        19..=27 | 50 | 53 | 59 => Basic::Vmx,
        28 => Basic::CrAccess,
        30 => Basic::Io,
        31 => Basic::Rdmsr,
        32 => Basic::Wrmsr,
        33 => Basic::EntryFailGuestState,
        34 => Basic::EntryFailMsrLoad,
        36 => Basic::Mwait,
        39 => Basic::Monitor,
        41 => Basic::EntryFailMce,
        48 => Basic::EptViolation,
        49 => Basic::EptMisconfig,
        51 => Basic::Rdtscp,
        52 => Basic::PreemptionTimer,
        54 => Basic::Wbinvd,
        55 => Basic::Xsetbv,
        o => Basic::Other(o),
    };
    ExitReason {
        basic,
        raw_basic: n,
        entry_failure: raw & (1 << 31) != 0,
    }
}

/// VM-entry interruption info that re-delivers the event an exit interrupted, from the exit's
/// IDT-vectoring info: valid (31), error-code valid (11), type (10:8), vector (7:0). Bit 12 is
/// undefined in IDT-vectoring info and 30:12 are reserved in the entry field, where a set bit fails
/// the VM entry (B18). SDM Vol 3C §27.2.4, §26.2.1.3.
pub const fn reinject_info(idt_vectoring: u32) -> u32 {
    idt_vectoring & ((1 << 31) | (1 << 11) | 0x7FF)
}

/// Control-register access exit qualification (SDM Vol 3C, Table 28-3).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct CrQual {
    /// CR number (0, 3, 4, 8)
    pub cr: u8,
    /// 0 = MOV to CR, 1 = MOV from CR, 2 = CLTS, 3 = LMSW
    pub access: u8,
    /// general-purpose register operand (0 = RAX ... 15 = R15; 4 = RSP lives in the VMCS)
    pub gpr: u8,
}

pub const CR_MOV_TO: u8 = 0;

pub fn decode_cr(q: u64) -> CrQual {
    CrQual {
        cr: (q & 0xF) as u8,
        access: ((q >> 4) & 3) as u8,
        gpr: ((q >> 8) & 0xF) as u8,
    }
}

/// I/O instruction exit qualification (Table 27-5).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct IoQual {
    /// access size in bytes: 1, 2 or 4
    pub size: u8,
    pub is_in: bool,
    pub string: bool,
    pub rep: bool,
    pub port: u16,
}

pub fn decode_io(q: u64) -> IoQual {
    IoQual {
        size: (q & 7) as u8 + 1,
        is_in: q & (1 << 3) != 0,
        string: q & (1 << 4) != 0,
        rep: q & (1 << 5) != 0,
        port: (q >> 16) as u16,
    }
}

/// EPT violation qualification (Table 27-7).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct EptViolation {
    pub read: bool,
    pub write: bool,
    pub fetch: bool,
    /// the GPA was readable / writable / executable in the EPT entry that caused it
    pub allowed_r: bool,
    pub allowed_w: bool,
    pub allowed_x: bool,
    pub linear_valid: bool,
}

pub fn decode_ept_violation(q: u64) -> EptViolation {
    EptViolation {
        read: q & 1 != 0,
        write: q & 2 != 0,
        fetch: q & 4 != 0,
        allowed_r: q & 8 != 0,
        allowed_w: q & 16 != 0,
        allowed_x: q & 32 != 0,
        linear_valid: q & 128 != 0,
    }
}

/// Interruption information (exit / IDT-vectoring), Table 25-18 / 27-?.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct IntrInfo {
    pub vector: u8,
    /// 0 external, 2 NMI, 3 hardware exception, 4 software int, 5 priv sw exc, 6 sw exc
    pub kind: u8,
    pub has_error_code: bool,
    pub valid: bool,
}

pub fn decode_intr_info(v: u32) -> IntrInfo {
    IntrInfo {
        vector: v as u8,
        kind: ((v >> 8) & 7) as u8,
        has_error_code: v & (1 << 11) != 0,
        valid: v & (1 << 31) != 0,
    }
}

/// VM-instruction error numbers (SDM Vol. 3C §31.4).
pub fn instruction_error_name(n: u32) -> &'static str {
    match n {
        1 => "VMCALL executed in VMX root operation",
        2 => "VMCLEAR with invalid physical address",
        3 => "VMCLEAR with VMXON pointer",
        4 => "VMLAUNCH with non-clear VMCS",
        5 => "VMRESUME with non-launched VMCS",
        6 => "VMRESUME after VMXOFF",
        7 => "VM entry with invalid control field(s)",
        8 => "VM entry with invalid host-state field(s)",
        9 => "VMPTRLD with invalid physical address",
        10 => "VMPTRLD with VMXON pointer",
        11 => "VMPTRLD with incorrect VMCS revision identifier",
        12 => "VMREAD/VMWRITE from/to unsupported VMCS component",
        13 => "VMWRITE to read-only VMCS component",
        15 => "VMXON executed in VMX root operation",
        16 => "VM entry with invalid executive-VMCS pointer",
        17 => "VM entry with non-launched executive VMCS",
        18 => "VM entry with executive-VMCS pointer not VMXON pointer",
        19 => "VMCALL with non-clear VMCS",
        20 => "VMCALL with invalid VM-exit control fields",
        22 => "VMCALL with incorrect MSEG revision identifier",
        23 => "VMXOFF under dual-monitor treatment of SMIs and SMM",
        24 => "VMCALL with invalid SMM-monitor features",
        25 => "VM entry with invalid VM-execution control fields in executive VMCS",
        26 => "VM entry with events blocked by MOV SS",
        28 => "Invalid operand to INVEPT/INVVPID",
        _ => "unknown VM-instruction error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vmx_instruction_exits() {
        for n in [19u32, 20, 21, 22, 23, 24, 25, 26, 27, 50, 53, 59] {
            assert_eq!(decode_reason(n).basic, Basic::Vmx, "{n}");
        }
        assert_eq!(decode_reason(18).basic, Basic::Vmcall);
        assert_eq!(decode_reason(13).basic, Basic::Invd);
    }

    #[test]
    fn reinject_drops_undefined_bits() {
        // external interrupt 0x30 with bit 12 set by the CPU
        assert_eq!(reinject_info(0x8000_1030), 0x8000_0030);
        // #PF with error code
        assert_eq!(reinject_info(0x8000_0B0E), 0x8000_0B0E);
        assert_eq!(reinject_info(u32::MAX), 0x8000_0FFF);
    }

    #[test]
    fn cr_qualification() {
        // mov cr4, rbx
        assert_eq!(
            decode_cr(0x304),
            CrQual {
                cr: 4,
                access: CR_MOV_TO,
                gpr: 3
            }
        );
        // mov rax, cr4 (from) / mov cr4, r15
        assert_eq!(decode_cr(0x14).access, 1);
        assert_eq!(decode_cr(0xF04).gpr, 15);
    }

    #[test]
    fn reasons() {
        assert_eq!(decode_reason(30).basic, Basic::Io);
        assert_eq!(decode_reason(12).basic, Basic::Hlt);
        assert_eq!(decode_reason(48).basic, Basic::EptViolation);
        let f = decode_reason(0x8000_0021);
        assert!(f.entry_failure);
        assert_eq!(f.basic, Basic::EntryFailGuestState);
        assert_eq!(decode_reason(0xDEAD).basic, Basic::Other(0xDEAD));
    }

    #[test]
    fn io_qualification() {
        // OUT DX,AL to port 0x3f8: size-1=0, direction 0, port in bits 31:16
        let q = decode_io(0x03F8_0000);
        assert_eq!(
            (q.size, q.is_in, q.port, q.string),
            (1, false, 0x3F8, false)
        );
        // REP INSW from port 0x1f0
        let q = decode_io(0x01F0_0000 | 1 | (1 << 3) | (1 << 4) | (1 << 5));
        assert_eq!(
            (q.size, q.is_in, q.rep, q.string, q.port),
            (2, true, true, true, 0x1F0)
        );
    }

    #[test]
    fn ept_qual_and_intr() {
        let v = decode_ept_violation(0b1000_0001);
        assert!(v.read && !v.write && !v.fetch && v.linear_valid && !v.allowed_r);
        let i = decode_intr_info(0x8000_0B40);
        assert!(i.valid && i.has_error_code && i.vector == 0x40 && i.kind == 3);
        assert_eq!(
            instruction_error_name(7),
            "VM entry with invalid control field(s)"
        );
    }
}
