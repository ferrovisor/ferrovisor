//! GDT / TSS / IDT descriptor encodings (SDM Vol. 3A §3.4.5, §7.7, §6.14).

/// Flat 64-bit code segment: L=1, D=0, P=1, DPL0, type=execute/read (SDM 3A Fig 3-8).
pub const GDT_CODE64: u64 = 0x00AF_9B00_0000_FFFF;
/// Flat data segment: P=1, DPL0, read/write, G=1, D/B=1.
pub const GDT_DATA: u64 = 0x00CF_9300_0000_FFFF;

pub const SEL_NULL: u16 = 0;
pub const SEL_CODE: u16 = 0x08;
pub const SEL_DATA: u16 = 0x10;
/// TSS selector (occupies two GDT slots: 3 and 4).
pub const SEL_TSS: u16 = 0x18;

/// 64-bit available TSS descriptor (16 bytes, SDM 3A Fig 7-4); returned as (low, high).
pub const fn tss_descriptor(base: u64, limit: u32) -> (u64, u64) {
    let low = (limit as u64 & 0xFFFF)
        | ((base & 0xFFFF) << 16)
        | (((base >> 16) & 0xFF) << 32)
        | (0x89u64 << 40) // P=1, type=0b1001 (available 64-bit TSS)
        | (((limit as u64 >> 16) & 0xF) << 48)
        | (((base >> 24) & 0xFF) << 56);
    (low, base >> 32)
}

/// 64-bit interrupt gate (16 bytes, SDM 3A Fig 6-8); returned as (low, high).
pub const fn idt_gate(handler: u64, selector: u16, ist: u8, dpl: u8) -> (u64, u64) {
    let low = (handler & 0xFFFF)
        | ((selector as u64) << 16)
        | (((ist & 7) as u64) << 32)
        | (0x8Eu64 << 40) // P=1, type=0b1110 interrupt gate
        | (((dpl & 3) as u64) << 45)
        | (((handler >> 16) & 0xFFFF) << 48);
    (low, handler >> 32)
}

/// Does `vector` push an error code? (SDM 3A Table 6-1)
pub const fn has_error_code(vector: u8) -> bool {
    matches!(vector, 8 | 10 | 11 | 12 | 13 | 14 | 17 | 21 | 29 | 30)
}

pub const IST_DF: u8 = 1;
pub const IST_NMI: u8 = 2;
pub const IST_MC: u8 = 3;

/// IST index used for `vector` (0 = none).
pub const fn ist_for(vector: u8) -> u8 {
    match vector {
        8 => IST_DF,
        2 => IST_NMI,
        18 => IST_MC,
        _ => 0,
    }
}

/// 64-bit TSS (SDM 3A Fig 7-11), 104 bytes.
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct Tss {
    _r0: u32,
    pub rsp: [u64; 3],
    _r1: u64,
    pub ist: [u64; 7],
    _r2: u64,
    _r3: u16,
    pub iopb_offset: u16,
}

impl Tss {
    pub const fn new() -> Self {
        Self {
            _r0: 0,
            rsp: [0; 3],
            _r1: 0,
            ist: [0; 7],
            _r2: 0,
            _r3: 0,
            iopb_offset: core::mem::size_of::<Tss>() as u16,
        }
    }
}
impl Default for Tss {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tss_layout() {
        assert_eq!(core::mem::size_of::<Tss>(), 104);
        let t = Tss::new();
        let ist_off = core::mem::offset_of!(Tss, ist);
        assert_eq!(ist_off, 0x24);
        let _ = t;
    }

    #[test]
    fn tss_descriptor_roundtrip() {
        let base = 0xFFFF_8000_1234_5678u64;
        let (lo, hi) = tss_descriptor(base, 103);
        let b = ((lo >> 16) & 0xFFFF)
            | (((lo >> 32) & 0xFF) << 16)
            | (((lo >> 56) & 0xFF) << 24)
            | (hi << 32);
        assert_eq!(b, base);
        assert_eq!(lo & 0xFFFF, 103);
        assert_eq!((lo >> 40) & 0xFF, 0x89);
    }

    #[test]
    fn gate_roundtrip() {
        let h = 0x0000_1234_5678_9ABCu64;
        let (lo, hi) = idt_gate(h, SEL_CODE, 2, 0);
        let back = (lo & 0xFFFF) | (((lo >> 48) & 0xFFFF) << 16) | (hi << 32);
        assert_eq!(back, h);
        assert_eq!((lo >> 16) & 0xFFFF, SEL_CODE as u64);
        assert_eq!((lo >> 32) & 7, 2);
        assert_eq!((lo >> 40) & 0xFF, 0x8E);
    }

    #[test]
    fn error_codes() {
        assert!(has_error_code(14) && has_error_code(8) && has_error_code(13));
        assert!(!has_error_code(3) && !has_error_code(0) && !has_error_code(2));
        assert_eq!(
            (ist_for(8), ist_for(2), ist_for(18), ist_for(14)),
            (1, 2, 3, 0)
        );
    }
}
