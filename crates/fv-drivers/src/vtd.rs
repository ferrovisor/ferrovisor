//! Intel VT-d (DMA and interrupt remapping) — pure register/table encodings.
//! References: Intel "Virtualization Technology for Directed I/O" architecture spec
//! (rev 4.x): §10.4 registers, §9 translation structures, §6.5.3 queued invalidation.

use crate::pci::Bdf;

// ------------------------------------------------------------------ registers (§10.4)
pub const REG_VER: usize = 0x00;
pub const REG_CAP: usize = 0x08;
pub const REG_ECAP: usize = 0x10;
pub const REG_GCMD: usize = 0x18;
pub const REG_GSTS: usize = 0x1C;
pub const REG_RTADDR: usize = 0x20;
pub const REG_FSTS: usize = 0x34;
pub const REG_FECTL: usize = 0x38;
pub const REG_IQH: usize = 0x80;
pub const REG_IQT: usize = 0x88;
pub const REG_IQA: usize = 0x90;
pub const REG_ICS: usize = 0x9C;
pub const REG_IRTA: usize = 0xB8;

// GCMD / GSTS bits (same positions)
pub const GCMD_TE: u32 = 1 << 31;
pub const GCMD_SRTP: u32 = 1 << 30;
pub const GCMD_QIE: u32 = 1 << 26;
pub const GCMD_SIRTP: u32 = 1 << 24;
pub const GCMD_IRE: u32 = 1 << 25;
pub const GCMD_CFI: u32 = 1 << 23;
/// One-shot command bits are not reflected in GSTS and must be masked from the sticky state.
pub const GCMD_ONESHOT: u32 = GCMD_SRTP | GCMD_SIRTP | (1 << 29) | (1 << 27);
pub const GSTS_RTPS: u32 = 1 << 30;
pub const GSTS_IRTPS: u32 = 1 << 24;

// FSTS bits
pub const FSTS_PFO: u32 = 1;
pub const FSTS_PPF: u32 = 1 << 1;
pub const FSTS_IQE: u32 = 1 << 4;
pub const FSTS_ICE: u32 = 1 << 5;
pub const FSTS_ITE: u32 = 1 << 6;

/// Decoded CAP_REG.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cap {
    pub domains_log2: u8,
    pub caching_mode: bool,
    pub sagaw: u8,
    pub mgaw: u8,
    pub fault_reg_offset: usize,
    pub num_fault_regs: usize,
    /// supported second-level large page sizes: bit0 = 2 MiB, bit1 = 1 GiB
    pub sllps: u8,
    pub psi: bool,
    pub zlr: bool,
}

impl Cap {
    pub fn decode(v: u64) -> Cap {
        Cap {
            domains_log2: (v & 7) as u8,
            caching_mode: v & (1 << 7) != 0,
            sagaw: ((v >> 8) & 0x1F) as u8,
            mgaw: ((v >> 16) & 0x3F) as u8 + 1,
            fault_reg_offset: ((v >> 24) & 0x3FF) as usize * 16,
            sllps: ((v >> 34) & 0xF) as u8,
            num_fault_regs: ((v >> 40) & 0xFF) as usize + 1,
            psi: v & (1 << 39) != 0,
            zlr: v & (1 << 22) != 0,
        }
    }
    /// Number of supported domain ids.
    pub fn num_domains(&self) -> u32 {
        1 << (4 + 2 * self.domains_log2 as u32)
    }
    /// SAGAW bit 2 = 48-bit / 4-level, bit 1 = 39-bit / 3-level.
    pub fn supports_4level(&self) -> bool {
        self.sagaw & (1 << 2) != 0
    }
}

/// Decoded ECAP_REG.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ecap {
    pub coherent: bool,
    pub qi: bool,
    pub ir: bool,
    pub eim: bool,
    pub iotlb_offset: usize,
    pub pass_through: bool,
}

impl Ecap {
    pub fn decode(v: u64) -> Ecap {
        Ecap {
            coherent: v & 1 != 0,
            qi: v & (1 << 1) != 0,
            pass_through: v & (1 << 6) != 0,
            ir: v & (1 << 3) != 0,
            eim: v & (1 << 4) != 0,
            iotlb_offset: ((v >> 8) & 0x3FF) as usize * 16,
        }
    }
}

// ------------------------------------------------------------------ translation structures (§9)
/// Root entry (16 bytes, legacy mode): present + context-table pointer.
pub fn root_entry(context_table_pa: u64) -> [u64; 2] {
    [(context_table_pa & !0xFFF) | 1, 0]
}

/// Address width field of a context entry: 4-level (48-bit) table.
pub const AW_48: u64 = 2;

/// Context entry (16 bytes, legacy mode): translate requests with the second-level table at
/// `slptr`, domain `did`, address width `aw`.
pub fn context_entry(slptr: u64, did: u16, aw: u64) -> [u64; 2] {
    [(slptr & !0xFFF) | 1, aw | ((did as u64) << 8)]
}

/// Index of a function inside its bus' context table (one 16-byte entry per devfn).
pub fn devfn(b: Bdf) -> usize {
    ((b.dev as usize) << 3) | b.func as usize
}

/// Source id (requester id) as seen by the IOMMU.
pub fn source_id(b: Bdf) -> u16 {
    ((b.bus as u16) << 8) | devfn(b) as u16
}

/// The requester id the IOMMU checks interrupts of `b` against: its own, or, behind a bridge that
/// replaces the id ([`crate::pci::dma_aliases`]), the one the root complex sees (the last alias).
pub fn interrupt_sid(b: Bdf, aliases: &[Bdf]) -> u16 {
    source_id(aliases.last().copied().unwrap_or(b))
}

pub fn bdf_from_sid(sid: u16) -> Bdf {
    Bdf {
        bus: (sid >> 8) as u8,
        dev: ((sid >> 3) & 0x1F) as u8,
        func: (sid & 7) as u8,
    }
}

// ------------------------------------------------------------------ fault recording (§10.4.14)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FaultRecord {
    pub sid: u16,
    pub reason: u8,
    /// true = read request, false = write
    pub is_read: bool,
    pub addr: u64,
}

impl FaultRecord {
    /// Decode a 128-bit fault recording register; `None` if the F bit is clear.
    pub fn decode(lo: u64, hi: u64) -> Option<FaultRecord> {
        if hi & (1 << 63) == 0 {
            return None;
        }
        Some(FaultRecord {
            sid: hi as u16,
            reason: (hi >> 32) as u8,
            is_read: hi & (1 << 62) != 0,
            addr: lo & !0xFFF,
        })
    }
}

/// Human readable reason (DMA remapping faults, VT-d spec table 7; interrupt remapping 0x20+).
pub fn fault_reason(code: u8) -> &'static str {
    match code {
        1 => "root entry not present",
        2 => "context entry not present",
        3 => "invalid context entry",
        4 => "address above max address width",
        5 => "write permission missing",
        6 => "read permission missing",
        7 => "paging-structure access error",
        8 => "root table access error",
        9 => "context table access error",
        0x20 => "IR: reserved field in remappable request",
        0x21 => "IR: interrupt index out of range",
        0x22 => "IR: IRTE not present",
        0x23 => "IR: IRTE reserved bits set",
        0x24 => "IR: IRTE access error",
        0x25 => "IR: source id mismatch",
        0x26 => "IR: compatibility format interrupt blocked",
        _ => "other",
    }
}

// ------------------------------------------------------------------ interrupt remapping (§9.10)
/// Interrupt remapping table entry (16 bytes) for a fixed-delivery interrupt.
/// `dest` is the 32-bit x2APIC id (the table is used with EIME = 1). The source is verified
/// against `sid` (SVT = 1, SQ = 0).
pub fn irte(vector: u8, dest: u32, sid: u16) -> [u64; 2] {
    // P=1, FPD=0, DM=0 (physical), RH=0, TM=0 (edge), DLM=0 (fixed)
    let lo = 1u64 | ((vector as u64) << 16) | ((dest as u64) << 32);
    // SVT=1 (verify full source id)
    let hi = sid as u64 | (1 << 18);
    [lo, hi]
}

/// MSI address/data pair in remappable format for IRT entry `index` (SHV = 0).
pub fn remap_msi(index: u16) -> (u64, u32) {
    let addr = 0xFEE0_0000u64
        | (((index & 0x7FFF) as u64) << 5)
        | (((index >> 15) as u64) << 2)
        | (1 << 4); // interrupt format = remappable
    (addr, 0)
}

/// Decode the IRT index from a remappable-format MSI address (inverse of [`remap_msi`]).
pub fn msi_index(addr: u64) -> Option<u16> {
    if addr & (1 << 4) == 0 {
        return None;
    }
    Some((((addr >> 5) & 0x7FFF) as u16) | ((((addr >> 2) & 1) as u16) << 15))
}

// ------------------------------------------------------------------ queued invalidation (§6.5.2)
/// 128-bit invalidation descriptors.
pub mod qi {
    /// Context-cache invalidation, global.
    pub fn context_global() -> [u64; 2] {
        [1 | (1 << 4), 0]
    }
    /// IOTLB invalidation, global; drains reads and writes.
    pub fn iotlb_global() -> [u64; 2] {
        [2 | (1 << 4) | (1 << 6) | (1 << 7), 0]
    }
    /// Interrupt entry cache invalidation, global.
    pub fn iec_global() -> [u64; 2] {
        [4, 0]
    }
    /// Invalidation wait: write `data` to `status_pa` when everything before has completed.
    pub fn wait(status_pa: u64, data: u32) -> [u64; 2] {
        [5 | (1 << 5) | ((data as u64) << 32), status_pa]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cap_decode_qemu_like() {
        // QEMU 10: ND=6 (bits 2:0), CM, SAGAW=0x4 (48-bit), MGAW=47, FRO=0x20, NFR=0, SLLPS=3
        let v = 6u64 | (1 << 7) | (4 << 8) | (46 << 16) | (0x20 << 24) | (3 << 34) | (1 << 39);
        let c = Cap::decode(v);
        assert_eq!(c.num_domains(), 65536);
        assert!(c.caching_mode && c.supports_4level() && c.psi);
        assert_eq!(c.mgaw, 47);
        assert_eq!(c.fault_reg_offset, 0x200);
        assert_eq!(c.num_fault_regs, 1);
        assert_eq!(c.sllps, 3);
    }

    #[test]
    fn entries() {
        assert_eq!(root_entry(0x5000), [0x5001, 0]);
        let c = context_entry(0x7000, 3, AW_48);
        assert_eq!(c, [0x7001, 2 | (3 << 8)]);
        let b = Bdf {
            bus: 0,
            dev: 3,
            func: 0,
        };
        assert_eq!(devfn(b), 0x18);
        assert_eq!(source_id(b), 0x18);
        assert_eq!(
            bdf_from_sid(0x0118),
            Bdf {
                bus: 1,
                dev: 3,
                func: 0
            }
        );
    }

    #[test]
    fn fault_record() {
        let hi = (1u64 << 63) | (5 << 32) | 0x18;
        let r = FaultRecord::decode(0x1234_5000, hi).unwrap();
        assert_eq!(
            (r.sid, r.reason, r.is_read, r.addr),
            (0x18, 5, false, 0x1234_5000)
        );
        assert!(FaultRecord::decode(0, 0).is_none());
    }

    #[test]
    fn irte_and_msi() {
        let e = irte(0x55, 3, 0x100);
        assert_eq!(e[0], 1 | (0x55 << 16) | (3 << 32));
        assert_eq!(e[1], 0x100 | (1 << 18));
        for idx in [0u16, 1, 17, 0x7FFF, 0x8000, 0xFFFF] {
            let (a, d) = remap_msi(idx);
            assert_eq!(d, 0);
            assert_eq!(a & 0xFFF0_0000, 0xFEE0_0000);
            assert_eq!(msi_index(a), Some(idx));
        }
        assert_eq!(msi_index(0xFEE0_0000), None);
    }

    #[test]
    fn qi_descriptors() {
        assert_eq!(qi::context_global()[0] & 0xF, 1);
        assert_eq!(qi::iotlb_global()[0] & 0xF, 2);
        assert_eq!(qi::iec_global()[0] & 0xF, 4);
        let w = qi::wait(0x9000, 1);
        assert_eq!(w[0] & 0xF, 5);
        assert_eq!(w[1], 0x9000);
    }
}
