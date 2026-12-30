//! EPT entry format for `fv_mm::PageTable` (SDM Vol. 3C §28.3.2, Tables 28-1…28-6).

use fv_mm::{Attrs, MemType, PteFormat};

pub struct EptFormat;

const R: u64 = 1 << 0;
const W: u64 = 1 << 1;
const X: u64 = 1 << 2;
const MT_SHIFT: u64 = 3;
const IPAT: u64 = 1 << 6;
const LARGE: u64 = 1 << 7;
const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// EPT memory types (SDM Vol. 3C §28.3.7)
pub const MT_UC: u64 = 0;
pub const MT_WC: u64 = 1;
pub const MT_WB: u64 = 6;

impl PteFormat for EptFormat {
    fn is_present(e: u64) -> bool {
        e & (R | W | X) != 0
    }
    fn is_large(e: u64, level: u8) -> bool {
        level > 1 && e & LARGE != 0
    }
    fn addr(e: u64, level: u8) -> u64 {
        match level {
            3 => e & ADDR_MASK & !((1 << 30) - 1),
            2 => e & ADDR_MASK & !((1 << 21) - 1),
            _ => e & ADDR_MASK,
        }
    }
    fn table(pa: u64) -> u64 {
        (pa & ADDR_MASK) | R | W | X
    }
    fn leaf(pa: u64, level: u8, a: Attrs) -> u64 {
        let mut e = pa & ADDR_MASK;
        if a.read {
            e |= R;
        }
        if a.write {
            e |= W;
        }
        if a.exec {
            e |= X;
        }
        match a.mem {
            MemType::WriteBack => e |= MT_WB << MT_SHIFT,
            MemType::Uncacheable => e |= (MT_UC << MT_SHIFT) | IPAT,
            MemType::WriteCombining => e |= (MT_WC << MT_SHIFT) | IPAT,
        }
        if level > 1 {
            e |= LARGE;
        }
        e
    }
    fn leaf_attrs(e: u64, _level: u8) -> Attrs {
        Attrs {
            read: e & R != 0,
            write: e & W != 0,
            exec: e & X != 0,
            user: false,
            mem: match (e >> MT_SHIFT) & 7 {
                MT_UC => MemType::Uncacheable,
                MT_WC => MemType::WriteCombining,
                _ => MemType::WriteBack,
            },
        }
    }
}

/// EPT pointer for the VMCS (SDM Vol. 3C §24.6.11): WB memory type, 4-level walk,
/// optional accessed/dirty flags.
pub const fn eptp(pml4_pa: u64, accessed_dirty: bool) -> u64 {
    (pml4_pa & ADDR_MASK) | MT_WB | (3 << 3) | if accessed_dirty { 1 << 6 } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fv_mm::{FrameAllocator, PageSize, PageTable, PhysMem};
    use std::collections::HashMap;

    #[derive(Default)]
    struct Sim(HashMap<u64, u64>);
    impl PhysMem for Sim {
        fn read_u64(&self, pa: u64) -> u64 {
            *self.0.get(&pa).unwrap_or(&0)
        }
        fn write_u64(&mut self, pa: u64, v: u64) {
            self.0.insert(pa, v);
        }
    }

    #[test]
    fn eptp_encoding() {
        assert_eq!(eptp(0x1234_5000, false), 0x1234_5000 | 6 | (3 << 3));
        assert_eq!(eptp(0x1000, true) & (1 << 6), 1 << 6);
    }

    #[test]
    fn leaf_bits() {
        let rwx = Attrs {
            read: true,
            write: true,
            exec: true,
            user: false,
            mem: MemType::WriteBack,
        };
        let e = EptFormat::leaf(0x20_0000, 2, rwx);
        assert_eq!(e & 7, 7);
        assert_eq!((e >> 3) & 7, MT_WB);
        assert!(e & LARGE != 0);
        assert_eq!(EptFormat::leaf(0x1000, 1, rwx) & LARGE, 0);
        let uc = EptFormat::leaf(
            0xFEE0_0000,
            1,
            Attrs {
                exec: false,
                mem: MemType::Uncacheable,
                ..rwx
            },
        );
        assert_eq!((uc >> 3) & 7, MT_UC);
        assert!(uc & IPAT != 0 && uc & X == 0);
        // an entry with no R/W/X is "not present" in EPT
        assert!(!EptFormat::is_present(0x1000 | (6 << 3)));
    }

    #[test]
    fn page_table_over_ept_format() {
        let mut m = Sim::default();
        let mut fa = FrameAllocator::new();
        fa.add_region(0x100_0000, 1024 * 4096);
        let pt = PageTable::<EptFormat>::new(&mut m, &mut fa).unwrap();
        let rwx = Attrs {
            read: true,
            write: true,
            exec: true,
            user: false,
            mem: MemType::WriteBack,
        };
        pt.map_range(
            &mut m,
            &mut fa,
            0,
            0x4000_0000,
            4 << 20,
            rwx,
            PageSize::Size2M,
        )
        .unwrap();
        let (pa, a) = pt.translate(&m, 0x12_3456).unwrap();
        assert_eq!(pa, 0x4012_3456);
        assert!(a.read && a.write && a.exec);
        assert!(pt.translate(&m, 4 << 20).is_none());
        // split a 2M page by mapping one 4K page UC
        pt.map(
            &mut m,
            &mut fa,
            0x3000,
            0xFEE0_0000,
            PageSize::Size4K,
            Attrs {
                exec: false,
                mem: MemType::Uncacheable,
                ..rwx
            },
        )
        .unwrap();
        assert_eq!(pt.translate(&m, 0x3010).unwrap().0, 0xFEE0_0010);
        assert_eq!(pt.translate(&m, 0x2010).unwrap().0, 0x4000_2010);
    }
}
