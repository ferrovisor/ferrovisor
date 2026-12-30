//! Generic 4-level page-table builder. The PTE bit layout is a type parameter so the
//! same code emits host PTEs, EPT entries and (later) VT-d second-level entries.

use crate::frame::{FrameAllocator, FrameError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageSize {
    Size4K,
    Size2M,
    Size1G,
}
impl PageSize {
    pub const fn bytes(self) -> u64 {
        match self {
            PageSize::Size4K => 1 << 12,
            PageSize::Size2M => 1 << 21,
            PageSize::Size1G => 1 << 30,
        }
    }
    /// Level at which this size is a leaf (1 = PT, 2 = PD, 3 = PDPT).
    const fn level(self) -> u8 {
        match self {
            PageSize::Size4K => 1,
            PageSize::Size2M => 2,
            PageSize::Size1G => 3,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemType {
    WriteBack,
    Uncacheable,
    WriteCombining,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attrs {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
    pub user: bool,
    pub mem: MemType,
}
impl Attrs {
    pub const RW: Attrs = Attrs {
        read: true,
        write: true,
        exec: false,
        user: false,
        mem: MemType::WriteBack,
    };
    pub const RX: Attrs = Attrs {
        read: true,
        write: false,
        exec: true,
        user: false,
        mem: MemType::WriteBack,
    };
    pub const RO: Attrs = Attrs {
        read: true,
        write: false,
        exec: false,
        user: false,
        mem: MemType::WriteBack,
    };
    pub const fn uncached(mut self) -> Attrs {
        self.mem = MemType::Uncacheable;
        self
    }
    pub const fn write_combining(mut self) -> Attrs {
        self.mem = MemType::WriteCombining;
        self
    }
}

/// Access to physical memory holding page tables (identity pointer on the hypervisor,
/// a simulated memory in host tests).
pub trait PhysMem {
    fn read_u64(&self, pa: u64) -> u64;
    fn write_u64(&mut self, pa: u64, v: u64);
    fn zero_frame(&mut self, pa: u64) {
        for i in 0..512 {
            self.write_u64(pa + i * 8, 0);
        }
    }
}

/// PTE encoding for one paging flavour.
pub trait PteFormat {
    fn is_present(e: u64) -> bool;
    fn is_large(e: u64, level: u8) -> bool;
    fn addr(e: u64, level: u8) -> u64;
    fn table(pa: u64) -> u64;
    fn leaf(pa: u64, level: u8, a: Attrs) -> u64;
    fn leaf_attrs(e: u64, level: u8) -> Attrs;
}

/// x86-64 host paging (SDM 3A ch. 4). Memory types via PAT with the *default* PAT
/// layout: index 0 = WB, 3 = UC (PCD|PWT), 1 = WT; WC is mapped to UC (not needed yet).
pub struct HostFormat;
const P: u64 = 1;
const W: u64 = 1 << 1;
const U: u64 = 1 << 2;
const PWT: u64 = 1 << 3;
const PCD: u64 = 1 << 4;
const PS: u64 = 1 << 7;
/// PAT bit: bit 7 in 4 KiB entries, bit 12 in large-page entries. With PWT=1/PCD=0 it selects
/// PAT entry 5, which the hypervisor programs as write-combining (`mem::HOST_PAT`).
const PAT_4K: u64 = 1 << 7;
const PAT_LARGE: u64 = 1 << 12;
const NX: u64 = 1 << 63;
const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

impl PteFormat for HostFormat {
    fn is_present(e: u64) -> bool {
        e & P != 0
    }
    fn is_large(e: u64, level: u8) -> bool {
        level > 1 && e & PS != 0
    }
    fn addr(e: u64, level: u8) -> u64 {
        match level {
            3 => e & ADDR_MASK & !((1 << 30) - 1),
            2 => e & ADDR_MASK & !((1 << 21) - 1),
            _ => e & ADDR_MASK,
        }
    }
    fn table(pa: u64) -> u64 {
        // Non-leaf entries are maximally permissive; leaves restrict.
        (pa & ADDR_MASK) | P | W | U
    }
    fn leaf(pa: u64, level: u8, a: Attrs) -> u64 {
        let mut e = (pa & ADDR_MASK) | P;
        if a.write {
            e |= W;
        }
        if a.user {
            e |= U;
        }
        if !a.exec {
            e |= NX;
        }
        if level > 1 {
            e |= PS;
        }
        match a.mem {
            MemType::WriteBack => {}
            MemType::Uncacheable => e |= PCD | PWT,
            MemType::WriteCombining => {
                e |= PWT | if level > 1 { PAT_LARGE } else { PAT_4K };
            }
        }
        e
    }
    fn leaf_attrs(e: u64, level: u8) -> Attrs {
        let pat = if level > 1 { PAT_LARGE } else { PAT_4K };
        Attrs {
            read: true,
            write: e & W != 0,
            exec: e & NX == 0,
            user: e & U != 0,
            mem: if e & PCD != 0 {
                MemType::Uncacheable
            } else if e & PWT != 0 && e & pat != 0 {
                MemType::WriteCombining
            } else {
                MemType::WriteBack
            },
        }
    }
}

/// Intel VT-d second-level paging (legacy mode, VT-d spec §9.8). Bit 0 = read, bit 1 = write,
/// bit 7 = large page (needs SLLPS support, checked by the driver). Memory type and
/// snoop bits are left zero (coherent hardware).
pub struct VtdFormat;
const VTD_R: u64 = 1;
const VTD_W: u64 = 1 << 1;

impl PteFormat for VtdFormat {
    fn is_present(e: u64) -> bool {
        e & (VTD_R | VTD_W) != 0
    }
    fn is_large(e: u64, level: u8) -> bool {
        level > 1 && e & PS != 0
    }
    fn addr(e: u64, level: u8) -> u64 {
        match level {
            3 => e & ADDR_MASK & !((1 << 30) - 1),
            2 => e & ADDR_MASK & !((1 << 21) - 1),
            _ => e & ADDR_MASK,
        }
    }
    fn table(pa: u64) -> u64 {
        (pa & ADDR_MASK) | VTD_R | VTD_W
    }
    fn leaf(pa: u64, level: u8, a: Attrs) -> u64 {
        let mut e = (pa & ADDR_MASK) | VTD_R;
        if a.write {
            e |= VTD_W;
        }
        if level > 1 {
            e |= PS;
        }
        e
    }
    fn leaf_attrs(e: u64, _level: u8) -> Attrs {
        Attrs {
            read: e & VTD_R != 0,
            write: e & VTD_W != 0,
            exec: false,
            user: false,
            mem: MemType::WriteBack,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum MapError {
    Oom,
    Misaligned,
    /// A larger leaf already maps part of the range with other attributes/target
    /// (never produced by `map`, which splits instead; reserved for strict APIs).
    Conflict,
}
impl From<FrameError> for MapError {
    fn from(_: FrameError) -> Self {
        MapError::Oom
    }
}

pub struct PageTable<F: PteFormat> {
    pub root: u64,
    _f: core::marker::PhantomData<F>,
}

fn idx(va: u64, level: u8) -> u64 {
    (va >> (12 + 9 * (level as u64 - 1))) & 0x1FF
}

impl<F: PteFormat> PageTable<F> {
    /// A non-owning handle for an existing table (same root); the owner frees the frames.
    pub fn at_root(root: u64) -> Self {
        PageTable {
            root,
            _f: core::marker::PhantomData,
        }
    }

    pub fn new(mem: &mut impl PhysMem, fa: &mut FrameAllocator) -> Result<Self, MapError> {
        let root = fa.alloc()?;
        mem.zero_frame(root);
        Ok(Self {
            root,
            _f: core::marker::PhantomData,
        })
    }

    /// Map one page of `size`. Existing mappings in the range are replaced; an existing
    /// larger leaf is split first so neighbours stay intact.
    pub fn map(
        &self,
        mem: &mut impl PhysMem,
        fa: &mut FrameAllocator,
        va: u64,
        pa: u64,
        size: PageSize,
        a: Attrs,
    ) -> Result<(), MapError> {
        let sz = size.bytes();
        if !va.is_multiple_of(sz) || !pa.is_multiple_of(sz) {
            return Err(MapError::Misaligned);
        }
        let mut table = self.root;
        let mut level = 4u8;
        while level > size.level() {
            let slot = table + idx(va, level) * 8;
            let mut e = mem.read_u64(slot);
            if F::is_present(e) && !F::is_large(e, level) {
                // existing next-level table
            } else if F::is_present(e) {
                // split a large leaf into 512 smaller leaves
                e = Self::split(mem, fa, e, level)?;
                mem.write_u64(slot, e);
            } else {
                let t = fa.alloc()?;
                mem.zero_frame(t);
                e = F::table(t);
                mem.write_u64(slot, e);
            }
            table = F::addr(e, 1); // next-level table address (no large-page masking)
            level -= 1;
        }
        mem.write_u64(table + idx(va, level) * 8, F::leaf(pa, level, a));
        Ok(())
    }

    fn split(
        mem: &mut impl PhysMem,
        fa: &mut FrameAllocator,
        e: u64,
        level: u8,
    ) -> Result<u64, MapError> {
        let t = fa.alloc()?;
        let base = F::addr(e, level);
        let a = F::leaf_attrs(e, level);
        let child_size = 1u64 << (12 + 9 * (level as u64 - 2));
        for i in 0..512u64 {
            mem.write_u64(t + i * 8, F::leaf(base + i * child_size, level - 1, a));
        }
        Ok(F::table(t))
    }

    /// Map `[va, va+len)` -> `[pa, ..)` using the largest pages the alignment allows
    /// (capped at `max`). `va`, `pa`, `len` must be 4 KiB aligned.
    #[allow(clippy::too_many_arguments)]
    pub fn map_range(
        &self,
        mem: &mut impl PhysMem,
        fa: &mut FrameAllocator,
        mut va: u64,
        mut pa: u64,
        mut len: u64,
        a: Attrs,
        max: PageSize,
    ) -> Result<(), MapError> {
        if (va | pa | len) & 0xFFF != 0 {
            return Err(MapError::Misaligned);
        }
        while len > 0 {
            let mut size = PageSize::Size4K;
            for s in [PageSize::Size2M, PageSize::Size1G] {
                if s.bytes() <= max.bytes()
                    && va.is_multiple_of(s.bytes())
                    && pa.is_multiple_of(s.bytes())
                    && len >= s.bytes()
                {
                    size = s;
                }
            }
            self.map(mem, fa, va, pa, size, a)?;
            va += size.bytes();
            pa += size.bytes();
            len -= size.bytes();
        }
        Ok(())
    }

    /// Remove the 4 KiB page at `va` (splitting a covering large page). Returns whether
    /// something was mapped.
    pub fn unmap_4k(
        &self,
        mem: &mut impl PhysMem,
        fa: &mut FrameAllocator,
        va: u64,
    ) -> Result<bool, MapError> {
        let mut table = self.root;
        let mut level = 4u8;
        loop {
            let slot = table + idx(va, level) * 8;
            let mut e = mem.read_u64(slot);
            if !F::is_present(e) {
                return Ok(false);
            }
            if level == 1 {
                mem.write_u64(slot, 0);
                return Ok(true);
            }
            if F::is_large(e, level) {
                e = Self::split(mem, fa, e, level)?;
                mem.write_u64(slot, e);
            }
            table = F::addr(e, 1); // next-level table address (no large-page masking)
            level -= 1;
        }
    }

    /// All frames used by the table structure itself (root included), not the mapped leaves.
    pub fn table_frames(&self, mem: &impl PhysMem) -> alloc::vec::Vec<u64> {
        let mut out = alloc::vec![self.root];
        let mut stack = alloc::vec![(self.root, 4u8)];
        while let Some((table, level)) = stack.pop() {
            if level == 1 {
                continue;
            }
            for i in 0..512u64 {
                let e = mem.read_u64(table + i * 8);
                if F::is_present(e) && !F::is_large(e, level) {
                    let next = F::addr(e, 1);
                    out.push(next);
                    stack.push((next, level - 1));
                }
            }
        }
        out
    }

    /// Call `f(va, pa, size, attrs)` for every mapped leaf, in address order. Allocation-free
    /// (recursion depth 4), so it can run on paths that must not touch the heap.
    pub fn for_each_leaf(&self, mem: &impl PhysMem, f: &mut impl FnMut(u64, u64, PageSize, Attrs)) {
        self.walk_leaves(mem, self.root, 4, 0, f);
    }

    fn walk_leaves(
        &self,
        mem: &impl PhysMem,
        table: u64,
        level: u8,
        base: u64,
        f: &mut impl FnMut(u64, u64, PageSize, Attrs),
    ) {
        let span = 1u64 << (12 + 9 * (level as u64 - 1));
        for i in 0..512u64 {
            let e = mem.read_u64(table + i * 8);
            if !F::is_present(e) {
                continue;
            }
            let va = base + i * span;
            if level == 1 || F::is_large(e, level) {
                let size = match level {
                    1 => PageSize::Size4K,
                    2 => PageSize::Size2M,
                    _ => PageSize::Size1G,
                };
                f(va, F::addr(e, level), size, F::leaf_attrs(e, level));
            } else {
                self.walk_leaves(mem, F::addr(e, 1), level - 1, va, f);
            }
        }
    }

    /// Software walk: physical address and attributes for `va`.
    pub fn translate(&self, mem: &impl PhysMem, va: u64) -> Option<(u64, Attrs)> {
        let mut table = self.root;
        let mut level = 4u8;
        loop {
            let e = mem.read_u64(table + idx(va, level) * 8);
            if !F::is_present(e) {
                return None;
            }
            if level == 1 || F::is_large(e, level) {
                let off_mask = (1u64 << (12 + 9 * (level as u64 - 1))) - 1;
                return Some((F::addr(e, level) | (va & off_mask), F::leaf_attrs(e, level)));
            }
            table = F::addr(e, 1); // next-level table address (no large-page masking)
            level -= 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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

    fn setup() -> (Sim, FrameAllocator, PageTable<HostFormat>) {
        let mut m = Sim::default();
        let mut fa = FrameAllocator::new();
        fa.add_region(0x100_0000, 4096 * 4096);
        let pt = PageTable::new(&mut m, &mut fa).unwrap();
        (m, fa, pt)
    }

    #[test]
    fn for_each_leaf_reports_every_mapping() {
        let (mut m, mut fa, pt) = setup();
        pt.map_range(
            &mut m,
            &mut fa,
            0,
            0x8000_0000,
            4 << 20,
            Attrs::RX,
            PageSize::Size2M,
        )
        .unwrap();
        // a 4 KiB page inside the second 2 MiB block splits it
        pt.map(
            &mut m,
            &mut fa,
            0x20_3000,
            0x5000,
            PageSize::Size4K,
            Attrs::RW,
        )
        .unwrap();
        let mut leaves = std::vec::Vec::new();
        pt.for_each_leaf(&m, &mut |va, pa, size, a| {
            leaves.push((va, pa, size, a.write))
        });
        assert_eq!(leaves[0], (0, 0x8000_0000, PageSize::Size2M, false));
        assert!(leaves.contains(&(0x20_3000, 0x5000, PageSize::Size4K, true)));
        // every leaf translates back to itself
        for (va, pa, _, _) in &leaves {
            assert_eq!(pt.translate(&m, *va).unwrap().0, *pa);
        }
        // addresses ascend
        assert!(leaves.windows(2).all(|w| w[0].0 < w[1].0));
    }

    #[test]
    fn table_frames_cover_the_structure() {
        let (mut m, mut fa, pt) = setup();
        let before = fa.free_frames();
        pt.map_range(
            &mut m,
            &mut fa,
            0,
            0x8000_0000,
            64 << 20,
            Attrs::RW,
            PageSize::Size2M,
        )
        .unwrap();
        pt.map(
            &mut m,
            &mut fa,
            0x7000_1000,
            0x5000,
            PageSize::Size4K,
            Attrs::RX,
        )
        .unwrap();
        let used = before - fa.free_frames();
        let frames = pt.table_frames(&m);
        assert_eq!(frames.len(), used + 1); // + the root allocated in setup()
        for f in frames {
            fa.free(f).unwrap();
        }
    }

    #[test]
    fn map_translate_4k() {
        let (mut m, mut fa, pt) = setup();
        pt.map(
            &mut m,
            &mut fa,
            0x7000_1000,
            0x5000,
            PageSize::Size4K,
            Attrs::RX,
        )
        .unwrap();
        let (pa, a) = pt.translate(&m, 0x7000_1234).unwrap();
        assert_eq!(pa, 0x5234);
        assert!(a.exec && !a.write);
        assert!(pt.translate(&m, 0x7000_2000).is_none());
    }

    #[test]
    fn large_pages_and_uc() {
        let (mut m, mut fa, pt) = setup();
        pt.map(
            &mut m,
            &mut fa,
            0x4000_0000,
            0x4000_0000,
            PageSize::Size1G,
            Attrs::RW,
        )
        .unwrap();
        pt.map(
            &mut m,
            &mut fa,
            0x20_0000,
            0x20_0000,
            PageSize::Size2M,
            Attrs::RW.uncached(),
        )
        .unwrap();
        let (pa, a) = pt.translate(&m, 0x4012_3456).unwrap();
        assert_eq!(pa, 0x4012_3456);
        assert!(!a.exec && a.write);
        let (_, a) = pt.translate(&m, 0x2f_ffff).unwrap();
        assert_eq!(a.mem, MemType::Uncacheable);
        assert_eq!(
            pt.map(
                &mut m,
                &mut fa,
                0x20_1000,
                0x20_0000,
                PageSize::Size2M,
                Attrs::RW
            ),
            Err(MapError::Misaligned)
        );
    }

    #[test]
    fn write_combining_roundtrip_4k_and_2m() {
        let (mut m, mut fa, pt) = setup();
        pt.map(
            &mut m,
            &mut fa,
            0x40_0000,
            0x40_0000,
            PageSize::Size4K,
            Attrs::RW.write_combining(),
        )
        .unwrap();
        pt.map(
            &mut m,
            &mut fa,
            0x80_0000,
            0x80_0000,
            PageSize::Size2M,
            Attrs::RW.write_combining(),
        )
        .unwrap();
        pt.map(&mut m, &mut fa, 0x1000, 0x1000, PageSize::Size4K, Attrs::RW)
            .unwrap();
        assert_eq!(
            pt.translate(&m, 0x40_0123).unwrap().1.mem,
            MemType::WriteCombining
        );
        assert_eq!(
            pt.translate(&m, 0x80_1234).unwrap().1.mem,
            MemType::WriteCombining
        );
        assert_eq!(pt.translate(&m, 0x1000).unwrap().1.mem, MemType::WriteBack);
    }

    #[test]
    fn split_on_remap_and_unmap() {
        let (mut m, mut fa, pt) = setup();
        pt.map(
            &mut m,
            &mut fa,
            0x20_0000,
            0x80_0000,
            PageSize::Size2M,
            Attrs::RW,
        )
        .unwrap();
        // remap one 4K page inside as RX at a different target
        pt.map(
            &mut m,
            &mut fa,
            0x20_3000,
            0x9000,
            PageSize::Size4K,
            Attrs::RX,
        )
        .unwrap();
        assert_eq!(pt.translate(&m, 0x20_3010).unwrap().0, 0x9010);
        assert!(pt.translate(&m, 0x20_3010).unwrap().1.exec);
        // neighbours keep the old linear mapping
        assert_eq!(pt.translate(&m, 0x20_2010).unwrap().0, 0x80_2010);
        assert_eq!(pt.translate(&m, 0x3f_f000).unwrap().0, 0x9f_f000);
        // unmap a page of the former large page
        assert!(pt.unmap_4k(&mut m, &mut fa, 0x20_5000).unwrap());
        assert!(pt.translate(&m, 0x20_5000).is_none());
        assert!(pt.translate(&m, 0x20_6000).is_some());
        assert!(!pt.unmap_4k(&mut m, &mut fa, 0x1000_0000).unwrap());
    }

    #[test]
    fn map_range_picks_large_pages() {
        let (mut m, mut fa, pt) = setup();
        let before = fa.free_frames();
        // 1 GiB aligned range of 2 GiB: expect 2 x 1G leaves => only PML4+PDPT frames used
        pt.map_range(
            &mut m,
            &mut fa,
            0x4000_0000,
            0x4000_0000,
            2 << 30,
            Attrs::RW,
            PageSize::Size1G,
        )
        .unwrap();
        assert_eq!(before - fa.free_frames(), 1);
        assert_eq!(pt.translate(&m, 0x7fff_ffff).unwrap().0, 0x7fff_ffff);
        // unaligned head/tail falls back to smaller pages
        let (mut m, mut fa, pt) = setup();
        pt.map_range(
            &mut m,
            &mut fa,
            0x1f_f000,
            0x1f_f000,
            0x20_2000,
            Attrs::RW,
            PageSize::Size1G,
        )
        .unwrap();
        for va in [0x1f_f000u64, 0x20_0000, 0x3f_f000, 0x40_0000 - 0x1000] {
            assert_eq!(pt.translate(&m, va).unwrap().0, va);
        }
        assert!(pt.translate(&m, 0x40_1000).is_none());
    }
}
