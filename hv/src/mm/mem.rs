//! Heap, physical-memory bookkeeping and the hypervisor's own page tables.

use alloc::vec::Vec;
use fv_boot::pe;
use fv_mm::{Attrs, FrameAllocator, HostFormat, PageSize, PageTable, PhysMem};
use spin::Mutex;
use talc::{source::Manual, TalcLock};

static ALLOC: TalcLock<spin::Mutex<()>, Manual> = TalcLock::new(Manual);

/// Every heap allocation carries the account it is charged to (`mm::account`).
#[global_allocator]
static GLOBAL: super::account::Accounted<TalcLock<spin::Mutex<()>, Manual>> =
    super::account::Accounted(&ALLOC);

/// # Safety
/// `[base, base+size)` must be unused, writable memory that stays reserved forever.
pub unsafe fn claim_heap(base: u64, size: usize) {
    // SAFETY: forwarded from the caller's contract.
    unsafe { ALLOC.lock().claim(base as *mut u8, size) }.expect("heap claim failed");
}

/// Hypervisor heap usage (talc counters).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeapStats {
    /// bytes claimed for the heap at boot
    pub total: usize,
    /// bytes in live allocations
    pub used: usize,
    /// live allocations
    pub allocs: usize,
}

/// Current heap usage; for `HV_STATS` and leak checks.
pub fn heap_stats() -> HeapStats {
    let a = ALLOC.lock();
    let c = a.counters();
    HeapStats {
        total: c.claimed_bytes,
        used: c.allocated_bytes,
        allocs: c.allocation_count,
    }
}

/// Identity-mapped physical memory (VA == PA).
pub struct Identity;
impl PhysMem for Identity {
    fn read_u64(&self, pa: u64) -> u64 {
        // SAFETY: page-table frames come from the frame allocator over RAM that is
        // identity mapped in both the firmware's and our own tables.
        unsafe { core::ptr::read_volatile(pa as *const u64) }
    }
    fn write_u64(&mut self, pa: u64, v: u64) {
        // SAFETY: see `read_u64`.
        unsafe { core::ptr::write_volatile(pa as *mut u64, v) }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// allocatable after ExitBootServices
    Free,
    /// RAM in use by us/firmware tables, mapped RW+NX
    Used,
    Acpi,
    Other,
}

#[derive(Clone, Copy, Debug)]
pub struct Region {
    pub start: u64,
    pub end: u64,
    pub kind: Kind,
}

pub struct MemState {
    pub fa: FrameAllocator,
    pub pt: PageTable<HostFormat>,
}
pub static MM: Mutex<Option<MemState>> = Mutex::new(None);

pub fn classify(ty: uefi::mem::memory_map::MemoryType) -> Kind {
    use uefi::mem::memory_map::MemoryType as T;
    match ty {
        T::CONVENTIONAL | T::BOOT_SERVICES_CODE | T::BOOT_SERVICES_DATA => Kind::Free,
        T::LOADER_CODE | T::LOADER_DATA => Kind::Used,
        T::ACPI_RECLAIM | T::ACPI_NON_VOLATILE => Kind::Acpi,
        _ => Kind::Other,
    }
}

/// Sort and merge adjacent regions of the same kind.
pub fn normalize(v: &mut Vec<Region>) {
    v.sort_by_key(|r| r.start);
    let mut out: Vec<Region> = Vec::with_capacity(v.len());
    for r in v.iter() {
        match out.last_mut() {
            Some(l) if l.kind == r.kind && l.end == r.start => l.end = r.end,
            _ => out.push(*r),
        }
    }
    *v = out;
}

const MMIO_LO: u64 = 0xFE00_0000;
const MMIO_HI: u64 = 0x1_0000_0000;

/// Build the final identity-mapped host page tables and switch to them.
/// `pool`: frames reserved before ExitBootServices for these tables (so we never write
/// into frames the firmware's active tables might still occupy).
/// `main_fa`: allocator over all free memory, installed into `MM` afterwards.
/// PAT layout: the architectural default, except entry 5 (PAT=1,PCD=0,PWT=1; default WT, unused
/// here) is write-combining. Used for the GOP framebuffer.
pub const HOST_PAT: u64 = 0x0007_0106_0007_0406;

pub fn build_and_switch(
    regions: &[Region],
    pool: (u64, u64),
    image: (u64, u64),
    tramp: u64,
    mut main_fa: FrameAllocator,
) -> Result<(), &'static str> {
    let mut mem = Identity;
    let mut pool_fa = FrameAllocator::new();
    pool_fa.add_region(pool.0, pool.1);
    let pt = PageTable::<HostFormat>::new(&mut mem, &mut pool_fa).map_err(|_| "pt root")?;
    let one_g = PageSize::Size1G;

    for r in regions {
        match r.kind {
            Kind::Free | Kind::Used | Kind::Acpi => {
                let s = r.start & !0xFFF;
                let e = (r.end + 0xFFF) & !0xFFF;
                pt.map_range(&mut mem, &mut pool_fa, s, s, e - s, Attrs::RW, one_g)
                    .map_err(|_| "map ram")?;
            }
            _ => {}
        }
    }
    // MMIO window below 4 GiB (LAPIC, IOAPIC, HPET, ...) as UC.
    pt.map_range(
        &mut mem,
        &mut pool_fa,
        MMIO_LO,
        MMIO_LO,
        MMIO_HI - MMIO_LO,
        Attrs::RW.uncached(),
        PageSize::Size2M,
    )
    .map_err(|_| "map mmio")?;

    // Hypervisor image: 4 KiB pages, W^X from PE section flags; headers read-only.
    let (base, size) = image;
    let hdr_len = (size as usize).min(0x1000);
    // SAFETY: the image is mapped and at least one page long (PE headers live there).
    let hdr = unsafe { core::slice::from_raw_parts(base as *const u8, hdr_len) };
    pt.map(
        &mut mem,
        &mut pool_fa,
        base,
        base,
        PageSize::Size4K,
        Attrs::RO,
    )
    .map_err(|_| "map hdr")?;
    let n = pe::sections(hdr, |s| {
        let start = (base + s.rva as u64) & !0xFFF;
        let end = (base + s.rva as u64 + s.size as u64 + 0xFFF) & !0xFFF;
        let attrs = if s.exec() {
            Attrs::RX
        } else if s.write() {
            Attrs::RW
        } else {
            Attrs::RO
        };
        let _ = pt.map_range(
            &mut mem,
            &mut pool_fa,
            start,
            start,
            end - start,
            attrs,
            PageSize::Size4K,
        );
    });
    if n.is_none() {
        return Err("bad PE headers");
    }
    // SMP trampoline: code page executable (APs run it under our final tables), rest RW.
    pt.map(
        &mut mem,
        &mut pool_fa,
        tramp,
        tramp,
        PageSize::Size4K,
        Attrs::RX,
    )
    .map_err(|_| "map tramp")?;
    // NULL guard.
    pt.unmap_4k(&mut mem, &mut pool_fa, 0)
        .map_err(|_| "null guard")?;

    // CPU features: NX, WP, SMEP, known PAT layout.
    use fv_arch::{msr, regs};
    // SAFETY: setting EFER.NXE and writing the architectural default PAT value are valid
    // on every x86-64 CPU we support; they precede the CR3 load that relies on them.
    unsafe {
        msr::wrmsr(msr::IA32_EFER, msr::rdmsr(msr::IA32_EFER) | msr::EFER_NXE);
        msr::wrmsr(msr::IA32_PAT, HOST_PAT);
        regs::write_cr0(regs::read_cr0() | regs::CR0_WP);
        if regs::cpuid(7, 0).1 & (1 << 7) != 0 {
            regs::write_cr4(regs::read_cr4() | regs::CR4_SMEP);
        }
    }
    // SAFETY: all RAM, the MMIO window and the image are mapped in `pt`; the current stack
    // and code are covered, so execution continues seamlessly.
    unsafe { regs::write_cr3(pt.root) };

    *MM.lock() = Some(MemState {
        fa: main_fa_take(&mut main_fa),
        pt,
    });
    Ok(())
}

fn main_fa_take(fa: &mut FrameAllocator) -> FrameAllocator {
    core::mem::take(fa)
}

/// Unmap one 4 KiB page (stack guard) in the live tables.
pub fn guard_page(va: u64) {
    let mut g = MM.lock();
    let st = g.as_mut().expect("MM");
    let MemState { fa, pt } = st;
    let _ = pt.unmap_4k(&mut Identity, fa, va);
    fv_arch::regs::invlpg(va);
}

pub fn translate(va: u64) -> Option<(u64, Attrs)> {
    let g = MM.lock();
    g.as_ref()?.pt.translate(&Identity, va)
}

/// Make sure `[pa, pa+len)` is identity-mapped as UC MMIO (idempotent).
#[allow(clippy::result_unit_err)] // `hv` is a library only for the test image (ADR-052), no API promise
pub fn map_mmio(pa: u64, len: u64) -> Result<(), ()> {
    map_mmio_attrs(pa, len, Attrs::RW.uncached())
}

/// Same for a write-combining framebuffer.
#[allow(clippy::result_unit_err)] // see `map_mmio`
pub fn map_framebuffer(pa: u64, len: u64) -> Result<(), ()> {
    map_mmio_attrs(pa, len, Attrs::RW.write_combining())
}

fn map_mmio_attrs(pa: u64, len: u64, attrs: Attrs) -> Result<(), ()> {
    let mut g = MM.lock();
    let st = g.as_mut().ok_or(())?;
    let MemState { fa, pt } = st;
    let start = pa & !0xFFF;
    let end = (pa + len + 0xFFF) & !0xFFF;
    let mut a = start;
    while a < end {
        if pt.translate(&Identity, a).is_none() {
            pt.map(&mut Identity, fa, a, a, PageSize::Size4K, attrs)
                .map_err(|_| ())?;
        }
        a += 0x1000;
    }
    Ok(())
}

/// Free 4 KiB frames of the host frame allocator (page tables, CoW copies); for leak checks.
pub fn free_frames() -> usize {
    MM.lock().as_ref().map_or(0, |st| st.fa.free_frames())
}
