//! Intel VT-d driver: DMA remapping (legacy mode, 4-level second-level tables) and interrupt
//! remapping, all invalidations through the queued-invalidation interface (ADR-022).
//!
//! Domain 1 is the hypervisor's own (NVMe): identity map of host RAM. Passthrough devices get
//! their own domain whose tables mirror the owning VM's guest-physical memory.

use crate::mem::{Identity, MM};
use crate::vmx::alloc_zeroed_frame;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::ptr::{read_volatile, write_volatile};
use fv_arch::acpi::DmarEntry;
use fv_drivers::pci::Bdf;
use fv_drivers::vtd::*;
use fv_mm::{Attrs, PageSize, PageTable, VtdFormat};
use spin::Mutex;

#[derive(Debug)]
#[allow(dead_code)] // the payloads are for the Debug output in the logs
pub enum VtdError {
    NoDmar,
    Unsupported(&'static str),
    OutOfMemory,
    Timeout(&'static str),
    BadDomain,
    /// the requester id (a bridge's, or the device's own) already belongs to another domain
    SharedRequester(Bdf),
}

/// Hypervisor domain id (NVMe and other host-owned devices).
pub const DOMAIN_HV: u16 = 1;
const IRT_ENTRIES: usize = 256;
const QI_ENTRIES: usize = 256;

struct Domain {
    table: PageTable<VtdFormat>,
}

pub struct Vtd {
    regs: u64,
    cap: Cap,
    root: u64,
    /// bus -> context table (4 KiB, 256 entries of 16 bytes)
    ctx: BTreeMap<u8, u64>,
    /// requester id (source id) -> domain, for every context entry we wrote: a bridge that
    /// replaces the requester id of the functions behind it is shared by all of them
    owner: BTreeMap<u16, u16>,
    domains: BTreeMap<u16, Domain>,
    next_domain: u16,
    /// ids of destroyed domains, reused before `next_domain` grows (B25)
    free_domains: Vec<u16>,
    qi_queue: u64,
    qi_tail: usize,
    qi_status: u64,
    qi_seq: u32,
    irt: u64,
    irt_used: [bool; IRT_ENTRIES],
    gcmd: u32,
}

static VTD: Mutex<Option<Vtd>> = Mutex::new(None);
/// `vtd=trace`: announce every init step and hold it on screen (monitor-only bring-up).
pub static TRACE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

fn step(what: &str) {
    if TRACE.load(core::sync::atomic::Ordering::Relaxed) {
        log::info!("FV-VTD-STEP: {what}");
        crate::time::delay_us(1_200_000);
    }
}

/// How VT-d initialisation ended, for the boot code to explain a NIC-less start.
static STATE: Mutex<fv_boot::nicplan::VtdState> =
    Mutex::new(fv_boot::nicplan::VtdState::NoHardware);

pub fn set_state(s: fv_boot::nicplan::VtdState) {
    *STATE.lock() = s;
}

pub fn state() -> fv_boot::nicplan::VtdState {
    STATE.lock().clone()
}

/// The unit's table walks do not snoop the CPU caches (ECAP.C = 0, VT-d spec §10.4.3; typical for
/// Intel client chipsets, the lab box has it), or `vtd=flush` asks for the same handling. Every
/// change to a root, context or interrupt remapping entry or a second-level table is then written
/// back to RAM with CLFLUSH before the invalidation that makes the unit read it (Linux:
/// `iommu_flush_cache`). Without it the unit reads stale RAM: a freshly written IRTE still looks
/// "not present" and the passthrough NIC's interrupts are dropped (FV-MGMT-NET on the lab box after
/// the second management VM restart).
static NONCOHERENT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// `vtd=flush` (set by `main` before [`init`]).
pub static FORCE_FLUSH: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Write `[pa, pa+len)` back to RAM if the unit reads its tables without snooping.
fn flush_to_ram(pa: u64, len: usize) {
    if !NONCOHERENT.load(core::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let mut a = pa & !63;
    let end = pa + len as u64;
    while a < end {
        // SAFETY: CLFLUSH of an address inside one of our table frames (identity-mapped RAM, WB);
        // it only writes the line back and invalidates it.
        unsafe { core::arch::x86_64::_mm_clflush(a as *const u8) };
        a += 64;
    }
    // SAFETY: MFENCE orders the flushes before the following invalidation; no preconditions.
    unsafe { core::arch::x86_64::_mm_mfence() };
}

/// Write back every frame of a second-level table (after mapping into it).
fn flush_table(t: &PageTable<VtdFormat>) {
    if NONCOHERENT.load(core::sync::atomic::Ordering::Relaxed) {
        for f in t.table_frames(&Identity) {
            flush_to_ram(f, 4096);
        }
    }
}

static ENABLED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn enabled() -> bool {
    ENABLED.load(core::sync::atomic::Ordering::Acquire)
}

fn rd32(b: u64, off: usize) -> u32 {
    // SAFETY: `b` is the DRHD register page, mapped UC by `init`; off is inside the 4 KiB page.
    unsafe { read_volatile((b + off as u64) as *const u32) }
}
fn rd64(b: u64, off: usize) -> u64 {
    // SAFETY: see `rd32`.
    unsafe { read_volatile((b + off as u64) as *const u64) }
}
fn wr32(b: u64, off: usize, v: u32) {
    // SAFETY: see `rd32`.
    unsafe { write_volatile((b + off as u64) as *mut u32, v) }
}
fn wr64(b: u64, off: usize, v: u64) {
    // SAFETY: see `rd32`.
    unsafe { write_volatile((b + off as u64) as *mut u64, v) }
}

fn wait_gsts(b: u64, bit: u32, set: bool, what: &'static str) -> Result<(), VtdError> {
    let t0 = crate::time::now_us();
    loop {
        if (rd32(b, REG_GSTS) & bit != 0) == set {
            return Ok(());
        }
        if crate::time::now_us() - t0 > 1_000_000 {
            return Err(VtdError::Timeout(what));
        }
        core::hint::spin_loop();
    }
}

fn write_entry(pa: u64, idx: usize, e: [u64; 2]) {
    let p = (pa + idx as u64 * 16) as *mut u64;
    // SAFETY: `pa` is a frame of ours (root/context/IR table) in identity-mapped RAM, idx is
    // within the 4 KiB table; the hardware reads the entry after the present bit (low word)
    // is visible, so write the high word first.
    unsafe {
        write_volatile(p.add(1), e[1]);
        write_volatile(p, e[0]);
    }
    flush_to_ram(pa + idx as u64 * 16, 16);
}

impl Vtd {
    fn submit(&mut self, d: [u64; 2]) {
        let p = (self.qi_queue + self.qi_tail as u64 * 16) as *mut u64;
        // SAFETY: queue page is ours; qi_tail < QI_ENTRIES.
        unsafe {
            write_volatile(p, d[0]);
            write_volatile(p.add(1), d[1]);
        }
        self.qi_tail = (self.qi_tail + 1) % QI_ENTRIES;
    }

    /// Submit descriptors followed by a wait descriptor and block until the unit finished them.
    fn qi_run(&mut self, descs: &[[u64; 2]]) -> Result<(), VtdError> {
        for d in descs {
            self.submit(*d);
        }
        self.qi_seq = self.qi_seq.wrapping_add(1);
        let seq = self.qi_seq;
        // SAFETY: status word lives in our own frame.
        unsafe { write_volatile(self.qi_status as *mut u32, 0) };
        self.submit(qi::wait(self.qi_status, seq));
        wr64(self.regs, REG_IQT, (self.qi_tail as u64) << 4);
        let t0 = crate::time::now_us();
        loop {
            // SAFETY: as above.
            if unsafe { read_volatile(self.qi_status as *const u32) } == seq {
                return Ok(());
            }
            let fsts = rd32(self.regs, REG_FSTS);
            if fsts & (FSTS_IQE | FSTS_ICE | FSTS_ITE) != 0 {
                log::error!("vtd: queued invalidation error, FSTS={fsts:#x}");
                wr32(self.regs, REG_FSTS, fsts & (FSTS_IQE | FSTS_ICE | FSTS_ITE));
                return Err(VtdError::Timeout("invalidation error"));
            }
            if crate::time::now_us() - t0 > 1_000_000 {
                return Err(VtdError::Timeout("invalidation wait"));
            }
            core::hint::spin_loop();
        }
    }

    /// Context cache + IOTLB global invalidation (caching mode: required after every change).
    fn flush_dma(&mut self) -> Result<(), VtdError> {
        self.qi_run(&[qi::context_global(), qi::iotlb_global()])
    }
}

fn new_sl_table() -> Result<PageTable<VtdFormat>, VtdError> {
    let mut g = MM.lock();
    let st = g.as_mut().ok_or(VtdError::OutOfMemory)?;
    PageTable::<VtdFormat>::new(&mut Identity, &mut st.fa).map_err(|_| VtdError::OutOfMemory)
}

/// Bring up the first segment-0 DRHD; `ram` is the list of RAM ranges for the
/// hypervisor domain's identity map. Returns Ok(false) if the platform has no VT-d.
pub fn init(ram: &[(u64, u64)]) -> Result<bool, VtdError> {
    let Some(acpi) = crate::acpi::INFO.get() else {
        return Ok(false);
    };
    for e in &acpi.drhd {
        match e {
            DmarEntry::Drhd {
                segment: 0,
                base: b,
                include_pci_all,
            } => {
                log::info!("vtd: DRHD at {b:#x} pci_all={include_pci_all}");
            }
            DmarEntry::Rmrr { base: b, limit, .. } => {
                log::info!("vtd: RMRR {b:#x}-{limit:#x}");
            }
            DmarEntry::Scope {
                rmrr,
                ty,
                bus,
                dev,
                func,
                ..
            } => log::info!(
                "vtd:   scope of {} type {ty} {bus:02x}:{dev:02x}.{func}",
                if *rmrr { "RMRR" } else { "DRHD" }
            ),
            _ => {}
        }
    }
    // Program the unit that covers all devices; other units (typically the iGPU's own) stay
    // disabled, i.e. their devices keep unremapped DMA (not isolated, but not broken).
    let base = fv_arch::acpi::dmar_select_unit(&acpi.drhd).map(|(b, all)| {
        if !all {
            // a single unit (QEMU's emulated IOMMU) leaves no choice: expected. Several units
            // without INCLUDE_PCI_ALL means we are guessing which one to program.
            let units = acpi
                .drhd
                .iter()
                .filter(|e| matches!(e, DmarEntry::Drhd { segment: 0, .. }))
                .count();
            if units > 1 {
                log::warn!("vtd: no DRHD with INCLUDE_PCI_ALL, using {b:#x}");
            } else {
                log::info!("vtd: no DRHD with INCLUDE_PCI_ALL, single unit {b:#x}");
            }
        }
        b
    });
    for e in &acpi.drhd {
        if let DmarEntry::Drhd {
            segment: 0,
            base: b,
            ..
        } = e
        {
            if Some(*b) != base {
                log::info!("vtd: DRHD {b:#x} left disabled (single-unit driver)");
            }
        }
    }
    let Some(regs) = base else {
        log::info!("vtd: no DRHD for segment 0, DMA remapping unavailable");
        return Ok(false);
    };
    crate::mem::map_mmio(regs, 0x1000).map_err(|_| VtdError::OutOfMemory)?;
    step("map DRHD registers done, reading CAP/ECAP");
    let cap = Cap::decode(rd64(regs, REG_CAP));
    let ecap = Ecap::decode(rd64(regs, REG_ECAP));
    log::info!("vtd: VER={:#x} {:?} {:?}", rd32(regs, REG_VER), cap, ecap);
    if !cap.supports_4level() {
        return Err(VtdError::Unsupported("4-level second-level tables"));
    }
    if !ecap.qi {
        return Err(VtdError::Unsupported("queued invalidation"));
    }
    let force = FORCE_FLUSH.load(core::sync::atomic::Ordering::Relaxed);
    NONCOHERENT.store(
        !ecap.coherent || force,
        core::sync::atomic::Ordering::Relaxed,
    );
    if !ecap.coherent || force {
        log::info!(
            "vtd: table walks do not snoop the caches ({}): every table update is written back (CLFLUSH)",
            if ecap.coherent { "vtd=flush" } else { "ECAP.C=0" }
        );
    }
    step("allocate root/queue/IRT frames");
    let root = alloc_zeroed_frame(1).map_err(|_| VtdError::OutOfMemory)?;
    let qi_queue = alloc_zeroed_frame(1).map_err(|_| VtdError::OutOfMemory)?;
    let qi_status = alloc_zeroed_frame(1).map_err(|_| VtdError::OutOfMemory)?;
    let irt = alloc_zeroed_frame(1).map_err(|_| VtdError::OutOfMemory)?;
    // the zeroes may still sit in the cache over old RAM contents
    flush_to_ram(root, 4096);
    flush_to_ram(irt, 4096);
    let mut v = Vtd {
        regs,
        cap,
        root,
        ctx: BTreeMap::new(),
        owner: BTreeMap::new(),
        domains: BTreeMap::new(),
        next_domain: DOMAIN_HV + 1,
        free_domains: Vec::new(),
        qi_queue,
        qi_tail: 0,
        qi_status,
        qi_seq: 0,
        irt,
        irt_used: [false; IRT_ENTRIES],
        gcmd: 0,
    };
    // Don't touch a unit the firmware already enabled in an unknown state.
    let gsts = rd32(regs, REG_GSTS);
    if gsts & (GCMD_TE | GCMD_QIE | GCMD_IRE) != 0 {
        log::warn!("vtd: unit already active (GSTS={gsts:#x}), keeping its enable bits");
    }
    v.gcmd = gsts & !GCMD_ONESHOT;

    step("build identity map of RAM for the hypervisor domain");
    // Hypervisor domain: identity map of RAM.
    let table = new_sl_table()?;
    {
        let mut g = MM.lock();
        let st = g.as_mut().ok_or(VtdError::OutOfMemory)?;
        for &(s, e) in ram {
            let s = s & !0xFFF;
            let e = (e + 0xFFF) & !0xFFF;
            let big = if cap.sllps & 2 != 0 {
                PageSize::Size1G
            } else if cap.sllps & 1 != 0 {
                PageSize::Size2M
            } else {
                PageSize::Size4K
            };
            table
                .map_range(&mut Identity, &mut st.fa, s, s, e - s, Attrs::RW, big)
                .map_err(|_| VtdError::OutOfMemory)?;
        }
    }
    v.domains.insert(DOMAIN_HV, Domain { table });

    // RMRRs: firmware-owned DMA targets (USB legacy emulation, ...). Keep them reachable for
    // their devices, which therefore join the hypervisor domain.
    step("map RMRR regions and attach their devices");
    let mut rmrr_ok = true;
    fv_arch::acpi::dmar_rmrr_devices(&acpi.drhd, |lo, hi, dev| match dev {
        None => {
            let (s, e) = (lo & !0xFFF, (hi | 0xFFF) + 1);
            let mut g = MM.lock();
            if let Some(st) = g.as_mut() {
                let t = &v.domains[&DOMAIN_HV].table;
                if t.map_range(
                    &mut Identity,
                    &mut st.fa,
                    s,
                    s,
                    e - s,
                    Attrs::RW,
                    PageSize::Size4K,
                )
                .is_err()
                {
                    log::warn!("vtd: RMRR {lo:#x}-{hi:#x} could not be mapped (overlap?)");
                }
            }
        }
        Some((bus, d, func)) => {
            let bdf = Bdf { bus, dev: d, func };
            if v.assign_locked(bdf, DOMAIN_HV).is_err() {
                rmrr_ok = false;
            }
            log::info!("vtd: {bdf} (RMRR {lo:#x}-{hi:#x}) -> hypervisor domain");
        }
    });
    if !rmrr_ok {
        return Err(VtdError::OutOfMemory);
    }
    // identity map and RMRR regions of the hypervisor domain
    flush_table(&v.domains[&DOMAIN_HV].table);

    step("program root table + enable queued invalidation");
    // Root table, then queued invalidation.
    wr64(regs, REG_RTADDR, root);
    wr32(regs, REG_GCMD, v.gcmd | GCMD_SRTP);
    wait_gsts(regs, GSTS_RTPS, true, "set root table")?;
    wr64(regs, REG_IQT, 0);
    wr64(regs, REG_IQA, qi_queue); // QS = 0 -> 256 entries, 128-bit descriptors
    v.gcmd |= GCMD_QIE;
    wr32(regs, REG_GCMD, v.gcmd);
    wait_gsts(regs, GCMD_QIE, true, "enable queued invalidation")?;

    step("scan PCI (ECAM) for NVMe controllers");
    // Every PCI function the hypervisor itself drives goes into its domain.
    if let Some(m) = acpi.mcfg.first() {
        let _ = m;
        if crate::pci::init(&acpi.mcfg) {
            for d in crate::pci::scan() {
                // NVMe controllers (class 01:08) are driven by the hypervisor.
                if d.class == 1 && d.subclass == 8 {
                    v.assign_locked(d.bdf, DOMAIN_HV)?;
                    log::info!("vtd: {} (NVMe) -> hypervisor domain", d.bdf);
                }
            }
        }
    }
    step("flush caches; about to ENABLE DMA TRANSLATION (all devices without context entry get blocked)");
    v.flush_dma()?;
    v.gcmd |= GCMD_TE;
    wr32(regs, REG_GCMD, v.gcmd);
    wait_gsts(regs, GCMD_TE, true, "enable translation")?;
    log::info!("vtd: DMA remapping enabled");

    step("about to enable interrupt remapping");
    // Interrupt remapping (device MSIs must go through the IRT from now on).
    if ecap.ir {
        let eime = if ecap.eim { 1u64 << 11 } else { 0 };
        // size field S: table has 2^(S+1) entries
        let s = (IRT_ENTRIES.trailing_zeros() - 1) as u64;
        wr64(regs, REG_IRTA, irt | eime | s);
        wr32(regs, REG_GCMD, v.gcmd | GCMD_SIRTP);
        wait_gsts(regs, GSTS_IRTPS, true, "set interrupt remapping table")?;
        v.qi_run(&[qi::iec_global()])?;
        v.gcmd |= GCMD_IRE;
        wr32(regs, REG_GCMD, v.gcmd);
        wait_gsts(regs, GCMD_IRE, true, "enable interrupt remapping")?;
        log::info!("vtd: interrupt remapping enabled (EIM={})", ecap.eim);
    } else {
        log::warn!("vtd: no interrupt remapping support");
    }
    *VTD.lock() = Some(v);
    ENABLED.store(true, core::sync::atomic::Ordering::Release);
    step("init complete");
    log::info!("FV-VTD: DMA remapping on, hypervisor domain {DOMAIN_HV}");
    Ok(true)
}

impl Vtd {
    fn assign_locked(&mut self, bdf: Bdf, did: u16) -> Result<(), VtdError> {
        let slptr = self
            .domains
            .get(&did)
            .ok_or(VtdError::BadDomain)?
            .table
            .root;
        let ctx = match self.ctx.get(&bdf.bus) {
            Some(c) => *c,
            None => {
                let c = alloc_zeroed_frame(1).map_err(|_| VtdError::OutOfMemory)?;
                flush_to_ram(c, 4096);
                write_entry(self.root, bdf.bus as usize, root_entry(c));
                self.ctx.insert(bdf.bus, c);
                c
            }
        };
        write_entry(ctx, devfn(bdf), context_entry(slptr, did, AW_48));
        self.owner.insert(source_id(bdf), did);
        Ok(())
    }
}

/// Create an empty domain (passthrough device of a VM); returns its id.
pub fn create_domain() -> Result<u16, VtdError> {
    let mut g = VTD.lock();
    let v = g.as_mut().ok_or(VtdError::NoDmar)?;
    let reuse = v.free_domains.last().copied();
    if reuse.is_none() && v.next_domain as u32 >= v.cap.num_domains() {
        return Err(VtdError::Unsupported("out of domain ids"));
    }
    let table = new_sl_table()?;
    let id = match reuse {
        Some(id) => {
            v.free_domains.pop();
            id
        }
        None => {
            v.next_domain += 1;
            v.next_domain - 1
        }
    };
    v.domains.insert(id, Domain { table });
    Ok(id)
}

/// Destroy a domain whose devices were unassigned: after a global context and
/// IOTLB flush nothing refers to its tables any more, so their frames and the id are reused.
pub fn destroy_domain(did: u16) -> Result<usize, VtdError> {
    let mut g = VTD.lock();
    let v = g.as_mut().ok_or(VtdError::NoDmar)?;
    let d = v.domains.remove(&did).ok_or(VtdError::BadDomain)?;
    v.flush_dma()?;
    v.free_domains.push(did);
    let frames = d.table.table_frames(&Identity);
    let n = frames.len();
    let mut mm = MM.lock();
    if let Some(st) = mm.as_mut() {
        for f in frames {
            let _ = st.fa.free(f);
        }
    }
    Ok(n)
}

/// Number of live passthrough domains (for tests).
pub fn domain_count() -> usize {
    VTD.lock().as_ref().map_or(0, |v| v.domains.len())
}

/// Map `[iova, iova+len)` to host memory at `hpa` in `did` (read/write).
pub fn map(did: u16, iova: u64, hpa: u64, len: u64) -> Result<(), VtdError> {
    let mut g = VTD.lock();
    let v = g.as_mut().ok_or(VtdError::NoDmar)?;
    let sllps = v.cap.sllps;
    let d = v.domains.get(&did).ok_or(VtdError::BadDomain)?;
    {
        let mut mm = MM.lock();
        let st = mm.as_mut().ok_or(VtdError::OutOfMemory)?;
        let big = if sllps & 1 != 0 {
            PageSize::Size2M
        } else {
            PageSize::Size4K
        };
        d.table
            .map_range(&mut Identity, &mut st.fa, iova, hpa, len, Attrs::RW, big)
            .map_err(|_| VtdError::OutOfMemory)?;
    }
    flush_table(&d.table);
    v.flush_dma()
}

/// The first of `bdf` and `aliases` (the requester ids its DMA may carry, see
/// `fv_drivers::pci::dma_aliases`) that belongs to a domain other than `did` (`None`: to any domain).
pub fn requester_conflict(bdf: Bdf, aliases: &[Bdf], did: Option<u16>) -> Option<Bdf> {
    let g = VTD.lock();
    let v = g.as_ref()?;
    core::iter::once(bdf)
        .chain(aliases.iter().copied())
        .find(|b| matches!(v.owner.get(&source_id(*b)), Some(&o) if Some(o) != did))
}

/// Put device `bdf` and every requester id its DMA may carry through bridges (`aliases`) into
/// domain `did`. All of them or none: a requester id that another domain owns is refused
/// (functions behind one bridge cannot be told apart, so they cannot have different owners).
pub fn assign_with_aliases(bdf: Bdf, aliases: &[Bdf], did: u16) -> Result<(), VtdError> {
    let mut g = VTD.lock();
    let v = g.as_mut().ok_or(VtdError::NoDmar)?;
    for b in core::iter::once(bdf).chain(aliases.iter().copied()) {
        if matches!(v.owner.get(&source_id(b)), Some(&o) if o != did) {
            return Err(VtdError::SharedRequester(b));
        }
    }
    for b in core::iter::once(bdf).chain(aliases.iter().copied()) {
        v.assign_locked(b, did)?;
    }
    v.flush_dma()
}

/// Remove the context entries of `bdf` and its aliases (the device is blocked afterwards).
pub fn unassign(bdf: Bdf, aliases: &[Bdf]) -> Result<(), VtdError> {
    let mut g = VTD.lock();
    let v = g.as_mut().ok_or(VtdError::NoDmar)?;
    for b in core::iter::once(bdf).chain(aliases.iter().copied()) {
        if let Some(&ctx) = v.ctx.get(&b.bus) {
            write_entry(ctx, devfn(b), [0, 0]);
        }
        v.owner.remove(&source_id(b));
    }
    v.flush_dma()
}

/// Allocate an interrupt remapping entry routing `sid`'s interrupts to `vector` on `dest`
/// (x2APIC id). Returns the table index; use [`fv_drivers::vtd::remap_msi`] for the message.
pub fn alloc_irte(sid: u16, vector: u8, dest: u32) -> Result<u16, VtdError> {
    let mut g = VTD.lock();
    let v = g.as_mut().ok_or(VtdError::NoDmar)?;
    let i = v
        .irt_used
        .iter()
        .position(|u| !u)
        .ok_or(VtdError::OutOfMemory)?;
    v.irt_used[i] = true;
    write_entry(v.irt, i, irte(vector, dest, sid));
    v.qi_run(&[qi::iec_global()])?;
    Ok(i as u16)
}

pub fn free_irte(index: u16) {
    let mut g = VTD.lock();
    if let Some(v) = g.as_mut() {
        if (index as usize) < IRT_ENTRIES && v.irt_used[index as usize] {
            v.irt_used[index as usize] = false;
            write_entry(v.irt, index as usize, [0, 0]);
            let _ = v.qi_run(&[qi::iec_global()]);
        }
    }
}

/// Log pending fault records at WARN as `FV-VTD-FAULT` (production: a device whose DMA or interrupts
/// the unit blocks fails silently otherwise, e.g. a NIC without link interrupts). Returns how many.
pub fn log_faults() -> usize {
    let faults = poll_faults();
    for f in &faults {
        log::warn!(
            "FV-VTD-FAULT: dev {} {} addr {:#x} reason {:#x} ({})",
            bdf_from_sid(f.sid),
            if f.is_read { "read" } else { "write" },
            f.addr,
            f.reason,
            fault_reason(f.reason)
        );
    }
    faults.len()
}

/// The fault status register (0 without VT-d).
pub fn fsts() -> u32 {
    VTD.lock().as_ref().map_or(0, |v| rd32(v.regs, REG_FSTS))
}

/// Collect pending fault records (and clear them).
pub fn poll_faults() -> Vec<FaultRecord> {
    let mut out = Vec::new();
    let g = VTD.lock();
    let Some(v) = g.as_ref() else { return out };
    let fsts = rd32(v.regs, REG_FSTS);
    if fsts & (FSTS_PPF | FSTS_PFO) == 0 {
        return out;
    }
    for i in 0..v.cap.num_fault_regs {
        let o = v.cap.fault_reg_offset + i * 16;
        let lo = rd64(v.regs, o);
        let hi = rd64(v.regs, o + 8);
        if let Some(f) = FaultRecord::decode(lo, hi) {
            out.push(f);
            // write-1-to-clear the F bit
            wr64(v.regs, o + 8, 1 << 63);
        }
    }
    wr32(v.regs, REG_FSTS, fsts & (FSTS_PFO | 0x1));
    out
}
