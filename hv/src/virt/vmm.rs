//! VM management: the guest page pool (2 MiB pages, background zeroing), guest RAM made of pool
//! runs (ADR-045) and the VM table.

use crate::guestmem::RamBlocks;
use crate::vm::{Vm, VmParams};
use crate::vmx::VmxError;
use crate::{account, mem};
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use fv_mm::cow::{CowArena, CowStats};
use fv_mm::pool::{GuestPool, PoolStats, PAGE};
use fv_mm::ramlayout::{guest_regions, GuestRamMap, LOW_MAX_DEFAULT};
use fv_mm::table::{GenTable, Handle};
use spin::Mutex;

static POOL: Mutex<Option<GuestPool>> = Mutex::new(None);
/// Copy-on-write frames of forks (chunks borrowed from the pool) and the promises made to forks.
/// Lock order: `COW`, then `POOL`.
static COW: Mutex<CowArena> = Mutex::new(CowArena::new());
/// Share of the template's RAM a fork may copy at most (`fork_cow=`, percent).
static FORK_COW_PCT: AtomicU32 = AtomicU32::new(25);
/// EPT table frames the live forks may still need (worst case), taken from the frame allocator.
static EPT_PROMISED: AtomicU64 = AtomicU64::new(0);
/// Live VMs, with an index by VM id (`find` was a linear scan).
struct VmTable {
    t: GenTable<Arc<Vm>>,
    by_id: BTreeMap<u32, Handle>,
}

impl VmTable {
    fn insert(&mut self, vm: Arc<Vm>) -> Handle {
        let id = vm.id;
        let h = self.t.insert(vm);
        self.by_id.insert(id, h);
        h
    }
}

static VMS: Mutex<VmTable> = Mutex::new(VmTable {
    t: GenTable::new(),
    by_id: BTreeMap::new(),
});

/// Smallest block the pool takes from the frame allocator (smaller scraps are left to it).
const MIN_EXTENT: u64 = 16 << 20;
/// Most separate blocks (the memory map of a real machine has a handful of large ranges).
const MAX_EXTENTS: usize = 16;
/// Kept out of the pool for page tables, EPT tables and stacks: `max(128 MiB, free / 16)`.
const FA_RESERVE_MIN: u64 = 128 << 20;

/// Carve the guest pool, `target` bytes in total, out of the frame allocator. Blocks are taken
/// largest first (the target, then halves of it while the allocator has no such run).
fn pool_build(target: u64) -> Result<GuestPool, VmxError> {
    let mut g = mem::MM.lock();
    let st = g.as_mut().ok_or(VmxError::OutOfMemory)?;
    let mut remaining = target & !(PAGE - 1);
    let mut want = remaining;
    let mut pool: Option<GuestPool> = None;
    let mut n = 0;
    while remaining >= MIN_EXTENT && want >= MIN_EXTENT && n < MAX_EXTENTS {
        match st.fa.alloc_contiguous((want / 4096) as usize, 512) {
            Ok(base) => {
                log::info!(
                    "guest page pool: block {} MiB at {:#x} ({} x 2 MiB pages)",
                    want >> 20,
                    base,
                    want / PAGE
                );
                match pool.as_mut() {
                    Some(p) => p.add_extent(base, want),
                    None => pool = Some(GuestPool::new(base, want)),
                }
                n += 1;
                remaining -= want;
                want = want.min(remaining);
            }
            Err(_) => want = (want / 2) & !(PAGE - 1),
        }
    }
    let pool = pool.ok_or(VmxError::OutOfMemory)?;
    log::info!(
        "guest page pool: {} MiB in {n} block(s), {} MiB of frames left to the hypervisor",
        (pool.stats().total as u64 * PAGE) >> 20,
        (st.fa.free_frames() as u64 * 4096) >> 20
    );
    Ok(pool)
}

/// Create the pool now (otherwise on first allocation, sized to 1 GiB): 3/4 of the free memory,
/// at most `max_mib`. Scenarios use this.
pub fn init_pool(max_mib: u64) -> Result<(), VmxError> {
    let pages = {
        let mut p = POOL.lock();
        if p.is_some() {
            return Ok(());
        }
        let free = mem::free_frames() as u64 * 4096;
        let pool = pool_build((free / 4 * 3).min(max_mib << 20))?;
        let n = pool.stats().total;
        *p = Some(pool);
        n
    };
    reserve_arena(pages);
    Ok(())
}

/// The production pool: all free memory but a reserve for the hypervisor's own frames (page
/// tables, EPT tables), or exactly `mib` MiB (`pool=`). Returns the size in MiB.
pub fn init_pool_auto(mib: Option<u64>) -> Result<u64, VmxError> {
    let pages = {
        let mut p = POOL.lock();
        if let Some(pool) = p.as_ref() {
            return Ok((pool.stats().total as u64 * PAGE) >> 20);
        }
        let free = mem::free_frames() as u64 * 4096;
        let target = match mib {
            Some(m) => (m << 20).min(free),
            None => free.saturating_sub((free / 16).max(FA_RESERVE_MIN)),
        };
        let pool = pool_build(target)?;
        let n = pool.stats().total;
        *p = Some(pool);
        n
    };
    reserve_arena(pages);
    Ok((pages as u64 * PAGE) >> 20)
}

/// Make room for the arena's chunk list (one entry per pool page at most) now that the pool exists.
fn reserve_arena(pool_pages: usize) {
    COW.lock().reserve(pool_pages);
}

/// Pool pages that can be handed out now (clean or dirty).
fn free_pages(p: &GuestPool) -> u64 {
    let s = p.stats();
    (s.clean + s.dirty) as u64
}

/// Allocate `pages` contiguous 2 MiB pages, zeroed. Refused if that would leave the pool unable
/// to cover the copy-on-write frames already promised to forks.
pub fn pool_alloc(pages: usize) -> Result<u64, VmxError> {
    init_pool(1024)?;
    let (base, dirty) = {
        let cow = COW.lock();
        let mut g = POOL.lock();
        let p = g.as_mut().ok_or(VmxError::OutOfMemory)?;
        if !cow.fits(free_pages(p).saturating_sub(pages as u64), 0) {
            log::info!(
                "pool: {pages} page(s) refused, {} free, {} frames promised to forks",
                free_pages(p),
                cow.stats().promised
            );
            return Err(VmxError::OutOfMemory);
        }
        p.alloc(pages).map_err(|_| {
            log::info!(
                "pool: no run of {pages} contiguous page(s) ({} free)",
                free_pages(p)
            );
            VmxError::OutOfMemory
        })?
    };
    for a in dirty {
        zero_page(a);
    }
    Ok(base)
}

/// Most host runs one VM's RAM may be made of (its translation table is searched on every
/// device-model access; the EPT does not grow with it).
pub const MAX_SEGMENTS: usize = 64;
/// Split point of guest RAM (`guest_low=`): the low region ends here at most, the rest goes above
/// 4 GiB.
static GUEST_LOW: AtomicU64 = AtomicU64::new(LOW_MAX_DEFAULT);
/// The management VM's low region is at least this big (kernel, initramfs and the daemon need it in one piece
/// below the MMIO hole).
pub const MGMT_LOW_MIN: u64 = 256 << 20;
/// Test knob (`guest_seg_max=`, feature `test-hooks` only): largest host run per VM, 0 = no limit.
static SEG_MAX_PAGES: AtomicU64 = AtomicU64::new(0);

/// Set the split point of guest RAM in MiB (`guest_low=`, validated by `fv_boot::config`;
/// clamped here as well because scenarios pass it unvalidated).
pub fn set_guest_low_mib(mib: u64) {
    let mib = mib.clamp(
        fv_boot::config::GUEST_LOW_MIN,
        fv_boot::config::GUEST_LOW_DEFAULT,
    ) & !1;
    GUEST_LOW.store(mib << 20, Ordering::Relaxed);
    log::info!("guest RAM above {mib} MiB goes above the 4 GiB MMIO hole");
}

/// The low region's limit for a new VM: the management VM keeps room for its kernel and initramfs.
pub fn low_max(privileged: bool) -> u64 {
    let l = GUEST_LOW.load(Ordering::Relaxed);
    if privileged {
        l.max(MGMT_LOW_MIN)
    } else {
        l
    }
}

/// Build every VM's RAM from runs of at most `mib` MiB, laid out in reverse host order so they
/// never merge (tests the multi-run paths without fragmenting the pool first).
#[cfg(feature = "test-hooks")]
pub fn set_guest_seg_max_mib(mib: u64) {
    SEG_MAX_PAGES.store((mib << 20) / PAGE, Ordering::Relaxed);
}

/// Guest RAM of `bytes` (a multiple of 2 MiB): the guest regions for split point `low_max`,
/// backed by at most [`MAX_SEGMENTS`] pool runs, zeroed. Refused like [`pool_alloc`].
pub fn pool_alloc_ram(bytes: u64, low_max: u64) -> Result<(GuestRamMap, RamBlocks), VmxError> {
    init_pool(1024)?;
    let pages = (bytes / PAGE) as usize;
    let seg_max = SEG_MAX_PAGES.load(Ordering::Relaxed) as usize;
    let (mut runs, dirty) = {
        let cow = COW.lock();
        let mut g = POOL.lock();
        let p = g.as_mut().ok_or(VmxError::OutOfMemory)?;
        if !cow.fits(free_pages(p).saturating_sub(pages as u64), 0) {
            log::info!(
                "pool: {pages} page(s) refused, {} free, {} frames promised to forks",
                free_pages(p),
                cow.stats().promised
            );
            return Err(VmxError::OutOfMemory);
        }
        let max_run = if seg_max == 0 { usize::MAX } else { seg_max };
        p.alloc_runs(pages, MAX_SEGMENTS, max_run).map_err(|_| {
            if free_pages(p) < pages as u64 {
                log::info!(
                    "pool: {pages} page(s) refused, only {} free",
                    free_pages(p)
                );
            } else {
                log::info!(
                    "pool: {pages} page(s) do not fit in {MAX_SEGMENTS} runs ({} free, largest run {})",
                    free_pages(p),
                    p.largest_run()
                );
            }
            VmxError::OutOfMemory
        })?
    };
    if seg_max != 0 {
        runs.reverse();
    }
    let blocks = RamBlocks::new(runs);
    for a in dirty {
        zero_page(a);
    }
    let byte_runs: Vec<(u64, u64)> = blocks
        .runs()
        .iter()
        .map(|&(b, n)| (b, n as u64 * PAGE))
        .collect();
    // the pool's runs are 2 MiB aligned and sum to `bytes`: only a bug makes this fail
    let map = GuestRamMap::build(&guest_regions(bytes, low_max), &byte_runs)
        .ok_or(VmxError::OutOfMemory)?;
    Ok((map, blocks))
}

/// Longest a VM_CREATE spends zeroing the pages its RAM will take (it zeroes at least one page per call). The
/// management VM's only vCPU stands still meanwhile: one long call froze its kernel for 22 s (a soft lockup) on a
/// loaded CI runner.
pub const ZERO_SLICE_US: u64 = 50_000;

/// Progress of the zeroing in slices for one VM_CREATE (the management VM issues one at a time): the
/// dirty pages left at the start and the slices so far.
static SLICED: spin::Mutex<(usize, u32)> = spin::Mutex::new((0, 0));

/// Zero the dirty pages that guest RAM of `bytes` would be made of now ([`pool_alloc_ram`] picks the same
/// pages), for at most `budget_us` (at least one page). True if none is left, so the allocation that follows
/// zeroes nothing in one piece; false if the caller must come back (`-EAGAIN` for VM_CREATE). A request that
/// does not fit is "ready": the allocation refuses it with the reason.
pub fn prezero_ram(bytes: u64, budget_us: u64) -> bool {
    if init_pool(1024).is_err() {
        return true;
    }
    let pages = (bytes / PAGE) as usize;
    let seg_max = SEG_MAX_PAGES.load(Ordering::Relaxed) as usize;
    let max_run = if seg_max == 0 { usize::MAX } else { seg_max };
    let plan = |g: &Option<GuestPool>| {
        g.as_ref()
            .and_then(|p| p.dirty_in_plan(pages, MAX_SEGMENTS, max_run).ok())
            .unwrap_or_default()
    };
    let dirty = plan(&POOL.lock());
    let mut sliced = SLICED.lock();
    if dirty.is_empty() {
        if sliced.1 > 0 {
            log::info!(
                "pool: {} page(s) for a new VM zeroed in {} slice(s) of at most {} ms",
                sliced.0,
                sliced.1,
                ZERO_SLICE_US / 1000
            );
        }
        *sliced = (0, 0);
        return true;
    }
    if sliced.1 == 0 {
        sliced.0 = dirty.len();
    }
    sliced.1 = sliced.1.saturating_add(1);
    let t0 = crate::time::now_us();
    for a in &dirty {
        // background zeroing may have taken it meanwhile: it ends up clean either way
        if !POOL.lock().as_mut().is_some_and(|p| p.claim(*a)) {
            continue;
        }
        zero_page(*a);
        if let Some(p) = POOL.lock().as_mut() {
            p.put_clean(*a);
        }
        if crate::time::now_us().saturating_sub(t0) >= budget_us {
            break;
        }
    }
    // another look: the last slice may have finished it (then the allocation goes ahead in this call)
    drop(sliced);
    if plan(&POOL.lock()).is_empty() {
        return prezero_ram(bytes, budget_us);
    }
    false
}

pub fn pool_free(base: u64, pages: usize) {
    if let Some(p) = POOL.lock().as_mut() {
        if p.free(base, pages).is_err() {
            log::error!("pool_free({base:#x}, {pages}) rejected");
        }
    }
}

/// The longest run of free pool pages (the largest RAM that fits in one host run).
pub fn pool_largest_run() -> usize {
    POOL.lock().as_ref().map_or(0, |p| p.largest_run())
}

pub fn pool_stats() -> Option<PoolStats> {
    POOL.lock().as_ref().map(|p| p.stats())
}

fn zero_page(a: u64) {
    // SAFETY: `a` is a 2 MiB page of the pool region (identity-mapped RAM) that the pool just
    // handed out exclusively to us (allocated-for-zeroing or in the zeroing state).
    unsafe { core::ptr::write_bytes(a as *mut u8, 0, PAGE as usize) };
}

/// Test knob (`pool_scrub=off`, feature `test-hooks` only): idle pCPUs leave dirty pool pages alone.
pub static POOL_SCRUB: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(true);

/// Background zeroing works in pieces of this size.
const ZERO_CHUNK: u64 = 16 << 10;
/// A piece that takes longer than this (hardware: a few microseconds) shows that an outer hypervisor first has to find memory for it.
/// That slows down every CPU of the machine, so zeroing is then paced: one CPU at a time, with pauses of [`ZERO_PAUSE`] times the time
/// a piece took. Without it a command in a sandbox took 13 s instead of 0.6 s until 4 GiB were zeroed (nested QEMU, 2026-12-30).
const ZERO_SLOW_US: u64 = 200;
const ZERO_PAUSE: u64 = 30;
/// Paced zeroing: no piece before this time.
static ZERO_NEXT_US: AtomicU64 = AtomicU64::new(0);

/// Zero one dirty pool page (called from every pCPU's idle time) in pieces, until it is done, `busy` says that there is something to
/// run, or zeroing is paced. An unfinished page goes back to the pool with its progress. Returns whether it did any work; if not, the
/// CPU may sleep.
pub fn zero_some(mut busy: impl FnMut() -> bool) -> bool {
    if !POOL_SCRUB.load(Ordering::Relaxed) {
        return false;
    }
    let mut start = crate::time::now_us();
    let next = ZERO_NEXT_US.load(Ordering::Relaxed);
    if start < next {
        return false;
    }
    // paced: whoever moves the time on is the only one, until it sets the real time below
    let paced = next != 0;
    let claim = start + 1_000_000;
    if paced
        && ZERO_NEXT_US
            .compare_exchange(next, claim, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
    {
        return false;
    }
    let Some((a, mut done)) = POOL.lock().as_mut().and_then(|p| p.take_dirty()) else {
        return false;
    };
    let resume = loop {
        // SAFETY: `[a + done, a + done + ZERO_CHUNK)` lies in a 2 MiB pool page (identity-mapped RAM) that the pool handed out to
        // us alone (state zeroing); `done < PAGE` holds here.
        unsafe { core::ptr::write_bytes((a + done) as *mut u8, 0, ZERO_CHUNK as usize) };
        done += ZERO_CHUNK;
        let end = crate::time::now_us();
        let took = end - start;
        if took > ZERO_SLOW_US {
            break Some(end + took * ZERO_PAUSE);
        }
        if done == PAGE || busy() {
            break paced.then_some(end);
        }
        start = crate::time::now_us();
    };
    if let Some(p) = POOL.lock().as_mut() {
        if done == PAGE {
            p.put_clean(a);
        } else {
            p.put_dirty(a, done);
        }
    }
    if let Some(t) = resume {
        ZERO_NEXT_US.store(t, Ordering::Relaxed);
    }
    true
}

static NEXT_ID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(1);

/// Reserve a VM id (the vswitch MAC and IP are derived from it before the VM exists).
pub fn next_id() -> u32 {
    NEXT_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
}

/// All live VMs.
pub fn all() -> Vec<Arc<Vm>> {
    VMS.lock().t.iter().map(|(_, v)| v.clone()).collect()
}

pub fn find(id: u32) -> Option<Arc<Vm>> {
    let g = VMS.lock();
    let h = *g.by_id.get(&id)?;
    g.t.get(h).cloned()
}

pub fn create_vm(prm: VmParams) -> Result<Arc<Vm>, VmxError> {
    create_vm_id(next_id(), prm)
}

/// Host frames (4 KiB) of the frame allocator that stay free beyond the EPT tables promised to the
/// forks (a fork's other tables, per-CPU structures of the next VM).
pub const FA_FORK_RESERVE: u64 = 1024;

/// Set the share of a template's RAM a fork may copy (`fork_cow=`, percent, 1..=100).
pub fn set_fork_cow_pct(pct: u32) {
    FORK_COW_PCT.store(pct.clamp(1, 100), Ordering::Relaxed);
}

/// What a fork of a template with `ram_bytes` of RAM is admitted with: the copy-on-write frames it
/// may take at most, and the worst case of EPT table frames it can add (one table page per 2 MiB
/// it splits, plus the upper levels).
fn fork_promise(ram_bytes: u64) -> (u64, u64) {
    let pct = FORK_COW_PCT.load(Ordering::Relaxed) as u64;
    let cap = (ram_bytes / 4096 * pct).div_ceil(100).max(16);
    (cap, ram_bytes.div_ceil(PAGE) + 8)
}

/// Promise a fork `cap` copy-on-write frames and `ept` table frames, or refuse: the pool (and the
/// chunks held for copying) must cover every open promise (`CowArena::fits`).
fn fork_admit(cap: u64, ept: u64) -> Result<(), VmxError> {
    let free_fa = mem::free_frames() as u64;
    let mut cow = COW.lock();
    let g = POOL.lock();
    let pages = g.as_ref().map_or(0, free_pages);
    let ept_open = EPT_PROMISED.load(Ordering::Relaxed);
    if !cow.fits(pages, cap) || free_fa < ept_open + ept + FA_FORK_RESERVE {
        log::info!(
            "fork refused: needs {cap} copy frames and {ept} table frames; pool pages free {pages}, promised {} frames, frame allocator {free_fa} free, {ept_open} promised",
            cow.stats().promised
        );
        return Err(VmxError::OutOfMemory);
    }
    cow.promise(cap);
    EPT_PROMISED.fetch_add(ept, Ordering::Relaxed);
    Ok(())
}

/// A fork that ended (or never started) gives back what it did not use.
pub fn fork_release(cap_unused: u64, ept: u64) {
    COW.lock().release_promise(cap_unused);
    EPT_PROMISED.fetch_sub(
        ept.min(EPT_PROMISED.load(Ordering::Relaxed)),
        Ordering::Relaxed,
    );
}

/// One frame for a fork's private copy (the fork promised and checked its cap). `None` only if
/// the pool cannot supply a chunk, which the promises rule out.
pub fn cow_frame() -> Option<u64> {
    let mut cow = COW.lock();
    let f = match cow.alloc_frame() {
        Some(f) => f,
        None => {
            // a pool page that is being zeroed in the background is back within microseconds
            let mut page = None;
            for _ in 0..1000 {
                page = POOL.lock().as_mut().and_then(|p| p.alloc(1).ok());
                if page.is_some() {
                    break;
                }
                core::hint::spin_loop();
            }
            // the chunk's old content is overwritten by the copy before the frame is mapped
            cow.add_chunk(page?.0);
            cow.alloc_frame()?
        }
    };
    cow.consumed();
    Some(f)
}

/// Return a private frame; `promised` = the fork can use it again (a copy that failed after the
/// frame was taken), so its promise is restored.
pub fn cow_free(frame: u64, promised: bool) {
    let mut cow = COW.lock();
    if promised {
        cow.promise(1);
    }
    match cow.free_frame(frame) {
        Ok(Some(chunk)) => {
            if let Some(p) = POOL.lock().as_mut() {
                let _ = p.free(chunk, 1);
            }
        }
        Ok(None) => {}
        Err(_) => log::error!("cow_free({frame:#x}) rejected"),
    }
}

pub fn cow_stats() -> CowStats {
    COW.lock().stats()
}

/// Heap kept free for the hypervisor itself (logging, tables, transient work) when admitting
/// VMs.
pub const HV_HEAP_RESERVE: usize = 8 << 20;

/// Admission (ADR-027): open a heap account with `limit` for VM `id` only if every live
/// VM can still reach its limit (plus what destroyed VMs still hold and the hypervisor reserve)
/// within the heap; then run `f` charged to it. The account is closed again if `f` fails.
/// While every VM stays below its limit (enforced after each exit), allocations cannot fail.
fn with_account(
    id: u32,
    limit: usize,
    f: impl FnOnce(u32) -> Result<Arc<Vm>, VmxError>,
) -> Result<Arc<Vm>, VmxError> {
    static ADMISSION: Mutex<()> = Mutex::new(());
    let acct = {
        let _one_at_a_time = ADMISSION.lock();
        let heap = mem::heap_stats().total;
        let c = account::ACCOUNTS.commitment();
        if !fv_mm::account::admits(c, limit, HV_HEAP_RESERVE, heap) {
            log::info!(
                "vm{id} refused: heap budget (live limits {} B, draining {} B, new {} B, reserve {} B, heap {} B)",
                c.limits, c.draining_bytes, limit, HV_HEAP_RESERVE, heap
            );
            return Err(VmxError::HeapBudget);
        }
        account::ACCOUNTS
            .open(id, limit)
            .ok_or(VmxError::HeapBudget)?
    };
    let r = {
        let _charge = account::charge_to(acct);
        f(acct)
    };
    if r.is_err() {
        account::ACCOUNTS.close(acct);
    }
    r
}

pub fn create_vm_id(id: u32, prm: VmParams) -> Result<Arc<Vm>, VmxError> {
    let limit = crate::vm::heap_limit(
        prm.vcpus,
        prm.console_cap,
        prm.net_port.is_some(),
        prm.privileged,
    );
    let vm = with_account(id, limit, |a| Vm::new(id, a, prm))?;
    let h = {
        let _hv = account::charge_to(account::HV); // the table outlives every VM
        VMS.lock().insert(vm.clone())
    };
    let regions: Vec<String> = vm
        .ram_map
        .regions()
        .iter()
        .map(|(g, l)| alloc::format!("{g:#x}+{}M", l >> 20))
        .collect();
    log::info!(
        "created vm{} (slot {} gen {}), RAM {} in {} host run(s)",
        vm.id,
        h.index,
        h.gen,
        regions.join(","),
        vm.ram_map.segments().len()
    );
    Ok(vm)
}

/// Fork a VM from a snapshot (copy-on-write RAM) and register it.
pub fn fork_vm(
    snap: &Arc<crate::snapshot::Snapshot>,
    owner: fv_hypercall::Owner,
    config: fv_hypercall::ConfigIn,
    net: Option<crate::vm::ForkNet>,
) -> Result<Arc<Vm>, VmxError> {
    let id = next_id();
    // copy-on-write takes pool memory later: the fork is admitted with a promise of how much it
    // may copy (a share of the template's RAM), and never takes more. Beyond the promise a fork
    // stops alone with VmFault::OutOfMemory; nobody else is affected.
    let (cap, ept) = fork_promise(snap.ram_size);
    fork_admit(cap, ept)?;
    // forks: one vCPU, default console, a NIC only with a port of its own
    let limit = crate::vm::heap_limit(1, crate::vm::DEFAULT_CONSOLE_CAP, net.is_some(), false);
    let vm = with_account(id, limit, |a| {
        Vm::new_fork(id, a, snap, (owner, config), (cap, ept), net)
    })
    .inspect_err(|_| fork_release(cap, ept))?;
    let h = {
        let _hv = account::charge_to(account::HV); // the table outlives every VM
        VMS.lock().insert(vm.clone())
    };
    log::debug!(
        "forked vm{} from vm{} (slot {} gen {})",
        vm.id,
        snap.template_id,
        h.index,
        h.gen
    );
    Ok(vm)
}

/// Destroy `vm` and drop it from the VM table. False if the VM refused (vCPUs still running or a
/// lifecycle operation in progress); it then stays in the table.
pub fn destroy_vm(vm: &Arc<Vm>) -> bool {
    if !vm.destroy() {
        return false;
    }
    let mut g = VMS.lock();
    if let Some(h) = g.by_id.get(&vm.id).copied() {
        if g.t.get(h).is_some_and(|v| Arc::ptr_eq(v, vm)) {
            g.t.remove(h);
            g.by_id.remove(&vm.id);
        }
    }
    true
}

pub fn vm_count() -> usize {
    VMS.lock().by_id.len()
}
