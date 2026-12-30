//! RAM log ring that can survive a warm reset (the previous boot's log is recovered at start).
//! Pure ring logic lives in `fv-logring`; this file finds/claims the memory and does the raw
//! accesses. The previous log is served to the management VM through `LOG_READ`.

use alloc::vec::Vec;
use fv_boot::args::RingCfg;
use fv_log::Sink;
use fv_logring::Ring;
use spin::Mutex;
use uefi::boot::{self, AllocateType, MemoryType};
use uefi::mem::memory_map::MemoryMap;

pub const RING_BYTES: usize = 1 << 20;
/// 4.5 GiB: inside RAM on the lab boxes (8-32 GiB), above the guest page pool's usual spot.
pub const DEFAULT_ADDR: u64 = 0x1_2000_0000;

struct Region {
    ptr: *mut u8,
    len: usize,
}
// SAFETY: the region is plain RAM owned by the ring; all access goes through the `CUR` mutex.
unsafe impl Send for Region {}

static CUR: Mutex<Option<Region>> = Mutex::new(None);
struct Prev {
    seq: u32,
    data: Vec<u8>,
}
static PREV: Mutex<Option<Prev>> = Mutex::new(None);
/// Consecutive host crashes the previous boots ended in (carried over from the recovered ring), and
/// the crash record that last one left.
static CRASHES: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// Status line of `init`, logged once the sinks (screen, ring) are set up.
static INIT_MSG: Mutex<Option<alloc::string::String>> = Mutex::new(None);

pub fn take_init_message() -> Option<alloc::string::String> {
    INIT_MSG.lock().take()
}

fn region_slice(r: &Region) -> &'static mut [u8] {
    // SAFETY: `ptr..ptr+len` was allocated (or verified as RAM) by `init` and is identity-mapped
    // in the UEFI tables and, being LOADER_DATA, in the hypervisor's own page tables.
    unsafe { core::slice::from_raw_parts_mut(r.ptr, r.len) }
}

fn with_ring<T>(f: impl FnOnce(&mut Ring) -> T) -> Option<T> {
    let g = CUR.try_lock()?;
    let r = g.as_ref()?;
    let mut ring = Ring::attach(region_slice(r))?;
    Some(f(&mut ring))
}

pub struct RingSink;
pub static SINK: RingSink = RingSink;
/// Push cache lines out to DRAM: a warm reset does not write caches back, so without this the most
/// recent log lines would be missing from the next boot's copy (seen on the lab box: the recovered
/// log lost its last ~1 KiB and ended mid-line).
fn clflush_range(ptr: *const u8, len: usize) {
    let mut a = (ptr as usize) & !63;
    let end = ptr as usize + len;
    while a < end {
        // SAFETY: CLFLUSH of an address inside the ring region (mapped, WB); it has no other effect.
        unsafe { core::arch::x86_64::_mm_clflush(a as *const u8) };
        a += 64;
    }
    // SAFETY: MFENCE orders the flushes; no preconditions.
    unsafe { core::arch::x86_64::_mm_mfence() };
}

impl Sink for RingSink {
    fn write_str(&self, s: &str) {
        let Some(g) = CUR.try_lock() else { return };
        let Some(r) = g.as_ref() else { return };
        let mem = region_slice(r);
        let base = mem.as_ptr();
        let Some(mut ring) = Ring::attach(mem) else {
            return;
        };
        let (cap, before) = (ring.cap() as usize, ring.written());
        ring.append(s.as_bytes());
        // header line + the (possibly wrapped) data lines just written
        let n = s.len().min(cap);
        let skip = s.len() - n;
        let first = (before as usize + skip) % cap;
        clflush_range(base, fv_logring::HEADER);
        // SAFETY: `HEADER + first` stays inside the region (first < cap).
        let at = unsafe { base.add(fv_logring::HEADER + first) };
        let head = n.min(cap - first);
        clflush_range(at, head);
        if n > head {
            // SAFETY: wrapped part starts right after the header.
            clflush_range(unsafe { base.add(fv_logring::HEADER) }, n - head);
        }
    }
    fn enabled(&self) -> bool {
        CUR.try_lock().map(|g| g.is_some()).unwrap_or(true)
    }
}

pub fn active() -> bool {
    CUR.try_lock().map(|g| g.is_some()).unwrap_or(true)
}

/// Memory type of the single memory-map descriptor that contains `[addr, addr+len)`.
fn type_at(addr: u64, len: u64) -> Option<MemoryType> {
    let map = boot::memory_map(MemoryType::LOADER_DATA).ok()?;
    map.entries()
        .find(|d| addr >= d.phys_start && addr + len <= d.phys_start + d.page_count * 4096)
        .map(|d| d.ty)
}

/// Recover the previous boot's ring (if any) and start a new one. Call after the heap exists and
/// before the first interesting log line.
pub fn init(cfg: RingCfg) {
    let want = match cfg {
        RingCfg::Off => return,
        RingCfg::Default => DEFAULT_ADDR,
        RingCfg::Addr(a) => a & !0xFFF,
    };
    let len = RING_BYTES as u64;
    let ty = type_at(want, len);
    let mut seq = 1u32;
    if matches!(
        ty,
        Some(
            MemoryType::CONVENTIONAL
                | MemoryType::LOADER_DATA
                | MemoryType::BOOT_SERVICES_DATA
                | MemoryType::BOOT_SERVICES_CODE
        )
    ) {
        let old = Region {
            ptr: want as *mut u8,
            len: RING_BYTES,
        };
        if let Some(r) = Ring::attach(region_slice(&old)) {
            let mut data = alloc::vec![0u8; r.cap() as usize];
            let (_, n) = r.read(0, &mut data);
            data.truncate(n);
            seq = r.boot_seq().wrapping_add(1);
            let (crashed, n) = r.crash_state();
            CRASHES.store(
                if crashed { n } else { 0 },
                core::sync::atomic::Ordering::Relaxed,
            );
            *PREV.lock() = Some(Prev {
                seq: r.boot_seq(),
                data,
            });
        }
    }
    let pages = RING_BYTES / 4096;
    let claimed = if ty == Some(MemoryType::CONVENTIONAL) {
        boot::allocate_pages(AllocateType::Address(want), MemoryType::LOADER_DATA, pages).ok()
    } else {
        None
    };
    let (base, fixed) = match claimed {
        Some(p) => (p.as_ptr(), true),
        None => {
            match boot::allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, pages) {
                Ok(p) => (p.as_ptr(), false),
                Err(_) => return,
            }
        }
    };
    let region = Region {
        ptr: base,
        len: RING_BYTES,
    };
    let Some(mut ring) = Ring::init(region_slice(&region), seq) else {
        return;
    };
    ring.set_crash_state(false, CRASHES.load(core::sync::atomic::Ordering::Relaxed));
    *CUR.lock() = Some(region);
    let prev = PREV.lock().as_ref().map(|p| (p.seq, p.data.len()));
    *INIT_MSG.lock() = Some(alloc::format!(
        "logring: {} KiB at {:#x} ({}), boot #{seq}, previous boot log: {}",
        RING_BYTES >> 10,
        base as u64,
        if fixed {
            "requested address"
        } else {
            "fallback, will not be found next boot"
        },
        match prev {
            Some((s, n)) => alloc::format!("{n} bytes from boot #{s}"),
            None => alloc::string::String::from("none found"),
        }
    ));
}

/// The previous boot's log as text (None if no ring was recovered).
pub fn prev_text() -> Option<alloc::string::String> {
    let g = PREV.lock();
    let p = g.as_ref()?;
    Some(alloc::string::String::from_utf8_lossy(&p.data).into_owned())
}

/// `LOG_READ` backend: `(start offset, total length, bytes copied)`.
pub fn read(which: u64, offset: u64, out: &mut [u8]) -> Option<(u64, u64, usize)> {
    match which {
        fv_hypercall::LOG_CUR => with_ring(|r| {
            let (s, n) = r.read(offset, out);
            (s, r.written(), n)
        }),
        fv_hypercall::LOG_PREV => {
            let g = PREV.lock();
            let p = g.as_ref()?;
            let start = (offset as usize).min(p.data.len());
            let n = (p.data.len() - start).min(out.len());
            out[..n].copy_from_slice(&p.data[start..start + n]);
            Some((start as u64, p.data.len() as u64, n))
        }
        _ => None,
    }
}

/// What the recovered ring says about earlier host crashes: `(consecutive crashes, previous boot
/// number, last `FV-CRASH:` record of the previous boot)`.
pub fn crash_info() -> (u32, u32, Option<alloc::string::String>) {
    let n = CRASHES.load(core::sync::atomic::Ordering::Relaxed);
    let g = PREV.lock();
    let seq = g.as_ref().map_or(0, |p| p.seq);
    let last = g.as_ref().and_then(|p| {
        let text = alloc::string::String::from_utf8_lossy(&p.data);
        fv_logring::last_crash_line(&text).map(alloc::string::String::from)
    });
    (n, seq, last)
}

fn flush_header(r: &Region) {
    clflush_range(r.ptr, fv_logring::HEADER);
}

/// This boot ended in a host crash (`fatal_stop`): count it so that the next boot sees it.
/// Never blocks: the ring lock was released by `unlock_for_fatal`.
pub fn record_crash() {
    let Some(g) = CUR.try_lock() else { return };
    let Some(r) = g.as_ref() else { return };
    if let Some(mut ring) = Ring::attach(region_slice(r)) {
        let n = CRASHES.load(core::sync::atomic::Ordering::Relaxed);
        ring.set_crash_state(true, n.saturating_add(1));
        flush_header(r);
    }
}

/// The boot was healthy for long enough (or the operator asked): forget earlier crashes.
pub fn clear_crashes() {
    CRASHES.store(0, core::sync::atomic::Ordering::Relaxed);
    if let Some(g) = CUR.try_lock() {
        if let Some(r) = g.as_ref() {
            if let Some(mut ring) = Ring::attach(region_slice(r)) {
                ring.set_crash_state(false, 0);
                flush_header(r);
            }
        }
    }
}

/// Fatal path: every other CPU is parked, so a ring lock they held will never be released.
pub fn unlock_for_fatal() {
    // SAFETY: only called by `fatal_stop` after the other CPUs were stopped (or given up on); the
    // CPU that calls it never returns to code that could still hold the guard.
    unsafe { CUR.force_unlock() };
}
