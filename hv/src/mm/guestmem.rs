//! Guest RAM backed by host physical memory (identity mapped in the hypervisor).
//!
//! A VM's RAM is described by a [`GuestRamMap`]: guest regions (low from GPA 0, high from 4 GiB)
//! backed by one or more runs of guest-pool pages ([`RamBlocks`], ADR-045). A *forked* VM (P1.10)
//! shares the template's runs read-only and copies 4 KiB pages on first write ([`CowMem`]); every
//! access through [`HostGuestMem`] — device models, hypercalls, instruction fetch — honours that.
//!
//! The fork's EPT is the only record of its private pages (a writable 4 KiB leaf outside the
//! shared block): copy-on-write costs host frames but no hypervisor heap (ADR-027).

use crate::mem::{Identity, MM};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use fv_arch::nospec::mask_lt;
use fv_mm::ramlayout::GuestRamMap;
use fv_mm::{Attrs, GuestMemError, GuestMemory, MemType, PageSize, PageTable};
use fv_vmx::ept::{eptp, EptFormat};
use spin::Mutex;

/// The guest-pool runs behind a VM's RAM (`(base, pages)`). Shared by the VM, its snapshot and
/// the forks; the last owner returns them to the pool.
pub struct RamBlocks {
    runs: Vec<(u64, usize)>,
}

impl RamBlocks {
    pub fn new(runs: Vec<(u64, usize)>) -> RamBlocks {
        RamBlocks { runs }
    }

    pub fn runs(&self) -> &[(u64, usize)] {
        &self.runs
    }
}

impl Drop for RamBlocks {
    fn drop(&mut self) {
        for &(base, pages) in &self.runs {
            crate::vmm::pool_free(base, pages);
        }
    }
}

/// A view on a VM's RAM, borrowed from the `Vm` (see `Vm::ram`).
#[derive(Clone, Copy)]
pub struct HostGuestMem<'a> {
    /// guest regions and the host memory (identity mapped) behind them
    pub map: &'a GuestRamMap,
    /// copy-on-write state of a forked VM
    pub cow: Option<&'a CowMem>,
}

/// Private pages of a forked VM on top of the shared template RAM.
pub struct CowMem {
    /// the template's RAM (shared, read-only for the fork)
    map: Arc<GuestRamMap>,
    /// non-owning handle on the fork's EPT; also the map guest page -> private frame
    ept: PageTable<EptFormat>,
    /// serialises copying and lookups against the EPT updates of `make_private`
    lock: Mutex<()>,
    /// private pages (= copies made)
    pub copied: AtomicU64,
    /// copies this fork may make at most (promised at admission, `vmm::fork_admit`)
    cap: u64,
    /// EPT table frames promised to the fork (returned at release)
    ept_need: u64,
}

const PAGE: u64 = 4096;

impl CowMem {
    /// Owned by the fork's `Vm`; [`CowMem::release`] returns the private frames at destroy.
    pub fn new(map: Arc<GuestRamMap>, ept_root: u64, cap: u64, ept_need: u64) -> CowMem {
        CowMem {
            map,
            ept: PageTable::at_root(ept_root),
            lock: Mutex::new(()),
            copied: AtomicU64::new(0),
            cap,
            ept_need,
        }
    }

    /// Copies this fork may make at most.
    pub fn cap(&self) -> u64 {
        self.cap
    }

    pub fn private_pages(&self) -> usize {
        self.copied.load(Ordering::Relaxed) as usize
    }

    /// Host frame currently backing guest `page` (in RAM): the private copy if the EPT maps one,
    /// else the shared template page.
    fn frame_of(&self, page: u64) -> Result<u64, GuestMemError> {
        let _l = self.lock.lock();
        match self.private_frame(page) {
            Some(f) => Ok(f),
            None => self.shared_frame(page),
        }
    }

    /// The template's frame behind guest `page`.
    fn shared_frame(&self, page: u64) -> Result<u64, GuestMemError> {
        translate(&self.map, page)
    }

    /// The private frame of `page`, if it has one (caller holds `lock`).
    fn private_frame(&self, page: u64) -> Option<u64> {
        match self.ept.translate(&Identity, page) {
            Some((pa, a)) if a.write && !self.map.is_backing(pa) => Some(pa & !(PAGE - 1)),
            _ => None,
        }
    }

    /// Give the guest page containing `gpa` its own copy (idempotent) and map it writable.
    pub fn make_private(&self, gpa: u64) -> Result<(), GuestMemError> {
        let page = gpa & !(PAGE - 1);
        let src = self.shared_frame(page)?;
        let _l = self.lock.lock();
        if self.private_frame(page).is_some() {
            return Ok(());
        }
        // beyond its promise a fork gets nothing: it stops alone, everybody else keeps their memory
        if self.copied.load(Ordering::Relaxed) >= self.cap {
            return Err(GuestMemError::OutOfRange);
        }
        let frame = crate::vmm::cow_frame().ok_or(GuestMemError::OutOfRange)?;
        let mut g = MM.lock();
        let Some(st) = g.as_mut() else {
            crate::vmm::cow_free(frame, true);
            return Err(GuestMemError::OutOfRange);
        };
        // SAFETY: `frame` is a fresh 4 KiB frame in identity-mapped RAM, the source page lies in
        // the shared template RAM (`shared_frame` translated it).
        unsafe {
            core::ptr::copy_nonoverlapping(src as *const u8, frame as *mut u8, PAGE as usize)
        };
        let rwx = Attrs {
            read: true,
            write: true,
            exec: true,
            user: false,
            mem: MemType::WriteBack,
        };
        if self
            .ept
            .map(
                &mut Identity,
                &mut st.fa,
                page,
                frame,
                PageSize::Size4K,
                rwx,
            )
            .is_err()
        {
            crate::vmm::cow_free(frame, true);
            return Err(GuestMemError::OutOfRange);
        }
        self.copied.fetch_add(1, Ordering::Relaxed);
        drop(g);
        // stale read-only translations of this page (this CPU; the fork runs on one pCPU)
        if crate::percpu::current().is_some_and(|p| p.vmxon_pa.load(Ordering::Acquire) != 0) {
            crate::vmx::invept(1, eptp(self.ept.root, false));
        }
        Ok(())
    }

    /// Return every private frame (VM destroyed).
    pub fn release(&self) {
        let _l = self.lock.lock();
        let used = self.copied.load(Ordering::Relaxed);
        let mut g = MM.lock();
        if let Some(_st) = g.as_mut() {
            // the EPT tables themselves are freed by `Vm::destroy` afterwards
            // private = writable 4 KiB leaf inside guest RAM backed outside the shared runs
            // (identity-mapped MMIO is never a private frame)
            let map = &self.map;
            self.ept.for_each_leaf(&Identity, &mut |va, pa, size, a| {
                if map.contains(va, 1) && size == PageSize::Size4K && a.write && !map.is_backing(pa)
                {
                    crate::vmm::cow_free(pa, false);
                }
            });
        }
        self.copied.store(0, Ordering::Relaxed);
        // what the fork did not use of its promises goes back
        crate::vmm::fork_release(self.cap.saturating_sub(used), self.ept_need);
    }
}

/// Host address of the piece `(segment i, offset off, n bytes)` of `map` (as handed out by
/// `GuestRamMap::chunks` or `find`). Spectre v1 (I12): segment index and offset are guest-derived;
/// a mispredicted bounds check must not reach host memory outside the guest's runs, so both are
/// masked (the speculative path sees segment 0, offset 0).
fn host_addr(map: &GuestRamMap, i: usize, off: u64, n: u64) -> u64 {
    let segs = map.segments();
    let i = i & mask_lt(i as u64, segs.len() as u64) as usize;
    let s = &segs[i];
    let off = off & mask_lt(off.saturating_add(n), s.len.saturating_add(1));
    s.hpa + off
}

/// Host address of the RAM byte at `gpa` (masked as in [`host_addr`]).
fn translate(map: &GuestRamMap, gpa: u64) -> Result<u64, GuestMemError> {
    let i = map.find(gpa).ok_or(GuestMemError::OutOfRange)?;
    Ok(host_addr(map, i, gpa - map.segments()[i].gpa, 1))
}

impl GuestMemory for HostGuestMem<'_> {
    fn size(&self) -> u64 {
        self.map.span_end()
    }
    fn regions(&self) -> Vec<(u64, u64)> {
        self.map.regions()
    }
    fn read(&self, gpa: u64, buf: &mut [u8]) -> Result<(), GuestMemError> {
        match self.cow {
            None => {
                let dst = buf.as_mut_ptr();
                self.map.chunks(gpa, buf.len() as u64, |i, off, at, n| {
                    let src = host_addr(self.map, i, off, n);
                    // SAFETY: `chunks` checked the whole range is guest RAM; the piece lies in
                    // one run the VM owns (identity mapped RW) and `at + n <= buf.len()`.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            src as *const u8,
                            dst.add(at as usize),
                            n as usize,
                        )
                    };
                })
            }
            Some(c) => {
                if !self.map.contains(gpa, buf.len() as u64) {
                    return Err(GuestMemError::OutOfRange);
                }
                let mut done = 0usize;
                while done < buf.len() {
                    let a = gpa + done as u64;
                    let page = a & !(PAGE - 1);
                    let n = ((PAGE - (a - page)) as usize).min(buf.len() - done);
                    let src = c.frame_of(page)? + (a - page);
                    // SAFETY: `src` is inside either a shared template page or a private frame.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            src as *const u8,
                            buf[done..].as_mut_ptr(),
                            n,
                        )
                    };
                    done += n;
                }
                Ok(())
            }
        }
    }
    fn write(&mut self, gpa: u64, data: &[u8]) -> Result<(), GuestMemError> {
        match self.cow {
            None => {
                let src = data.as_ptr();
                self.map.chunks(gpa, data.len() as u64, |i, off, at, n| {
                    let dst = host_addr(self.map, i, off, n);
                    // SAFETY: as in `read`.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            src.add(at as usize),
                            dst as *mut u8,
                            n as usize,
                        )
                    };
                })
            }
            Some(c) => {
                if !self.map.contains(gpa, data.len() as u64) {
                    return Err(GuestMemError::OutOfRange);
                }
                let mut done = 0usize;
                while done < data.len() {
                    let a = gpa + done as u64;
                    let page = a & !(PAGE - 1);
                    let n = ((PAGE - (a - page)) as usize).min(data.len() - done);
                    c.make_private(page)?;
                    let dst = c.frame_of(page)? + (a - page);
                    // SAFETY: `dst` lies in the private frame created above.
                    unsafe {
                        core::ptr::copy_nonoverlapping(data[done..].as_ptr(), dst as *mut u8, n)
                    };
                    done += n;
                }
                Ok(())
            }
        }
    }
}
