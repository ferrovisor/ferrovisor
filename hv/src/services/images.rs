//! Image objects (ADR-048): kernels, initramfs and later disks live in the hypervisor,
//! uploaded in small pieces by the management VM (`IMG_CREATE`, `IMG_WRITE`, `IMG_SEAL`) and named by
//! `VM_CREATE`. An image is one run of guest-pool pages; it is written front to back, immutable once
//! sealed, shared by `Arc` (a VM that was created from it keeps it, `IMG_DELETE` only unlinks) and its
//! pages go back to the pool when the last reference is dropped. All images together are limited by a
//! budget (a quarter of the pool). RAM images: gone at a host reset, the client uploads again.
// guest-chosen offsets and lengths: no unchecked arithmetic (ADR-035)
#![warn(clippy::arithmetic_side_effects)]

use crate::vm::Vm;
use crate::vmm;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use fv_hypercall::{img_name_ok, Errno, ImgStatus, IMG_NAME_MAX, IMG_WRITE_MAX};
use fv_mm::GuestMemory;
use spin::Mutex;

/// Largest single image.
pub const MAX_IMAGE_BYTES: u64 = 1 << 30;
/// Pool pages assumed before the pool exists (the scenario default pool is 1 GiB).
const DEFAULT_POOL_PAGES: usize = 512;

pub struct Image {
    pub id: u32,
    name: String,
    size: usize,
    base: u64,
    pages: usize,
    /// `(bytes written, sealed)`
    st: Mutex<(usize, bool)>,
}

impl Image {
    pub fn size(&self) -> usize {
        self.size
    }
    fn pool_bytes(&self) -> u64 {
        (self.pages as u64).saturating_mul(fv_mm::pool::PAGE)
    }

    /// The image bytes; only a sealed image can be read (nothing writes it any more).
    pub fn as_slice(&self) -> Option<&[u8]> {
        if !self.st.lock().1 {
            return None;
        }
        // SAFETY: `base` is the start of `pages` contiguous 2 MiB pool pages that this image owns until
        // it is dropped; `size` fits in them; a sealed image is never written again.
        Some(unsafe { core::slice::from_raw_parts(self.base as *const u8, self.size) })
    }

    fn status(&self) -> ImgStatus {
        let (written, sealed) = *self.st.lock();
        let mut name = [0u8; IMG_NAME_MAX];
        let n = self.name.len().min(IMG_NAME_MAX);
        name[..n].copy_from_slice(&self.name.as_bytes()[..n]);
        ImgStatus {
            id: self.id,
            state: if sealed {
                ImgStatus::SEALED
            } else {
                ImgStatus::WRITING
            },
            size: self.size as u64,
            written: written as u64,
            name_len: n as u32,
            name,
        }
    }
}

impl Drop for Image {
    fn drop(&mut self) {
        vmm::pool_free(self.base, self.pages);
    }
}

static TABLE: Mutex<Vec<Arc<Image>>> = Mutex::new(Vec::new());
static NEXT_ID: AtomicU32 = AtomicU32::new(1);

fn budget_bytes() -> u64 {
    let pages = vmm::pool_stats().map_or(DEFAULT_POOL_PAGES, |p| p.total);
    (pages as u64 / 4).saturating_mul(fv_mm::pool::PAGE)
}

/// `IMG_CREATE`: a new image of `size` bytes named `name`.
pub fn create(name: &[u8], size: u64) -> Result<u32, Errno> {
    if !img_name_ok(name) {
        return Err(Errno::Inval);
    }
    if size == 0 {
        return Err(Errno::Inval);
    }
    if size > MAX_IMAGE_BYTES {
        return Err(Errno::TooBig);
    }
    let name = String::from_utf8(name.to_vec()).map_err(|_| Errno::Inval)?;
    let pages = (size as usize).div_ceil(fv_mm::pool::PAGE as usize);
    // the table outlives every VM: its growth is the hypervisor's
    let _hv = crate::account::charge_to(crate::account::HV);
    let mut t = TABLE.lock();
    if t.iter().any(|i| i.name == name) {
        return Err(Errno::Busy);
    }
    let held: u64 = t.iter().map(|i| i.pool_bytes()).sum();
    let want = (pages as u64).saturating_mul(fv_mm::pool::PAGE);
    if held.saturating_add(want) > budget_bytes() {
        log::info!(
            "images: {name} ({size} B) refused: budget {} B, {held} B held",
            budget_bytes()
        );
        return Err(Errno::NoMem);
    }
    let base = vmm::pool_alloc(pages).map_err(|_| Errno::NoMem)?;
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    t.push(Arc::new(Image {
        id,
        name,
        size: size as usize,
        base,
        pages,
        st: Mutex::new((0, false)),
    }));
    Ok(id)
}

fn find(id: u32) -> Option<Arc<Image>> {
    TABLE.lock().iter().find(|i| i.id == id).cloned()
}

/// A sealed image by id, for `VM_CREATE`.
pub fn sealed(id: u32) -> Result<Arc<Image>, Errno> {
    let i = find(id).ok_or(Errno::NoEnt)?;
    if !i.st.lock().1 {
        return Err(Errno::Busy);
    }
    Ok(i)
}

/// `IMG_WRITE`: `len` bytes from the caller's memory at `gpa` to `offset`, which must be the number of
/// bytes written so far.
pub fn write(caller: &Vm, id: u32, offset: u64, gpa: u64, len: u64) -> Result<(), Errno> {
    if len == 0 || len > IMG_WRITE_MAX as u64 {
        return Err(Errno::TooBig);
    }
    let img = find(id).ok_or(Errno::NoEnt)?;
    let mut st = img.st.lock();
    if st.1 || offset != st.0 as u64 {
        return Err(Errno::Inval);
    }
    let end = st.0.checked_add(len as usize).ok_or(Errno::Inval)?;
    if end > img.size {
        return Err(Errno::TooBig);
    }
    // SAFETY: the image owns `pages` pool pages from `base`; `st.0..end` lies inside `size`; nothing else
    // writes an unsealed image (the state lock is held) and nothing reads it before the seal.
    let dst =
        unsafe { core::slice::from_raw_parts_mut((img.base as *mut u8).add(st.0), len as usize) };
    caller.ram().read(gpa, dst).map_err(|_| Errno::Fault)?;
    st.0 = end;
    Ok(())
}

/// `IMG_SEAL`: complete and immutable.
pub fn seal(id: u32) -> Result<(), Errno> {
    let img = find(id).ok_or(Errno::NoEnt)?;
    let mut st = img.st.lock();
    if st.1 || st.0 != img.size {
        return Err(Errno::Inval);
    }
    st.1 = true;
    Ok(())
}

/// `IMG_DELETE`: unlink; the pages return to the pool with the last reference.
pub fn delete(id: u32) -> Result<(), Errno> {
    let mut t = TABLE.lock();
    let at = t.iter().position(|i| i.id == id).ok_or(Errno::NoEnt)?;
    let img = t.remove(at);
    drop(t);
    drop(img);
    Ok(())
}

/// Up to `max` records with an id above `after`, in id order.
pub fn list(after: u32, max: usize) -> Vec<ImgStatus> {
    let t = TABLE.lock();
    let mut v: Vec<ImgStatus> = t
        .iter()
        .filter(|i| i.id > after)
        .map(|i| i.status())
        .collect();
    v.sort_by_key(|s| s.id);
    v.truncate(max);
    v
}

/// Bytes of pool memory all images hold.
pub fn held_bytes() -> u64 {
    TABLE.lock().iter().map(|i| i.pool_bytes()).sum()
}

/// Number of images (scenario checks).
pub fn count() -> usize {
    TABLE.lock().len()
}

/// Drop every image (scenarios clean up what a hostile guest created).
pub fn clear() {
    let all: Vec<Arc<Image>> = core::mem::take(&mut *TABLE.lock());
    drop(all);
}
