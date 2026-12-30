//! Per-VM heap accounting (ADR-027): the global allocator charges every allocation
//! to the account that is current on this CPU (`PerCpu::charge`); see `fv_mm::account` for the
//! table and the header layout. VM code paths switch the charge with [`charge_to`].

use core::alloc::{GlobalAlloc, Layout};
use core::sync::atomic::Ordering;
use fv_mm::account::{outer_layout, Accounts};
pub use fv_mm::account::{State, Usage, HV};

pub static ACCOUNTS: Accounts = Accounts::new();

/// The account allocations on this CPU are charged to right now.
pub fn current() -> u32 {
    crate::percpu::current().map_or(HV, |p| p.charge.load(Ordering::Relaxed))
}

/// Switch this CPU's charge to `id` without a guard (for hooks that switch repeatedly; the
/// caller restores the previous value from [`current`]).
pub fn set_current(id: u32) {
    if let Some(p) = crate::percpu::current() {
        p.charge.store(id, Ordering::Relaxed);
    }
}

/// Charge allocations on this CPU to `id` until the guard is dropped.
#[must_use]
pub struct ChargeGuard {
    prev: Option<u32>,
}

pub fn charge_to(id: u32) -> ChargeGuard {
    let prev = crate::percpu::current().map(|p| p.charge.swap(id, Ordering::Relaxed));
    ChargeGuard { prev }
}

impl Drop for ChargeGuard {
    fn drop(&mut self) {
        if let (Some(prev), Some(p)) = (self.prev, crate::percpu::current()) {
            p.charge.store(prev, Ordering::Relaxed);
        }
    }
}

pub fn usage(id: u32) -> Option<Usage> {
    ACCOUNTS.usage(id)
}

/// The allocator: talc underneath, a 16-byte header with the account id in front of every block.
pub(super) struct Accounted<A: GlobalAlloc + 'static>(pub &'static A);

// SAFETY: forwards to the inner allocator with an enlarged layout (`outer_layout`); the user
// pointer lies `off` bytes into the block, so the header and the user range never overlap and
// the user pointer keeps the requested alignment (`off` is a multiple of it).
unsafe impl<A: GlobalAlloc + 'static> GlobalAlloc for Accounted<A> {
    // SAFETY: GlobalAlloc contract; see the impl comment.
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let Some((outer, off)) = outer_layout(l) else {
            return core::ptr::null_mut();
        };
        // SAFETY: `outer` has a non-zero size (`off` >= 16).
        let p = unsafe { self.0.alloc(outer) };
        if p.is_null() {
            return p;
        }
        let id = current();
        ACCOUNTS.charge(id, outer.size());
        // SAFETY: `p + off` is inside the new block (size = user size + off); the u32 at
        // `user - 8` is inside the header part and 8-byte aligned (user is >= 16-aligned).
        unsafe {
            let user = p.add(off);
            (user.sub(8) as *mut u32).write(id);
            user
        }
    }

    // SAFETY: GlobalAlloc contract (`user` from `alloc` with layout `l`); see the impl comment.
    unsafe fn dealloc(&self, user: *mut u8, l: Layout) {
        let Some((outer, off)) = outer_layout(l) else {
            return;
        };
        // SAFETY: `user` came from `alloc` with the same layout, so the header and the block
        // start are where `alloc` put them.
        unsafe {
            let id = (user.sub(8) as *const u32).read();
            ACCOUNTS.uncharge(id, outer.size());
            self.0.dealloc(user.sub(off), outer)
        }
    }
}
