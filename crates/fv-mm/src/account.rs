//! Per-VM heap accounting (ADR-027): a fixed table of accounts that the hypervisor's
//! allocator charges every allocation to, and the header layout that records the account inside
//! each allocation. Lock-free and allocation-free (it is called from inside the allocator).
//!
//! Account 0 is the hypervisor itself. A VM gets an account at creation ([`Accounts::open`]); at
//! destroy the account is closed ([`Accounts::close`]) and becomes free again once the last byte
//! charged to it was freed. An account that stays `Draining` is a leak with a known owner.

use core::alloc::Layout;
use core::sync::atomic::{AtomicU32, AtomicU8, AtomicUsize, Ordering};

/// Number of accounts (hypervisor + VMs). Also the upper bound for live and draining VMs.
pub const MAX_ACCOUNTS: usize = 1024;
/// The hypervisor's own account.
pub const HV: u32 = 0;
/// Bytes in front of every allocation: `account: u32` in the last 8 bytes before the pointer.
pub const HEADER: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum State {
    Free = 0,
    Live = 1,
    /// owner destroyed, allocations still outstanding
    Draining = 2,
}

/// Snapshot of one account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Usage {
    pub state: State,
    /// VM id of the owner (0 for the hypervisor)
    pub owner: u32,
    /// bytes in live allocations, including headers
    pub bytes: usize,
    pub allocs: usize,
    pub peak: usize,
    /// soft limit (usize::MAX = none); enforced by the owner's run loop
    pub limit: usize,
}

struct Account {
    state: AtomicU8,
    owner: AtomicU32,
    bytes: AtomicUsize,
    allocs: AtomicUsize,
    peak: AtomicUsize,
    limit: AtomicUsize,
}

impl Account {
    const fn new() -> Self {
        Account {
            state: AtomicU8::new(State::Free as u8),
            owner: AtomicU32::new(0),
            bytes: AtomicUsize::new(0),
            allocs: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            limit: AtomicUsize::new(usize::MAX),
        }
    }
}

/// See [`Accounts::commitment`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Commitment {
    pub live: usize,
    pub draining: usize,
    /// sum of the live VM accounts' limits
    pub limits: usize,
    /// bytes still held by draining accounts
    pub draining_bytes: usize,
}

/// Admission rule: a new VM with `limit` fits if every live VM can reach its limit, draining
/// memory stays, and `reserve` bytes remain for the hypervisor itself.
pub fn admits(c: Commitment, limit: usize, reserve: usize, heap: usize) -> bool {
    c.limits
        .saturating_add(c.draining_bytes)
        .saturating_add(limit)
        .saturating_add(reserve)
        <= heap
}

pub struct Accounts {
    a: [Account; MAX_ACCOUNTS],
}

fn state_of(v: u8) -> State {
    match v {
        1 => State::Live,
        2 => State::Draining,
        _ => State::Free,
    }
}

impl Default for Accounts {
    fn default() -> Self {
        Self::new()
    }
}

impl Accounts {
    /// All free except the hypervisor's account, which is always live.
    pub const fn new() -> Self {
        // array-repeat initialiser for a non-Copy element: every copy is a fresh account
        #[allow(clippy::declare_interior_mutable_const)]
        const A: Account = Account::new();
        let mut a = [A; MAX_ACCOUNTS];
        a[HV as usize].state = AtomicU8::new(State::Live as u8);
        Accounts { a }
    }

    /// Take a free account for VM `owner` with a soft `limit`. `None` when all are in use.
    pub fn open(&self, owner: u32, limit: usize) -> Option<u32> {
        for (i, a) in self.a.iter().enumerate().skip(1) {
            // a slot freed while a stray charge raced with it keeps bytes != 0: skip it
            if a.bytes.load(Ordering::Acquire) != 0 {
                continue;
            }
            if a.state
                .compare_exchange(
                    State::Free as u8,
                    State::Live as u8,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                )
                .is_ok()
            {
                a.owner.store(owner, Ordering::Relaxed);
                a.allocs.store(0, Ordering::Relaxed);
                a.peak.store(0, Ordering::Relaxed);
                a.limit.store(limit, Ordering::Relaxed);
                return Some(i as u32);
            }
        }
        None
    }

    /// The owner is gone: free the account now if it holds nothing, else when it drains.
    pub fn close(&self, id: u32) {
        let Some(a) = self.slot(id) else { return };
        if id == HV {
            return;
        }
        if a.state
            .compare_exchange(
                State::Live as u8,
                State::Draining as u8,
                Ordering::AcqRel,
                Ordering::Relaxed,
            )
            .is_ok()
        {
            self.maybe_free(a);
        }
    }

    fn maybe_free(&self, a: &Account) {
        if a.bytes.load(Ordering::Acquire) == 0 {
            let _ = a.state.compare_exchange(
                State::Draining as u8,
                State::Free as u8,
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
        }
    }

    fn slot(&self, id: u32) -> Option<&Account> {
        self.a.get(id as usize)
    }

    /// Record an allocation of `size` bytes. Unknown ids are charged to the hypervisor.
    pub fn charge(&self, id: u32, size: usize) {
        let a = self.slot(id).unwrap_or(&self.a[HV as usize]);
        let now = a.bytes.fetch_add(size, Ordering::AcqRel) + size;
        a.allocs.fetch_add(1, Ordering::Relaxed);
        a.peak.fetch_max(now, Ordering::Relaxed);
    }

    /// Record the release of an allocation charged to `id`.
    pub fn uncharge(&self, id: u32, size: usize) {
        let a = self.slot(id).unwrap_or(&self.a[HV as usize]);
        a.bytes.fetch_sub(size, Ordering::AcqRel);
        a.allocs.fetch_sub(1, Ordering::Relaxed);
        if a.state.load(Ordering::Acquire) == State::Draining as u8 {
            self.maybe_free(a);
        }
    }

    pub fn set_limit(&self, id: u32, limit: usize) {
        if let Some(a) = self.slot(id) {
            a.limit.store(limit, Ordering::Relaxed);
        }
    }

    /// Whether `id` holds more than its limit.
    pub fn over_limit(&self, id: u32) -> bool {
        self.slot(id)
            .is_some_and(|a| a.bytes.load(Ordering::Relaxed) > a.limit.load(Ordering::Relaxed))
    }

    pub fn usage(&self, id: u32) -> Option<Usage> {
        let a = self.slot(id)?;
        Some(Usage {
            state: state_of(a.state.load(Ordering::Acquire)),
            owner: a.owner.load(Ordering::Relaxed),
            bytes: a.bytes.load(Ordering::Relaxed),
            allocs: a.allocs.load(Ordering::Relaxed),
            peak: a.peak.load(Ordering::Relaxed),
            limit: a.limit.load(Ordering::Relaxed),
        })
    }

    /// (live VM accounts, draining accounts, sum of the live VM accounts' limits)
    pub fn summary(&self) -> (usize, usize, usize) {
        let s = self.commitment();
        (s.live, s.draining, s.limits)
    }

    /// What the VM accounts may still claim: the limits of the live ones plus what draining
    /// ones still hold (basis for admission control).
    pub fn commitment(&self) -> Commitment {
        let mut c = Commitment::default();
        for a in self.a.iter().skip(1) {
            match state_of(a.state.load(Ordering::Acquire)) {
                State::Live => {
                    c.live += 1;
                    c.limits = c.limits.saturating_add(a.limit.load(Ordering::Relaxed));
                }
                State::Draining => {
                    c.draining += 1;
                    c.draining_bytes += a.bytes.load(Ordering::Relaxed);
                }
                State::Free => {}
            }
        }
        c
    }

    /// Ids of accounts that are draining (destroyed owner, memory still held).
    pub fn draining(&self, out: &mut [u32]) -> usize {
        let mut n = 0;
        for (i, a) in self.a.iter().enumerate() {
            if n < out.len() && a.state.load(Ordering::Acquire) == State::Draining as u8 {
                out[n] = i as u32;
                n += 1;
            }
        }
        n
    }
}

/// Layout of the underlying allocation for a user `layout`, and the offset of the user pointer
/// in it. The account id is stored in the 4 bytes at `user - 8`.
pub fn outer_layout(layout: Layout) -> Option<(Layout, usize)> {
    let align = layout.align().max(HEADER);
    let off = align; // >= HEADER and keeps the user pointer aligned
    let size = layout.size().checked_add(off)?;
    Layout::from_size_align(size, align).ok().map(|l| (l, off))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_charge_close_drain() {
        let t = Accounts::new();
        let a = t.open(7, 1000).unwrap();
        assert_ne!(a, HV);
        t.charge(a, 600);
        t.charge(a, 300);
        assert!(!t.over_limit(a));
        t.charge(a, 200);
        assert!(t.over_limit(a));
        let u = t.usage(a).unwrap();
        assert_eq!(
            (u.state, u.owner, u.bytes, u.allocs, u.peak),
            (State::Live, 7, 1100, 3, 1100)
        );
        t.close(a);
        assert_eq!(t.usage(a).unwrap().state, State::Draining);
        assert_eq!(t.summary(), (0, 1, 0));
        t.uncharge(a, 600);
        t.uncharge(a, 300);
        assert_eq!(t.usage(a).unwrap().state, State::Draining);
        t.uncharge(a, 200);
        assert_eq!(t.usage(a).unwrap().state, State::Free);
        // reused with fresh counters
        let b = t.open(8, 5).unwrap();
        assert_eq!(b, a);
        let u = t.usage(b).unwrap();
        assert_eq!(
            (u.owner, u.bytes, u.allocs, u.peak, u.limit),
            (8, 0, 0, 0, 5)
        );
    }

    #[test]
    fn close_of_empty_account_frees_it_at_once() {
        let t = Accounts::new();
        let a = t.open(1, usize::MAX).unwrap();
        t.close(a);
        assert_eq!(t.usage(a).unwrap().state, State::Free);
    }

    #[test]
    fn hypervisor_account_is_never_closed_and_absorbs_unknown_ids() {
        let t = Accounts::new();
        t.close(HV);
        assert_eq!(t.usage(HV).unwrap().state, State::Live);
        t.charge(9999, 10);
        assert_eq!(t.usage(HV).unwrap().bytes, 10);
        t.uncharge(9999, 10);
        assert_eq!(t.usage(HV).unwrap().bytes, 0);
    }

    #[test]
    fn admission_counts_limits_and_draining_bytes() {
        let t = Accounts::new();
        let a = t.open(1, 300).unwrap();
        let b = t.open(2, 200).unwrap();
        t.charge(b, 50);
        t.close(b);
        let c = t.commitment();
        assert_eq!(
            (c.live, c.draining, c.limits, c.draining_bytes),
            (1, 1, 300, 50)
        );
        // 300 + 50 + 100 (new) + 50 (reserve) = 500
        assert!(admits(c, 100, 50, 500));
        assert!(!admits(c, 101, 50, 500));
        t.close(a);
        assert!(admits(t.commitment(), 400, 50, 500));
    }

    #[test]
    fn table_full_is_none_not_panic() {
        let t = Accounts::new();
        for i in 1..MAX_ACCOUNTS {
            assert!(t.open(i as u32, 1).is_some());
        }
        assert!(t.open(0, 1).is_none());
        assert_eq!(t.summary(), (MAX_ACCOUNTS - 1, 0, MAX_ACCOUNTS - 1));
    }

    #[test]
    fn draining_slot_with_bytes_is_not_reused() {
        let t = Accounts::new();
        let a = t.open(1, 10).unwrap();
        t.charge(a, 8);
        t.close(a);
        let b = t.open(2, 10).unwrap();
        assert_ne!(a, b);
        let mut d = [0u32; 4];
        assert_eq!(t.draining(&mut d), 1);
        assert_eq!(d[0], a);
    }

    #[test]
    fn outer_layout_keeps_alignment_and_room_for_the_header() {
        for align in [1usize, 2, 4, 8, 16, 32, 64, 4096] {
            for size in [0usize, 1, 7, 16, 100, 4096] {
                let l = Layout::from_size_align(size, align).unwrap();
                let (o, off) = outer_layout(l).unwrap();
                assert!(off >= HEADER);
                assert_eq!(off % align, 0);
                assert_eq!(o.align() % align, 0);
                assert_eq!(o.size(), size + off);
            }
        }
        assert!(
            outer_layout(Layout::from_size_align(isize::MAX as usize - 8, 8).unwrap()).is_none()
        );
    }
}
