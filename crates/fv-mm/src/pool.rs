//! Guest page pool: contiguous regions (extents) carved into 2 MiB pages. Freed pages go to a
//! *dirty* list and are zeroed in the background; allocation prefers clean pages. A run of pages
//! handed out together always lies inside one extent; a VM's RAM may be several runs (`alloc_runs`).
//! Pure bookkeeping: the caller does the actual zeroing (`take_dirty` / `put_clean`).

use alloc::vec::Vec;

pub const PAGE: u64 = 2 << 20;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum PoolError {
    OutOfMemory,
    BadFree,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum St {
    Clean,
    Dirty,
    /// handed out to a background zeroing job
    Zeroing,
    Used,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PoolStats {
    pub total: usize,
    pub clean: usize,
    pub dirty: usize,
    pub zeroing: usize,
    pub used: usize,
    /// pages the allocator had to zero synchronously
    pub sync_zeroed: u64,
    /// pages zeroed in the background
    pub bg_zeroed: u64,
    /// separate regions the pool is made of
    pub extents: usize,
}

struct Extent {
    base: u64,
    pages: Vec<St>,
}

impl Extent {
    fn index(&self, addr: u64) -> Option<usize> {
        if addr < self.base || !(addr - self.base).is_multiple_of(PAGE) {
            return None;
        }
        let i = ((addr - self.base) / PAGE) as usize;
        (i < self.pages.len()).then_some(i)
    }

    /// Maximal runs of allocatable pages (clean or dirty): `(start, len)`.
    fn free_runs(&self) -> Vec<(usize, usize)> {
        let mut runs = Vec::new();
        let mut i = 0;
        while i < self.pages.len() {
            if matches!(self.pages[i], St::Used | St::Zeroing) {
                i += 1;
                continue;
            }
            let start = i;
            while i < self.pages.len() && !matches!(self.pages[i], St::Used | St::Zeroing) {
                i += 1;
            }
            runs.push((start, i - start));
        }
        runs
    }

    fn dirty_in(&self, start: usize, n: usize) -> usize {
        self.pages[start..start + n]
            .iter()
            .filter(|p| **p == St::Dirty)
            .count()
    }

    /// The best place for `n` pages: the window needing the fewest zeroings; on a tie the one in
    /// the smallest free run (best fit: big runs stay whole for big VMs). `(start, dirty, run)`.
    fn find(&self, n: usize) -> Option<(usize, usize, usize)> {
        let mut best: Option<(usize, usize, usize)> = None;
        for (rs, rl) in self.free_runs() {
            if rl < n {
                continue;
            }
            // the count moves with the window: one page leaves it, one enters
            let mut d = self.dirty_in(rs, n);
            for i in rs..=rs + rl - n {
                if i > rs {
                    d -= usize::from(self.pages[i - 1] == St::Dirty);
                    d += usize::from(self.pages[i + n - 1] == St::Dirty);
                }
                if best.is_none_or(|(_, bd, br)| d < bd || (d == bd && rl < br)) {
                    best = Some((i, d, rl));
                }
                if d == 0 {
                    break;
                }
            }
        }
        best
    }
}

pub struct GuestPool {
    extents: Vec<Extent>,
    /// dirty pages whose zeroing was interrupted: `(addr, bytes from the start already zero)`
    partial: Vec<(u64, u64)>,
    sync_zeroed: u64,
    bg_zeroed: u64,
}

impl GuestPool {
    /// `base` must be 2 MiB aligned. The region is assumed to contain *garbage*, so all pages
    /// start dirty (the background zeroer cleans them up).
    pub fn new(base: u64, len: u64) -> GuestPool {
        let mut p = GuestPool {
            extents: Vec::new(),
            partial: Vec::new(),
            sync_zeroed: 0,
            bg_zeroed: 0,
        };
        p.add_extent(base, len);
        p
    }

    /// Another region (2 MiB aligned, garbage). Must not overlap an existing one (caller's duty: the
    /// regions come from the frame allocator).
    pub fn add_extent(&mut self, base: u64, len: u64) {
        let n = (len / PAGE) as usize;
        if n > 0 {
            self.extents.push(Extent {
                base,
                pages: alloc::vec![St::Dirty; n],
            });
        }
    }

    pub fn stats(&self) -> PoolStats {
        let mut s = PoolStats {
            sync_zeroed: self.sync_zeroed,
            bg_zeroed: self.bg_zeroed,
            extents: self.extents.len(),
            ..Default::default()
        };
        for e in &self.extents {
            s.total += e.pages.len();
            for p in &e.pages {
                match p {
                    St::Clean => s.clean += 1,
                    St::Dirty => s.dirty += 1,
                    St::Zeroing => s.zeroing += 1,
                    St::Used => s.used += 1,
                }
            }
        }
        s
    }

    /// Allocate `n` contiguous pages. Returns the base address and a list of the page addresses
    /// that are still dirty and must be zeroed by the caller before use.
    pub fn alloc(&mut self, n: usize) -> Result<(u64, Vec<u64>), PoolError> {
        let (ei, start) = self.place(n)?;
        let mut need_zero = Vec::new();
        let base = self.take(ei, start, n, &mut need_zero);
        Ok((base, need_zero))
    }

    /// Where [`alloc`](Self::alloc) would put `n` pages: `(extent, first page)`.
    fn place(&self, n: usize) -> Result<(usize, usize), PoolError> {
        if n == 0 {
            return Err(PoolError::OutOfMemory);
        }
        // the window needing the fewest zeroings; on a tie the one in the smallest free run, so
        // the big runs stay whole for big VMs (best fit)
        let mut best: Option<(usize, usize, usize, usize)> = None;
        for (ei, e) in self.extents.iter().enumerate() {
            if let Some((i, d, r)) = e.find(n) {
                if best.is_none_or(|(_, _, bd, br)| d < bd || (d == bd && r < br)) {
                    best = Some((ei, i, d, r));
                }
            }
        }
        best.map(|(ei, i, _, _)| (ei, i))
            .ok_or(PoolError::OutOfMemory)
    }

    /// Mark `n` pages from `start` of extent `ei` used; dirty ones are appended to `need_zero`.
    fn take(&mut self, ei: usize, start: usize, n: usize, need_zero: &mut Vec<u64>) -> u64 {
        let e = &mut self.extents[ei];
        let (lo, hi) = (
            e.base + start as u64 * PAGE,
            e.base + (start + n) as u64 * PAGE,
        );
        for k in start..start + n {
            if e.pages[k] == St::Dirty {
                need_zero.push(e.base + k as u64 * PAGE);
                self.sync_zeroed += 1;
            }
            e.pages[k] = St::Used;
        }
        self.partial.retain(|&(a, _)| a < lo || a >= hi);
        lo
    }

    /// Allocate `n` pages as at most `max_runs` contiguous runs of at most `max_run` pages each
    /// (`(base, pages)`, the order in which to lay them out). One run if one fits (as
    /// [`alloc`](Self::alloc)); otherwise the largest free runs first, the last one trimmed.
    /// Nothing changes if it does not fit.
    #[allow(clippy::type_complexity)]
    pub fn alloc_runs(
        &mut self,
        n: usize,
        max_runs: usize,
        max_run: usize,
    ) -> Result<(Vec<(u64, usize)>, Vec<u64>), PoolError> {
        let pick = self.plan_runs(n, max_runs, max_run)?;
        let mut need_zero = Vec::new();
        let out = pick
            .into_iter()
            .map(|(ei, s, k)| (self.take(ei, s, k, &mut need_zero), k))
            .collect();
        Ok((out, need_zero))
    }

    /// The dirty pages [`alloc_runs`](Self::alloc_runs) would hand out for the same request now (to be
    /// zeroed ahead of it, in slices: [`claim`](Self::claim)). Nothing changes.
    pub fn dirty_in_plan(
        &self,
        n: usize,
        max_runs: usize,
        max_run: usize,
    ) -> Result<Vec<u64>, PoolError> {
        let pick = self.plan_runs(n, max_runs, max_run)?;
        let mut d = Vec::new();
        for (ei, s, k) in pick {
            let e = &self.extents[ei];
            for i in s..s + k {
                if e.pages[i] == St::Dirty {
                    d.push(e.base + i as u64 * PAGE);
                }
            }
        }
        Ok(d)
    }

    /// The runs [`alloc_runs`](Self::alloc_runs) takes: `(extent, first page, pages)`.
    fn plan_runs(
        &self,
        n: usize,
        max_runs: usize,
        max_run: usize,
    ) -> Result<Vec<(usize, usize, usize)>, PoolError> {
        if n == 0 || max_runs == 0 || max_run == 0 {
            return Err(PoolError::OutOfMemory);
        }
        if n <= max_run {
            if let Ok((ei, s)) = self.place(n) {
                return Ok(alloc::vec![(ei, s, n)]);
            }
        }
        // (extent, start, len, dirty)
        let mut runs: Vec<(usize, usize, usize, usize)> = Vec::new();
        for (ei, e) in self.extents.iter().enumerate() {
            for (s, l) in e.free_runs() {
                let mut k = 0;
                while k < l {
                    let m = (l - k).min(max_run);
                    runs.push((ei, s + k, m, e.dirty_in(s + k, m)));
                    k += m;
                }
            }
        }
        // largest first; on a tie the one with fewer zeroings
        runs.sort_by(|a, b| b.2.cmp(&a.2).then(a.3.cmp(&b.3)));
        let mut left = n;
        let mut pick = Vec::new();
        for &(ei, s, l, _) in &runs {
            if left == 0 {
                break;
            }
            if pick.len() == max_runs {
                return Err(PoolError::OutOfMemory);
            }
            let k = l.min(left);
            pick.push((ei, s, k));
            left -= k;
        }
        if left > 0 {
            return Err(PoolError::OutOfMemory);
        }
        Ok(pick)
    }

    /// The longest run of allocatable pages (the largest VM that fits in one piece).
    pub fn largest_run(&self) -> usize {
        self.extents
            .iter()
            .flat_map(|e| e.free_runs())
            .map(|(_, l)| l)
            .max()
            .unwrap_or(0)
    }

    pub fn free(&mut self, addr: u64, n: usize) -> Result<(), PoolError> {
        let e = self
            .extents
            .iter_mut()
            .find_map(|e| e.index(addr).map(|i| (e, i)));
        let Some((e, start)) = e else {
            return Err(PoolError::BadFree);
        };
        if start + n > e.pages.len() || e.pages[start..start + n].iter().any(|p| *p != St::Used) {
            return Err(PoolError::BadFree);
        }
        for p in &mut e.pages[start..start + n] {
            *p = St::Dirty;
        }
        Ok(())
    }

    /// Hand out one dirty page for background zeroing (state: zeroing): `(addr, bytes from its start
    /// that are already zero)`. A page whose zeroing was interrupted ([`put_dirty`](Self::put_dirty))
    /// comes first.
    pub fn take_dirty(&mut self) -> Option<(u64, u64)> {
        if let Some((a, done)) = self.partial.pop() {
            if self.set_zeroing(a) {
                return Some((a, done));
            }
        }
        self.extents.iter_mut().find_map(|e| {
            let i = e.pages.iter().position(|p| *p == St::Dirty)?;
            e.pages[i] = St::Zeroing;
            Some((e.base + i as u64 * PAGE, 0))
        })
    }

    /// Give back a page from [`take_dirty`](Self::take_dirty) unfinished (state: dirty again); its
    /// first `done` bytes are zero, so the next `take_dirty` resumes there.
    pub fn put_dirty(&mut self, addr: u64, done: u64) {
        for e in &mut self.extents {
            if let Some(i) = e.index(addr) {
                if e.pages[i] == St::Zeroing {
                    e.pages[i] = St::Dirty;
                    if done > 0 {
                        self.partial.push((addr, done.min(PAGE)));
                    }
                }
                return;
            }
        }
    }

    fn set_zeroing(&mut self, addr: u64) -> bool {
        for e in &mut self.extents {
            if let Some(i) = e.index(addr) {
                if e.pages[i] == St::Dirty {
                    e.pages[i] = St::Zeroing;
                    return true;
                }
                return false;
            }
        }
        false
    }

    /// Hand out the dirty page at `addr` for zeroing (state: zeroing), as [`take_dirty`](Self::take_dirty)
    /// does for any dirty page. False if it is not dirty (any more).
    pub fn claim(&mut self, addr: u64) -> bool {
        self.partial.retain(|&(a, _)| a != addr);
        self.set_zeroing(addr)
    }

    pub fn put_clean(&mut self, addr: u64) {
        for e in &mut self.extents {
            if let Some(i) = e.index(addr) {
                if e.pages[i] == St::Zeroing {
                    e.pages[i] = St::Clean;
                    self.bg_zeroed += 1;
                }
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alloc_free_cycle() {
        let mut p = GuestPool::new(0x4000_0000, 16 * PAGE);
        assert_eq!(p.stats().dirty, 16);
        let (a, z) = p.alloc(4).unwrap();
        assert_eq!(a, 0x4000_0000);
        assert_eq!(z.len(), 4);
        assert_eq!(p.stats().used, 4);
        let (b, _) = p.alloc(4).unwrap();
        assert_eq!(b, 0x4000_0000 + 4 * PAGE);
        p.free(a, 4).unwrap();
        assert_eq!(p.stats().used, 4);
        assert_eq!(p.stats().dirty, 12);
        assert_eq!(p.free(a, 4), Err(PoolError::BadFree));
        p.free(b, 4).unwrap();
        assert_eq!(p.stats().used, 0);
    }

    #[test]
    fn background_zeroing_makes_clean_pages_preferred() {
        let mut p = GuestPool::new(0, 8 * PAGE);
        while let Some((a, _)) = p.take_dirty() {
            p.put_clean(a);
        }
        assert_eq!(p.stats().clean, 8);
        let (_, z) = p.alloc(3).unwrap();
        assert!(z.is_empty());
        assert_eq!(p.stats().bg_zeroed, 8);
    }

    #[test]
    fn fragmentation_and_exhaustion() {
        let mut p = GuestPool::new(0, 4 * PAGE);
        let (a, _) = p.alloc(1).unwrap();
        let (_b, _) = p.alloc(1).unwrap();
        let (c, _) = p.alloc(1).unwrap();
        p.free(a, 1).unwrap();
        p.free(c, 1).unwrap();
        assert!(p.alloc(3).is_err());
        assert!(p.alloc(2).is_ok());
        assert!(p.alloc(0).is_err());
        assert_eq!(p.free(PAGE / 2, 1), Err(PoolError::BadFree));
    }

    /// `find` against the plain definition: the first window with the fewest dirty pages, ties to the smaller run.
    #[test]
    fn the_search_finds_the_cheapest_window() {
        let mut x = 12345u64;
        for _ in 0..500 {
            let mut rnd = || {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x
            };
            let pages: Vec<St> = (0..40)
                .map(|_| match rnd() % 8 {
                    0 => St::Used,
                    1..=4 => St::Dirty,
                    _ => St::Clean,
                })
                .collect();
            let e = Extent { base: 0, pages };
            for n in 1..12 {
                let mut want = None;
                for (rs, rl) in e.free_runs() {
                    for i in rs..(rs + rl + 1).saturating_sub(n) {
                        let c = (e.dirty_in(i, n), rl, i);
                        if want.is_none_or(|w| c < w) {
                            want = Some(c);
                        }
                    }
                }
                assert_eq!(e.find(n), want.map(|(d, rl, i)| (i, d, rl)), "{n}");
            }
        }
    }

    /// 60 GiB of dirty pages, a VM of 30 GiB: a search that counts every window anew takes 2 * 10^8 steps (U2).
    #[test]
    fn a_large_dirty_pool_is_searched_in_one_pass() {
        let mut p = GuestPool::new(0, 30 * 1024 * PAGE);
        let t = std::time::Instant::now();
        for _ in 0..20 {
            assert!(p.alloc(15 * 1024).is_ok());
            p = GuestPool::new(0, 30 * 1024 * PAGE);
        }
        assert!(t.elapsed().as_secs() < 10, "{:?}", t.elapsed());
    }

    #[test]
    fn zeroing_page_is_not_allocatable() {
        let mut p = GuestPool::new(0, 2 * PAGE);
        let (a, _) = p.take_dirty().unwrap();
        assert!(p.alloc(2).is_err());
        p.put_clean(a);
        assert!(p.alloc(2).is_ok());
    }

    #[test]
    fn interrupted_zeroing_resumes_and_is_forgotten_when_the_page_goes() {
        let mut p = GuestPool::new(0, 4 * PAGE);
        let (a, d) = p.take_dirty().unwrap();
        assert_eq!(d, 0);
        p.put_dirty(a, 0x4000);
        assert_eq!(p.stats().dirty, 4);
        // the interrupted page comes back first, with its progress
        assert_eq!(p.take_dirty(), Some((a, 0x4000)));
        p.put_dirty(a, 0x8000);
        // allocated (and freed) in between: the progress is gone (the page holds guest data now)
        let (b, z) = p.alloc(4).unwrap();
        assert_eq!(z.len(), 4);
        p.free(b, 4).unwrap();
        assert_eq!(p.take_dirty(), Some((a, 0)));
        p.put_dirty(a, 0x8000);
        // claimed for synchronous zeroing: the progress is gone too
        assert!(p.claim(a));
        p.put_clean(a);
        let (c, d) = p.take_dirty().unwrap();
        assert_ne!(c, a);
        assert_eq!(d, 0);
    }

    #[test]
    fn runs_never_span_extents() {
        let mut p = GuestPool::new(0x4000_0000, 4 * PAGE);
        p.add_extent(0x8000_0000, 4 * PAGE);
        assert_eq!(p.stats().total, 8);
        assert_eq!(p.stats().extents, 2);
        // 4 + 4 pages exist, but never 5 in a row
        assert!(p.alloc(5).is_err());
        let (a, _) = p.alloc(4).unwrap();
        let (b, _) = p.alloc(4).unwrap();
        assert_ne!(a, b);
        assert!(p.alloc(1).is_err());
        p.free(b, 4).unwrap();
        p.free(a, 4).unwrap();
        assert_eq!(p.stats().used, 0);
        // an address in the gap between the extents is rejected
        assert_eq!(p.free(0x6000_0000, 1), Err(PoolError::BadFree));
    }

    #[test]
    fn small_requests_go_to_the_smallest_extent_that_fits() {
        let mut p = GuestPool::new(0x4000_0000, 8 * PAGE);
        p.add_extent(0x8000_0000, 2 * PAGE);
        // a one-page request does not break up the big extent
        let (a, _) = p.alloc(1).unwrap();
        assert_eq!(a, 0x8000_0000);
        // 8 pages still fit in a row
        assert!(p.alloc(8).is_ok());
    }

    #[test]
    fn zeroing_reaches_every_extent() {
        let mut p = GuestPool::new(0x4000_0000, 2 * PAGE);
        p.add_extent(0x8000_0000, 2 * PAGE);
        let mut taken = Vec::new();
        while let Some((a, _)) = p.take_dirty() {
            taken.push(a);
        }
        assert_eq!(taken.len(), 4);
        // only the second extent finishes zeroing: the first one's pages stay unallocatable
        for a in taken.iter().filter(|a| **a >= 0x8000_0000) {
            p.put_clean(*a);
        }
        let (a, z) = p.alloc(2).unwrap();
        assert_eq!(a, 0x8000_0000);
        assert!(z.is_empty());
        assert!(p.alloc(1).is_err());
    }

    #[test]
    fn small_requests_take_the_smallest_hole_inside_an_extent() {
        let mut p = GuestPool::new(0, 16 * PAGE);
        let mut a = Vec::new();
        for _ in 0..16 {
            a.push(p.alloc(1).unwrap().0);
        }
        // holes: page 2 (1 page), pages 5..12 (7 pages)
        p.free(a[2], 1).unwrap();
        for x in &a[5..12] {
            p.free(*x, 1).unwrap();
        }
        let (b, _) = p.alloc(1).unwrap();
        assert_eq!(b, 2 * PAGE);
        assert!(p.alloc(7).is_ok());
    }

    #[test]
    fn alloc_runs_gathers_the_largest_runs() {
        let mut q = GuestPool::new(0, 20 * PAGE);
        let pages: Vec<u64> = (0..20).map(|_| q.alloc(1).unwrap().0).collect();
        // free runs: 0..3 (3), 4..9 (5), 10..12 (2)
        for i in [0, 1, 2, 4, 5, 6, 7, 8, 10, 11] {
            q.free(pages[i], 1).unwrap();
        }
        assert_eq!(q.largest_run(), 5);
        // 9 pages: 5 + 3 + 1 of the 2-run; max 2 runs is not enough
        assert_eq!(q.alloc_runs(9, 2, usize::MAX), Err(PoolError::OutOfMemory));
        assert_eq!(q.stats().used, 10, "a refused request changes nothing");
        let (runs, z) = q.alloc_runs(9, 3, usize::MAX).unwrap();
        assert_eq!(runs, [(4 * PAGE, 5), (0, 3), (10 * PAGE, 1)]);
        assert_eq!(z.len(), 9);
        assert_eq!(q.stats().used, 19);
        for (b, n) in runs {
            q.free(b, n).unwrap();
        }
        assert_eq!(q.stats().used, 10);
        // more than the pool has
        assert!(q.alloc_runs(11, 16, usize::MAX).is_err());
        assert!(q.alloc_runs(10, 16, usize::MAX).is_ok());
    }

    #[test]
    fn alloc_runs_prefers_one_run_and_spans_extents() {
        let mut p = GuestPool::new(0x4000_0000, 4 * PAGE);
        p.add_extent(0x8000_0000, 4 * PAGE);
        let (r, _) = p.alloc_runs(3, 8, usize::MAX).unwrap();
        assert_eq!(r.len(), 1);
        p.free(r[0].0, 3).unwrap();
        let (r, _) = p.alloc_runs(8, 8, usize::MAX).unwrap();
        assert_eq!(r.len(), 2);
        assert_eq!(p.stats().used, 8);
    }

    #[test]
    fn alloc_runs_respects_the_largest_run() {
        let mut p = GuestPool::new(0, 10 * PAGE);
        let (r, _) = p.alloc_runs(7, 8, 3).unwrap();
        assert_eq!(r.iter().map(|x| x.1).collect::<Vec<_>>(), [3, 3, 1]);
        assert_eq!(p.stats().used, 7);
        assert!(p.alloc_runs(3, 1, 2).is_err());
    }

    #[test]
    fn zeroing_the_planned_pages_ahead_leaves_nothing_to_zero() {
        let mut p = GuestPool::new(0x4000_0000, 8 * PAGE);
        p.add_extent(0x8000_0000, 4 * PAGE);
        // half of the small extent is clean: a 3-page request is planned there (fewest zeroings)
        for a in [0x8000_0000, 0x8000_0000 + PAGE] {
            assert!(p.claim(a));
            p.put_clean(a);
        }
        let d = p.dirty_in_plan(3, 8, usize::MAX).unwrap();
        assert_eq!(d, [0x8000_0000 + 2 * PAGE]);
        assert_eq!(p.stats().used, 0, "planning changes nothing");
        for a in &d {
            assert!(p.claim(*a));
            assert!(!p.claim(*a), "a page is claimed once");
            p.put_clean(*a);
        }
        assert!(p.dirty_in_plan(3, 8, usize::MAX).unwrap().is_empty());
        let (runs, z) = p.alloc_runs(3, 8, usize::MAX).unwrap();
        assert_eq!(runs, [(0x8000_0000, 3)]);
        assert!(z.is_empty());
        // a request of several runs: the plan names the dirty pages of every run
        let d = p.dirty_in_plan(9, 8, 4).unwrap();
        assert_eq!(d.len(), 9);
        assert!(p.dirty_in_plan(10, 8, 4).is_err());
        assert!(!p.claim(0x6000_0000), "not a pool address");
    }
}
