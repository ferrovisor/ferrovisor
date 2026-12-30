//! Private pages of forked VMs (copy-on-write) and the memory promised to them.
//!
//! A fork copies 4 KiB pages on first write. The frames come from *chunks*: one 2 MiB page of the
//! guest pool each, split into 512 frames, so copy-on-write draws on the same memory budget as the
//! VMs' RAM and cannot starve the frame allocator that backs page tables (ADR-044).
//!
//! A fork is admitted with a *promise*: the number of frames it may copy at most. The pool must
//! be able to cover every promise that is still open (`fits`), cold VMs are admitted against the
//! same figure, and a fork never takes more than it promised: exhaustion hurts only the fork.
//! Pure bookkeeping; the caller moves the pool pages in and out.

use alloc::vec::Vec;

pub const FRAME: u64 = 4096;
pub const FRAMES_PER_CHUNK: u64 = 512;
const WORDS: usize = (FRAMES_PER_CHUNK / 64) as usize;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum CowError {
    /// not a frame of this arena, or not allocated
    BadFree,
}

struct Chunk {
    base: u64,
    /// bit set = frame in use
    used: [u64; WORDS],
    free: u16,
}

impl Chunk {
    fn new(base: u64) -> Chunk {
        Chunk {
            base,
            used: [0; WORDS],
            free: FRAMES_PER_CHUNK as u16,
        }
    }
}

/// Totals for `HV_STATS`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CowStats {
    pub chunks: u64,
    pub used_frames: u64,
    pub free_frames: u64,
    pub promised: u64,
}

#[derive(Default)]
pub struct CowArena {
    /// sorted by `base`
    chunks: Vec<Chunk>,
    /// frames promised to forks and not yet taken
    promised: u64,
}

impl CowArena {
    /// Room for `n` chunks, so that adding one never allocates (no heap growth while a fork copies).
    pub fn reserve(&mut self, n: usize) {
        self.chunks.reserve(n);
    }

    pub const fn new() -> CowArena {
        CowArena {
            chunks: Vec::new(),
            promised: 0,
        }
    }

    pub fn stats(&self) -> CowStats {
        let free: u64 = self.chunks.iter().map(|c| c.free as u64).sum();
        CowStats {
            chunks: self.chunks.len() as u64,
            used_frames: self.chunks.len() as u64 * FRAMES_PER_CHUNK - free,
            free_frames: free,
            promised: self.promised,
        }
    }

    /// Can the pool (with `pool_free_pages` allocatable 2 MiB pages) cover every open promise plus
    /// `request` more frames? Frames in chunks the arena already holds count too.
    pub fn fits(&self, pool_free_pages: u64, request: u64) -> bool {
        let have = pool_free_pages
            .saturating_mul(FRAMES_PER_CHUNK)
            .saturating_add(self.stats().free_frames);
        have >= self.promised.saturating_add(request)
    }

    /// Open a promise of `frames` (the caller checked `fits`).
    pub fn promise(&mut self, frames: u64) {
        self.promised = self.promised.saturating_add(frames);
    }

    /// A fork took one frame it had promised.
    pub fn consumed(&mut self) {
        self.promised = self.promised.saturating_sub(1);
    }

    /// A fork ended with `frames` of its promise unused.
    pub fn release_promise(&mut self, frames: u64) {
        self.promised = self.promised.saturating_sub(frames);
    }

    /// One frame from a chunk already held (prefers chunks that are in use, so spare ones can go
    /// back to the pool); `None` = the caller must `add_chunk` a pool page first.
    pub fn alloc_frame(&mut self) -> Option<u64> {
        let i = self
            .chunks
            .iter()
            .position(|c| c.free > 0 && (c.free as u64) < FRAMES_PER_CHUNK)
            .or_else(|| self.chunks.iter().position(|c| c.free > 0))?;
        let c = &mut self.chunks[i];
        for (w, word) in c.used.iter_mut().enumerate() {
            if *word != u64::MAX {
                let bit = (!*word).trailing_zeros() as u64;
                *word |= 1 << bit;
                c.free -= 1;
                return Some(c.base + (w as u64 * 64 + bit) * FRAME);
            }
        }
        None
    }

    /// A pool page (2 MiB aligned) that now serves as a chunk. Its content is irrelevant: every
    /// frame is overwritten by a full copy before it is mapped.
    pub fn add_chunk(&mut self, base: u64) {
        let at = self.chunks.partition_point(|c| c.base < base);
        self.chunks.insert(at, Chunk::new(base));
    }

    /// Give a frame back. `Ok(Some(base))`: that chunk is unused now, so the caller returns the
    /// 2 MiB page to the pool (nothing is held back: pool balance checks see every page).
    pub fn free_frame(&mut self, addr: u64) -> Result<Option<u64>, CowError> {
        let base = addr & !(FRAMES_PER_CHUNK * FRAME - 1);
        let i = self
            .chunks
            .binary_search_by(|c| c.base.cmp(&base))
            .map_err(|_| CowError::BadFree)?;
        let idx = ((addr - base) / FRAME) as usize;
        let c = &mut self.chunks[i];
        let (w, bit) = (idx / 64, idx % 64);
        if c.used[w] & (1 << bit) == 0 {
            return Err(CowError::BadFree);
        }
        c.used[w] &= !(1 << bit);
        c.free += 1;
        if c.free as u64 == FRAMES_PER_CHUNK {
            self.chunks.remove(i);
            return Ok(Some(base));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const CH: u64 = 2 << 20;

    #[test]
    fn frames_come_from_chunks_and_are_distinct() {
        let mut a = CowArena::new();
        assert_eq!(a.alloc_frame(), None);
        a.add_chunk(0x4000_0000);
        let f: Vec<u64> = (0..512).map(|_| a.alloc_frame().unwrap()).collect();
        assert_eq!(a.alloc_frame(), None);
        assert_eq!(f[0], 0x4000_0000);
        assert_eq!(f[511], 0x4000_0000 + CH - FRAME);
        let mut s = f.clone();
        s.sort();
        s.dedup();
        assert_eq!(s.len(), 512);
        assert_eq!(a.stats().used_frames, 512);
    }

    #[test]
    fn a_chunk_goes_back_when_its_last_frame_does() {
        let mut a = CowArena::new();
        a.add_chunk(0x4000_0000);
        a.add_chunk(0x4020_0000);
        let x = a.alloc_frame().unwrap();
        // used chunks are preferred: the next frame is in the same chunk
        let y = a.alloc_frame().unwrap();
        assert_eq!(x & !(CH - 1), y & !(CH - 1));
        assert_eq!(a.free_frame(x + FRAME * 100), Err(CowError::BadFree)); // never allocated
        assert_eq!(a.free_frame(0x9000_0000), Err(CowError::BadFree)); // not ours
        assert_eq!(a.free_frame(x), Ok(None));
        assert_eq!(a.free_frame(x), Err(CowError::BadFree)); // double free
                                                             // the last frame of the busy chunk goes: now two chunks are free, one is returned
        assert_eq!(a.free_frame(y), Ok(Some(y & !(CH - 1))));
        assert_eq!(a.stats().chunks, 1);
        assert_eq!(a.stats().used_frames, 0);
    }

    #[test]
    fn promises_are_covered_by_pool_and_chunks() {
        let mut a = CowArena::new();
        assert!(a.fits(2, 1024)); // two pool pages = 1024 frames
        assert!(!a.fits(2, 1025));
        a.promise(1000);
        assert!(!a.fits(2, 100));
        assert!(a.fits(3, 500)); // 1536 >= 1000 + 500
                                 // taking a promised frame moves it from "promised" to "used" without changing the balance
        a.add_chunk(0x4000_0000);
        let _ = a.alloc_frame().unwrap();
        a.consumed();
        assert_eq!(a.stats().promised, 999);
        // a pool page lent to the arena no longer counts as pool, its free frames count instead
        assert!(a.fits(1, 512 + 511 - 999));
        a.release_promise(999);
        assert_eq!(a.stats().promised, 0);
    }
}
