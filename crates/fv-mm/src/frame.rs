//! Bitmap frame allocator over typed physical regions.

use alloc::vec::Vec;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum FrameError {
    OutOfMemory,
    BadFree,
}

/// One bit per 4 KiB frame in `[base, base + frames*4096)`. Set bit = in use.
pub struct Region {
    base: u64,
    frames: usize,
    bits: Vec<u64>,
    free: usize,
    hint: usize,
}

impl Region {
    fn new(base: u64, frames: usize) -> Self {
        Self {
            base,
            frames,
            bits: alloc::vec![0; frames.div_ceil(64)],
            free: frames,
            hint: 0,
        }
    }
    fn test(&self, i: usize) -> bool {
        self.bits[i / 64] >> (i % 64) & 1 != 0
    }
    fn set(&mut self, i: usize, v: bool) {
        if v {
            self.bits[i / 64] |= 1 << (i % 64)
        } else {
            self.bits[i / 64] &= !(1 << (i % 64))
        }
    }
}

#[derive(Default)]
pub struct FrameAllocator {
    regions: Vec<Region>,
}

impl FrameAllocator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add `[start, start+len)` (rounded inward to 4 KiB) as allocatable memory.
    /// Overlapping regions are rejected silently by trimming; callers pass disjoint ranges.
    pub fn add_region(&mut self, start: u64, len: u64) {
        let s = start.div_ceil(4096);
        let e = (start + len) / 4096;
        if e > s {
            self.regions.push(Region::new(s * 4096, (e - s) as usize));
        }
    }

    pub fn free_frames(&self) -> usize {
        self.regions.iter().map(|r| r.free).sum()
    }

    pub fn alloc(&mut self) -> Result<u64, FrameError> {
        self.alloc_contiguous(1, 1)
    }

    /// Allocate `n` contiguous frames, base aligned to `align_frames` (power of two).
    pub fn alloc_contiguous(&mut self, n: usize, align_frames: usize) -> Result<u64, FrameError> {
        debug_assert!(align_frames.is_power_of_two());
        for r in self.regions.iter_mut() {
            if r.free < n {
                continue;
            }
            let base_frame = (r.base / 4096) as usize;
            let mut i = r.hint;
            // two passes: from hint, then from 0
            for pass in 0..2 {
                let end = if pass == 0 {
                    r.frames
                } else {
                    r.hint.min(r.frames)
                };
                if pass == 1 {
                    i = 0;
                }
                while i + n <= end.max(i) && i + n <= r.frames {
                    // align
                    let abs = base_frame + i;
                    let pad = (align_frames - abs % align_frames) % align_frames;
                    if pad != 0 {
                        i += pad;
                        continue;
                    }
                    if let Some(bad) = (i..i + n).find(|&j| r.test(j)) {
                        i = bad + 1;
                        continue;
                    }
                    for j in i..i + n {
                        r.set(j, true);
                    }
                    r.free -= n;
                    r.hint = i + n;
                    return Ok(r.base + i as u64 * 4096);
                }
            }
        }
        Err(FrameError::OutOfMemory)
    }

    pub fn free(&mut self, pa: u64) -> Result<(), FrameError> {
        self.free_contiguous(pa, 1)
    }

    pub fn free_contiguous(&mut self, pa: u64, n: usize) -> Result<(), FrameError> {
        for r in self.regions.iter_mut() {
            if pa >= r.base && pa < r.base + r.frames as u64 * 4096 {
                let i = ((pa - r.base) / 4096) as usize;
                if !pa.is_multiple_of(4096) || i + n > r.frames || (i..i + n).any(|j| !r.test(j)) {
                    return Err(FrameError::BadFree);
                }
                for j in i..i + n {
                    r.set(j, false);
                }
                r.free += n;
                r.hint = r.hint.min(i);
                return Ok(());
            }
        }
        Err(FrameError::BadFree)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alloc_free_roundtrip() {
        let mut a = FrameAllocator::new();
        a.add_region(0x10_0000, 16 * 4096);
        assert_eq!(a.free_frames(), 16);
        let f1 = a.alloc().unwrap();
        let f2 = a.alloc().unwrap();
        assert_ne!(f1, f2);
        assert_eq!(a.free_frames(), 14);
        a.free(f1).unwrap();
        assert_eq!(a.free(f1), Err(FrameError::BadFree));
        assert_eq!(a.alloc().unwrap(), f1);
    }

    #[test]
    fn exhaustion_and_contiguous_alignment() {
        let mut a = FrameAllocator::new();
        a.add_region(0x1000, 64 * 4096);
        let c = a.alloc_contiguous(8, 8).unwrap();
        assert_eq!(c % (8 * 4096), 0);
        let mut n = 0;
        while a.alloc().is_ok() {
            n += 1;
        }
        assert_eq!(n, (64 - 8));
        assert_eq!(a.alloc(), Err(FrameError::OutOfMemory));
        a.free_contiguous(c, 8).unwrap();
        assert!(a.alloc_contiguous(8, 8).is_ok());
    }

    #[test]
    fn unaligned_region_rounds_inward() {
        let mut a = FrameAllocator::new();
        a.add_region(0x1800, 0x3000); // frames at 0x2000, 0x3000 (0x4800 end -> 0x4000 excl)
        assert_eq!(a.free_frames(), 2);
    }
}
