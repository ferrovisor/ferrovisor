//! Guest RAM layout: which guest-physical ranges are RAM (*regions*) and which host memory backs
//! them (*segments*). A guest has a low region from GPA 0 and, if it is larger than the split
//! point, a high region from 4 GiB (above the MMIO hole: virtio window, IOAPIC, LAPIC,
//! identity-mapped passthrough BARs). Each region may be backed by several host runs taken from
//! the guest pool (ADR-045). Pure logic, host-testable; the hypervisor does the actual copying.
// guest-controlled addresses: no unchecked arithmetic (ADR-035)
#![warn(clippy::arithmetic_side_effects)]

use crate::guest::{GuestMemError, GuestMemory};
use alloc::vec::Vec;

/// Granularity of segments (a guest pool page): every `gpa`, `hpa` and `len` is a multiple.
pub const SEG_ALIGN: u64 = 2 << 20;
/// First GPA of the high region (above the 32-bit MMIO hole).
pub const HIGH_BASE: u64 = 1 << 32;
/// Default split point: the low region ends at 3 GiB at most (the hole starts at 0xC000_0000; the
/// virtio window is at 0xD000_0000, host 32-bit BARs that passthrough maps 1:1 are usually above).
pub const LOW_MAX_DEFAULT: u64 = 3072 << 20;

/// One piece of guest RAM backed by one contiguous host run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment {
    pub gpa: u64,
    pub hpa: u64,
    pub len: u64,
}

impl Segment {
    fn gpa_end(&self) -> u64 {
        self.gpa.saturating_add(self.len)
    }
}

/// The guest regions for `total` bytes of RAM with the low region capped at `low_max` bytes:
/// `[0, low)` and, for the rest, `[4 GiB, 4 GiB + rest)`. `low_max` is clamped to the hole
/// (at most [`LOW_MAX_DEFAULT`]) and rounded down to [`SEG_ALIGN`].
pub fn guest_regions(total: u64, low_max: u64) -> Vec<(u64, u64)> {
    let low_max = low_max.min(LOW_MAX_DEFAULT) & !(SEG_ALIGN - 1);
    let low = total.min(low_max);
    let mut r = Vec::new();
    if low > 0 {
        r.push((0, low));
    }
    let high = total.saturating_sub(low);
    if high > 0 {
        r.push((HIGH_BASE, high));
    }
    r
}

/// A VM's RAM: segments sorted by GPA, non-overlapping, 2 MiB aligned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestRamMap {
    segs: Vec<Segment>,
    /// segment indices sorted by `hpa` (reverse lookup for copy-on-write)
    by_hpa: Vec<usize>,
    total: u64,
}

fn aligned(v: u64) -> bool {
    v.is_multiple_of(SEG_ALIGN)
}

impl GuestRamMap {
    /// Lay the host `runs` (`(hpa, len)`, in the order given) onto the guest `regions`
    /// (`(gpa, len)`, ascending, non-overlapping): a run that crosses a region boundary is split.
    /// `None` if the sizes differ, anything is misaligned or the regions overlap.
    pub fn build(regions: &[(u64, u64)], runs: &[(u64, u64)]) -> Option<GuestRamMap> {
        let mut prev_end = 0u64;
        for (i, &(g, l)) in regions.iter().enumerate() {
            if !aligned(g) || !aligned(l) || l == 0 || (i > 0 && g < prev_end) {
                return None;
            }
            prev_end = g.checked_add(l)?;
        }
        let total = regions.iter().try_fold(0u64, |a, r| a.checked_add(r.1))?;
        let run_total = runs.iter().try_fold(0u64, |a, r| a.checked_add(r.1))?;
        if total != run_total
            || runs
                .iter()
                .any(|&(h, l)| !aligned(h) || !aligned(l) || l == 0)
        {
            return None;
        }
        let mut segs: Vec<Segment> = Vec::new();
        let mut ri = 0usize; // region
        let mut roff = 0u64; // offset in it
        for &(hpa, len) in runs {
            let mut hoff = 0u64;
            while hoff < len {
                let (rg, rl) = *regions.get(ri)?;
                let n = len.saturating_sub(hoff).min(rl.saturating_sub(roff));
                let s = Segment {
                    gpa: rg.checked_add(roff)?,
                    hpa: hpa.checked_add(hoff)?,
                    len: n,
                };
                // a run that continues the previous segment in both spaces extends it
                match segs.last_mut() {
                    Some(p) if p.gpa_end() == s.gpa && p.hpa.checked_add(p.len) == Some(s.hpa) => {
                        p.len = p.len.checked_add(n)?
                    }
                    _ => segs.push(s),
                }
                hoff = hoff.checked_add(n)?;
                roff = roff.checked_add(n)?;
                if roff == rl {
                    ri = ri.checked_add(1)?;
                    roff = 0;
                }
            }
        }
        segs.sort_by_key(|s| s.gpa);
        let mut by_hpa: Vec<usize> = (0..segs.len()).collect();
        by_hpa.sort_by_key(|&i| segs[i].hpa);
        // host runs must not overlap (they come from the pool, but a bad caller must not alias)
        for w in by_hpa.windows(2) {
            let (a, b) = (segs[w[0]], segs[w[1]]);
            if a.hpa.checked_add(a.len)? > b.hpa {
                return None;
            }
        }
        Some(GuestRamMap {
            segs,
            by_hpa,
            total,
        })
    }

    /// One region from GPA 0 backed by one host run.
    pub fn contiguous(hpa: u64, len: u64) -> Option<GuestRamMap> {
        Self::build(&[(0, len)], &[(hpa, len)])
    }

    pub fn segments(&self) -> &[Segment] {
        &self.segs
    }

    /// RAM bytes in total.
    pub fn total(&self) -> u64 {
        self.total
    }

    /// One past the highest RAM byte (the guest-physical span; holes inside are not RAM).
    pub fn span_end(&self) -> u64 {
        self.segs.last().map_or(0, |s| s.gpa_end())
    }

    /// End of the RAM that starts at GPA 0 without a gap (the low region): boot data, kernel and
    /// initrd live there.
    pub fn low_end(&self) -> u64 {
        let mut end = 0;
        for s in &self.segs {
            if s.gpa != end {
                break;
            }
            end = s.gpa_end();
        }
        end
    }

    /// The guest view: maximal GPA ranges that are RAM, ascending (`(gpa, len)`).
    pub fn regions(&self) -> Vec<(u64, u64)> {
        let mut r: Vec<(u64, u64)> = Vec::new();
        for s in &self.segs {
            match r.last_mut() {
                Some((g, l)) if g.saturating_add(*l) == s.gpa => *l = l.saturating_add(s.len),
                _ => r.push((s.gpa, s.len)),
            }
        }
        r
    }

    /// Index of the segment containing `gpa`.
    pub fn find(&self, gpa: u64) -> Option<usize> {
        let i = self.segs.partition_point(|s| s.gpa_end() <= gpa);
        let s = self.segs.get(i)?;
        (gpa >= s.gpa).then_some(i)
    }

    /// Host address of `gpa` and the bytes left in its segment from there.
    pub fn translate(&self, gpa: u64) -> Option<(u64, u64)> {
        let s = self.segs[self.find(gpa)?];
        let off = gpa.saturating_sub(s.gpa); // `find`: s.gpa <= gpa < s.gpa + s.len
        Some((s.hpa.checked_add(off)?, s.len.saturating_sub(off)))
    }

    /// Whether `[gpa, gpa + len)` is RAM throughout (it may span segments, not holes).
    pub fn contains(&self, gpa: u64, len: u64) -> bool {
        self.chunks(gpa, len, |_, _, _, _| {}).is_ok()
    }

    /// Whether host address `hpa` lies in one of the runs backing this RAM.
    pub fn is_backing(&self, hpa: u64) -> bool {
        let i = self.by_hpa.partition_point(|&k| {
            let s = &self.segs[k];
            s.hpa.saturating_add(s.len) <= hpa
        });
        self.by_hpa.get(i).is_some_and(|&k| hpa >= self.segs[k].hpa)
    }

    /// Split the access `[gpa, gpa + len)` into per-segment pieces and call
    /// `f(segment index, offset in segment, offset in the access, length)` for each, in order.
    /// The whole range is checked first: on error `f` was not called.
    pub fn chunks(
        &self,
        gpa: u64,
        len: u64,
        mut f: impl FnMut(usize, u64, u64, u64),
    ) -> Result<(), GuestMemError> {
        let end = gpa.checked_add(len).ok_or(GuestMemError::OutOfRange)?;
        // pass 1 checks, pass 2 calls `f`
        for call in [false, true] {
            let mut a = gpa;
            while a < end {
                let i = self.find(a).ok_or(GuestMemError::OutOfRange)?;
                let s = &self.segs[i];
                // `find`: s.gpa <= a < s.gpa + s.len, so n > 0 and the loop advances
                let off = a.saturating_sub(s.gpa);
                let n = s.len.saturating_sub(off).min(end.saturating_sub(a));
                if call {
                    f(i, off, a.saturating_sub(gpa), n);
                }
                a = a.saturating_add(n);
            }
        }
        Ok(())
    }
}

/// Guest memory with holes for host tests: a [`GuestRamMap`] whose "host addresses" are offsets
/// into one byte vector.
pub struct SparseGuestMemory {
    pub map: GuestRamMap,
    pub backing: Vec<u8>,
}

impl SparseGuestMemory {
    /// RAM laid out by `guest_regions(total, low_max)`, backed in order by one vector.
    pub fn new(total: u64, low_max: u64) -> SparseGuestMemory {
        let regions = guest_regions(total, low_max);
        let map = GuestRamMap::build(&regions, &[(0, total)]).expect("aligned test layout");
        SparseGuestMemory {
            map,
            backing: alloc::vec![0; total as usize],
        }
    }
}

impl GuestMemory for SparseGuestMemory {
    fn size(&self) -> u64 {
        self.map.span_end()
    }
    fn regions(&self) -> Vec<(u64, u64)> {
        self.map.regions()
    }
    fn read(&self, gpa: u64, buf: &mut [u8]) -> Result<(), GuestMemError> {
        let segs = self.map.segments();
        let mut bad = false;
        self.map.chunks(gpa, buf.len() as u64, |i, off, at, n| {
            let h = segs[i].hpa.saturating_add(off) as usize;
            match self.backing.get(h..h.saturating_add(n as usize)) {
                Some(src) => buf[at as usize..][..n as usize].copy_from_slice(src),
                None => bad = true,
            }
        })?;
        if bad {
            return Err(GuestMemError::OutOfRange);
        }
        Ok(())
    }
    fn write(&mut self, gpa: u64, data: &[u8]) -> Result<(), GuestMemError> {
        let segs = self.map.segments();
        let backing = &mut self.backing;
        let mut bad = false;
        self.map.chunks(gpa, data.len() as u64, |i, off, at, n| {
            let h = segs[i].hpa.saturating_add(off) as usize;
            match backing.get_mut(h..h.saturating_add(n as usize)) {
                Some(dst) => dst.copy_from_slice(&data[at as usize..][..n as usize]),
                None => bad = true,
            }
        })?;
        if bad {
            return Err(GuestMemError::OutOfRange);
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    const M: u64 = 1 << 20;

    #[test]
    fn regions_split_at_the_hole() {
        assert_eq!(guest_regions(512 * M, LOW_MAX_DEFAULT), [(0, 512 * M)]);
        assert_eq!(
            guest_regions(512 * M, 256 * M),
            [(0, 256 * M), (HIGH_BASE, 256 * M)]
        );
        assert_eq!(
            guest_regions(8192 * M, u64::MAX),
            [(0, 3072 * M), (HIGH_BASE, 5120 * M)]
        );
        // an unaligned split point is rounded down
        assert_eq!(
            guest_regions(8 * M, 3 * M),
            [(0, 2 * M), (HIGH_BASE, 6 * M)]
        );
        assert!(guest_regions(0, 256 * M).is_empty());
    }

    #[test]
    fn runs_are_laid_onto_regions_and_split_at_the_boundary() {
        let regions = guest_regions(16 * M, 6 * M);
        // two host runs of 8 MiB: the first one crosses the low/high boundary
        let m =
            GuestRamMap::build(&regions, &[(0x1000_0000, 8 * M), (0x4000_0000, 8 * M)]).unwrap();
        assert_eq!(
            m.segments(),
            [
                Segment {
                    gpa: 0,
                    hpa: 0x1000_0000,
                    len: 6 * M
                },
                Segment {
                    gpa: HIGH_BASE,
                    hpa: 0x1000_0000 + 6 * M,
                    len: 2 * M
                },
                Segment {
                    gpa: HIGH_BASE + 2 * M,
                    hpa: 0x4000_0000,
                    len: 8 * M
                },
            ]
        );
        assert_eq!(m.total(), 16 * M);
        assert_eq!(m.low_end(), 6 * M);
        assert_eq!(m.span_end(), HIGH_BASE + 10 * M);
        assert_eq!(m.regions(), regions);
    }

    #[test]
    fn adjacent_runs_merge() {
        let m =
            GuestRamMap::build(&[(0, 8 * M)], &[(0x100_0000, 4 * M), (0x140_0000, 4 * M)]).unwrap();
        assert_eq!(m.segments().len(), 1);
    }

    #[test]
    fn build_rejects_bad_input() {
        // size mismatch
        assert!(GuestRamMap::build(&[(0, 4 * M)], &[(0, 2 * M)]).is_none());
        // unaligned
        assert!(GuestRamMap::build(&[(0, 4 * M)], &[(4096, 4 * M)]).is_none());
        assert!(GuestRamMap::build(&[(M, 2 * M)], &[(0, 2 * M)]).is_none());
        // overlapping regions
        assert!(GuestRamMap::build(&[(0, 4 * M), (2 * M, 2 * M)], &[(0, 6 * M)]).is_none());
        // overlapping host runs
        assert!(GuestRamMap::build(&[(0, 8 * M)], &[(0, 4 * M), (2 * M, 4 * M)]).is_none());
        // overflow
        assert!(GuestRamMap::build(&[(0, 2 * M)], &[(u64::MAX - M + 1, 2 * M)]).is_none());
        // empty run
        assert!(GuestRamMap::build(&[(0, 2 * M)], &[(0, 2 * M), (8 * M, 0)]).is_none());
    }

    #[test]
    fn translate_at_segment_edges_and_in_holes() {
        let m = GuestRamMap::build(
            &guest_regions(8 * M, 4 * M),
            &[(0x800_0000, 2 * M), (0x200_0000, 6 * M)],
        )
        .unwrap();
        assert_eq!(m.translate(0), Some((0x800_0000, 2 * M)));
        assert_eq!(m.translate(2 * M - 1), Some((0x800_0000 + 2 * M - 1, 1)));
        assert_eq!(m.translate(2 * M), Some((0x200_0000, 2 * M)));
        assert_eq!(m.translate(4 * M), None); // hole
        assert_eq!(m.translate(HIGH_BASE - 1), None);
        assert_eq!(m.translate(HIGH_BASE), Some((0x200_0000 + 2 * M, 4 * M)));
        assert_eq!(m.translate(HIGH_BASE + 4 * M), None);
        assert_eq!(m.translate(u64::MAX), None);
        assert!(m.is_backing(0x800_0000));
        assert!(m.is_backing(0x200_0000 + 6 * M - 1));
        assert!(!m.is_backing(0x200_0000 + 6 * M));
        assert!(!m.is_backing(0x1ff_ffff));
        assert!(!m.is_backing(0x800_0000 + 2 * M));
    }

    #[test]
    fn contains_spans_segments_but_not_holes() {
        let m = GuestRamMap::build(
            &guest_regions(8 * M, 4 * M),
            &[(0x800_0000, 2 * M), (0x200_0000, 6 * M)],
        )
        .unwrap();
        assert!(m.contains(2 * M - 8, 16)); // across two host runs
        assert!(!m.contains(4 * M - 8, 16)); // into the hole
        assert!(m.contains(HIGH_BASE, 4 * M));
        assert!(!m.contains(HIGH_BASE, 4 * M + 1));
        assert!(!m.contains(u64::MAX - 4, 16));
        assert!(m.contains(0, 0));
    }

    #[test]
    fn sparse_memory_reads_and_writes_across_segments() {
        let mut g = SparseGuestMemory::new(8 * M, 4 * M);
        assert_eq!(g.size(), HIGH_BASE + 4 * M);
        g.write(4 * M - 2, &[1, 2]).unwrap();
        assert_eq!(
            g.write(4 * M - 2, &[1, 2, 3]),
            Err(GuestMemError::OutOfRange)
        );
        // nothing was written by the failed call
        assert_eq!(g.backing[4 * M as usize..][..1], [0]);
        g.write(HIGH_BASE + 4 * M - 1, &[9]).unwrap();
        let mut b = [0u8; 1];
        g.read(HIGH_BASE + 4 * M - 1, &mut b).unwrap();
        assert_eq!(b, [9]);
        assert_eq!(g.backing[8 * M as usize - 1], 9);
        assert_eq!(g.read(0x9000_0000, &mut b), Err(GuestMemError::OutOfRange));
        assert_eq!(g.regions(), [(0, 4 * M), (HIGH_BASE, 4 * M)]);
    }
}
