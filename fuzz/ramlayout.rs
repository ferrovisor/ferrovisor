//! Fuzz target: guest RAM maps (ADR-045). Random regions and host runs (often valid, sometimes
//! not) are built into a `GuestRamMap`; random accesses are split into pieces. Invariants: every
//! piece lies inside one host run and inside a guest region, the pieces cover the access exactly,
//! accesses into holes or past the end are refused before any piece is handed out.

#[path = "common.rs"]
mod common;
use common::{drive, Rng};
use fv_mm::ramlayout::{guest_regions, GuestRamMap, SEG_ALIGN};

fn one(seed: u64) {
    let mut r = Rng(seed | 1);
    let total = (1 + r.below(64)) * SEG_ALIGN;
    let low = r.below(80) * SEG_ALIGN;
    let regions = if r.chance(90) {
        guest_regions(total, low)
    } else {
        (0..1 + r.below(3))
            .map(|_| (r.nasty(), r.nasty()))
            .collect()
    };
    // host runs: a shuffled partition of `total` into aligned pieces at scattered bases
    let mut runs = Vec::new();
    let mut left = total;
    let mut base = r.below(16) * SEG_ALIGN;
    while left > 0 {
        let n = ((1 + r.below(8)) * SEG_ALIGN).min(left);
        runs.push((base, n));
        base += n + r.below(4) * SEG_ALIGN;
        left -= n;
    }
    if r.chance(50) {
        runs.reverse();
    }
    if r.chance(5) {
        runs.push((r.nasty(), r.nasty())); // mismatched sizes or overflow: must be refused
    }
    let Some(map) = GuestRamMap::build(&regions, &runs) else {
        return;
    };
    assert_eq!(map.total(), runs.iter().map(|x| x.1).sum::<u64>());
    let regs = map.regions();
    let in_region = |a: u64, n: u64| regs.iter().any(|&(g, l)| a >= g && a + n <= g + l);
    // runs that touch each other merge into one segment: check against their union
    let mut union: Vec<(u64, u64)> = runs.clone();
    union.sort();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (b, l) in union {
        match merged.last_mut() {
            Some((mb, ml)) if *mb + *ml == b => *ml += l,
            _ => merged.push((b, l)),
        }
    }
    let in_run = |h: u64, n: u64| merged.iter().any(|&(b, l)| h >= b && h + n <= b + l);
    for _ in 0..64 {
        let gpa = match r.below(3) {
            0 => r.nasty(),
            1 => regs[r.below(regs.len() as u64) as usize].0 + r.below(total),
            _ => r.below(map.span_end().saturating_add(SEG_ALIGN)),
        };
        let len = [0, 1, 8, 4096, SEG_ALIGN, 3 * SEG_ALIGN + 5, r.nasty()][r.below(7) as usize];
        let mut covered = 0u64;
        let mut next_at = 0u64;
        let res = map.chunks(gpa, len, |i, off, at, n| {
            let s = map.segments()[i];
            assert!(n > 0 && off + n <= s.len, "piece outside its segment");
            assert!(in_run(s.hpa + off, n), "piece outside the host runs");
            assert!(in_region(s.gpa + off, n), "piece outside the guest regions");
            assert_eq!(at, next_at, "pieces out of order");
            assert_eq!(s.gpa + off, gpa + at);
            next_at += n;
            covered += n;
        });
        match res {
            Ok(()) => assert_eq!(covered, len),
            Err(_) => assert_eq!(covered, 0, "refused after handing out pieces"),
        }
        assert_eq!(res.is_ok(), map.contains(gpa, len));
        if let Some((h, left)) = map.translate(gpa) {
            assert!(in_run(h, 1) && left > 0 && map.is_backing(h));
        }
    }
}

fn main() {
    drive("ramlayout", one);
}
