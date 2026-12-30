//! Spectre v1 (bounds check bypass) hardening for guest-chosen indices and addresses, in the
//! spirit of Linux's `array_index_nospec` (ADR-039). After a bounds check the CPU
//! may still speculate down the "in bounds" path with an out-of-bounds value and leave a trace in
//! the cache; masking the value with a mask computed without a branch (CMP/SBB: a data
//! dependency the CPU does not predict) makes that speculative access stay in bounds.

/// All ones if `a < b`, else 0 (unsigned), without a conditional branch.
#[inline(always)]
pub fn mask_lt(a: u64, b: u64) -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        let m: u64;
        // SAFETY: register-only arithmetic (CMP sets CF = a < b, SBB turns CF into 0 / all ones);
        // no memory access, the stack is not touched.
        unsafe {
            core::arch::asm!(
                "cmp {a}, {b}",
                "sbb {m}, {m}",
                a = in(reg) a,
                b = in(reg) b,
                m = lateout(reg) m,
                options(pure, nomem, nostack),
            )
        };
        m
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        0u64.wrapping_sub((a < b) as u64)
    }
}

/// `i` if `i < len`, else 0, also under speculation. Use after the architectural bounds check.
#[inline(always)]
pub fn index(i: usize, len: usize) -> usize {
    i & mask_lt(i as u64, len as u64) as usize
}

/// `s.get(i)` whose speculative access cannot leave the slice.
#[inline(always)]
pub fn get<T>(s: &[T], i: usize) -> Option<&T> {
    if i < s.len() {
        s.get(index(i, s.len()))
    } else {
        None
    }
}

/// `s.get_mut(i)` whose speculative access cannot leave the slice.
#[inline(always)]
pub fn get_mut<T>(s: &mut [T], i: usize) -> Option<&mut T> {
    let n = s.len();
    if i < n {
        s.get_mut(index(i, n))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks() {
        assert_eq!(mask_lt(0, 1), u64::MAX);
        assert_eq!(mask_lt(1, 1), 0);
        assert_eq!(mask_lt(u64::MAX, 0), 0);
        assert_eq!(mask_lt(3, u64::MAX), u64::MAX);
        assert_eq!(index(5, 8), 5);
        assert_eq!(index(8, 8), 0);
        assert_eq!(index(usize::MAX, 8), 0);
        let v = [1, 2, 3];
        assert_eq!(get(&v, 2), Some(&3));
        assert_eq!(get(&v, 3), None);
        let mut w = [0u8; 2];
        *get_mut(&mut w, 1).unwrap() = 7;
        assert_eq!(w, [0, 7]);
        assert!(get_mut(&mut w, 2).is_none());
    }
}
