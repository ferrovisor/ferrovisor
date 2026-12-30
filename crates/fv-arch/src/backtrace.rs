//! Frame-pointer backtrace walker (hv is built with `-C force-frame-pointers=yes`).
//! The memory reader is injected so the walker is host-testable and cannot fault.

/// Walk the `rbp` chain starting at `rbp`. `read(addr)` returns the u64 at `addr` or
/// `None` if unreadable. Calls `emit(return_address)` for each frame, at most `max`.
/// Stops on null/unaligned/non-increasing frame pointers (loop protection).
pub fn walk(
    mut rbp: u64,
    max: usize,
    mut read: impl FnMut(u64) -> Option<u64>,
    mut emit: impl FnMut(u64),
) -> usize {
    let mut n = 0;
    while n < max {
        if rbp == 0 || !rbp.is_multiple_of(8) {
            break;
        }
        let (Some(next), Some(ret)) = (read(rbp), read(rbp.wrapping_add(8))) else {
            break;
        };
        if ret < 0x1000 {
            break;
        }
        emit(ret);
        n += 1;
        if next <= rbp {
            break;
        }
        rbp = next;
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn walks_chain_and_stops() {
        // frames at 0x1000 -> 0x1020 -> 0x1040 -> (null)
        let mem = |a: u64| match a {
            0x1000 => Some(0x1020),
            0x1008 => Some(0x1AAA),
            0x1020 => Some(0x1040),
            0x1028 => Some(0x1BBB),
            0x1040 => Some(0),
            0x1048 => Some(0x1CCC),
            _ => None,
        };
        let mut v = Vec::new();
        let n = walk(0x1000, 16, mem, |r| v.push(r));
        assert_eq!(v, [0x1AAA, 0x1BBB, 0x1CCC]);
        assert_eq!(n, 3);
    }

    #[test]
    fn rejects_loops_and_unreadable() {
        let mem = |a: u64| {
            if a == 0x2000 {
                Some(0x2000)
            } else if a == 0x2008 {
                Some(0x1234)
            } else {
                None
            }
        };
        assert_eq!(walk(0x2000, 16, mem, |_| {}), 1);
        assert_eq!(walk(0x3000, 16, |_| None, |_| {}), 0);
        assert_eq!(walk(0x2001, 16, mem, |_| {}), 0);
    }
}
