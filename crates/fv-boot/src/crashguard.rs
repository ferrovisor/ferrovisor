//! Boot-loop guard (ADR-041): what to do at boot, given how many host
//! crashes in a row the previous boots ended in. Pure decision; the counter lives in the log ring
//! header (`fv-logring`), the actions are in `hv/src/production.rs`.

/// What this boot does about earlier host crashes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Guard {
    /// the previous boot did not crash
    Normal,
    /// the previous `n` boots crashed in a row, still below the limit: boot normally, say so
    AfterCrash(u32),
    /// `n` crashes in a row reached the limit: do not start the management VM
    Safe(u32),
}

/// `limit == 0` switches the guard off (the crash is still reported).
pub fn decide(crashes: u32, limit: u32) -> Guard {
    match crashes {
        0 => Guard::Normal,
        n if limit != 0 && n >= limit => Guard::Safe(n),
        n => Guard::AfterCrash(n),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decisions() {
        assert_eq!(decide(0, 3), Guard::Normal);
        assert_eq!(decide(1, 3), Guard::AfterCrash(1));
        assert_eq!(decide(2, 3), Guard::AfterCrash(2));
        assert_eq!(decide(3, 3), Guard::Safe(3));
        assert_eq!(decide(9, 3), Guard::Safe(9));
        assert_eq!(decide(1, 1), Guard::Safe(1));
    }

    #[test]
    fn limit_zero_never_goes_safe() {
        assert_eq!(decide(0, 0), Guard::Normal);
        assert_eq!(decide(50, 0), Guard::AfterCrash(50));
    }
}
