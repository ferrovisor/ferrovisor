//! Guest CR0 policy (ADR-036): the guest owns every CR0 bit except the cache
//! controls CD and NW. With CD set the pCPU would run uncached (and slow its hyper-thread sibling)
//! until the next exit; the guest instead sees its value in the read shadow while the real CR0
//! keeps caching on (as KVM does without non-coherent DMA). SDM Vol 3A §2.5, §11.5.3.

pub const PE: u64 = 1 << 0;
pub const NW: u64 = 1 << 29;
pub const CD: u64 = 1 << 30;
pub const PG: u64 = 1 << 31;

/// CR0 guest/host mask.
pub const HOST_MASK: u64 = CD | NW;

/// A guest MOV to CR0 of `value` exited (CD/NW differ from the shadow). `None` means #GP(0) (bits
/// 63:32 set, NW without CD, PG without PE, or a value VMX cannot run: `fixed1`); otherwise the
/// new real CR0 (cache controls cleared, `fixed0` set) and the guest's view for the read shadow.
pub const fn mov_to_cr0(value: u64, fixed0: u64, fixed1: u64) -> Option<(u64, u64)> {
    if value >> 32 != 0
        || (value & NW != 0 && value & CD == 0)
        || (value & PG != 0 && value & PE == 0)
    {
        return None;
    }
    let real = (value & !HOST_MASK) | fixed0;
    if real & !fixed1 != 0 {
        return None;
    }
    Some((real, value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_controls_stay_on() {
        let base = PG | PE | (1 << 5) | (1 << 1) | (1 << 4);
        let fixed0 = 1 << 5; // NE
        let fixed1 = u32::MAX as u64;
        assert_eq!(
            mov_to_cr0(base | CD, fixed0, fixed1),
            Some((base, base | CD))
        );
        assert_eq!(
            mov_to_cr0(base | CD | NW, fixed0, fixed1),
            Some((base, base | CD | NW))
        );
        assert_eq!(mov_to_cr0(base | NW, fixed0, fixed1), None, "NW without CD");
        assert_eq!(
            mov_to_cr0((base | CD) & !PE, fixed0, fixed1),
            None,
            "PG without PE"
        );
        assert_eq!(mov_to_cr0(base | (1 << 40), fixed0, fixed1), None);
        assert_eq!(mov_to_cr0(base, fixed0, fixed1), Some((base, base)));
    }
}
