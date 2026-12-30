//! TSC frequency determination (pure math; hardware reads live in `hv`).

/// CPUID leaf 0x15: EAX = denominator, EBX = numerator, ECX = crystal Hz (may be 0).
/// Returns TSC Hz. `fallback_crystal_hz` is used when ECX is 0 (Intel client parts
/// commonly use 24 MHz / 25 MHz; callers pass a family-specific guess or 0).
pub fn from_cpuid15(eax: u32, ebx: u32, ecx: u32, fallback_crystal_hz: u32) -> Option<u64> {
    if eax == 0 || ebx == 0 {
        return None;
    }
    let crystal = if ecx != 0 { ecx } else { fallback_crystal_hz };
    if crystal == 0 {
        return None;
    }
    Some(crystal as u64 * ebx as u64 / eax as u64)
}

/// CPUID leaf 0x16: EAX = processor base frequency in MHz (nominal, not always the TSC rate).
pub fn from_cpuid16(eax: u32) -> Option<u64> {
    let mhz = eax & 0xFFFF;
    (mhz != 0).then_some(mhz as u64 * 1_000_000)
}

/// Calibration against a reference counter: `tsc_delta` TSC ticks elapsed while the
/// reference advanced `ref_delta` ticks of `ref_hz`.
pub fn from_reference(tsc_delta: u64, ref_delta: u64, ref_hz: u64) -> Option<u64> {
    if ref_delta == 0 {
        return None;
    }
    Some((tsc_delta as u128 * ref_hz as u128 / ref_delta as u128) as u64)
}

/// Convert microseconds to TSC ticks.
pub fn us_to_ticks(us: u64, tsc_hz: u64) -> u64 {
    (us as u128 * tsc_hz as u128 / 1_000_000) as u64
}

pub const HPET_FS_PER_SEC: u64 = 1_000_000_000_000_000;
pub const PM_TIMER_HZ: u64 = 3_579_545;

/// HPET frequency from the COUNTER_CLK_PERIOD field (femtoseconds per tick).
pub fn hpet_hz(period_fs: u32) -> Option<u64> {
    (period_fs != 0).then(|| HPET_FS_PER_SEC / period_fs as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpuid15() {
        // client Core style: 24 MHz crystal, ratio 188/2 => 2.256 GHz
        assert_eq!(from_cpuid15(2, 188, 24_000_000, 0), Some(2_256_000_000));
        assert_eq!(from_cpuid15(2, 188, 0, 0), None);
        assert_eq!(from_cpuid15(2, 188, 0, 24_000_000), Some(2_256_000_000));
        assert_eq!(from_cpuid15(0, 1, 1, 1), None);
    }
    #[test]
    fn cpuid16_and_reference() {
        assert_eq!(from_cpuid16(1800), Some(1_800_000_000));
        assert_eq!(from_cpuid16(0), None);
        // 10 ms of HPET (14.318 MHz): 143180 ticks, TSC advanced 22_560_000
        assert_eq!(
            from_reference(22_560_000, 143_180, 14_318_000),
            Some(2_256_000_000)
        );
        assert_eq!(from_reference(1, 0, 1), None);
        assert_eq!(hpet_hz(69_841_279), Some(14_318_179));
        assert_eq!(us_to_ticks(1000, 2_000_000_000), 2_000_000);
    }
}
