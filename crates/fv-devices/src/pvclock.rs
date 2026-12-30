//! KVM paravirtual clock structures (ADR-008): `pvclock_vcpu_time_info`,
//! `pvclock_wall_clock` and the TSC->ns scaling parameters (Linux pvclock-abi.h).

pub const MSR_KVM_WALL_CLOCK_NEW: u32 = 0x4b56_4d00;
pub const MSR_KVM_SYSTEM_TIME_NEW: u32 = 0x4b56_4d01;
pub const PVCLOCK_TSC_STABLE_BIT: u8 = 1;

pub const KVM_FEATURE_CLOCKSOURCE2: u32 = 1 << 3;
pub const KVM_FEATURE_CLOCKSOURCE_STABLE_BIT: u32 = 1 << 24;

/// TSC -> nanosecond scale: `ns = ((delta << shift) * mul) >> 32` (shift may be negative).
/// This is the algorithm of KVM's `kvm_get_time_scale(NSEC_PER_SEC, tsc_hz)`.
pub fn time_scale(tsc_hz: u64) -> (u32, i8) {
    let scaled_hz: u64 = 1_000_000_000;
    let mut tps64 = tsc_hz;
    let mut scaled64 = scaled_hz;
    let mut shift: i32 = 0;
    while tps64 > scaled64 * 2 || tps64 & 0xffff_ffff_0000_0000 != 0 {
        tps64 >>= 1;
        shift -= 1;
    }
    let mut tps32 = tps64 as u32;
    while tps32 as u64 <= scaled64 || scaled64 & 0xffff_ffff_0000_0000 != 0 {
        if scaled64 & 0xffff_ffff_0000_0000 != 0 || tps32 & 0x8000_0000 != 0 {
            scaled64 >>= 1;
        } else {
            tps32 <<= 1;
        }
        shift += 1;
    }
    let mul = ((scaled64 << 32) / tps32 as u64) as u32;
    (mul, shift as i8)
}

/// Guest-side computation (what Linux's `pvclock_scale_delta` does).
pub fn scale_delta(delta: u64, mul: u32, shift: i8) -> u64 {
    let d = if shift < 0 {
        delta >> (-shift) as u32
    } else {
        delta << shift as u32
    };
    ((d as u128 * mul as u128) >> 32) as u64
}

/// 32-byte `pvclock_vcpu_time_info`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeInfo {
    pub version: u32,
    pub tsc_timestamp: u64,
    pub system_time: u64,
    pub tsc_to_system_mul: u32,
    pub tsc_shift: i8,
    pub flags: u8,
}

impl TimeInfo {
    pub fn to_bytes(&self) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[0..4].copy_from_slice(&self.version.to_le_bytes());
        b[8..16].copy_from_slice(&self.tsc_timestamp.to_le_bytes());
        b[16..24].copy_from_slice(&self.system_time.to_le_bytes());
        b[24..28].copy_from_slice(&self.tsc_to_system_mul.to_le_bytes());
        b[28] = self.tsc_shift as u8;
        b[29] = self.flags;
        b
    }
}

/// 12-byte `pvclock_wall_clock`.
pub fn wall_clock_bytes(version: u32, sec: u32, nsec: u32) -> [u8; 12] {
    let mut b = [0u8; 12];
    b[0..4].copy_from_slice(&version.to_le_bytes());
    b[4..8].copy_from_slice(&sec.to_le_bytes());
    b[8..12].copy_from_slice(&nsec.to_le_bytes());
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scaling_matches_exact_math() {
        for hz in [
            1_799_970_000u64,
            2_400_000_000,
            3_000_000_000,
            1_000_000_000,
            800_000_000,
            4_500_000_000,
        ] {
            let (mul, shift) = time_scale(hz);
            for delta in [hz / 1000, hz, hz * 10, 123_456_789_012] {
                let got = scale_delta(delta, mul, shift) as f64;
                let want = delta as f64 * 1e9 / hz as f64;
                assert!(
                    (got - want).abs() <= 2.0 || (got - want).abs() / want < 1e-6,
                    "hz={hz} delta={delta} got={got} want={want}"
                );
            }
        }
    }

    #[test]
    fn struct_layout() {
        let t = TimeInfo {
            version: 2,
            tsc_timestamp: 0x1122,
            system_time: 0x3344,
            tsc_to_system_mul: 0x5566,
            tsc_shift: -1,
            flags: PVCLOCK_TSC_STABLE_BIT,
        };
        let b = t.to_bytes();
        assert_eq!(b.len(), 32);
        assert_eq!(u32::from_le_bytes(b[0..4].try_into().unwrap()), 2);
        assert_eq!(u64::from_le_bytes(b[8..16].try_into().unwrap()), 0x1122);
        assert_eq!(u64::from_le_bytes(b[16..24].try_into().unwrap()), 0x3344);
        assert_eq!((b[28] as i8, b[29]), (-1, 1));
        assert_eq!(wall_clock_bytes(2, 7, 9)[4..8], 7u32.to_le_bytes());
    }
}
