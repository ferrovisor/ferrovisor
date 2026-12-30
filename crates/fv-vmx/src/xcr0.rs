//! XCR0 (XFEATURE_ENABLED_MASK) rules: which values `XSETBV` accepts. The hypervisor executes the
//! guest's `XSETBV` in root mode, where a value the CPU rejects raises #GP in the host, so every
//! rule the CPU checks must be checked here first (ADR-028).
//!
//! SDM Vol 1, §13.3 "Enabling the XSAVE Feature Set and XSAVE-Enabled Features" and the XSETBV
//! instruction reference (Vol 2B).

/// x87 state; must always be set.
pub const X87: u64 = 1 << 0;
/// SSE state (XMM, MXCSR).
pub const SSE: u64 = 1 << 1;
/// AVX state (upper halves of YMM0-15).
pub const AVX: u64 = 1 << 2;
/// MPX bound registers.
pub const BNDREGS: u64 = 1 << 3;
/// MPX configuration and status.
pub const BNDCSR: u64 = 1 << 4;
/// AVX-512 opmask registers k0-7.
pub const OPMASK: u64 = 1 << 5;
/// AVX-512 upper halves of ZMM0-15.
pub const ZMM_HI256: u64 = 1 << 6;
/// AVX-512 ZMM16-31.
pub const HI16_ZMM: u64 = 1 << 7;
/// Protection-key rights register.
pub const PKRU: u64 = 1 << 9;
/// AMX tile configuration.
pub const XTILECFG: u64 = 1 << 17;
/// AMX tile data.
pub const XTILEDATA: u64 = 1 << 18;

const MPX: u64 = BNDREGS | BNDCSR;
const AVX512: u64 = OPMASK | ZMM_HI256 | HI16_ZMM;
const AMX: u64 = XTILECFG | XTILEDATA;

/// Supervisor-state components (IA32_XSS only); never valid in XCR0. CPUID.(EAX=0DH,ECX=0)
/// enumerates only user components, so this is a second line of defense.
pub const SUPERVISOR: u64 = (1 << 8) | (0x1F << 10) | (1 << 15) | (1 << 16);

/// May `XSETBV` with ECX = `index` and `value` be executed, given the host-supported mask
/// (`CPUID.(EAX=0DH,ECX=0):EDX:EAX`)?
pub fn valid(index: u32, value: u64, supported: u64) -> bool {
    let all = |m: u64| value & m == m;
    let none = |m: u64| value & m == 0;
    index == 0
        && value & X87 != 0
        && value & !(supported & !SUPERVISOR) == 0
        && (none(AVX) || all(SSE))
        && (all(MPX) || none(MPX))
        && (none(AVX512) || (all(AVX512) && all(AVX)))
        && (all(AMX) || none(AMX))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Coffee Lake / Comet Lake (the lab boxes): x87 SSE AVX BNDREGS BNDCSR.
    const COFFEE: u64 = 0x1F;
    /// Sapphire Rapids: + AVX-512, PKRU, AMX.
    const SPR: u64 = 0x602E7;

    #[test]
    fn accepts_consistent_sets() {
        for v in [1, 3, 7, 0x1F, 0x1B] {
            assert!(valid(0, v, COFFEE), "{v:#x}");
        }
        for v in [1, 3, 7, 0xE7, 0x2E7, 0x602E7, 0x60003, 0x203] {
            assert!(valid(0, v, SPR), "{v:#x}");
        }
    }

    #[test]
    fn rejects_what_the_cpu_rejects() {
        // the report's example: MPX halves on a CPU that has MPX
        for v in [0x0B, 0x13, 0x02, 0x05, 0x04, 0, 1 << 63] {
            assert!(!valid(0, v, COFFEE), "{v:#x}");
        }
        for v in [0x27, 0x67, 0xA7, 0xE3, 0xE5, 0x20003, 0x40003, 0x100 | 3] {
            assert!(!valid(0, v, SPR), "{v:#x}");
        }
        // unsupported on this host
        assert!(!valid(0, 0xE7, COFFEE));
        // supervisor bits even if a (broken) mask claimed them
        assert!(!valid(0, 0x103, u64::MAX));
        // only XCR0 exists
        assert!(!valid(1, 3, COFFEE));
    }
}
