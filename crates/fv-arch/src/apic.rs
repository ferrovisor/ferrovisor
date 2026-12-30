//! x2APIC register map and command encodings (SDM Vol. 3A ch. 11.12).

pub const X2APIC_MSR_BASE: u32 = 0x800;
pub const REG_ID: u32 = 0x802;
pub const REG_VERSION: u32 = 0x803;
pub const REG_TPR: u32 = 0x808;
pub const REG_EOI: u32 = 0x80B;
pub const REG_LDR: u32 = 0x80D;
pub const REG_SVR: u32 = 0x80F;
pub const REG_ESR: u32 = 0x828;
pub const REG_ICR: u32 = 0x830;
pub const REG_LVT_CMCI: u32 = 0x82F;
pub const REG_LVT_TIMER: u32 = 0x832;
pub const REG_LVT_THERMAL: u32 = 0x833;
pub const REG_LVT_PERF: u32 = 0x834;
pub const REG_LVT_LINT0: u32 = 0x835;
pub const REG_LVT_LINT1: u32 = 0x836;
pub const REG_LVT_ERROR: u32 = 0x837;
pub const REG_TIMER_INIT: u32 = 0x838;
pub const REG_TIMER_DIV: u32 = 0x83E;

pub const APIC_BASE_BSP: u64 = 1 << 8;
pub const APIC_BASE_X2APIC: u64 = 1 << 10;
pub const APIC_BASE_ENABLE: u64 = 1 << 11;

pub const SVR_ENABLE: u32 = 1 << 8;
pub const LVT_MASKED: u32 = 1 << 16;
pub const LVT_TIMER_TSC_DEADLINE: u32 = 0b10 << 17;
pub const LVT_TIMER_ONESHOT: u32 = 0;

/// Interrupt delivery modes (ICR bits 10:8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    Fixed = 0,
    Nmi = 4,
    Init = 5,
    StartUp = 6,
}

/// Destination shorthand (ICR bits 19:18).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shorthand {
    None = 0,
    SelfOnly = 1,
    AllIncludingSelf = 2,
    AllExcludingSelf = 3,
}

/// Build the 64-bit x2APIC ICR value (SDM 3A Fig. 11-28): destination in bits 63:32.
pub const fn icr(
    dest: u32,
    vector: u8,
    delivery: Delivery,
    level_assert: bool,
    shorthand: Shorthand,
) -> u64 {
    ((dest as u64) << 32)
        | ((shorthand as u64) << 18)
        | ((level_assert as u64) << 14)
        | ((delivery as u64) << 8)
        | vector as u64
}

/// CPUID.1:ECX feature bits
pub const CPUID1_ECX_X2APIC: u32 = 1 << 21;
pub const CPUID1_ECX_TSC_DEADLINE: u32 = 1 << 24;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icr_encodings() {
        // INIT assert to apic id 5
        assert_eq!(
            icr(5, 0, Delivery::Init, true, Shorthand::None),
            (5u64 << 32) | (1 << 14) | (5 << 8)
        );
        // SIPI vector 0x9f
        assert_eq!(
            icr(2, 0x9f, Delivery::StartUp, true, Shorthand::None) & 0xFFFF_FFFF,
            (1 << 14) | (6 << 8) | 0x9f
        );
        // fixed IPI to all excluding self
        assert_eq!(
            icr(0, 0x41, Delivery::Fixed, true, Shorthand::AllExcludingSelf),
            (3 << 18) | (1 << 14) | 0x41
        );
    }
}
