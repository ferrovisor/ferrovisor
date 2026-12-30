//! Guest CR4 policy (ADR-029): the bits a guest owns. Every other bit is host-owned through the
//! CR4 guest/host mask: the guest reads it from the read shadow (always 0) and an attempt to set
//! it exits and raises #GP(0), as a CPU without the feature would. This matches the CPUID
//! allow-list (`crate::cpuid`): no VMXE/SMXE, LA57, PKE, CET, PKS, UINTR, KL, LAM.
//! SDM Vol 3A §2.5 (CR4 bits), Vol 3C §25.6.6 (guest/host masks and read shadows).

pub const VME: u64 = 1 << 0;
pub const PVI: u64 = 1 << 1;
pub const TSD: u64 = 1 << 2;
pub const DE: u64 = 1 << 3;
pub const PSE: u64 = 1 << 4;
pub const PAE: u64 = 1 << 5;
pub const MCE: u64 = 1 << 6;
pub const PGE: u64 = 1 << 7;
pub const PCE: u64 = 1 << 8;
pub const OSFXSR: u64 = 1 << 9;
pub const OSXMMEXCPT: u64 = 1 << 10;
pub const UMIP: u64 = 1 << 11;
pub const LA57: u64 = 1 << 12;
pub const VMXE: u64 = 1 << 13;
pub const SMXE: u64 = 1 << 14;
pub const FSGSBASE: u64 = 1 << 16;
pub const PCIDE: u64 = 1 << 17;
pub const OSXSAVE: u64 = 1 << 18;
pub const KL: u64 = 1 << 19;
pub const SMEP: u64 = 1 << 20;
pub const SMAP: u64 = 1 << 21;
pub const PKE: u64 = 1 << 22;
pub const CET: u64 = 1 << 23;
pub const PKS: u64 = 1 << 24;
pub const UINTR: u64 = 1 << 25;

/// Bits the guest may set. For a bit the host CPU lacks, CR4_FIXED1 makes the hardware raise #GP
/// on the guest's MOV itself.
pub const GUEST_OWNED: u64 = VME
    | PVI
    | TSD
    | DE
    | PSE
    | PAE
    | PGE
    | PCE
    | OSFXSR
    | OSXMMEXCPT
    | UMIP
    | FSGSBASE
    | PCIDE
    | OSXSAVE
    | SMEP
    | SMAP;

/// CR4 guest/host mask: everything the guest does not own (includes VMXE, which VMX operation
/// keeps set in the real guest CR4).
pub const HOST_MASK: u64 = !GUEST_OWNED;

/// Host-owned but emulated: the guest may set and clear it (it sees its value in the read shadow),
/// the real bit stays set. MCE: a machine check with CR4.MCE = 0 shuts the processor down; with it
/// set it is an exception the hypervisor intercepts (ADR-036).
pub const EMULATED: u64 = MCE;

/// Bits always set in the real guest CR4 on top of the VMX fixed bits.
pub const FORCED: u64 = MCE;

/// Read shadow for a guest's view of CR4: the guest-owned and emulated bits.
pub const fn shadow(cr4: u64) -> u64 {
    cr4 & (GUEST_OWNED | EMULATED)
}

/// A guest MOV to CR4 of `value` exited (it differs from the shadow in a host-owned bit). `None`
/// means #GP(0); `Some(real)` is the new real CR4 (`fixed` = bits VMX requires set, e.g. VMXE).
/// The guest's view is [`shadow`]`(value)`.
pub const fn mov_to_cr4(value: u64, fixed: u64) -> Option<u64> {
    if value & HOST_MASK & !EMULATED != 0 {
        None
    } else {
        Some((value & !EMULATED) | fixed | FORCED)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_owns_only_virtualized_bits() {
        for b in [LA57, VMXE, SMXE, KL, PKE, CET, PKS, UINTR, 1 << 28, 1 << 63] {
            assert_eq!(GUEST_OWNED & b, 0, "{b:#x}");
            assert_eq!(mov_to_cr4(PAE | b, VMXE), None, "{b:#x}");
        }
        assert_eq!(
            mov_to_cr4(PAE | PGE | OSXSAVE, VMXE),
            Some(PAE | PGE | OSXSAVE | VMXE | MCE)
        );
        assert_eq!(shadow(PAE | VMXE | PGE), PAE | PGE);
        // MCE: the guest's choice in the shadow, always set for real
        assert_eq!(mov_to_cr4(PAE | MCE, VMXE), Some(PAE | MCE | VMXE));
        assert_eq!(mov_to_cr4(PAE, VMXE), Some(PAE | MCE | VMXE));
        assert_eq!(shadow(PAE | MCE), PAE | MCE);
        assert_eq!(HOST_MASK & MCE, MCE);
        // the Linux boot set
        let linux =
            PAE | PGE | OSFXSR | OSXMMEXCPT | OSXSAVE | FSGSBASE | PCIDE | SMEP | SMAP | UMIP;
        assert_eq!(linux & HOST_MASK, 0);
    }
}
