//! fv-vmx — pure VMX logic: VMCS field encodings, control adjustment from capability
//! MSRs, EPT entry format, exit decoding, 64-bit guest setup. Hardware access
//! (VMXON, VMREAD/VMWRITE, VMLAUNCH) lives in `hv`.
#![no_std]

#[cfg(test)]
extern crate std;

pub mod caps;
pub mod controls;
pub mod cpuid;
pub mod cr0;
pub mod cr4;
pub mod ept;
pub mod exit;
pub mod guest_setup;
pub mod mmio;
pub mod vmcs;
pub mod xcr0;
