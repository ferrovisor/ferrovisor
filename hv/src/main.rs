//! The production image (`hv.efi`): the hypervisor without test hooks. The test image with the
//! scenarios is `hv-test` (ADR-052).
#![no_std]
#![no_main]

use uefi::prelude::*;

#[entry]
fn efi_main() -> Status {
    hv::boot(hv::Hooks::NONE)
}
