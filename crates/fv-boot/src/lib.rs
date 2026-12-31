//! fv-boot — boot-argument parsing now; Linux boot protocol (bzImage, boot_params,
//! e820, MP table) in P1.4b. Pure logic, host-testable.
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod apinote;
pub mod args;
pub mod bzimage;
pub mod campaign;
pub mod config;
pub mod crashguard;
pub mod elf;
pub mod lineedit;
pub mod linux;
pub mod mptable;
pub mod nicplan;
pub mod pe;
pub mod supervise;
