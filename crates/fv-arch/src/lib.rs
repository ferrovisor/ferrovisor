//! fv-arch — x86-64 architecture primitives: port I/O, MSRs, CPUID, control registers,
//! descriptor-table encodings, frame-pointer backtraces. Encodings are pure and
//! host-testable; the few `unsafe` instruction wrappers are small and named.
#![no_std]
#![cfg_attr(not(test), allow(unexpected_cfgs))]

#[cfg(test)]
extern crate std;

pub mod acpi;
pub mod apic;
pub mod backtrace;
pub mod desc;
pub mod mce;
pub mod mitigations;
pub mod msr;
pub mod nospec;
pub mod port;
pub mod rand;
pub mod regs;
pub mod sync;
pub mod tsc;
