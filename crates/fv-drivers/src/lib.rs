//! fv-drivers — pure parts of the hardware drivers (see docs/04-architecture.md § 14): PCI config
//! decoding and the NVMe command/queue/PRP encoding. Register access and DMA memory live in the
//! `hv` glue so everything here is host-testable.
#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod nvme;
pub mod pci;
pub mod pci_quirks;
pub mod vtd;
