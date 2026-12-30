//! fv-devices — guest-visible device models. No `unsafe`, no hardware access: every
//! model is a state machine driven by the VMX exit handlers and unit-tested on the host.
//!
//! Index: `uart16550`, `legacy` (PIC, CMOS), `lapic`, `ioapic`, `pvclock` — the platform;
//! `virtio` (MMIO transport) + `virtq` (rings) with `virtio_console`, `virtio_blk`, `virtio_net`;
//! `pci_virt` — the virtual PCI bus for assigned (passthrough) functions.
//! Adding a model: see docs/04-architecture.md § 14.
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod ioapic;
pub mod lapic;
pub mod legacy;
pub mod pci_virt;
pub mod pvclock;
pub mod ring;
pub mod uart16550;
pub mod virtio;
pub mod virtio_blk;
pub mod virtio_console;
pub mod virtio_net;
pub mod virtq;
