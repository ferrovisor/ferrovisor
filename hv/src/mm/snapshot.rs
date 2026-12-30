//! VM snapshot and fork (P1.10, ADR-024).
//!
//! A snapshot freezes a single-vCPU VM at its `FV_READY` hypercall: guest-state VMCS fields,
//! GPRs, XSAVE/MSR state, the virtual LAPIC and the device models are copied; the guest RAM (its
//! map and the pool runs behind it, `Arc<RamBlocks>`) outlives the template. A fork gets a fresh
//! VMCS/EPT that maps the shared runs read-only and copies 4 KiB pages on first write (`CowMem`).

use crate::guestmem::RamBlocks;
use crate::vmx::GuestRegs;
use crate::xstate::CpuState;
use alloc::sync::Arc;
use alloc::vec::Vec;
use fv_devices::ioapic::IoApic;
use fv_devices::lapic::Lapic;
use fv_devices::legacy::{Cmos, Pic};
use fv_devices::uart16550::Uart16550;
use fv_devices::virtio::VirtioMmio;
use fv_mm::ramlayout::GuestRamMap;
use fv_vmx::vmcs;
use spin::Mutex;

/// VMCS guest-state fields that define a vCPU (SDM Vol 3C §24.4).
pub const GUEST_FIELDS: &[u32] = &[
    vmcs::GUEST_ES_SEL,
    vmcs::GUEST_CS_SEL,
    vmcs::GUEST_SS_SEL,
    vmcs::GUEST_DS_SEL,
    vmcs::GUEST_FS_SEL,
    vmcs::GUEST_GS_SEL,
    vmcs::GUEST_LDTR_SEL,
    vmcs::GUEST_TR_SEL,
    vmcs::GUEST_ES_LIMIT,
    vmcs::GUEST_CS_LIMIT,
    vmcs::GUEST_SS_LIMIT,
    vmcs::GUEST_DS_LIMIT,
    vmcs::GUEST_FS_LIMIT,
    vmcs::GUEST_GS_LIMIT,
    vmcs::GUEST_LDTR_LIMIT,
    vmcs::GUEST_TR_LIMIT,
    vmcs::GUEST_GDTR_LIMIT,
    vmcs::GUEST_IDTR_LIMIT,
    vmcs::GUEST_ES_AR,
    vmcs::GUEST_CS_AR,
    vmcs::GUEST_SS_AR,
    vmcs::GUEST_DS_AR,
    vmcs::GUEST_FS_AR,
    vmcs::GUEST_GS_AR,
    vmcs::GUEST_LDTR_AR,
    vmcs::GUEST_TR_AR,
    vmcs::GUEST_ES_BASE,
    vmcs::GUEST_CS_BASE,
    vmcs::GUEST_SS_BASE,
    vmcs::GUEST_DS_BASE,
    vmcs::GUEST_FS_BASE,
    vmcs::GUEST_GS_BASE,
    vmcs::GUEST_LDTR_BASE,
    vmcs::GUEST_TR_BASE,
    vmcs::GUEST_GDTR_BASE,
    vmcs::GUEST_IDTR_BASE,
    vmcs::GUEST_CR0,
    vmcs::GUEST_CR3,
    vmcs::GUEST_CR4,
    // T8: what the guest reads back (CD/NW and the emulated CR4 bits are not in the real registers).
    vmcs::CR0_READ_SHADOW,
    vmcs::CR4_READ_SHADOW,
    vmcs::GUEST_DR7,
    vmcs::GUEST_RSP,
    vmcs::GUEST_RIP,
    vmcs::GUEST_RFLAGS,
    vmcs::GUEST_DEBUGCTL,
    vmcs::GUEST_PAT,
    vmcs::GUEST_EFER,
    vmcs::GUEST_INTERRUPTIBILITY,
    vmcs::GUEST_ACTIVITY_STATE,
    vmcs::GUEST_PENDING_DBG,
    vmcs::GUEST_SYSENTER_CS,
    vmcs::GUEST_SYSENTER_ESP,
    vmcs::GUEST_SYSENTER_EIP,
];

pub struct VcpuSnap {
    pub regs: GuestRegs,
    pub fields: Vec<(u32, u64)>,
    pub lapic: Lapic,
    pub cpu: CpuState,
    pub apic_base: u64,
    pub tsc_adjust: u64,
    /// the guest's TSC when the snapshot was taken (host TSC + offset): forks continue from here
    pub guest_tsc: u64,
    /// guest TSC at which the paravirtual clock reads 0
    pub kvm_epoch_tsc: u64,
    pub spec_ctrl: u64,
    pub pvclock_gpa: Option<u64>,
    pub pending_exc: Option<(u32, Option<u32>)>,
    pub reinject: Option<(u32, u32, u64)>,
    /// virtio queues with work left from a budgeted batch (bit `device * 4 + queue`): the fork goes on
    /// with them, as the template would have
    pub virtio_more: u32,
}

pub struct DevSnap {
    pub uart: Uart16550,
    pub pic: Pic,
    pub cmos: Cmos,
    pub ioapic: IoApic,
    pub virtio: Vec<VirtioMmio>,
}

pub struct SnapInner {
    pub vcpu: VcpuSnap,
    pub dev: DevSnap,
}

pub struct Snapshot {
    pub inner: Mutex<SnapInner>,
    /// the template's RAM runs (freed with the last reference) and its layout
    pub ram: Arc<RamBlocks>,
    pub map: Arc<GuestRamMap>,
    /// RAM bytes in total
    pub ram_size: u64,
    /// VM id of the template
    pub template_id: u32,
    /// TSC when the snapshot was taken
    pub taken_tsc: u64,
}
