//! A virtual machine (one or more vCPUs): VMCS programming, exit handling, interrupt
//! injection and the device bus (UART, PIC, CMOS, LAPIC, IOAPIC, kvmclock).

mod cpu_model;
mod diag;
mod exits;
mod irq;
mod lifecycle;
mod mmio_emul;
mod pio_msr;
mod run;
mod setup;

use crate::guestmem::{CowMem, HostGuestMem, RamBlocks};
use crate::mem::{self, Identity};
use crate::percpu::PerCpu;
use crate::vmx::{self, fv_vmx_exit, fv_vmx_run, vmread, vmwrite, GuestRegs, VmxError};
use crate::{apic, time};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use fv_arch::{msr, regs};
use fv_devices::ioapic::{self, IoApic};
use fv_devices::lapic::{self, Access, Lapic};
use fv_devices::legacy::{Cmos, Pic};
use fv_devices::pvclock;
use fv_devices::ring::ByteRing;
use fv_devices::uart16550::Uart16550;
use fv_devices::virtio::{self, VirtioMmio};
use fv_devices::virtio_blk::VirtioBlk;
use fv_devices::virtio_console::VirtioConsole;
use fv_devices::virtio_net::{Loopback, VirtioNet};
use fv_mm::ramlayout::GuestRamMap;
use fv_mm::{Attrs, FrameAllocator, GuestMemory, MemType, PageSize, PageTable};
use fv_vmx::caps::VmxCaps;
use fv_vmx::controls::{self, adjust_controls, entry, exit as xc, pin, proc, proc2};
use fv_vmx::cpuid as cpuid_policy;
use fv_vmx::ept::{eptp, EptFormat};
use fv_vmx::exit::{self as xd, Basic};
use fv_vmx::guest_setup::Layout;
use fv_vmx::mmio::{self, CodeMode, Op, Operand, PagingMode};
use fv_vmx::vmcs;
use spin::Mutex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VmFault {
    EntryFailed(String),
    EptViolation {
        gpa: u64,
        qual: u64,
    },
    TripleFault,
    Unhandled(u16),
    Internal(&'static str),
    /// the guest used something the hypervisor deliberately does not emulate (string I/O, ...)
    Unsupported(&'static str),
    /// the VM's heap account went over its limit (ADR-027): (bytes, limit)
    HeapBudget(usize, usize),
    /// no host frame for a copy-on-write page
    OutOfMemory,
}

/// Lifecycle of a VM (ADR-032). Changed only by compare-exchange, and held across a
/// whole hypercall: `Starting` keeps `VM_DESTROY` out while guest RAM is built; a failed start ends in `Failed`, from which the VM can be destroyed.
///
/// ```text
/// Created --VM_START--> Starting --ok--> Running --vCPUs gone--> (destroy) Dead
///                                \--error--> Failed --(destroy)--> Dead
/// Created --(destroy)--> Dead
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Life {
    Created = 0,
    Starting = 2,
    Running = 3,
    Failed = 4,
    Dead = 5,
}

impl Life {
    fn from_u8(v: u8) -> Life {
        match v {
            0 => Life::Created,
            2 => Life::Starting,
            3 => Life::Running,
            4 => Life::Failed,
            _ => Life::Dead,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopReason {
    /// HLT with interrupts disabled: the guest can never wake up
    Halted,
    /// guest requested a reset/reboot (port 0x64 <- 0xFE, 0xCF9)
    Reset,
    /// stopped on request of the management VM
    Stopped,
    /// the management VM asked for a planned restart of itself (`HV_RESTART_MGMT`, ADR-042)
    RestartRequested,
    Fault(VmFault),
}

#[derive(Default, Debug, Clone)]
pub struct ExitStats {
    pub total: u64,
    pub io: u64,
    pub hlt: u64,
    pub cpuid: u64,
    pub ext_intr: u64,
    pub msr: u64,
    pub mmio: u64,
    pub mmio_ioapic: u64,
    pub mmio_virtio: u64,
    pub intr_window: u64,
    pub cow_faults: u64,
    pub injected: u64,
    pub other: u64,
    /// longest time from a VM exit to the next entry (TSC ticks): the time bound of exit handling
    /// (ADR-034)
    pub max_exit_tsc: u64,
    pub by_reason: Vec<u32>,
}

const IOAPIC_GPA: u64 = ioapic::BASE;
const LAPIC_GPA: u64 = 0xFEE0_0000;
/// virtio-mmio devices: slot n at `VIRTIO_BASE + n * 0x1000`, IOAPIC pin `VIRTIO_PIN0 + n`.
pub const VIRTIO_BASE: u64 = 0xD000_0000;
pub const VIRTIO_PIN0: u8 = 5;
const GP: u32 = 13;
const UD: u32 = 6;
/// Host-side scheduling quantum (ADR-019: host APIC timer instead of the VMX preemption timer).
pub const SLICE_US: u64 = 5_000;

struct Devices {
    uart: Uart16550,
    pic: Pic,
    cmos: Cmos,
    ioapic: IoApic,
    /// the last `console_cap` bytes the guest wrote to its console (16550 or virtio-console)
    console: ByteRing,
    line: String,
    init_marker_tsc: Option<u64>,
    /// TSC of the first byte the guest wrote to its console (≈ start_kernel with earlyprintk)
    first_console_tsc: Option<u64>,
    /// TSC when the console showed the kernel banner ("Linux version", i.e. start_kernel ran) and
    /// "Run /init as init process"
    kernel_banner_tsc: Option<u64>,
    run_init_tsc: Option<u64>,
    /// TSC of the forked guest's "FV-FORK" ready line
    fork_ready_tsc: Option<u64>,
    guest_uptime_ms: Option<u64>,
    /// console bytes that arrived through the 16550 / through virtio-console
    uart_bytes: u64,
    virtio_bytes: u64,
    virtio: Vec<VirtioMmio>,
    /// virtual PCI bus (legacy conf1 ports) with the assigned device, if any
    pci: fv_devices::pci_virt::PciVirt,
    pci_bdf: Option<fv_drivers::pci::Bdf>,
}

/// (bdf, MSI capability layout, current routing) of an assigned device.
pub type AssignedMsi = (
    fv_drivers::pci::Bdf,
    Option<(u16, bool)>,
    Option<(usize, u16)>,
);
/// (bdf, MSI-X cap offset, real table address, table size, guest (enable, function mask)).
pub type MsixParams = (fv_drivers::pci::Bdf, u16, u64, usize, (bool, bool));

/// (MSR, is_write) and (port, is_write) pairs the guest touched that no handler knows.
pub type Unhandled = (Vec<(u32, bool)>, Vec<(u16, bool)>);

/// Distinct unknown MSR/port accesses of a VM (logged once each). Bounded: a guest that sweeps
/// the MSR or port space fills `NOTES_CAP` entries, the rest is only counted.
#[derive(Default)]
struct Notes {
    msrs: Vec<(u32, bool)>,
    ports: Vec<(u16, bool)>,
    /// accesses not recorded because the table was full
    overflow: u64,
}

/// One unknown access for [`Vm::note`].
pub(super) enum Note {
    Msr(u32, bool),
    Port(u16, bool),
}

/// Entries per kind in [`Notes`].
pub const NOTES_CAP: usize = 64;
/// Hypervisor log lines a guest may trigger (console echo, unknown MSRs, failing hypercalls,
/// FV_LOG_WRITE): a burst of `GUEST_LOG_BURST` (a booting kernel), then `GUEST_LOG_PER_S` per
/// second; the rest is counted and summarised.
pub const GUEST_LOG_PER_S: u32 = 10;
pub const GUEST_LOG_BURST: u32 = 200;

/// Creation parameters of a VM.
pub struct VmParams {
    pub ram_mib: u64,
    pub vcpus: usize,
    /// 0 = off; otherwise kill a vCPU that runs this long with interrupts off and no exits
    pub watchdog_ms: u64,
    /// virtio devices (slots in this order: console, blk, net)
    pub virtio_console: bool,
    pub blk_image: Option<&'static [u8]>,
    /// block backend for virtio-blk (takes precedence over `blk_image`)
    pub blk: Option<Box<dyn fv_block::BlockBackend>>,
    pub virtio_net: bool,
    /// attach the virtio-net device to this vswitch port instead of a loopback
    pub net_port: Option<usize>,
    pub net_mac: [u8; 6],
    /// management VM: may issue privileged hypercalls
    pub privileged: bool,
    /// bytes of console output kept for `VM_CONSOLE` (a ring: older bytes are overwritten)
    pub console_cap: usize,
    /// the owner's opaque blob, returned by `VM_STATUS`/`VM_LIST` (ADR-042)
    pub owner: fv_hypercall::Owner,
    /// host name and user data for the guest's configuration blob (`FV_CONFIG_READ`)
    pub config: fv_hypercall::ConfigIn,
}

/// Console bytes kept per VM unless a scenario asks for another size.
pub const DEFAULT_CONSOLE_CAP: usize = 64 << 10;

/// Heap limit of a VM (ADR-027): what its configuration can legitimately hold —
/// measured structures (a blob VM ~8 KB, a Linux fork ~5 KB, rounded up generously), vCPUs,
/// the bounded buffers (console ring, virtio-console staging, switch queue, frames in flight),
/// and for the management VM the hub queue and room for control-plane work.
pub fn heap_limit(vcpus: usize, console_cap: usize, net: bool, privileged: bool) -> usize {
    const BASE: usize = 64 << 10;
    // the owner blob lives inside the `Vm` allocation, charged to the VM's own account
    const OWNER: usize =
        core::mem::size_of::<fv_hypercall::Owner>() + core::mem::size_of::<fv_hypercall::Config>();
    const PER_VCPU: usize = 16 << 10;
    const FRAME: usize = fv_devices::virtio_net::MAX_FRAME + 1024;
    BASE + OWNER
        + vcpus * PER_VCPU
        + console_cap
        + fv_devices::virtio_console::OUT_CAP
        + if net { fv_net::RX_BYTES + 2 * FRAME } else { 0 }
        + if privileged {
            fv_net::HUB_RX_BYTES + (1 << 20)
        } else {
            0
        }
}

/// Switch port, MAC and address of a fork's NIC (`VM_FORK` with `F_NET`).
#[derive(Clone, Copy)]
pub struct ForkNet {
    pub port: usize,
    pub mac: [u8; 6],
    pub ip: [u8; 4],
}

const NO_PORT: usize = usize::MAX;

/// The shared part of a virtual machine: memory, devices, per-vCPU APICs and run state.
/// vCPUs ([`Vcpu`]) hold an `Arc<Vm>`; lock order is `dev` -> `lapics[i]` -> leaf locks.
pub struct Vm {
    pub id: u32,
    /// heap account everything this VM causes is charged to (`mm::account`)
    pub account: u32,
    /// host frames held by the vCPUs (VMCS, I/O and MSR bitmaps), in 4 KiB frames
    pub(super) vcpu_frames: AtomicU64,
    /// guest RAM layout (regions, and the host runs behind them); use [`Vm::ram`] for access
    pub ram_map: Arc<GuestRamMap>,
    /// the pool runs behind the RAM, shared with a snapshot and its forks: `destroy` drops this
    /// VM's reference, the last one returns them to the pool
    ram_blocks: Mutex<Option<Arc<RamBlocks>>>,
    /// copy-on-write state of a forked VM; owned here so it lives exactly as long as the VM
    cow: Option<CowMem>,
    pub ept: PageTable<EptFormat>,
    /// RAM bytes this VM allocated itself (0 for a fork, which shares the template's)
    own_ram: u64,
    pub nvcpus: usize,
    dev: Mutex<Devices>,
    lapics: Vec<Mutex<Lapic>>,
    pub apic_ids: Vec<u32>,
    /// pCPU index / APIC id each vCPU is bound to (set at start)
    vcpu_cpu: Vec<AtomicU32>,
    vcpu_apic: Vec<AtomicU32>,
    /// pending startup IPI: bit 8 valid, bits 7:0 vector
    sipi: Vec<AtomicU32>,
    stop: Mutex<Option<StopReason>>,
    stopping: AtomicBool,
    /// vCPUs started and not finished yet (0 before `start`)
    live: AtomicU32,
    /// lifecycle state ([`Life`]); every change is a compare-exchange (ADR-032)
    life: AtomicU8,
    destroyed: AtomicBool,
    tsc_hz: u64,
    pub created_tsc: u64,
    /// guest TSC at which the paravirtual clock (`kvmclock`) reads 0: `created_tsc` for a cold VM, the
    /// template's for a fork, so that sched_clock continues over a snapshot
    pub kvm_epoch_tsc: u64,
    wall_epoch: u64,
    pub watchdog_ms: u64,
    notes: Mutex<Notes>,
    stats: Mutex<ExitStats>,
    vcpu_run_tsc: Vec<AtomicU64>,
    /// device passed through to this VM (leaf lock)
    assigned: Mutex<Option<crate::passthrough::Assigned>>,
    /// may issue privileged hypercalls (management VM)
    pub privileged: bool,
    /// the owner's blob (set at creation, never changes)
    pub owner: fv_hypercall::Owner,
    /// the configuration blob the guest reads with `FV_CONFIG_READ`: entropy and wall clock are
    /// drawn when the VM is created or forked, never taken over from a snapshot
    pub config: fv_hypercall::Config,
    /// the guest reported `FV_STATE(READY)` (its agent applied the configuration)
    pub ready: AtomicBool,
    /// vswitch port of the virtio-net device (`NO_PORT` if none); a template gives its port up at the
    /// freeze, so its slot can go to a fork without the template's destroy removing it again
    net_port: AtomicUsize,
    /// frames may be waiting in the switch for this VM
    net_rx: AtomicBool,
    /// TSC of vCPU 0's first VM entry (0 = not yet)
    t_first_entry: AtomicU64,
    /// interrupt-state dump (`FV-IRQ-DIAG`): `IRQ_DIAG_*` bits: requested reasons, and the reasons
    /// already dumped (each reason at most once per VM: the trigger is guest-controlled)
    irq_diag: AtomicU8,
    /// `time::now_us` of the last `HV_HEARTBEAT` (0 = none yet; the supervisor watches it)
    heartbeat_us: AtomicU64,
    /// the last hypercall of this VM that took 10 s or more: (`time::now_us` at its end, µs it took, the call)
    slow_call: Mutex<Option<(u64, u64, fv_hypercall::Nr)>>,
    /// snapshot this VM at its next FV_READY hypercall (then it stops)
    pub snap_on_ready: AtomicBool,
    pub snapshot: Mutex<Option<Arc<crate::snapshot::Snapshot>>>,
    /// fork: state to install when the vCPU is first scheduled
    pending_restore: Mutex<Option<Arc<crate::snapshot::Snapshot>>>,
    /// spec and images (shared, ADR-048) of a not-yet-started VM
    pub staged: Mutex<crate::hypercall::Staged>,
    /// token bucket state for FV_LOG_WRITE (tsc of window start, bytes used)
    pub log_budget: Mutex<(u64, u64)>,
    /// limit for log lines this guest triggers (`may_log`)
    log_limit: fv_log::RateLimit,
}

/// One virtual CPU. Owned by the scheduler of the pCPU it is bound to; only that pCPU ever
/// touches its VMCS (no migration in Phase 1).
pub struct Vcpu {
    pub vm: Arc<Vm>,
    pub idx: usize,
    pub regs: GuestRegs,
    vmcs_pa: u64,
    launched: bool,
    pub stats: ExitStats,
    pub state: VcpuState,
    boot: Option<Layout>,
    proc_ctls: u32,
    invpcid: bool,
    rdtscp: bool,
    apic_base: u64,
    tsc_adjust: u64,
    /// added to the host TSC to give the guest's TSC (VMCS TSC offset). 0 for a cold VM; a fork
    /// continues the TSC of its template's snapshot so that a freeze is not elapsed time (ADR-046)
    tsc_offset: u64,
    /// the guest's IA32_SPEC_CTRL as written (filtered by `spec_ctrl_write_ok`); loaded into the
    /// CPU on entry and replaced by the host value on exit (`mitigations::on_entry`/`on_exit`)
    spec_ctrl: u64,
    /// FPU/SSE/AVX state, XCR0 and syscall MSRs, switched per scheduling slice
    cpu_state: crate::xstate::CpuState,
    pvclock_gpa: Option<u64>,
    pending_exc: Option<(u32, Option<u32>)>,
    reinject: Option<(u32, u32, u64)>,
    host_timer: Option<u64>,
    want_block: bool,
    /// virtio queues with work left after a budgeted batch, bit `slot * 4 + queue` (B10): continued
    /// before the next entry
    virtio_more: u32,
    /// a kick IPI arrived while the guest ran: end the slice so the scheduler can pick (B21)
    kicked: bool,
    slice_end: u64,
    /// consecutive quiet guest time (TSC ticks) for the watchdog, and the start of this slice
    quiet_tsc: u64,
    slice_start: u64,
    last_nonintr: u64,
    frames: Vec<(u64, usize)>,
}

#[derive(Clone, Copy)]
enum MmioTarget {
    IoApic,
    Virtio(usize),
    /// MSI-X table of the assigned device (offset relative to the first trapped page)
    Msix,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VcpuState {
    /// created, VMCS not programmed yet (boot CPU)
    New,
    /// application processor waiting for a startup IPI
    Offline,
    Ready,
    /// halted with interrupts enabled; wakes on a pending interrupt or timer
    Blocked,
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SliceEnd {
    Preempted,
    Blocked,
    Done,
}

/// Map every segment of `map` into `ept` with attributes `a` (2 MiB leaves: copy-on-write splits
/// them into 4 KiB pages, and the fork promise counts one table frame per 2 MiB).
fn map_ram(
    ept: &PageTable<EptFormat>,
    fa: &mut FrameAllocator,
    map: &GuestRamMap,
    a: Attrs,
) -> Result<(), fv_mm::paging::MapError> {
    for s in map.segments() {
        ept.map_range(&mut Identity, fa, s.gpa, s.hpa, s.len, a, PageSize::Size2M)?;
    }
    Ok(())
}

/// Free the table frames of an EPT that was never used (creation failed half-way).
fn free_ept(ept: &PageTable<EptFormat>, fa: &mut FrameAllocator) {
    for f in ept.table_frames(&Identity) {
        let _ = fa.free(f);
    }
}

fn new_lapic(id: u32, tsc_hz: u64) -> Lapic {
    let mut l = Lapic::new(id);
    l.tsc_hz = tsc_hz;
    l
}

/// Guest RAM of a VM asked for `mib` MiB: whole 2 MiB pages, at least one.
pub fn ram_bytes(mib: u64) -> u64 {
    mib.max(2).div_ceil(2) << 21
}

impl Vm {
    /// Allocate guest RAM from the page pool, build the EPT and the platform devices.
    /// `account`: heap account of this VM (`mm::account`); the caller charges to it already.
    pub fn new(id: u32, account: u32, mut prm: VmParams) -> Result<Arc<Vm>, VmxError> {
        let n = vcpu_count_ok(prm.vcpus)?;
        let size = ram_bytes(prm.ram_mib);
        let (map, blocks) = crate::vmm::pool_alloc_ram(size, crate::vmm::low_max(prm.privileged))?;
        let ept = {
            let mut g = mem::MM.lock();
            let st = g.as_mut().ok_or(VmxError::OutOfMemory)?;
            let ept = PageTable::<EptFormat>::new(&mut Identity, &mut st.fa)
                .map_err(|_| VmxError::OutOfMemory)?;
            let rwx = Attrs {
                read: true,
                write: true,
                exec: true,
                user: false,
                mem: MemType::WriteBack,
            };
            if map_ram(&ept, &mut st.fa, &map, rwx).is_err() {
                free_ept(&ept, &mut st.fa);
                return Err(VmxError::OutOfMemory);
            }
            ept
        };
        let tsc_hz = time::tsc_hz();
        let wall_epoch = host_wall_epoch();
        let dev = Devices {
            uart: Uart16550::new(),
            pic: Pic::default(),
            cmos: Cmos::new(wall_epoch),
            ioapic: IoApic::new().with_id(n as u8),
            console: ByteRing::new(prm.console_cap),
            line: String::new(),
            init_marker_tsc: None,
            first_console_tsc: None,
            kernel_banner_tsc: None,
            run_init_tsc: None,
            fork_ready_tsc: None,
            guest_uptime_ms: None,
            uart_bytes: 0,
            virtio_bytes: 0,
            virtio: build_virtio(&mut prm),
            pci: fv_devices::pci_virt::PciVirt::new(),
            pci_bdf: None,
        };
        let lapics = (0..n as u32).map(|i| new_lapic(i, tsc_hz)).collect();
        Ok(Self::assemble(
            id,
            n,
            (Arc::new(map), Some(Arc::new(blocks)), None),
            ept,
            size,
            dev,
            lapics,
            (prm.watchdog_ms, prm.privileged, prm.net_port, account),
            (prm.owner, prm.config, false),
            (None, None),
        ))
    }

    /// The common `Vm` literal: everything that does not depend on how the RAM came to be.
    #[allow(clippy::too_many_arguments)]
    fn assemble(
        id: u32,
        n: usize,
        (ram_map, ram_blocks, cow): (Arc<GuestRamMap>, Option<Arc<RamBlocks>>, Option<CowMem>),
        ept: PageTable<EptFormat>,
        own_ram: u64,
        dev: Devices,
        lapics: Vec<Lapic>,
        (watchdog_ms, privileged, net_port, account): (u64, bool, Option<usize>, u32),
        (owner, config_in, is_fork): (fv_hypercall::Owner, fv_hypercall::ConfigIn, bool),
        (kvm_epoch, net_cfg): (Option<u64>, Option<&ForkNet>),
    ) -> Arc<Vm> {
        let tsc_hz = time::tsc_hz();
        let wall_epoch = host_wall_epoch();
        let apic_ids: Vec<u32> = (0..n as u32).collect();
        Arc::new(Vm {
            id,
            account,
            vcpu_frames: AtomicU64::new(0),
            ram_map,
            ram_blocks: Mutex::new(ram_blocks),
            cow,
            ept,
            own_ram,
            nvcpus: n,
            dev: Mutex::new(dev),
            lapics: lapics.into_iter().map(Mutex::new).collect(),
            apic_ids,
            vcpu_cpu: (0..n).map(|_| AtomicU32::new(0)).collect(),
            vcpu_apic: (0..n).map(|_| AtomicU32::new(0)).collect(),
            sipi: (0..n).map(|_| AtomicU32::new(0)).collect(),
            stop: Mutex::new(None),
            stopping: AtomicBool::new(false),
            live: AtomicU32::new(0),
            life: AtomicU8::new(Life::Created as u8),
            destroyed: AtomicBool::new(false),
            tsc_hz,
            created_tsc: regs::rdtsc(),
            kvm_epoch_tsc: kvm_epoch.unwrap_or_else(regs::rdtsc),
            wall_epoch,
            watchdog_ms,
            notes: Mutex::new(Notes::default()),
            stats: Mutex::new(ExitStats {
                by_reason: alloc::vec![0; 80],
                ..Default::default()
            }),
            vcpu_run_tsc: (0..n).map(|_| AtomicU64::new(0)).collect(),
            assigned: Mutex::new(None),
            privileged,
            owner,
            config: make_config(id, is_fork, wall_epoch, config_in, net_cfg),
            ready: AtomicBool::new(false),
            net_port: AtomicUsize::new(net_port.unwrap_or(NO_PORT)),
            net_rx: AtomicBool::new(false),
            t_first_entry: AtomicU64::new(0),
            irq_diag: AtomicU8::new(0),
            heartbeat_us: AtomicU64::new(0),
            slow_call: Mutex::new(None),
            snap_on_ready: AtomicBool::new(false),
            snapshot: Mutex::new(None),
            pending_restore: Mutex::new(None),
            staged: Mutex::new(crate::hypercall::Staged::default()),
            log_budget: Mutex::new((0, 0)),
            log_limit: fv_log::RateLimit::new(),
        })
    }

    /// Create a fork of a snapshot: shares the template's RAM read-only (copy on write), gets a
    /// fresh EPT, copies of the device models and the saved vCPU state (installed when the vCPU is
    /// first scheduled). Single vCPU only.
    pub fn new_fork(
        id: u32,
        account: u32,
        snap: &Arc<crate::snapshot::Snapshot>,
        (owner, config_in): (fv_hypercall::Owner, fv_hypercall::ConfigIn),
        (cow_cap, ept_need): (u64, u64),
        net: Option<ForkNet>,
    ) -> Result<Arc<Vm>, VmxError> {
        let ept = {
            let mut g = mem::MM.lock();
            let st = g.as_mut().ok_or(VmxError::OutOfMemory)?;
            let ept = PageTable::<EptFormat>::new(&mut Identity, &mut st.fa)
                .map_err(|_| VmxError::OutOfMemory)?;
            // read + execute only: the first write to a page faults and copies it
            let rx = Attrs {
                read: true,
                write: false,
                exec: true,
                user: false,
                mem: MemType::WriteBack,
            };
            if map_ram(&ept, &mut st.fa, &snap.map, rx).is_err() {
                free_ept(&ept, &mut st.fa);
                return Err(VmxError::OutOfMemory);
            }
            ept
        };
        let tsc_hz = time::tsc_hz();
        let inner = snap.inner.lock();
        let mut virtio = Vec::new();
        for v in &inner.dev.virtio {
            virtio.push(
                v.try_fork()
                    .ok_or(VmxError::VmcsOp("device cannot be forked"))?,
            );
        }
        if let Some(n) = &net {
            // the copy of the template's NIC gets the fork's own port and MAC
            let nic = virtio
                .iter_mut()
                .find_map(|v| {
                    v.dev
                        .as_any()
                        .downcast_mut::<fv_devices::virtio_net::VirtioNet>()
                })
                .ok_or(VmxError::VmcsOp("the template has no virtio-net"))?;
            nic.set_backend(crate::vsw::backend(n.port));
            nic.set_mac(n.mac);
        }
        let dev = Devices {
            uart: inner.dev.uart.clone(),
            pic: inner.dev.pic.clone(),
            cmos: {
                // the template's clock stood still since the snapshot: a fork starts at the host's time
                let mut c = inner.dev.cmos.clone();
                c.epoch_secs = host_wall_epoch();
                c
            },
            ioapic: inner.dev.ioapic.clone(),
            console: ByteRing::new(DEFAULT_CONSOLE_CAP),
            line: String::new(),
            init_marker_tsc: None,
            first_console_tsc: None,
            kernel_banner_tsc: None,
            run_init_tsc: None,
            fork_ready_tsc: None,
            guest_uptime_ms: None,
            uart_bytes: 0,
            virtio_bytes: 0,
            virtio,
            pci: fv_devices::pci_virt::PciVirt::new(),
            pci_bdf: None,
        };
        let lapic = inner.vcpu.lapic.clone();
        let kvm_epoch = inner.vcpu.kvm_epoch_tsc;
        drop(inner);
        let _ = tsc_hz;
        let cow = CowMem::new(snap.map.clone(), ept.root, cow_cap, ept_need);
        let vm = Self::assemble(
            id,
            1,
            (snap.map.clone(), Some(snap.ram.clone()), Some(cow)),
            ept,
            0,
            dev,
            alloc::vec![lapic],
            (0, false, net.as_ref().map(|n| n.port), account),
            (owner, config_in, true),
            (Some(kvm_epoch), net.as_ref()),
        );
        *vm.pending_restore.lock() = Some(snap.clone());
        Ok(vm)
    }

    /// The switch port of this VM's NIC, if it still has one.
    pub fn net_port(&self) -> Option<usize> {
        match self.net_port.load(Ordering::Acquire) {
            NO_PORT => None,
            p => Some(p),
        }
    }

    /// Give up the switch port (idempotent): at the freeze of a template and at destroy.
    pub(crate) fn close_net_port(&self) {
        let p = self.net_port.swap(NO_PORT, Ordering::AcqRel);
        if p != NO_PORT {
            crate::vsw::remove_port(p);
        }
    }

    /// Guest RAM as seen by device models, hypercalls and the instruction emulator.
    pub fn ram(&self) -> HostGuestMem<'_> {
        HostGuestMem {
            map: &self.ram_map,
            cow: self.cow.as_ref(),
        }
    }

    /// TSC when the forked guest printed its ready line.
    pub fn fork_ready_tsc(&self) -> Option<u64> {
        self.dev.lock().fork_ready_tsc
    }

    /// 4 KiB pages this fork copied so far (0 for a normal VM).
    pub fn cow_pages(&self) -> usize {
        self.cow.as_ref().map_or(0, |c| c.private_pages())
    }

    /// Copy-on-write budget of this fork in bytes (0 for a normal VM).
    pub fn cow_cap_bytes(&self) -> u64 {
        self.cow.as_ref().map_or(0, |c| c.cap() * 4096)
    }

    /// Host frames held by this VM's vCPUs (VMCS, I/O and MSR bitmaps), in bytes.
    pub fn vcpu_bytes(&self) -> u64 {
        self.vcpu_frames.load(Ordering::Relaxed) * 4096
    }

    /// Memory this VM holds: (own RAM block, private CoW pages, EPT tables), in bytes.
    pub fn mem_usage(&self) -> (u64, u64, u64) {
        let ram = self.own_ram;
        let cow = self.cow_pages() as u64 * 4096;
        // `destroy` sets `destroyed` before it takes MM to free the tables: holding MM and seeing
        // `destroyed == false` means the tables stay valid while we walk them (CoW faults that
        // add tables also hold MM).
        let g = mem::MM.lock();
        let ept = if self.destroyed.load(Ordering::Acquire) {
            0
        } else {
            self.ept.table_frames(&Identity).len() as u64 * 4096
        };
        drop(g);
        (ram, cow, ept)
    }

    /// The vswitch queued frames for this VM: wake its first vCPU.
    pub fn net_wake(&self) {
        self.net_rx.store(true, Ordering::Release);
        self.kick(0);
    }

    /// (tx frames, rx frames) of the virtio-net device.
    pub fn net_frames(&self) -> Option<(u64, u64)> {
        let mut d = self.dev.lock();
        d.virtio.iter_mut().find_map(|m| {
            m.dev
                .as_any()
                .downcast_mut::<VirtioNet>()
                .map(|n| (n.tx_frames, n.rx_frames))
        })
    }

    /// Map host MMIO `[base, base+size)` 1:1 into the guest, uncached (passthrough BARs).
    pub fn map_mmio_identity(&self, base: u64, size: u64) -> Result<(), String> {
        let mut g = mem::MM.lock();
        let st = g.as_mut().ok_or("no memory manager")?;
        let a = Attrs {
            read: true,
            write: true,
            exec: false,
            user: false,
            mem: MemType::Uncacheable,
        };
        self.ept
            .map_range(
                &mut Identity,
                &mut st.fa,
                base,
                base,
                size,
                a,
                PageSize::Size4K,
            )
            .map_err(|e| alloc::format!("EPT map of {base:#x}+{size:#x}: {e:?}"))
    }

    /// Attach the virtual PCI view of an assigned device.
    pub fn attach_pci(&self, dev: fv_devices::pci_virt::PassDev, a: crate::passthrough::Assigned) {
        let mut d = self.dev.lock();
        d.pci_bdf = Some(a.bdf);
        d.pci.attach(dev);
        drop(d);
        *self.assigned.lock() = Some(a);
    }

    /// (bdf, msi capability layout, current routing) of the assigned device.
    pub fn assigned_msi(&self) -> Option<AssignedMsi> {
        let layout = self.dev.lock().pci.device().and_then(|d| d.msi_layout());
        let a = self.assigned.lock();
        let a = a.as_ref()?;
        Some((a.bdf, layout, a.msi()))
    }

    /// The source id the assigned device's interrupts are verified against (its requester id, or
    /// the one a bridge above it substitutes).
    pub fn assigned_sid(&self) -> Option<u16> {
        self.assigned.lock().as_ref().map(|a| a.sid)
    }

    pub fn set_assigned_msi(&self, m: Option<(usize, u16)>) {
        if let Some(a) = self.assigned.lock().as_mut() {
            a.set_msi(m);
        }
    }

    /// (bdf, msix cap offset, real table address, table size, guest (enable, function mask))
    pub fn msix_params(&self) -> Option<MsixParams> {
        let d = self.dev.lock();
        let dev = d.pci.device()?;
        let bdf = d.pci_bdf?;
        Some((
            bdf,
            dev.msix_cap()?,
            dev.msix_table_addr()?,
            dev.msix_size(),
            dev.msix_control(),
        ))
    }

    pub fn msix_entry(&self, i: usize) -> Option<fv_devices::pci_virt::MsixEntry> {
        self.dev.lock().pci.device()?.msix_entry(i)
    }

    pub fn msix_route(&self, i: usize) -> Option<(usize, u16)> {
        self.assigned.lock().as_ref()?.msix_route(i)
    }

    pub fn set_msix_route(&self, i: usize, r: Option<(usize, u16)>) {
        if let Some(a) = self.assigned.lock().as_mut() {
            a.set_msix_route(i, r);
        }
    }

    pub fn vcpu_apic_id(&self, i: usize) -> u32 {
        self.vcpu_apic[i].load(Ordering::Acquire)
    }

    /// Deliver an MSI the guest programmed (address/data in the x86 MSI format).
    pub fn inject_msi(&self, addr: u64, data: u16) {
        let dest = ((addr >> 12) & 0xFF) as u32;
        let logical = addr & (1 << 2) != 0;
        let mask = lapic::ipi_targets(0, dest, logical, 0, &self.apic_ids);
        let mask = if mask == 0 { 1 } else { mask };
        for i in 0..self.nvcpus {
            if mask & (1 << i) != 0 {
                self.inject_to(i, (data & 0xFF) as u8, false);
            }
        }
    }

    /// Create the vCPUs. vCPU `i` is bound to `cpus[i % cpus.len()]`; vCPU 0 starts at `layout`,
    /// the others wait for a startup IPI. The vCPUs are queued on their pCPUs.
    /// Can every device of this VM be copied into a fork (snapshot precondition)?
    pub fn forkable_devices(&self) -> bool {
        self.dev
            .lock()
            .virtio
            .iter()
            .all(|v| v.try_fork().is_some())
    }

    pub fn life(&self) -> Life {
        Life::from_u8(self.life.load(Ordering::Acquire))
    }

    /// Move from `from` to `to`; false (and nothing changed) if the VM is in another state.
    pub fn transition(&self, from: Life, to: Life) -> bool {
        self.life
            .compare_exchange(from as u8, to as u8, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// A start that failed after `Starting` (N1): no vCPU runs, the VM can only be destroyed.
    pub fn start_failed(&self, why: &'static str) {
        self.request_stop(StopReason::Fault(VmFault::Internal(why)));
        self.life.store(Life::Failed as u8, Ordering::Release);
    }

    /// Queue the vCPUs. Valid once, from `Created` (scenarios, forks) or `Starting` (`VM_START`).
    pub fn start(self: &Arc<Vm>, layout: Layout, cpus: &[&'static PerCpu]) {
        if !self.transition(Life::Created, Life::Running)
            && !self.transition(Life::Starting, Life::Running)
        {
            log::error!("vm{}: start refused in state {:?}", self.id, self.life());
            return;
        }
        let _charge = crate::account::charge_to(self.account);
        // counted before the first vCPU can run (and finish)
        self.live.store(self.nvcpus as u32, Ordering::Release);
        for i in 0..self.nvcpus {
            let p = cpus[i % cpus.len()];
            self.vcpu_cpu[i].store(p.index, Ordering::Release);
            self.vcpu_apic[i].store(p.apic_id, Ordering::Release);
        }
        for i in 0..self.nvcpus {
            let p = cpus[i % cpus.len()];
            let v = Box::new(Vcpu::new(self.clone(), i, (i == 0).then_some(layout)));
            crate::sched::enqueue(p, v);
        }
    }

    pub fn is_finished(&self) -> bool {
        self.live.load(Ordering::Acquire) == 0
    }

    pub fn stop_reason(&self) -> Option<StopReason> {
        self.stop.lock().clone()
    }

    /// `HV_HEARTBEAT`: the guest's daemon is alive now.
    pub fn heartbeat(&self) {
        self.heartbeat_us
            .store(time::now_us().max(1), Ordering::Release);
    }

    /// The VM spent `us` inside a hypercall (in the hypervisor, not running): move its last heartbeat forward by
    /// that much, so the supervisor's check counts only time the guest could run. No-op before the first heartbeat.
    pub fn credit_heartbeat(&self, us: u64) {
        if us > 0 && self.heartbeat_us.load(Ordering::Acquire) != 0 {
            self.heartbeat_us.fetch_add(us, Ordering::AcqRel);
        }
    }

    /// `time::now_us` of the last heartbeat, `None` before the first one.
    pub fn last_heartbeat_us(&self) -> Option<u64> {
        match self.heartbeat_us.load(Ordering::Acquire) {
            0 => None,
            t => Some(t),
        }
    }

    /// A hypercall of this VM just took `us` (10 s or more): its vCPU stood still meanwhile.
    pub fn note_slow_call(&self, nr: fv_hypercall::Nr, us: u64) {
        *self.slow_call.lock() = Some((time::now_us(), us, nr));
    }

    /// The slow hypercall that explains a stall its kernel reports now: one that ended at most 10 s ago
    /// (`(call, ms it took, ms since it ended)`). The kernel notices a stall at its next timer tick.
    pub fn stall_explained(&self) -> Option<(fv_hypercall::Nr, u64, u64)> {
        let (end, us, nr) = (*self.slow_call.lock())?;
        let ago = time::now_us().saturating_sub(end);
        (ago <= 10_000_000).then_some((nr, us / 1000, ago / 1000))
    }

    /// Ask every vCPU to stop; the first reason wins.
    pub fn request_stop(&self, r: StopReason) {
        {
            let mut s = self.stop.lock();
            if s.is_none() {
                *s = Some(r);
            }
        }
        self.stopping.store(true, Ordering::Release);
        for i in 0..self.nvcpus {
            self.kick(i);
        }
    }

    /// Make the pCPU running vCPU `i` re-evaluate its state (no-op on the calling pCPU).
    fn kick(&self, i: usize) {
        let cur = crate::percpu::current().map(|p| p.index);
        if cur != Some(self.vcpu_cpu[i].load(Ordering::Acquire)) {
            crate::apic::send_ipi(
                self.vcpu_apic[i].load(Ordering::Acquire),
                crate::apic::KICK_VECTOR,
                fv_arch::apic::Delivery::Fixed,
                fv_arch::apic::Shorthand::None,
            );
        }
    }

    /// Queue a fixed interrupt on vCPU `i` and wake it.
    pub fn inject_to(&self, i: usize, vector: u8, level: bool) {
        self.lapics[i].lock().accept(vector, level);
        self.kick(i);
    }

    /// Kernel command-line entries announcing the virtio-mmio devices (ADR-007).
    pub fn virtio_cmdline(&self) -> String {
        let n = self.dev.lock().virtio.len();
        let mut s = String::new();
        for i in 0..n {
            let _ = write!(
                s,
                " virtio_mmio.device=4K@{:#x}:{}",
                VIRTIO_BASE + i as u64 * virtio::MMIO_SIZE,
                VIRTIO_PIN0 as usize + i
            );
        }
        s
    }

    /// (bytes via the 16550, bytes via virtio-console)
    pub fn console_path_bytes(&self) -> (u64, u64) {
        let d = self.dev.lock();
        (d.uart_bytes, d.virtio_bytes)
    }

    /// `(tx_frames, rx_frames)` of the virtio-net device, if present.
    pub fn net_counters(&self) -> Option<(u64, u64)> {
        let mut d = self.dev.lock();
        d.virtio.iter_mut().find_map(|v| {
            v.dev
                .as_any()
                .downcast_mut::<VirtioNet>()
                .map(|n| (n.tx_frames, n.rx_frames))
        })
    }

    /// `(reads, writes, errors)` of the virtio-blk device, if present.
    pub fn blk_counters(&self) -> Option<(u64, u64, u64)> {
        let mut d = self.dev.lock();
        d.virtio.iter_mut().find_map(|v| {
            v.dev
                .as_any()
                .downcast_mut::<VirtioBlk>()
                .map(|b| (b.reads, b.writes, b.errors))
        })
    }

    /// The stored console output (the last `console_cap` bytes) as text.
    pub fn console(&self) -> String {
        let bytes = self.dev.lock().console.to_vec();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// Console bytes from stream offset `offset` into `out`: (offset read from, bytes, total).
    pub fn console_read(&self, offset: u64, out: &mut [u8]) -> (u64, usize, u64) {
        let d = self.dev.lock();
        let (from, n) = d.console.read(offset, out);
        (from, n, d.console.total())
    }

    /// Console bytes the guest wrote since creation (stored or not).
    pub fn console_total(&self) -> u64 {
        self.dev.lock().console.total()
    }

    /// Whether a log line triggered by this guest may be written now (`GUEST_LOG_PER_S`).
    pub fn may_log(&self) -> bool {
        match self
            .log_limit
            .allow(time::now_us() / 1_000_000, GUEST_LOG_PER_S, GUEST_LOG_BURST)
        {
            fv_log::Allow::No => false,
            fv_log::Allow::Yes => true,
            fv_log::Allow::YesAfter(n) => {
                log::info!("vm{}: {n} guest-triggered log line(s) suppressed", self.id);
                true
            }
        }
    }
    /// Record an unknown access. True if it is new (and was stored); a repeat or a full table
    /// (counted in `overflow`) is false.
    pub(super) fn note(&self, what: Note) -> bool {
        let mut n = self.notes.lock();
        let (new, full) = match what {
            Note::Msr(m, w) => (!n.msrs.contains(&(m, w)), n.msrs.len() >= NOTES_CAP),
            Note::Port(p, w) => (!n.ports.contains(&(p, w)), n.ports.len() >= NOTES_CAP),
        };
        if !new {
            return false;
        }
        if full {
            n.overflow += 1;
            return false;
        }
        match what {
            Note::Msr(m, w) => n.msrs.push((m, w)),
            Note::Port(p, w) => n.ports.push((p, w)),
        }
        true
    }

    /// Distinct unknown (MSR, port) accesses recorded for this VM.
    pub fn notes_len(&self) -> (usize, usize) {
        let n = self.notes.lock();
        (n.msrs.len(), n.ports.len())
    }
    pub fn console_contains(&self, s: &str) -> bool {
        self.console().contains(s)
    }
    /// Boot-time breakdown in microseconds since VM creation:
    /// (first VM entry, first console byte, init marker). `None` entries have not happened yet.
    pub fn kernel_times_us(&self) -> (Option<u64>, Option<u64>) {
        let to_us = |t: u64| {
            (t.saturating_sub(self.created_tsc) as u128 * 1_000_000 / self.tsc_hz.max(1) as u128)
                as u64
        };
        let d = self.dev.lock();
        (d.kernel_banner_tsc.map(to_us), d.run_init_tsc.map(to_us))
    }

    /// TSC of the first VM entry of vCPU 0 (0 = not entered yet).
    pub fn first_entry_tsc(&self) -> u64 {
        self.t_first_entry.load(Ordering::Acquire)
    }

    pub fn boot_times_us(&self) -> (Option<u64>, Option<u64>, Option<u64>) {
        let to_us = |t: u64| {
            (t.saturating_sub(self.created_tsc) as u128 * 1_000_000 / self.tsc_hz.max(1) as u128)
                as u64
        };
        let entry = self.t_first_entry.load(Ordering::Acquire);
        let d = self.dev.lock();
        (
            (entry != 0).then(|| to_us(entry)),
            d.first_console_tsc.map(to_us),
            d.init_marker_tsc.map(to_us),
        )
    }

    pub fn create_to_init_us(&self) -> Option<u64> {
        let t = self.dev.lock().init_marker_tsc?;
        Some(((t - self.created_tsc) as u128 * 1_000_000 / self.tsc_hz.max(1) as u128) as u64)
    }
    pub fn guest_uptime_ms(&self) -> Option<u64> {
        self.dev.lock().guest_uptime_ms
    }
    pub fn stats(&self) -> ExitStats {
        self.stats.lock().clone()
    }
    pub fn run_time_us(&self) -> u64 {
        let t: u64 = self
            .vcpu_run_tsc
            .iter()
            .map(|a| a.load(Ordering::Relaxed))
            .sum();
        (t as u128 * 1_000_000 / self.tsc_hz.max(1) as u128) as u64
    }
    pub fn unhandled(&self) -> Unhandled {
        let n = self.notes.lock();
        (n.msrs.clone(), n.ports.clone())
    }
    /// Human-readable emulated-LAPIC state per vCPU for hang diagnosis on monitor-only machines.
    pub fn diag_lines(&self) -> Vec<String> {
        let now = regs::rdtsc();
        self.lapics
            .iter()
            .enumerate()
            .map(|(i, l)| {
                let l = l.lock();
                alloc::format!(
                    "vcpu{i} tsc_now={now} pending={:?} next_deadline={:?} {:?}",
                    l.pending(),
                    l.next_deadline(),
                    *l
                )
            })
            .collect()
    }
    pub fn exit_histogram(&self) -> Vec<(usize, u32)> {
        let st = self.stats.lock();
        let mut v: Vec<(usize, u32)> = st
            .by_reason
            .iter()
            .copied()
            .enumerate()
            .filter(|&(_, c)| c > 0)
            .collect();
        v.sort_by_key(|a| core::cmp::Reverse(a.1));
        v
    }

    /// Return the guest RAM to the pool (dirty) and free the EPT tables. Idempotent. Refused
    /// (false) while a vCPU is still live or a hypercall holds the VM in `Starting`.
    pub fn destroy(&self) -> bool {
        if self.destroyed.load(Ordering::Acquire) {
            return true;
        }
        if self.live.load(Ordering::Acquire) != 0 {
            // not an error: a stop that is still taking effect on another CPU; the caller retries
            log::info!("vm{}: destroy refused: vCPUs still running", self.id);
            return false;
        }
        let mut cur = self.life();
        loop {
            if matches!(cur, Life::Starting) {
                log::warn!("vm{}: destroy refused while {:?}", self.id, cur);
                return false;
            }
            match self.life.compare_exchange(
                cur as u8,
                Life::Dead as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(v) => cur = Life::from_u8(v),
            }
        }
        if self.destroyed.swap(true, Ordering::AcqRel) {
            return true;
        }
        // an assigned device stops DMA (reset, unassigned, domain freed) before any memory goes
        if let Some(a) = self.assigned.lock().take() {
            crate::passthrough::release(&a);
        }
        // private CoW frames are found through the EPT: release them before its tables go
        if let Some(c) = &self.cow {
            c.release();
        }
        let frames = self.ept.table_frames(&Identity);
        {
            let mut g = mem::MM.lock();
            if let Some(st) = g.as_mut() {
                for f in frames {
                    let _ = st.fa.free(f);
                }
            }
        }
        self.close_net_port();
        // staged images (pool pages) of a VM that never started
        {
            let mut st = self.staged.lock();
            st.kernel = None;
            st.initramfs = None;
        }
        // RAM shared with a snapshot and forks goes back to the pool with the last reference
        drop(self.ram_blocks.lock().take());
        if let Some(u) = crate::account::usage(self.account) {
            log::debug!(
                "vm{}: destroyed; heap {} B in {} allocs still held (peak {} B)",
                self.id,
                u.bytes,
                u.allocs,
                u.peak
            );
        }
        // the account frees itself once the last allocation charged to it is gone
        crate::account::ACCOUNTS.close(self.account);
        true
    }
}

fn build_virtio(prm: &mut VmParams) -> Vec<VirtioMmio> {
    let mut v = Vec::new();
    if prm.virtio_console {
        v.push(VirtioMmio::new(Box::new(VirtioConsole::new())));
    }
    if let Some(b) = prm.blk.take() {
        v.push(VirtioMmio::new(Box::new(VirtioBlk::new(b))));
    } else if let Some(img) = prm.blk_image {
        let disk = fv_block::SliceDisk::new(img);
        v.push(VirtioMmio::new(Box::new(VirtioBlk::new(Box::new(disk)))));
    }
    if let Some(port) = prm.net_port {
        v.push(VirtioMmio::new(Box::new(VirtioNet::new(
            prm.net_mac,
            crate::vsw::backend(port),
        ))));
    } else if prm.virtio_net {
        let mac = [0x02, 0x46, 0x56, 0x00, 0x00, 0x01];
        v.push(VirtioMmio::new(Box::new(VirtioNet::new(
            mac,
            Box::new(Loopback::default()),
        ))));
    }
    v
}

fn vcpu_count_ok(n: usize) -> Result<usize, VmxError> {
    if (1..=64).contains(&n) {
        Ok(n)
    } else {
        Err(VmxError::Control("vcpus", n as u32))
    }
}

/// Collect a guest console byte; complete lines are logged and scanned for the init marker.
/// `Vm::irq_diag` reasons: the guest polls the IOAPIC without writing it; the guest kernel reports a
/// lockup or stall on its console. Requested reasons sit in the low bits, done ones `<< 4`.
pub(super) const IRQ_DIAG_POLL: u8 = 1;
pub(super) const IRQ_DIAG_CONSOLE: u8 = 2;
/// redirection-table reads without a write after which the guest counts as stuck (Linux reads each
/// entry a handful of times at boot; a hung `synchronize_irq` reads one entry in a loop, ~300 times a
/// second under nested QEMU)
pub const IRQ_DIAG_POLL_READS: u32 = 10_000;

impl Vm {
    /// Ask a vCPU of this VM to dump the interrupt state before its next entry, unless this reason
    /// was dumped before.
    pub(super) fn request_irq_diag(&self, why: u8) {
        // the first caller to set the done bit requests the dump
        if self.irq_diag.fetch_or(why << 4, Ordering::AcqRel) & (why << 4) == 0 {
            self.irq_diag.fetch_or(why, Ordering::AcqRel);
        }
    }
}

/// Console lines of a guest kernel that is stuck (soft lockup, RCU stall of another CPU or its own, hung task).
fn is_lockup_report(line: &str) -> bool {
    line.contains("BUG: soft lockup")
        || line.contains("detected stalls on CPUs")
        || line.contains("self-detected stall on CPU")
        || line.contains("blocked for more than")
}

fn console_byte(d: &mut Devices, vm: &Vm, c: u8) {
    if d.first_console_tsc.is_none() {
        d.first_console_tsc = Some(regs::rdtsc());
    }
    d.console.push(c);
    if c == b'\n' {
        if d.kernel_banner_tsc.is_none() && d.line.contains("Linux version") {
            d.kernel_banner_tsc = Some(regs::rdtsc());
        }
        if d.run_init_tsc.is_none() && d.line.contains("Run /init as init process") {
            d.run_init_tsc = Some(regs::rdtsc());
        }
        if d.fork_ready_tsc.is_none() && d.line.contains("FV-FORK") {
            d.fork_ready_tsc = Some(regs::rdtsc());
        }
        if d.line.contains("FV-GUEST-OK") && d.init_marker_tsc.is_none() {
            d.init_marker_tsc = Some(regs::rdtsc());
            if let Some(i) = d.line.find("uptime=") {
                let s = &d.line[i + 7..];
                let secs: f64 = s
                    .trim()
                    .split(|c: char| !(c.is_ascii_digit() || c == '.'))
                    .next()
                    .and_then(parse_f64)
                    .unwrap_or(0.0);
                d.guest_uptime_ms = Some((secs * 1000.0) as u64);
            }
        }
        if is_lockup_report(&d.line) {
            vm.request_irq_diag(IRQ_DIAG_CONSOLE);
        }
        if ECHO_CONSOLE.load(core::sync::atomic::Ordering::Relaxed) && vm.may_log() {
            log::info!("vm{} console: {}", vm.id, d.line.trim_end_matches('\r'));
        }
        d.line.clear();
    } else if d.line.len() < 512 {
        d.line.push(c as char);
    }
}

/// Echo guest console lines into the hypervisor log (off on monitor-only hardware runs, where
/// every line would scroll the framebuffer; the scenario prints the tail itself).
pub static ECHO_CONSOLE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(true);

fn next_vpid() -> u16 {
    static NEXT: AtomicU32 = AtomicU32::new(1);
    // VPID 0 is the host; wrap inside 1..=0xFFFF
    (NEXT.fetch_add(1, Ordering::Relaxed) % 0xFFFF + 1) as u16
}

fn parse_f64(s: &str) -> Option<f64> {
    let (int, frac) = s.split_once('.').unwrap_or((s, ""));
    let i: u64 = int.parse().ok()?;
    let mut f = 0.0;
    let mut scale = 0.1;
    for c in frac.chars().take(6) {
        f += c.to_digit(10)? as f64 * scale;
        scale /= 10.0;
    }
    Some(i as f64 + f)
}

/// RTC reading and the TSC at that moment: taken once. Reading the RTC per
/// VM cost ~16 port accesses per fork, and two CPUs could interleave index and data port.
static WALL_BASE: spin::Once<(u64, u64)> = spin::Once::new();

/// The configuration blob of a new VM: the client's part plus the host's wall clock and fresh entropy.
fn make_config(
    id: u32,
    is_fork: bool,
    wall_epoch: u64,
    input: fv_hypercall::ConfigIn,
    net: Option<&ForkNet>,
) -> fv_hypercall::Config {
    let mut c = fv_hypercall::Config {
        flags: if is_fork {
            fv_hypercall::Config::F_FORK
        } else {
            0
        },
        vm_id: id,
        wall_secs: wall_epoch,
        input,
        ..Default::default()
    };
    if let Some(n) = net {
        c.ipv4 = n.ip;
        c.mac = n.mac;
        c.gateway = fv_net::GATEWAY;
    }
    let q = fv_arch::rand::fill(&mut fv_arch::rand::Hw::detect(), id as u64, &mut c.entropy);
    if q == fv_arch::rand::Quality::Weak {
        static WARNED: AtomicBool = AtomicBool::new(false);
        if !WARNED.swap(true, Ordering::Relaxed) {
            log::warn!("FV-ENTROPY: no RDSEED/RDRAND, VM entropy is only a TSC mix");
        }
    }
    c
}

/// Host wall clock in Unix seconds: the RTC read once, advanced by the TSC.
fn host_wall_epoch() -> u64 {
    let (epoch, tsc0) = *WALL_BASE.call_once(|| (read_rtc_epoch(), fv_arch::regs::rdtsc()));
    let hz = time::tsc_hz().max(1);
    epoch.saturating_add(fv_arch::regs::rdtsc().saturating_sub(tsc0) / hz)
}

/// Read the CMOS RTC on the host (QEMU and real hardware have one) -> Unix seconds.
fn read_rtc_epoch() -> u64 {
    use fv_arch::port::{inb, outb};
    let rd = |r: u8| {
        outb(0x70, r);
        inb(0x71)
    };
    // wait out an update in progress (bounded)
    for _ in 0..1_000_000 {
        if rd(0x0A) & 0x80 == 0 {
            break;
        }
    }
    let b = rd(0x0B);
    let bcd = b & 4 == 0;
    let conv = |v: u8| {
        if bcd {
            fv_devices::legacy::bcd_to_bin(v)
        } else {
            v
        }
    };
    let (s, mi, mut h, d, mo, y, c) = (
        conv(rd(0)),
        conv(rd(2)),
        rd(4),
        conv(rd(7)),
        conv(rd(8)),
        conv(rd(9)),
        conv(rd(0x32)),
    );
    if b & 2 == 0 {
        // 12-hour mode: bit 7 = PM
        let pm = h & 0x80 != 0;
        h = conv(h & 0x7F) % 12 + if pm { 12 } else { 0 };
    } else {
        h = conv(h);
    }
    let century = if c == 0 { 20 } else { c as u32 };
    fv_devices::legacy::unix_time(
        century * 100 + y as u32,
        mo as u32,
        d as u32,
        h as u32,
        mi as u32,
        s as u32,
    )
}

/// Build the MSR bitmap: everything intercepted except the MSRs the guest may own.
fn setup_msr_bitmap(base: u64) {
    let pass_rw = [
        0xC000_0080u32, // EFER (VMCS loads/saves it)
        0xC000_0081,    // STAR
        0xC000_0082,    // LSTAR
        0xC000_0083,    // CSTAR
        0xC000_0084,    // SFMASK
        0xC000_0100,    // FS_BASE
        0xC000_0101,    // GS_BASE
        0xC000_0102,    // KERNEL_GS_BASE
        0xC000_0103,    // TSC_AUX
        0x174,          // SYSENTER_CS
        0x175,          // SYSENTER_ESP
        0x176,          // SYSENTER_EIP
        0x277,          // PAT
    ];
    let pass_read = [0x10u32]; // TSC (writes are intercepted)
    let clear = |msr: u32, write: bool| {
        let (region, idx) = if msr < 0x2000 {
            (0u64, msr)
        } else if (0xC000_0000..0xC000_2000).contains(&msr) {
            (1024, msr - 0xC000_0000)
        } else {
            return;
        };
        let off = region + if write { 2048 } else { 0 } + (idx / 8) as u64;
        // SAFETY: inside the 4 KiB MSR bitmap we own.
        unsafe {
            let p = (base + off) as *mut u8;
            *p &= !(1 << (idx % 8));
        }
    };
    for m in pass_rw {
        clear(m, false);
        clear(m, true);
    }
    for m in pass_read {
        clear(m, false);
    }
}
