//! PCI device passthrough to the management VM (ADR-022): IOMMU domain mirroring the VM's
//! memory, BAR mappings in EPT, and MSI delivery through the interrupt remapping table.
//!
//! Interrupt path: device MSI (remappable format) -> IRTE -> host vector `VECTOR_BASE + slot` on
//! the pCPU that runs the VM's vCPU 0 -> [`dispatch`] -> injected into the guest with the vector
//! and destination the guest programmed into its (emulated) MSI capability.

use crate::vm::Vm;
use crate::{apic, vtd};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use fv_devices::pci_virt::{MsiState, PassDev};
use fv_drivers::pci::Bdf;
use spin::Mutex;

pub const VECTOR_BASE: u8 = 0x60;
pub const SLOTS: usize = 8;

struct Route {
    vm: Arc<Vm>,
    addr: u64,
    data: u16,
}

static ROUTES: Mutex<[Option<Route>; SLOTS]> = Mutex::new([const { None }; SLOTS]);
/// Interrupts delivered, and ones that found the route table busy and were delivered later by
/// whoever released it (they used to be dropped: B22, MSIs are edges and do not repeat).
pub static DELIVERED: AtomicU64 = AtomicU64::new(0);
pub static DEFERRED: AtomicU64 = AtomicU64::new(0);
/// Slots with an interrupt that arrived while the route table was locked.
static PENDING: AtomicU8 = AtomicU8::new(0);
/// TSC of the last arrival / injection, for the latency report.
pub static LAST_LATENCY_TSC: AtomicU64 = AtomicU64::new(0);
pub static MAX_LATENCY_TSC: AtomicU64 = AtomicU64::new(0);

pub fn is_vector(v: u8) -> bool {
    (VECTOR_BASE..VECTOR_BASE + SLOTS as u8).contains(&v)
}

/// Run `f` with local interrupts masked (the route table is also taken in interrupt context).
fn irq_off<R>(f: impl FnOnce() -> R) -> R {
    let flags: u64;
    // SAFETY: reads RFLAGS and clears IF; restored below if it was set.
    unsafe { core::arch::asm!("pushfq; pop {}; cli", out(reg) flags, options(nomem)) };
    let r = f();
    if flags & 0x200 != 0 {
        // SAFETY: re-enables interrupts that were enabled on entry.
        unsafe { core::arch::asm!("sti", options(nomem, nostack)) };
    }
    r
}

/// Host interrupt handler for the passthrough vectors (also called from the VM-exit path).
pub fn dispatch(vector: u8) {
    route_irq(vector);
    apic::eoi();
}

fn route_irq(vector: u8) {
    let slot = (vector - VECTOR_BASE) as usize;
    match ROUTES.try_lock() {
        Some(g) => {
            deliver(&g, slot);
            drop(g);
            drain_pending();
        }
        None => {
            // the holder (another CPU, or this one below an interrupt) delivers it on release
            PENDING.fetch_or(1 << slot, Ordering::AcqRel);
            DEFERRED.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn deliver(routes: &[Option<Route>; SLOTS], slot: usize) {
    let t0 = fv_arch::regs::rdtsc();
    if let Some(r) = &routes[slot] {
        r.vm.inject_msi(r.addr, r.data);
        DELIVERED.fetch_add(1, Ordering::Relaxed);
        let dt = fv_arch::regs::rdtsc().saturating_sub(t0);
        LAST_LATENCY_TSC.store(dt, Ordering::Relaxed);
        MAX_LATENCY_TSC.fetch_max(dt, Ordering::Relaxed);
    }
}

/// Deliver interrupts that arrived while the table was locked. Called after every release; if the
/// table is busy again, its next holder does it.
fn drain_pending() {
    while PENDING.load(Ordering::Acquire) != 0 {
        let Some(g) = ROUTES.try_lock() else { return };
        let mut p = PENDING.swap(0, Ordering::AcqRel);
        while p != 0 {
            let slot = p.trailing_zeros() as usize;
            p &= p - 1;
            deliver(&g, slot);
        }
    }
}

/// The route table, with interrupts masked; pending interrupts are delivered after the release.
fn with_routes<R>(f: impl FnOnce(&mut [Option<Route>; SLOTS]) -> R) -> R {
    let r = irq_off(|| f(&mut ROUTES.lock()));
    drain_pending();
    r
}

/// Self-test for the scenarios (B22): an interrupt for a routed slot that arrives while the route
/// table is held must be delivered once the table is released. Returns `None` without a route.
pub fn contended_dispatch_selftest() -> Option<bool> {
    let slot = irq_off(|| ROUTES.lock().iter().position(|r| r.is_some()))?;
    let (d0, q0) = (
        DELIVERED.load(Ordering::Relaxed),
        DEFERRED.load(Ordering::Relaxed),
    );
    with_routes(|_| route_irq(VECTOR_BASE + slot as u8));
    let ok = DELIVERED.load(Ordering::Relaxed) == d0 + 1
        && DEFERRED.load(Ordering::Relaxed) == q0 + 1
        && PENDING.load(Ordering::Acquire) == 0;
    Some(ok)
}

/// Devices handed to a VM and how many diagnostic lines were logged for each.
static DIAG: spin::Mutex<Vec<(Bdf, u8)>> = spin::Mutex::new(Vec::new());

/// Called once a second: for the first minute after an assignment (one line every 10 s) log the
/// real device's command, PCIe link and device state and the IOMMU fault status. A NIC that
/// hangs in a guest (no DMA, no fault record) is easier to read from these lines than from a
/// photo of the guest's register dump.
pub fn diag_tick(now_us: u64) {
    if !(now_us / 1_000_000).is_multiple_of(10) {
        return;
    }
    let Some(mut g) = DIAG.try_lock() else { return };
    for (bdf, n) in g.iter_mut() {
        if *n < 6 {
            *n += 1;
            log::info!(
                "FV-PASS-DIAG {} fsts={:#x}",
                crate::pci::diag(*bdf),
                vtd::fsts()
            );
        }
    }
}

/// Per-VM record of the assigned device.
pub struct Assigned {
    pub bdf: Bdf,
    domain: u16,
    /// other requester ids the device's DMA carries (bridges above it), in the same IOMMU domain
    aliases: Vec<Bdf>,
    /// the source id its interrupts are checked against
    pub sid: u16,
    /// (route slot, IRTE index) while the guest has MSI enabled
    msi: Option<(usize, u16)>,
    /// same per MSI-X vector
    msix: [Option<(usize, u16)>; SLOTS],
}

/// Devices with reserved memory regions (RMRR, e.g. legacy USB/GPU firmware DMA) cannot be
/// handed to a guest safely.
fn rmrr_check(bdf: Bdf) -> Result<(), String> {
    if let Some(a) = crate::acpi::INFO.get() {
        let rmrr = a.drhd.iter().any(|e| {
            matches!(e, fv_arch::acpi::DmarEntry::Scope { rmrr: true, bus, dev, func, .. }
                if (*bus, *dev, *func) == (bdf.bus, bdf.dev, bdf.func))
        });
        if rmrr {
            return Err(format!("{bdf} is covered by an RMRR, refusing passthrough"));
        }
    }
    Ok(())
}

/// BARs are identity-mapped: they must not land on guest RAM or an emulated device.
fn layout_check(dev: &PassDev, bdf: Bdf, ram: &[(u64, u64)]) -> Result<(), String> {
    let reserved = [
        (fv_devices::ioapic::BASE, 0x1000),
        (0xFEE0_0000, 0x1000), // local APIC (SDM Vol 3A §11.4.1)
        (crate::vm::VIRTIO_BASE, 8 * fv_devices::virtio::MMIO_SIZE),
    ];
    dev.check_layout(ram, &reserved)
        .map_err(|e| format!("{bdf}: {e}"))
}

/// Everything `assign` checks that does not need a VM or change the device: lets the boot code
/// explain why a NIC cannot go to the management VM before that VM exists (`ram_size` bytes,
/// laid out as the management VM's RAM will be).
pub fn preflight(bdf: Bdf, ram_size: u64) -> Result<(), String> {
    if !vtd::enabled() {
        return Err("VT-d is not enabled".into());
    }
    rmrr_check(bdf)?;
    let aliases = crate::pci::dma_aliases(bdf);
    if let Some(c) = vtd::requester_conflict(bdf, &aliases, None) {
        return Err(format!(
            "{bdf} shares the requester id {c} with a device of another IOMMU domain"
        ));
    }
    let dev = PassDev::probe(&crate::pci::RealCfg(bdf));
    let ram = fv_mm::ramlayout::guest_regions(ram_size, crate::vmm::low_max(true));
    layout_check(&dev, bdf, &ram)
}

/// Assign `bdf` to `vm`: FLR, IOMMU domain with the VM's memory, BAR mappings, virtual PCI.
pub fn assign(vm: &Arc<Vm>, bdf: Bdf) -> Result<(), String> {
    if !vtd::enabled() {
        return Err("VT-d is not enabled".into());
    }
    rmrr_check(bdf)?;
    if crate::pci::NOASPM.load(core::sync::atomic::Ordering::Relaxed) {
        let off = crate::pci::aspm_off(bdf);
        log::info!("passthrough: pci=noaspm: ASPM / L1 substates cleared on {off:?}");
    }
    crate::pci::reset(bdf);
    let dev = PassDev::probe(&crate::pci::RealCfg(bdf));
    layout_check(&dev, bdf, &vm.ram_map.regions())?;
    let domain = vtd::create_domain().map_err(|e| format!("domain: {e:?}"))?;
    // DMA addresses are guest-physical: every RAM segment at its GPA
    for sg in vm.ram_map.segments() {
        vtd::map(domain, sg.gpa, sg.hpa, sg.len).map_err(|e| format!("iommu map: {e:?}"))?;
    }
    let aliases = crate::pci::dma_aliases(bdf);
    if !aliases.is_empty() {
        // everything behind the same bridge shares these ids and so this domain
        log::info!(
            "passthrough: {bdf} is behind PCI bridge(s): its DMA and interrupts carry the requester id(s) {}",
            aliases
                .iter()
                .map(|a| format!("{a}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    let sid = fv_drivers::vtd::interrupt_sid(bdf, &aliases);
    if let Err(e) = vtd::assign_with_aliases(bdf, &aliases, domain) {
        let _ = vtd::destroy_domain(domain);
        return Err(format!("iommu assign: {e:?}"));
    }
    if let Some(t) = dev.msix_table_addr() {
        // the hypervisor writes the real MSI-X table itself
        crate::mem::map_mmio(
            t & !0xFFF,
            0x1000 * (1 + (dev.msix_size() as u64 * 16) / 0x1000),
        )
        .map_err(|_| String::from("cannot map the MSI-X table"))?;
    }
    for w in dev.windows() {
        vm.map_mmio_identity(w.base, w.size)?;
        log::info!(
            "passthrough: {bdf} BAR{} {:#x}+{:#x} mapped into vm{}",
            w.index,
            w.base,
            w.size,
            vm.id
        );
    }
    log::info!(
        "passthrough: {bdf} -> vm{} (iommu domain {domain}, msi={})",
        vm.id,
        dev.has_msi()
    );
    let bm = crate::pci::bridges_master(bdf);
    if !bm.is_empty() {
        log::info!("passthrough: {bdf}: bus master enabled on the bridge(s) above it: {bm:?}");
    }
    DIAG.lock().push((bdf, 0));
    log::info!("FV-PASS-DIAG {}", crate::pci::diag(bdf));
    vm.attach_pci(
        dev,
        Assigned {
            bdf,
            domain,
            aliases,
            sid,
            msi: None,
            msix: [None; SLOTS],
        },
    );
    Ok(())
}

/// The guest changed its MSI configuration: program the real device accordingly.
pub fn msi_update(vm: &Arc<Vm>, st: MsiState) {
    let Some((bdf, layout, cur)) = vm.assigned_msi() else {
        return;
    };
    let Some((cap, is64)) = layout else { return };
    let active = st.enabled && !st.masked;
    let ctl = crate::pci::read16(bdf, cap + 2);
    if !active {
        crate::pci::write16(bdf, cap + 2, ctl & !1);
        vm.set_assigned_msi(None);
        if let Some((slot, irte)) = cur {
            with_routes(|r| r[slot] = None);
            vtd::free_irte(irte);
        }
        return;
    }
    let (slot, irte) = match cur {
        Some(c) => c,
        None => {
            let slot = match with_routes(|r| r.iter().position(|r| r.is_none())) {
                Some(s) => s,
                None => {
                    log::error!("passthrough: out of MSI routes");
                    return;
                }
            };
            let dest = vm.vcpu_apic_id(0);
            let sid = vm
                .assigned_sid()
                .unwrap_or_else(|| fv_drivers::vtd::source_id(bdf));
            match vtd::alloc_irte(sid, VECTOR_BASE + slot as u8, dest) {
                Ok(i) => (slot, i),
                Err(e) => {
                    log::error!("passthrough: IRTE allocation failed: {e:?}");
                    return;
                }
            }
        }
    };
    with_routes(|r| {
        r[slot] = Some(Route {
            vm: vm.clone(),
            addr: st.addr,
            data: st.data,
        })
    });
    let (addr, data) = fv_drivers::vtd::remap_msi(irte);
    crate::pci::write32(bdf, cap + 4, addr as u32);
    if is64 {
        crate::pci::write32(bdf, cap + 8, (addr >> 32) as u32);
        crate::pci::write16(bdf, cap + 12, data as u16);
    } else {
        crate::pci::write16(bdf, cap + 8, data as u16);
    }
    crate::pci::write16(bdf, cap + 2, ctl | 1);
    vm.set_assigned_msi(Some((slot, irte)));
    log::info!(
        "passthrough: {bdf} MSI -> IRTE {irte} -> host vector {:#x} -> guest vector {:#x}",
        VECTOR_BASE + slot as u8,
        st.data & 0xFF
    );
}

/// Bring the real MSI-X table in line with what the guest programmed: every unmasked vector gets
/// a route slot + IRTE; its real table entry points at the remappable message.
pub fn msix_resync(vm: &Arc<Vm>) {
    let Some((bdf, cap, table, n, (enabled, fn_mask))) = vm.msix_params() else {
        return;
    };
    let real_ctl = crate::pci::read16(bdf, cap + 2);
    // keep everything masked while we edit the real table
    crate::pci::write16(bdf, cap + 2, real_ctl | (1 << 14));
    for i in 0..n.min(SLOTS) {
        let Some(e) = vm.msix_entry(i) else { continue };
        let want = enabled && !fn_mask && !e.masked && e.addr != 0;
        let cur = vm.msix_route(i);
        let entry = table + 16 * i as u64;
        if !want {
            if let Some((slot, irte)) = cur {
                write_table(entry, 0, 0, true);
                with_routes(|r| r[slot] = None);
                vtd::free_irte(irte);
                vm.set_msix_route(i, None);
            }
            continue;
        }
        let (slot, irte) = match cur {
            Some(c) => c,
            None => {
                let Some(slot) = with_routes(|r| r.iter().position(|r| r.is_none())) else {
                    log::error!("passthrough: out of MSI routes");
                    continue;
                };
                let sid = vm
                    .assigned_sid()
                    .unwrap_or_else(|| fv_drivers::vtd::source_id(bdf));
                match vtd::alloc_irte(sid, VECTOR_BASE + slot as u8, vm.vcpu_apic_id(0)) {
                    Ok(irte) => {
                        vm.set_msix_route(i, Some((slot, irte)));
                        log::info!(
                            "passthrough: {bdf} MSI-X vector {i} -> IRTE {irte} -> host vector {:#x} -> guest vector {:#x}",
                            VECTOR_BASE + slot as u8,
                            e.data & 0xFF
                        );
                        (slot, irte)
                    }
                    Err(err) => {
                        log::error!("passthrough: IRTE allocation failed: {err:?}");
                        continue;
                    }
                }
            }
        };
        with_routes(|r| {
            r[slot] = Some(Route {
                vm: vm.clone(),
                addr: e.addr,
                data: e.data as u16,
            })
        });
        let (addr, data) = fv_drivers::vtd::remap_msi(irte);
        write_table(entry, addr, data, false);
    }
    let ctl = (real_ctl & !(1 << 14) & !(1 << 15))
        | if enabled { 1 << 15 } else { 0 }
        | if fn_mask { 1 << 14 } else { 0 };
    crate::pci::write16(bdf, cap + 2, ctl);
}

/// Write one real MSI-X table entry (host mapping of the table BAR is made at assignment).
fn write_table(entry: u64, addr: u64, data: u32, masked: bool) {
    let p = entry as *mut u32;
    // SAFETY: `entry` lies inside the device's MSI-X table, mapped UC by `assign`.
    unsafe {
        core::ptr::write_volatile(p, addr as u32);
        core::ptr::write_volatile(p.add(1), (addr >> 32) as u32);
        core::ptr::write_volatile(p.add(2), data);
        core::ptr::write_volatile(p.add(3), masked as u32);
    }
}

/// Undo `assign` (VM destroyed).
pub fn release(a: &Assigned) {
    for (slot, irte) in a.msix.iter().flatten() {
        with_routes(|r| r[*slot] = None);
        vtd::free_irte(*irte);
    }
    DIAG.lock().retain(|(b, _)| *b != a.bdf);
    crate::pci::reset(a.bdf);
    let _ = vtd::unassign(a.bdf, &a.aliases);
    if let Some((slot, irte)) = a.msi {
        with_routes(|r| r[slot] = None);
        vtd::free_irte(irte);
    }
    match vtd::destroy_domain(a.domain) {
        Ok(n) => log::info!(
            "passthrough: {} released (domain {} freed, {n} table frames)",
            a.bdf,
            a.domain
        ),
        Err(e) => log::error!(
            "passthrough: {} released, domain {}: {e:?}",
            a.bdf,
            a.domain
        ),
    }
}

impl Assigned {
    pub fn msix_route(&self, i: usize) -> Option<(usize, u16)> {
        self.msix.get(i).copied().flatten()
    }
    pub fn set_msix_route(&mut self, i: usize, r: Option<(usize, u16)>) {
        if let Some(x) = self.msix.get_mut(i) {
            *x = r;
        }
    }
    pub fn msi(&self) -> Option<(usize, u16)> {
        self.msi
    }
    pub fn set_msi(&mut self, m: Option<(usize, u16)>) {
        self.msi = m;
    }
}
