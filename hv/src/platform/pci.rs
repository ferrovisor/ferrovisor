//! PCIe enumeration through ECAM (MCFG). Bus 0 and everything behind bridges whose secondary bus
//! number firmware already assigned. Memory space and bus mastering are enabled per device on
//! request; BAR sizes are probed with decoding switched off.

use alloc::vec::Vec;
use fv_arch::acpi::McfgEntry;
use fv_drivers::pci::{self, Bar, Bdf};

#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
pub struct PciDev {
    pub bdf: Bdf,
    pub vendor: u16,
    pub device: u16,
    pub class: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub header_type: u8,
    /// secondary / subordinate bus number (PCI-to-PCI bridges only, else 0)
    pub secondary: u8,
    pub subordinate: u8,
}

static ECAM: spin::Once<McfgEntry> = spin::Once::new();

pub fn init(mcfg: &[McfgEntry]) -> bool {
    match mcfg.iter().find(|e| e.segment == 0) {
        Some(e) => {
            ECAM.call_once(|| *e);
            log::info!(
                "pci: ECAM at {:#x}, buses {}..={}",
                e.base,
                e.start_bus,
                e.end_bus
            );
            true
        }
        None => false,
    }
}

fn addr(bdf: Bdf, off: u16) -> Option<u64> {
    let e = ECAM.get()?;
    let a = pci::ecam_addr(e.base, e.start_bus, e.end_bus, bdf, off)?;
    // map the 4 KiB config page of this function (idempotent, uncached)
    crate::mem::map_mmio(a & !0xFFF, 0x1000).ok()?;
    Some(a)
}

pub fn read32(bdf: Bdf, off: u16) -> u32 {
    match addr(bdf, off & !3) {
        // SAFETY: `a` lies inside the ECAM window and its page is mapped UC by `addr`.
        Some(a) => unsafe { core::ptr::read_volatile(a as *const u32) },
        None => 0xFFFF_FFFF,
    }
}

pub fn write32(bdf: Bdf, off: u16, val: u32) {
    if let Some(a) = addr(bdf, off & !3) {
        // SAFETY: as in `read32`; config writes have no memory-safety implications.
        unsafe { core::ptr::write_volatile(a as *mut u32, val) };
    }
}

pub fn read16(bdf: Bdf, off: u16) -> u16 {
    (read32(bdf, off & !3) >> (8 * (off & 2))) as u16
}

pub fn write16(bdf: Bdf, off: u16, val: u16) {
    let sh = 8 * (off & 2) as u32;
    let old = read32(bdf, off & !3);
    write32(
        bdf,
        off & !3,
        (old & !(0xFFFF << sh)) | ((val as u32) << sh),
    );
}

pub fn read8(bdf: Bdf, off: u16) -> u8 {
    (read32(bdf, off & !3) >> (8 * (off & 3))) as u8
}

/// Enumerate all functions reachable from bus 0.
pub fn scan() -> Vec<PciDev> {
    let mut out = Vec::new();
    let mut buses = alloc::vec![0u8];
    let mut seen = [false; 256];
    while let Some(bus) = buses.pop() {
        if seen[bus as usize] {
            continue;
        }
        seen[bus as usize] = true;
        for dev in 0..32u8 {
            for func in 0..8u8 {
                let bdf = Bdf { bus, dev, func };
                let id = read32(bdf, pci::VENDOR_ID);
                if id & 0xFFFF == 0xFFFF {
                    if func == 0 {
                        break;
                    }
                    continue;
                }
                let class = read32(bdf, pci::CLASS_REV);
                let ht = read8(bdf, pci::HEADER_TYPE);
                let (secondary, subordinate) = if ht & 0x7F == 1 {
                    (
                        read8(bdf, pci::SECONDARY_BUS),
                        read8(bdf, pci::SUBORDINATE_BUS),
                    )
                } else {
                    (0, 0)
                };
                out.push(PciDev {
                    bdf,
                    vendor: id as u16,
                    device: (id >> 16) as u16,
                    class: (class >> 24) as u8,
                    subclass: (class >> 16) as u8,
                    prog_if: (class >> 8) as u8,
                    header_type: ht & 0x7F,
                    secondary,
                    subordinate,
                });
                if ht & 0x7F == 1 && secondary != 0 {
                    buses.push(secondary);
                }
                if func == 0 && ht & 0x80 == 0 {
                    break; // single-function device
                }
            }
        }
    }
    out
}

/// PCIe port type (capability flags bits 7:4), `None` without a PCIe capability.
fn pcie_port_type(bdf: Bdf) -> Option<u8> {
    let e = pci::find_cap(&Ecam, bdf, pci::CAP_PCIE)?;
    Some(((read16(bdf, e + 2) >> 4) & 0xF) as u8)
}

/// Requester ids other than its own under which the IOMMU sees DMA and interrupts of `bdf`: a
/// device behind a conventional PCI bridge or a PCIe-to-PCI bridge (typical in VMs: QEMU puts
/// emulated NICs behind `pci-bridge`; also older boards) is seen as that bridge
/// ([`pci::dma_aliases`]).
pub fn dma_aliases(bdf: Bdf) -> Vec<Bdf> {
    let nodes: Vec<pci::AliasNode> = scan()
        .iter()
        .map(|d| pci::AliasNode {
            bdf: d.bdf,
            bridge: (d.header_type == 1).then_some((d.secondary, d.subordinate)),
            role: pci::bridge_role(pcie_port_type(d.bdf)),
        })
        .collect();
    pci::dma_aliases(&nodes, bdf)
}

/// Size and decode BAR `idx` (0..6) of a type-0 device. Decoding is disabled while probing.
pub fn probe_bar(bdf: Bdf, idx: u16) -> Option<Bar> {
    let off = pci::BAR0 + 4 * idx;
    let cmd = read16(bdf, pci::COMMAND);
    write16(bdf, pci::COMMAND, cmd & !(pci::CMD_MEM | 1));
    let lo = read32(bdf, off);
    let is64 = lo & 1 == 0 && (lo >> 1) & 3 == 2;
    let hi = if is64 { read32(bdf, off + 4) } else { 0 };
    write32(bdf, off, 0xFFFF_FFFF);
    let plo = read32(bdf, off);
    let phi = if is64 {
        write32(bdf, off + 4, 0xFFFF_FFFF);
        read32(bdf, off + 4)
    } else {
        0
    };
    write32(bdf, off, lo);
    if is64 {
        write32(bdf, off + 4, hi);
    }
    write16(bdf, pci::COMMAND, cmd);
    pci::decode_bar(lo, hi, plo, phi)
}

/// Enable memory decoding and bus mastering, leave INTx masked (we poll).
pub fn enable(bdf: Bdf) {
    let cmd = read16(bdf, pci::COMMAND);
    write16(
        bdf,
        pci::COMMAND,
        cmd | pci::CMD_MEM | pci::CMD_BUS_MASTER | pci::CMD_INTX_DISABLE,
    );
}

/// Find the first capability with `id` in the capability list.
pub fn find_cap(bdf: Bdf, id: u8) -> Option<u16> {
    pci::find_cap(&Ecam, bdf, id)
}

/// `pci=noaspm`: [`aspm_off`] runs before a device is passed through.
pub static NOASPM: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The bridge whose secondary bus is the bus of `bdf` (its root or downstream port).
pub fn upstream_of(bdf: Bdf) -> Option<Bdf> {
    scan()
        .into_iter()
        .find(|d| d.header_type == 1 && d.secondary == bdf.bus && bdf.bus != 0)
        .map(|d| d.bdf)
}

/// Offset of the extended capability `id` (PCIe 7.6), if any.
fn find_ext_cap(bdf: Bdf, id: u16) -> Option<u16> {
    let mut off = 0x100u16;
    for _ in 0..48 {
        let h = read32(bdf, off);
        if h == 0 || h == 0xFFFF_FFFF {
            return None;
        }
        if h as u16 == id {
            return Some(off);
        }
        off = ((h >> 20) & 0xFFC) as u16;
        if off < 0x100 {
            return None;
        }
    }
    None
}

/// Clear ASPM (Link Control bits 1:0) and the L1 substate enables (L1SS control 1 bits 3:0) of
/// `bdf` and of every bridge above it, so that no link between the device and the root complex
/// enters a low-power state the guest cannot control. Returns the functions changed.
pub fn aspm_off(bdf: Bdf) -> Vec<Bdf> {
    let mut changed = Vec::new();
    let mut cur = Some(bdf);
    for _ in 0..8 {
        let Some(b) = cur else { break };
        let mut did = false;
        if let Some(e) = find_cap(b, pci::CAP_PCIE) {
            let lc = read16(b, e + 0x10);
            if lc & 3 != 0 {
                write16(b, e + 0x10, lc & !3);
                did = true;
            }
        }
        if let Some(l) = find_ext_cap(b, 0x1E) {
            let c = read32(b, l + 8);
            if c & 0xF != 0 {
                write32(b, l + 8, c & !0xF);
                did = true;
            }
        }
        if did {
            changed.push(b);
        }
        cur = upstream_of(b);
    }
    changed
}

/// Set Bus Master Enable on every bridge above `bdf` and return those that had it clear. A bridge
/// without it answers every upstream memory request of the devices behind it with Unsupported
/// Request (PCIe 7.5.1.1), so the device's DMA never arrives. Linux does this for a driver's
/// `pci_set_master`; a passed-through device's guest sees no bridge, so the hypervisor must.
/// Never undone: the device behind is reset on release and the bridge may serve others.
pub fn bridges_master(bdf: Bdf) -> Vec<Bdf> {
    let mut changed = Vec::new();
    let mut cur = upstream_of(bdf);
    for _ in 0..8 {
        let Some(b) = cur else { break };
        let c = read16(b, pci::COMMAND);
        if c & pci::CMD_BUS_MASTER == 0 {
            write16(b, pci::COMMAND, c | pci::CMD_BUS_MASTER);
            changed.push(b);
        }
        cur = upstream_of(b);
    }
    changed
}

/// One line of link and device state of `bdf` (and its upstream port) for `FV-PASS-DIAG`.
pub fn diag(bdf: Bdf) -> alloc::string::String {
    use alloc::format;
    let one = |b: Bdf| {
        let (mut dc, mut ds, mut lc, mut ls) = (0, 0, 0, 0);
        if let Some(e) = find_cap(b, pci::CAP_PCIE) {
            dc = read16(b, e + 8);
            ds = read16(b, e + 0xA);
            lc = read16(b, e + 0x10);
            ls = read16(b, e + 0x12);
        }
        let l1 = find_ext_cap(b, 0x1E).map_or(0xFFFF, |l| read32(b, l + 8) as u16);
        format!(
            "cmd={:04x} sts={:04x} dc={dc:04x} ds={ds:04x} lc={lc:04x} ls={ls:04x} l1ss={l1:04x}",
            read16(b, pci::COMMAND),
            read16(b, pci::COMMAND + 2)
        )
    };
    match upstream_of(bdf) {
        Some(p) => format!("{bdf} {} | up {p} {}", one(bdf), one(p)),
        None => format!("{bdf} {}", one(bdf)),
    }
}

/// ECAM-backed configuration reads for the pure helpers in `fv_drivers::pci`.
struct Ecam;
impl pci::ConfigRead for Ecam {
    fn read32(&self, bdf: Bdf, off: u16) -> u32 {
        read32(bdf, off)
    }
}

/// Config space of one real function, for the virtual PCI bus.
pub struct RealCfg(pub Bdf);
impl fv_devices::pci_virt::HostConfig for RealCfg {
    fn read32(&self, off: u16) -> u32 {
        read32(self.0, off)
    }
    fn write32(&self, off: u16, v: u32) {
        write32(self.0, off, v)
    }
}

/// Put a function into a clean state before it is handed to a guest, or after a guest had it. In
/// order of preference: Function Level Reset if the PCIe capability advertises it; a Secondary Bus
/// Reset of the bridge above it if the device is the sole function behind that bridge (the reset hits
/// everything on the secondary bus); a device-specific reset (`pci_quirks`); a D3hot -> D0 cycle that
/// demonstrably reset the function.
///
/// If none of them works the hypervisor panics (`on_panic=` resets or halts the machine; after
/// `crash_limit` crashes in a row the boot is a safe-mode boot without the management VM): a function
/// that keeps its state keeps DMAing to the previous owner's addresses, now inside the next owner's
/// memory.
pub fn reset(bdf: Bdf) {
    match reset_inner(bdf) {
        Ok(how) => {
            log::info!("pci: reset of {bdf}: {how}");
            *LAST_RESET.lock() = alloc::format!("{bdf}: {how}");
        }
        Err(why) => panic!(
            "FV-PCI-RESET-FAILED: {bdf}: {why}; the function may still DMA with its previous owner's addresses"
        ),
    }
}

/// How the last [`reset`] was done (for the supervisor's diagnostics: a NIC that comes back without
/// a link after a guest reboot is a question of which reset it got).
static LAST_RESET: spin::Mutex<alloc::string::String> =
    spin::Mutex::new(alloc::string::String::new());

pub fn last_reset() -> alloc::string::String {
    LAST_RESET.lock().clone()
}

/// Cache Line Size (PCI 3.0 §6.2.4): read/write on every function, cleared by any reset, used by
/// nothing the hypervisor or a passthrough guest depends on: the probe that tells whether a
/// D3hot -> D0 cycle really reset the function.
const CACHE_LINE_SIZE: u16 = 0x0C;
const CLS_MARK: u16 = 0x10;

/// D3hot -> D0 (PCI PM 1.2 §5.4.1): a soft reset of the function unless it advertises No_Soft_Reset.
/// Not every function honours that (QEMU's e1000e keeps its rings), so the result is checked: Cache Line
/// Size is set before and must read 0 afterwards.
fn pm_cycle(bdf: Bdf) -> Result<(), &'static str> {
    let pm = find_cap(bdf, 0x01).ok_or("no power management capability")?;
    let pmcsr = read16(bdf, pm + 4);
    if pmcsr & (1 << 3) != 0 {
        return Err("No_Soft_Reset set");
    }
    let cls = read16(bdf, CACHE_LINE_SIZE);
    write16(bdf, CACHE_LINE_SIZE, (cls & !0xFF) | CLS_MARK);
    if read16(bdf, CACHE_LINE_SIZE) & 0xFF != CLS_MARK {
        write16(bdf, CACHE_LINE_SIZE, cls);
        return Err("Cache Line Size not writable, cannot tell whether D3hot->D0 resets");
    }
    let saved = save_config(bdf);
    write16(bdf, pm + 4, (pmcsr & !3) | 3); // D3hot
    crate::time::delay_us(20_000); // spec: 10 ms
    write16(bdf, pm + 4, pmcsr & !3); // D0
    crate::time::delay_us(20_000); // spec: 10 ms before the first access
    if !wait_present(bdf) {
        return Err("did not come back after D3hot->D0");
    }
    let kept = read16(bdf, CACHE_LINE_SIZE) & 0xFF == CLS_MARK;
    restore_config(bdf, &saved);
    if kept {
        write16(bdf, CACHE_LINE_SIZE, cls);
        return Err("D3hot->D0 did not reset the function (Cache Line Size survived)");
    }
    Ok(())
}

fn reset_inner(bdf: Bdf) -> Result<alloc::string::String, alloc::string::String> {
    use alloc::format;
    let cmd = read16(bdf, pci::COMMAND);
    write16(
        bdf,
        pci::COMMAND,
        cmd & !(pci::CMD_MEM | pci::CMD_BUS_MASTER | 1),
    );
    if let Some(m) = find_cap(bdf, 0x05) {
        let c = read16(bdf, m + 2);
        write16(bdf, m + 2, c & !1);
    }
    if let Some(e) = find_cap(bdf, 0x10) {
        let devcap = read32(bdf, e + 4);
        if devcap & (1 << 28) != 0 {
            // an FLR resets the BARs like any other reset (PCIe 6.6.2): keep the firmware's
            // assignment, the passthrough code maps the BARs into the guest afterwards
            let saved = save_config(bdf);
            let ctl = read16(bdf, e + 8);
            write16(bdf, e + 8, ctl | (1 << 15));
            crate::time::delay_us(100_000); // spec: wait at least 100 ms
            if !wait_present(bdf) {
                return Err("did not come back after its FLR".into());
            }
            restore_config(bdf, &saved);
            log::info!("pci: {bdf} FLR done");
            return Ok("FLR".into());
        }
    }
    // no FLR: a secondary bus reset, if the device is alone behind its bridge
    let why = match sbr_bridge_of(bdf) {
        Ok(bridge) => {
            if !secondary_bus_reset(bridge, bdf) {
                return Err(format!(
                    "did not come back after the secondary bus reset of {bridge}"
                ));
            }
            log::info!("pci: {bdf} has no FLR, reset by secondary bus reset of {bridge}");
            return Ok(format!("secondary bus reset of {bridge} (no FLR)"));
        }
        Err(why) => why,
    };
    // neither FLR nor a bus reset: the device-specific reset, then the power-state cycle
    let quirk = match super::pci_quirks::device_reset(bdf) {
        Some(Ok(how)) => return Ok(format!("{how} (no FLR, no bus reset: {why})")),
        Some(Err(e)) => {
            log::warn!("pci: {bdf}: device-specific reset failed: {e}");
            format!("device-specific reset failed: {e}")
        }
        None => "no device-specific reset".into(),
    };
    match pm_cycle(bdf) {
        Ok(()) => Ok(format!(
            "D3hot->D0, checked (no FLR, no bus reset: {why}; {quirk})"
        )),
        Err(pm) => Err(format!(
            "no reset worked: no FLR, no bus reset ({why}), {quirk}, {pm}"
        )),
    }
}

/// Config registers a reset clears but the firmware's resource assignment needs: BAR0-5, the
/// expansion ROM, interrupt line/pin.
const SAVED: [u16; 8] = [0x10, 0x14, 0x18, 0x1C, 0x20, 0x24, 0x30, 0x3C];

fn save_config(dev: Bdf) -> [u32; SAVED.len()] {
    SAVED.map(|o| read32(dev, o))
}

fn restore_config(dev: Bdf, saved: &[u32; SAVED.len()]) {
    for (o, v) in SAVED.iter().zip(saved) {
        write32(dev, *o, *v);
    }
}

/// Wait (up to ~0.9 s) until `dev` answers config requests again after a reset: vendor 0xFFFF =
/// nothing there (yet), 0x0001 = configuration request retry status.
fn wait_present(dev: Bdf) -> bool {
    for _ in 0..90 {
        let v = read32(dev, pci::VENDOR_ID) as u16;
        if v != 0xFFFF && v != 0x0001 {
            return true;
        }
        crate::time::delay_us(10_000);
    }
    false
}

fn sbr_bridge_of(bdf: Bdf) -> Result<Bdf, &'static str> {
    let nodes: Vec<pci::TopoNode> = scan()
        .iter()
        .map(|d| pci::TopoNode {
            bdf: d.bdf,
            bridge: (d.header_type == 1).then_some((d.secondary, d.subordinate)),
        })
        .collect();
    pci::sbr_bridge(&nodes, bdf)
}

/// Pulse Secondary Bus Reset on `bridge` and wait until `dev` answers again. The device's BARs
/// and interrupt line are saved and restored ([`save_config`]; the passthrough code reads the
/// BARs afterwards). Decoding stays off; `assign` switches it on. Returns false if the device does
/// not reappear within 1 s.
fn secondary_bus_reset(bridge: Bdf, dev: Bdf) -> bool {
    let saved = save_config(dev);
    let bc = read16(bridge, pci::BRIDGE_CONTROL);
    write16(bridge, pci::BRIDGE_CONTROL, bc | pci::BRIDGE_CTL_SBR);
    crate::time::delay_us(2_000); // reset must be held at least 1 ms (PCIe 6.6.1)
    write16(bridge, pci::BRIDGE_CONTROL, bc & !pci::BRIDGE_CTL_SBR);
    crate::time::delay_us(100_000); // no config request before 100 ms after the link is up again
    if !wait_present(dev) {
        return false;
    }
    restore_config(dev, &saved);
    true
}

/// Log every function reachable through ECAM with its decode/MSI state. Bare metal showed endless
/// "APIC error ESR=0x40" (illegal vector received) that no LVT/IOAPIC explained; a device whose
/// MSI firmware left enabled with a bogus vector is the remaining suspect. With `quiesce`, MSI and
/// MSI-X are switched off on every function (the hypervisor polls; passthrough resets the device).
pub fn census(quiesce: bool) {
    let devs = scan();
    let mut armed = 0;
    for d in &devs {
        let b = d.bdf;
        let cmd = read16(b, pci::COMMAND);
        let mut msi = None;
        let mut msix = false;
        if let Some(m) = find_cap(b, 0x05) {
            let ctl = read16(b, m + 2);
            if ctl & 1 != 0 {
                let data_off = if ctl & 0x80 != 0 { m + 12 } else { m + 8 };
                msi = Some((read32(b, m + 4), read16(b, data_off)));
                if quiesce {
                    write16(b, m + 2, ctl & !1);
                }
            }
        }
        if let Some(m) = find_cap(b, pci::CAP_MSIX) {
            let ctl = read16(b, m + 2);
            if ctl & 0x8000 != 0 {
                msix = true;
                if quiesce {
                    write16(b, m + 2, ctl & !0x8000);
                }
            }
        }
        if msi.is_some() || msix {
            armed += 1;
        }
        log::info!(
            "pci: {b} {:04x}:{:04x} class {:02x}{:02x} cmd={cmd:#06x} msi={} msix={msix}",
            d.vendor,
            d.device,
            d.class,
            d.subclass,
            match msi {
                Some((a, v)) => alloc::format!("on(addr={a:#x} vec={:#x})", v & 0xFF),
                None => alloc::string::String::from("off"),
            }
        );
    }
    log::info!(
        "pci: {} functions, {armed} with MSI/MSI-X enabled by firmware{}",
        devs.len(),
        if quiesce { " (switched off)" } else { "" }
    );
    log_tree(&devs);
}

/// One line per function, indented by depth below its bridge: the PCI hierarchy as the OS would
/// show it with `lspci -t`, plus what matters for isolation and reset (bridge bus range,
/// PCIe port type, link, FLR / PM / ACS capabilities).
fn log_tree(devs: &[PciDev]) {
    log::info!("pci: hierarchy (bus numbers as assigned by firmware):");
    tree_level(devs, 0, 0);
}

fn tree_level(devs: &[PciDev], bus: u8, depth: usize) {
    if depth > 8 {
        return;
    }
    for d in devs.iter().filter(|d| d.bdf.bus == bus) {
        let b = d.bdf;
        let caps: Vec<u8> = pci::caps(&Ecam, b).into_iter().map(|(_, id)| id).collect();
        let info = pci::describe_function(
            &Ecam,
            b,
            (d.header_type == 1).then_some((d.secondary, d.subordinate)),
        );
        let acs = pci::has_ext_cap(&Ecam, b, pci::EXT_CAP_ACS);
        log::info!(
            "pci: {:indent$}{b} {:04x}:{:04x} class {:02x}{:02x}{:02x} caps={:02x?}{}{info}",
            "",
            d.vendor,
            d.device,
            d.class,
            d.subclass,
            d.prog_if,
            caps,
            if acs { " acs" } else { "" },
            indent = depth * 2
        );
        if d.header_type == 1 && d.secondary != 0 && d.secondary != bus {
            tree_level(devs, d.secondary, depth + 1);
        }
    }
}
