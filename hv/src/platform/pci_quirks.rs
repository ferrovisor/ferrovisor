//! Device-specific resets: the register access for the table in `fv_drivers::pci_quirks`. Used by
//! `pci::reset` for functions without FLR and without a bridge of their own.

use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicBool, Ordering};
use fv_drivers::pci::{self, BarKind, Bdf};
use fv_drivers::pci_quirks::{intel, reset_quirk, ResetQuirk};

use super::pci::{probe_bar, read16, read32, write16};

/// `pci=noquirks` (tests): skip the device-specific resets.
static OFF: AtomicBool = AtomicBool::new(false);

#[cfg(feature = "test-hooks")]
pub fn disable() {
    OFF.store(true, Ordering::Relaxed);
}

/// Reset `bdf` the device-specific way. `None`: no quirk for this device (or `pci=noquirks`);
/// `Some(Ok(how))`: reset and checked; `Some(Err(why))`: the reset did not take.
pub fn device_reset(bdf: Bdf) -> Option<Result<String, String>> {
    if OFF.load(Ordering::Relaxed) {
        return None;
    }
    let id = read32(bdf, pci::VENDOR_ID);
    match reset_quirk(id as u16, (id >> 16) as u16)? {
        ResetQuirk::IntelCtrlRst => Some(intel_ctrl_rst(bdf)),
    }
}

fn rd32(base: u64, off: u64) -> u32 {
    // SAFETY: `base` is BAR0 of the function, identity-mapped UC by `map_mmio` in `intel_ctrl_rst`
    // (at least `intel::BAR_LEN` bytes); `off` is one of the `intel` registers inside it.
    unsafe { core::ptr::read_volatile((base + off) as *const u32) }
}

fn wr32(base: u64, off: u64, v: u32) {
    // SAFETY: as in `rd32`.
    unsafe { core::ptr::write_volatile((base + off) as *mut u32, v) }
}

/// Intel gigabit MAC: stop receive and transmit, set CTRL.RST, wait until it clears, then check
/// that receive and transmit are off. Bus mastering is already off (`pci::reset`); memory
/// decoding is switched on only for the reset.
fn intel_ctrl_rst(bdf: Bdf) -> Result<String, String> {
    let bar = probe_bar(bdf, 0).ok_or("BAR0 not implemented")?;
    if bar.kind == BarKind::Io || bar.base == 0 || bar.size < intel::BAR_LEN {
        return Err(format!("BAR0 {bar:?} is not a usable memory BAR"));
    }
    crate::mem::map_mmio(bar.base, intel::BAR_LEN).map_err(|_| "cannot map BAR0")?;
    let cmd = read16(bdf, pci::COMMAND);
    write16(bdf, pci::COMMAND, cmd | pci::CMD_MEM);
    let b = bar.base;
    let before = (rd32(b, intel::RCTL), rd32(b, intel::TCTL));
    wr32(b, intel::RCTL, 0);
    wr32(b, intel::TCTL, 0);
    let _ = rd32(b, intel::STATUS);
    crate::time::delay_us(10_000); // let pending descriptors finish (Linux e1000e: 10 ms)
    wr32(b, intel::CTRL, rd32(b, intel::CTRL) | intel::CTRL_RST);
    crate::time::delay_us(20_000); // Linux e1000e: 20 ms before the first access after RST
    let mut cleared = false;
    for _ in 0..50 {
        if rd32(b, intel::CTRL) & intel::CTRL_RST == 0 {
            cleared = true;
            break;
        }
        crate::time::delay_us(2_000);
    }
    let after = (rd32(b, intel::RCTL), rd32(b, intel::TCTL));
    write16(bdf, pci::COMMAND, cmd);
    if !cleared {
        return Err("CTRL.RST did not clear within 120 ms".into());
    }
    if (after.0 | after.1) & intel::EN != 0 {
        return Err(format!(
            "receive/transmit still enabled after CTRL.RST (RCTL={:#x} TCTL={:#x})",
            after.0, after.1
        ));
    }
    Ok(format!(
        "Intel CTRL.RST (RCTL {:#x} -> {:#x}, TCTL {:#x} -> {:#x})",
        before.0, after.0, before.1, after.1
    ))
}
