//! Virtual PCI bus of the management VM (legacy configuration mechanism #1, ports 0xCF8/0xCFC).
//!
//! Bus 0 holds a host bridge at 00:00.0 and — if a device is assigned — that device at
//! `00:01.0`. The assigned device's configuration space is a filtered view of the real one:
//! - BARs: identity-mapped by the hypervisor, so the guest sees the real addresses; sizing is
//!   emulated, I/O BARs are hidden, ROM BAR reads 0;
//! - command register: only I/O/memory decode, bus master and INTx-disable pass through, INTx is
//!   forced off (interrupts use MSI);
//! - MSI capability: emulated, the hypervisor reprograms the real one in remappable format;
//! - MSI-X capability: emulated, the table pages are trapped and the hypervisor mirrors every
//!   programmed vector into the real table in remappable format (the Linux e1000e driver only
//!   self-tests plain MSI, which QEMU's model cannot pass, so MSI-X is the path that matters);
//! - everything else is read-only passthrough (writes are dropped).
//!
//! Pure logic: the real device is reached through [`HostConfig`].

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Access to the configuration space of the real (assigned) device.
pub trait HostConfig {
    fn read32(&self, off: u16) -> u32;
    fn write32(&self, off: u16, v: u32);
}

pub const BRIDGE_SLOT: u8 = 0;
pub const DEV_SLOT: u8 = 1;

const CMD_IO: u32 = 1;
const CMD_MEM: u32 = 1 << 1;
const CMD_MASTER: u32 = 1 << 2;
const CMD_INTX_OFF: u32 = 1 << 10;
const CMD_ALLOWED: u32 = CMD_IO | CMD_MEM | CMD_MASTER | CMD_INTX_OFF;

const CAP_PM_ID: u8 = 0x01;
const CAP_MSI_ID: u8 = 0x05;
const CAP_MSIX_ID: u8 = 0x11;

/// One memory BAR window the hypervisor has to map into the guest (identity, uncached).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BarWindow {
    pub index: u8,
    pub base: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, Default)]
struct Bar {
    /// real address and size; size 0 = unimplemented/hidden
    base: u64,
    size: u64,
    is64: bool,
    flags: u32,
    /// the guest wrote all-ones and has not restored an address yet
    sizing: bool,
    /// guest-visible low/high register contents
    lo: u32,
    hi: u32,
}

/// Emulated MSI capability state (what the guest programmed).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MsiState {
    pub enabled: bool,
    pub addr: u64,
    pub data: u16,
    pub masked: bool,
}

/// Something the hypervisor has to act on after a configuration write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PciEvent {
    Msi(MsiState),
    /// MSI-X enable / function-mask bits changed, or a table entry was written: re-sync routing
    Msix,
}

/// One guest-programmed MSI-X table entry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MsixEntry {
    pub addr: u64,
    pub data: u32,
    pub masked: bool,
}

#[derive(Debug, Clone, Copy)]
struct MsixInfo {
    cap: u16,
    table_bar: u8,
    table_off: u32,
    size: u16,
}

pub struct PassDev {
    bars: [Bar; 6],
    cmd: u32,
    int_line: u8,
    msi_cap: Option<u16>,
    msi64: bool,
    msi_maskable: bool,
    msix_cap: Option<u16>,
    msix: Option<MsixInfo>,
    msix_enabled: bool,
    msix_fn_mask: bool,
    msix_entries: Vec<MsixEntry>,
    msi: MsiState,
    msi_mask_reg: u32,
    /// BAR relocation attempts that were ignored (the BAR is fixed at its real address)
    pub ignored_relocations: u32,
}

impl PassDev {
    /// Inspect the real device: probe BAR sizes (decoding is switched off meanwhile) and locate
    /// the capabilities.
    pub fn probe(hw: &dyn HostConfig) -> PassDev {
        let cmd = hw.read32(4) & 0xFFFF;
        hw.write32(4, cmd & !(CMD_IO | CMD_MEM));
        let mut bars = [Bar::default(); 6];
        let mut i = 0;
        while i < 6 {
            let off = 0x10 + 4 * i as u16;
            let lo = hw.read32(off);
            let is_io = lo & 1 != 0;
            let is64 = !is_io && (lo >> 1) & 3 == 2;
            let hi = if is64 && i < 5 { hw.read32(off + 4) } else { 0 };
            hw.write32(off, 0xFFFF_FFFF);
            let plo = hw.read32(off);
            let phi = if is64 && i < 5 {
                hw.write32(off + 4, 0xFFFF_FFFF);
                hw.read32(off + 4)
            } else {
                0
            };
            hw.write32(off, lo);
            if is64 && i < 5 {
                hw.write32(off + 4, hi);
            }
            if !is_io && plo != 0 && plo != 0xFFFF_FFFF {
                let mask = if is64 {
                    ((phi as u64) << 32) | (plo & !0xF) as u64
                } else {
                    (plo & !0xF) as u64 | 0xFFFF_FFFF_0000_0000
                };
                let size = (!mask).wrapping_add(1);
                let base = if is64 {
                    ((hi as u64) << 32) | (lo & !0xF) as u64
                } else {
                    (lo & !0xF) as u64
                };
                bars[i] = Bar {
                    base,
                    size,
                    is64,
                    flags: lo & 0xF,
                    sizing: false,
                    lo,
                    hi,
                };
            }
            i += if is64 { 2 } else { 1 };
        }
        hw.write32(4, cmd);
        // capability list
        let mut msi_cap = None;
        let mut msix_cap = None;
        let mut msix: Option<MsixInfo> = None;
        let mut msi64 = false;
        let mut msi_maskable = false;
        if hw.read32(4) >> 16 & 0x10 != 0 {
            let mut p = (hw.read32(0x34) & 0xFC) as u16;
            for _ in 0..48 {
                if p < 0x40 {
                    break;
                }
                let h = hw.read32(p);
                match h as u8 {
                    CAP_MSI_ID => {
                        msi_cap = Some(p);
                        let ctl = (h >> 16) as u16;
                        msi64 = ctl & 0x80 != 0;
                        msi_maskable = ctl & 0x100 != 0;
                    }
                    CAP_MSIX_ID => {
                        msix_cap = Some(p);
                        let tbl = hw.read32(p + 4);
                        msix = Some(MsixInfo {
                            cap: p,
                            table_bar: (tbl & 7) as u8,
                            table_off: tbl & !7,
                            size: ((h >> 16) & 0x7FF) as u16 + 1,
                        });
                    }
                    _ => {}
                }
                p = ((h >> 8) & 0xFC) as u16;
            }
        }
        PassDev {
            bars,
            cmd: (cmd & CMD_ALLOWED) | CMD_INTX_OFF,
            int_line: 0xFF,
            msi_cap,
            msi64,
            msi_maskable,
            msix_cap,
            msix,
            msix_enabled: false,
            msix_fn_mask: false,
            msix_entries: alloc::vec![
                MsixEntry {
                    masked: true,
                    ..Default::default()
                };
                msix.map_or(0, |m| m.size as usize)
            ],
            msi: MsiState::default(),
            msi_mask_reg: 0,
            ignored_relocations: 0,
        }
    }

    /// Guest-physical range `[start, end)` (page aligned) of the MSI-X table; accesses to it
    /// must be trapped, never mapped.
    pub fn msix_trap(&self) -> Option<(u64, u64)> {
        let m = self.msix?;
        let b = self.bars.get(m.table_bar as usize)?;
        if b.size == 0 {
            return None;
        }
        let start = (b.base + m.table_off as u64) & !0xFFF;
        let end = (b.base + m.table_off as u64 + m.size as u64 * 16 + 0xFFF) & !0xFFF;
        Some((start, end))
    }

    /// Number of table entries.
    pub fn msix_size(&self) -> usize {
        self.msix_entries.len()
    }

    pub fn msix_cap(&self) -> Option<u16> {
        self.msix.map(|m| m.cap)
    }

    /// (table BAR base, table offset) of the real table, for mirroring entries.
    pub fn msix_table_addr(&self) -> Option<u64> {
        let m = self.msix?;
        Some(self.bars.get(m.table_bar as usize)?.base + m.table_off as u64)
    }

    /// MSI-X enable / function mask as programmed by the guest.
    pub fn msix_control(&self) -> (bool, bool) {
        (self.msix_enabled, self.msix_fn_mask)
    }

    pub fn msix_entry(&self, i: usize) -> Option<MsixEntry> {
        self.msix_entries.get(i).copied()
    }

    /// Guest read of the trapped table region (`off` relative to the first trapped page).
    /// Only the table itself is backed; the rest of the page reads as zero.
    pub fn msix_read(&self, off: u64) -> u32 {
        let Some(m) = self.msix else { return 0 };
        let Some(rel) = off.checked_sub(m.table_off as u64 & 0xFFF) else {
            return 0;
        };
        let (i, w) = ((rel / 16) as usize, (rel % 16) as usize & !3);
        let Some(e) = self.msix_entries.get(i) else {
            return 0;
        };
        match w {
            0 => e.addr as u32,
            4 => (e.addr >> 32) as u32,
            8 => e.data,
            _ => e.masked as u32,
        }
    }

    /// Guest write (dword granularity) to the trapped table region.
    pub fn msix_write(&mut self, off: u64, val: u32) -> Option<PciEvent> {
        let m = self.msix?;
        let rel = off.checked_sub(m.table_off as u64 & 0xFFF)?;
        let (i, w) = ((rel / 16) as usize, (rel % 16) as usize & !3);
        let e = self.msix_entries.get_mut(i)?;
        let before = *e;
        match w {
            0 => e.addr = (e.addr & !0xFFFF_FFFF) | val as u64,
            4 => e.addr = (e.addr & 0xFFFF_FFFF) | ((val as u64) << 32),
            8 => e.data = val,
            _ => e.masked = val & 1 != 0,
        }
        (*e != before).then_some(PciEvent::Msix)
    }

    /// Can the BAR windows be identity-mapped into a guest whose RAM is `ram` (`(gpa, len)`
    /// regions) and whose emulated devices occupy `reserved` (`(base, size)`)? A BAR the firmware never assigned (or
    /// that a reset cleared) has base 0 and would land on guest RAM, i.e. the guest's own page
    /// tables: the guest would triple-fault on its first instruction.
    pub fn check_layout(&self, ram: &[(u64, u64)], reserved: &[(u64, u64)]) -> Result<(), String> {
        let overlaps =
            |a: u64, an: u64, b: u64, bn: u64| a < b.saturating_add(bn) && b < a.saturating_add(an);
        for (i, b) in self.bars.iter().enumerate().filter(|(_, b)| b.size != 0) {
            if b.base == 0 {
                return Err(format!("BAR{i} is not assigned (base 0)"));
            }
        }
        for w in self.windows() {
            if let Some(&(rb, rn)) = ram
                .iter()
                .find(|&&(rb, rn)| overlaps(w.base, w.size, rb, rn))
            {
                return Err(format!(
                    "BAR{} {:#x}+{:#x} overlaps guest RAM ({rb:#x}..{:#x})",
                    w.index,
                    w.base,
                    w.size,
                    rb.saturating_add(rn)
                ));
            }
            if let Some(&(rb, rn)) = reserved
                .iter()
                .find(|&&(rb, rn)| overlaps(w.base, w.size, rb, rn))
            {
                return Err(format!(
                    "BAR{} {:#x}+{:#x} overlaps an emulated device at {rb:#x}+{rn:#x}",
                    w.index, w.base, w.size
                ));
            }
        }
        Ok(())
    }

    /// Memory BARs the guest needs mapped, minus the trapped MSI-X table pages.
    pub fn windows(&self) -> Vec<BarWindow> {
        let trap = self.msix_trap();
        let mut out = Vec::new();
        for (i, b) in self.bars.iter().enumerate().filter(|(_, b)| b.size != 0) {
            let (lo, hi) = (b.base, b.base + b.size);
            match trap {
                Some((ts, te)) if ts < hi && te > lo => {
                    if ts > lo {
                        out.push(BarWindow {
                            index: i as u8,
                            base: lo,
                            size: ts - lo,
                        });
                    }
                    if te < hi {
                        out.push(BarWindow {
                            index: i as u8,
                            base: te,
                            size: hi - te,
                        });
                    }
                }
                _ => out.push(BarWindow {
                    index: i as u8,
                    base: lo,
                    size: b.size,
                }),
            }
        }
        out
    }

    pub fn has_msi(&self) -> bool {
        self.msi_cap.is_some()
    }

    /// Offset of the real device's MSI capability and whether it has 64-bit addresses.
    pub fn msi_layout(&self) -> Option<(u16, bool)> {
        self.msi_cap.map(|c| (c, self.msi64))
    }

    pub fn msi(&self) -> MsiState {
        self.msi
    }

    fn bar_read(&self, i: usize) -> u32 {
        // a high dword belongs to the 64-bit BAR before it
        if i > 0 && self.bars[i - 1].is64 && self.bars[i - 1].size != 0 {
            let b = &self.bars[i - 1];
            return if b.sizing {
                (!(b.size - 1) >> 32) as u32
            } else {
                b.hi
            };
        }
        let b = &self.bars[i];
        if b.size == 0 {
            return 0;
        }
        if b.sizing {
            ((!(b.size - 1)) as u32 & !0xF) | b.flags
        } else {
            b.lo
        }
    }

    fn bar_write(&mut self, i: usize, v: u32) {
        if i > 0 && self.bars[i - 1].is64 && self.bars[i - 1].size != 0 {
            let b = &mut self.bars[i - 1];
            if v == 0xFFFF_FFFF {
                b.sizing = true;
            } else {
                b.sizing = false;
                if v != (b.base >> 32) as u32 {
                    self.ignored_relocations += 1;
                }
                b.hi = (b.base >> 32) as u32; // fixed
            }
            return;
        }
        let b = &mut self.bars[i];
        if b.size == 0 {
            return;
        }
        if v == 0xFFFF_FFFF {
            b.sizing = true;
        } else {
            b.sizing = false;
            if (v & !0xF) != (b.base as u32 & !0xF) {
                self.ignored_relocations += 1;
            }
            b.lo = (b.base as u32 & !0xF) | b.flags;
        }
    }

    // ------------------------------------------------------------------ config reads
    pub fn read(&self, hw: &dyn HostConfig, off: u16) -> u32 {
        let off = off & !3;
        match off {
            0x04 => (hw.read32(0x04) & 0xFFFF_0000) | self.cmd,
            0x0C => hw.read32(0x0C) & !0x0080_0000, // single function
            0x10..=0x24 => self.bar_read(((off - 0x10) / 4) as usize),
            0x30 => 0,
            0x3C => self.int_line as u32, // line only; pin 0 = no legacy interrupt
            0x38 => 0,
            o if o >= 0x100 => 0,
            o => {
                if let Some(c) = self.msi_cap {
                    if let Some(v) = self.msi_read(hw, c, o) {
                        return v;
                    }
                }
                let v = hw.read32(o);
                if Some(o) == self.msix_cap {
                    // control word: table size from the device, enable/mask from the guest
                    let ctl = ((v >> 16) as u16 & 0x7FF)
                        | (self.msix_enabled as u16) << 15
                        | (self.msix_fn_mask as u16) << 14;
                    return (v & 0xFFFF) | ((ctl as u32) << 16);
                }
                let _ = CAP_PM_ID;
                v
            }
        }
    }

    fn msi_read(&self, hw: &dyn HostConfig, c: u16, o: u16) -> Option<u32> {
        let end = c + if self.msi64 { 12 } else { 8 } + if self.msi_maskable { 8 } else { 0 } + 4;
        if o < c || o >= end {
            return None;
        }
        let rel = o - c;
        Some(match rel {
            0 => {
                // id/next as the real device has them, control: only enable + capability bits
                let real = hw.read32(c);
                let ctl = ((real >> 16) as u16 & !0x0071) | self.msi.enabled as u16; // MMC/MME = 0
                (real & 0xFFFF) | ((ctl as u32) << 16)
            }
            4 => self.msi.addr as u32,
            8 if self.msi64 => (self.msi.addr >> 32) as u32,
            8 => self.msi.data as u32,
            12 if self.msi64 => self.msi.data as u32,
            12 if self.msi_maskable => self.msi_mask_reg,
            16 if self.msi64 && self.msi_maskable => self.msi_mask_reg,
            _ => 0,
        })
    }

    // ------------------------------------------------------------------ config writes
    /// `off` is dword aligned, `val` the merged new dword, `be` the byte-enable mask of the
    /// bytes the guest actually wrote (bit n = byte n).
    pub fn write(&mut self, hw: &dyn HostConfig, off: u16, val: u32, be: u8) -> Option<PciEvent> {
        let off = off & !3;
        let old = self.read(hw, off);
        let mut new = old;
        for i in 0..4 {
            if be & (1 << i) != 0 {
                new = (new & !(0xFF << (8 * i))) | (val & (0xFF << (8 * i)));
            }
        }
        match off {
            0x04 => {
                self.cmd = (new & CMD_ALLOWED) | CMD_INTX_OFF;
                // upper half would clear status bits: write zeros there
                hw.write32(0x04, self.cmd);
                None
            }
            0x10..=0x24 => {
                self.bar_write(((off - 0x10) / 4) as usize, new);
                None
            }
            0x3C => {
                self.int_line = new as u8;
                None
            }
            o if Some(o) == self.msix_cap => {
                let (en, fm) = (new & (1 << 31) != 0, new & (1 << 30) != 0);
                let changed = (en, fm) != (self.msix_enabled, self.msix_fn_mask);
                self.msix_enabled = en;
                self.msix_fn_mask = fm;
                changed.then_some(PciEvent::Msix)
            }
            o => {
                let c = self.msi_cap?;
                self.msi_write(c, o, new)
            }
        }
    }

    fn msi_write(&mut self, c: u16, o: u16, new: u32) -> Option<PciEvent> {
        let rel = o.checked_sub(c)?;
        let before = self.msi;
        match rel {
            0 => self.msi.enabled = (new >> 16) & 1 != 0,
            4 => self.msi.addr = (self.msi.addr & !0xFFFF_FFFF) | new as u64,
            8 if self.msi64 => self.msi.addr = (self.msi.addr & 0xFFFF_FFFF) | ((new as u64) << 32),
            8 => self.msi.data = new as u16,
            12 if self.msi64 => self.msi.data = new as u16,
            12 if self.msi_maskable && !self.msi64 => self.msi_mask_reg = new,
            16 if self.msi64 && self.msi_maskable => self.msi_mask_reg = new,
            _ => return None,
        }
        self.msi.masked = self.msi_mask_reg & 1 != 0;
        (self.msi != before).then_some(PciEvent::Msi(self.msi))
    }
}

/// The bus: latch for 0xCF8, the host bridge, at most one assigned device.
pub struct PciVirt {
    latch: u32,
    bridge_cmd: u32,
    dev: Option<PassDev>,
}

impl Default for PciVirt {
    fn default() -> Self {
        Self::new()
    }
}

impl PciVirt {
    pub fn new() -> Self {
        Self {
            latch: 0,
            bridge_cmd: 0,
            dev: None,
        }
    }

    pub fn attach(&mut self, dev: PassDev) {
        self.dev = Some(dev);
    }

    pub fn device(&self) -> Option<&PassDev> {
        self.dev.as_ref()
    }

    pub fn device_mut(&mut self) -> Option<&mut PassDev> {
        self.dev.as_mut()
    }

    /// Host bridge config space (Intel 440FX look-alike, class 06:00).
    fn bridge_read(&self, off: u16) -> u32 {
        match off & !3 {
            0x00 => 0x1237_8086,
            0x04 => 0x0200_0000 | self.bridge_cmd, // status: medium DEVSEL
            0x08 => 0x0600_0002,
            0x0C => 0,
            _ => 0,
        }
    }

    fn selected(&self) -> Option<(u8, u16)> {
        let a = self.latch;
        if a & 0x8000_0000 == 0 || (a >> 16) & 0xFF != 0 {
            return None; // disabled or not bus 0
        }
        let dev = ((a >> 11) & 0x1F) as u8;
        let func = ((a >> 8) & 7) as u8;
        if func != 0 {
            return None;
        }
        Some((dev, (a & 0xFC) as u16))
    }

    pub fn port_read(&mut self, port: u16, size: u8, hw: Option<&dyn HostConfig>) -> u32 {
        let ones = if size >= 4 {
            0xFFFF_FFFF
        } else {
            (1u32 << (8 * size)) - 1
        };
        match port {
            0xCF8..=0xCFB => {
                let sh = 8 * (port - 0xCF8) as u32;
                (self.latch >> sh) & ones
            }
            0xCFC..=0xCFF => {
                let lane = (port - 0xCFC) as u32;
                let Some((dev, off)) = self.selected() else {
                    return ones;
                };
                let dw = match (dev, self.dev.as_ref(), hw) {
                    (BRIDGE_SLOT, _, _) => self.bridge_read(off),
                    (DEV_SLOT, Some(d), Some(h)) => d.read(h, off),
                    _ => return ones,
                };
                (dw >> (8 * lane)) & ones
            }
            _ => ones,
        }
    }

    pub fn port_write(
        &mut self,
        port: u16,
        size: u8,
        val: u32,
        hw: Option<&dyn HostConfig>,
    ) -> Option<PciEvent> {
        match port {
            0xCF8..=0xCFB => {
                if size == 4 {
                    self.latch = val;
                } else {
                    let sh = 8 * (port - 0xCF8) as u32;
                    let m = if size >= 4 {
                        u32::MAX
                    } else {
                        (1u32 << (8 * size)) - 1
                    };
                    self.latch = (self.latch & !(m << sh)) | ((val & m) << sh);
                }
                None
            }
            0xCFC..=0xCFF => {
                let lane = (port - 0xCFC) as u32;
                let (dev, off) = self.selected()?;
                let width = (size as u32).min(4 - lane);
                let be = (((1u32 << width) - 1) << lane) as u8;
                let dw = val << (8 * lane);
                match dev {
                    BRIDGE_SLOT => {
                        if off == 0x04 {
                            self.bridge_cmd = dw & 0x0147;
                        }
                        None
                    }
                    DEV_SLOT => {
                        let d = self.dev.as_mut()?;
                        d.write(hw?, off, dw, be)
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::vec;

    /// An e1000e-like device: BAR0 128 KiB at 0xC100_0000 (32-bit), BAR1 128 KiB, BAR2 I/O,
    /// BAR3 16 KiB (MSI-X table); caps: MSI-X 0xA0 -> PM 0xC8 -> MSI 0xD0 -> PCIe 0xE0.
    struct Fake(RefCell<[u32; 64]>);
    fn fake() -> Fake {
        let mut c = [0u32; 64];
        c[0] = 0x10D3_8086;
        c[1] = (0x0010 << 16) | 0x0006; // status: cap list, cmd: mem+master
        c[2] = 0x0200_0000;
        c[3] = 0x0080_0000; // multifunction bit set
        c[4] = 0xC100_0000;
        c[5] = 0xC102_0000;
        c[6] = 0x0000_C041; // I/O
        c[7] = 0xC104_0000;
        c[0x0D] = 0xA0; // cap ptr (at 0x34)
        c[0x0F] = 0x0000_0100 | 0xFF; // pin 1, line ff
        c[0xA0 / 4] = 0x11 | (0xC8 << 8) | (0x7 << 16);
        c[0xA4 / 4] = 3; // MSI-X table: BAR3 offset 0
        c[0xC8 / 4] = 0x01 | (0xD0 << 8);
        c[0xD0 / 4] = 0x05 | (0xE0 << 8) | ((0x0080u32 | 0x0100 | 0x0A) << 16); // 64-bit, mask, MMC=5
        c[0xE0 / 4] = 0x10;
        Fake(RefCell::new(c))
    }
    impl HostConfig for Fake {
        fn read32(&self, off: u16) -> u32 {
            let c = self.0.borrow();
            let v = c[(off / 4) as usize];
            // BAR sizing emulation: after an all-ones write the BAR reads its mask
            match off {
                0x10 | 0x14 | 0x1C if v == 0xFFFF_FFFF => 0xFFFE_0000,
                0x18 if v == 0xFFFF_FFFF => 0xFFFF_FFE1,
                _ => v,
            }
        }
        fn write32(&self, off: u16, v: u32) {
            let mut c = self.0.borrow_mut();
            // like real hardware: the status half of the command register is read-only here
            c[(off / 4) as usize] = if off == 4 {
                (c[1] & 0xFFFF_0000) | (v & 0xFFFF)
            } else {
                v
            };
        }
    }

    fn setup() -> (Fake, PciVirt) {
        let hw = fake();
        let d = PassDev::probe(&hw);
        let mut b = PciVirt::new();
        b.attach(d);
        (hw, b)
    }
    fn cfg_read(b: &mut PciVirt, hw: &Fake, dev: u8, off: u16) -> u32 {
        b.port_write(
            0xCF8,
            4,
            0x8000_0000 | (dev as u32) << 11 | off as u32,
            Some(hw),
        );
        b.port_read(0xCFC, 4, Some(hw))
    }
    fn cfg_write(b: &mut PciVirt, hw: &Fake, dev: u8, off: u16, v: u32) -> Option<PciEvent> {
        b.port_write(
            0xCF8,
            4,
            0x8000_0000 | (dev as u32) << 11 | (off & !3) as u32,
            Some(hw),
        );
        b.port_write(0xCFC + (off & 3), 4, v, Some(hw))
    }

    #[test]
    fn probe_finds_windows_and_caps() {
        let hw = fake();
        let d = PassDev::probe(&hw);
        assert_eq!(
            d.windows(),
            vec![
                BarWindow {
                    index: 0,
                    base: 0xC100_0000,
                    size: 0x2_0000
                },
                BarWindow {
                    index: 1,
                    base: 0xC102_0000,
                    size: 0x2_0000
                },
                BarWindow {
                    index: 3,
                    base: 0xC104_1000,
                    size: 0x2_0000 - 0x1000
                },
            ]
        );
        assert!(d.has_msi());
        // probing restored everything
        assert_eq!(hw.0.borrow()[4], 0xC100_0000);
        assert_eq!(hw.0.borrow()[1] & 0xFFFF, 6);
    }

    #[test]
    fn layout_check_refuses_bars_on_guest_memory() {
        let hw = fake();
        let d = PassDev::probe(&hw);
        // the fake's BARs at 0xC100_0000.. are fine for a 512 MiB guest
        assert_eq!(
            d.check_layout(&[(0, 512 << 20)], &[(0xFEC0_0000, 0x1000)]),
            Ok(())
        );
        // a guest with 4 GiB of RAM from 0 would have them inside its RAM
        assert!(d
            .check_layout(&[(0, 4 << 30)], &[])
            .unwrap_err()
            .contains("guest RAM"));
        // RAM split at 3 GiB with the rest above 4 GiB leaves them alone
        assert_eq!(
            d.check_layout(&[(0, 3 << 30), (4 << 30, 1 << 30)], &[]),
            Ok(())
        );
        // a high region that reaches a BAR is refused as well
        assert!(d
            .check_layout(&[(0, 1 << 30), (0xC000_0000, 64 << 20)], &[])
            .unwrap_err()
            .contains("guest RAM (0xc0000000"));
        // an emulated device at the same address
        assert!(d
            .check_layout(&[(0, 512 << 20)], &[(0xC104_8000, 0x1000)])
            .unwrap_err()
            .contains("emulated device"));
        // BARs cleared by a reset (base 0): the I225-V case
        for o in [4, 5, 7] {
            hw.0.borrow_mut()[o] = 0;
        }
        let z = PassDev::probe(&hw);
        assert!(z
            .check_layout(&[(0, 512 << 20)], &[])
            .unwrap_err()
            .contains("not assigned"));
    }

    #[test]
    fn host_bridge_and_absent_slots() {
        let (hw, mut b) = setup();
        assert_eq!(cfg_read(&mut b, &hw, 0, 0), 0x1237_8086);
        assert_eq!(cfg_read(&mut b, &hw, 5, 0), 0xFFFF_FFFF);
        // not bus 0 / disabled
        b.port_write(0xCF8, 4, 0x0000_0800, Some(&hw));
        assert_eq!(b.port_read(0xCFC, 4, Some(&hw)), 0xFFFF_FFFF);
        // byte read of the device id
        b.port_write(0xCF8, 4, 0x8000_0000, Some(&hw));
        assert_eq!(b.port_read(0xCFE, 2, Some(&hw)), 0x1237);
    }

    #[test]
    fn filtered_reads() {
        let (hw, mut b) = setup();
        assert_eq!(cfg_read(&mut b, &hw, 1, 0), 0x10D3_8086);
        assert_eq!(cfg_read(&mut b, &hw, 1, 0x0C) & 0x0080_0000, 0); // single function
        assert_eq!(cfg_read(&mut b, &hw, 1, 0x30), 0); // ROM
        assert_eq!(cfg_read(&mut b, &hw, 1, 0x18), 0); // I/O BAR hidden
        assert_eq!(cfg_read(&mut b, &hw, 1, 0x3C) >> 8 & 0xFF, 0); // no INTx pin
        assert_eq!(cfg_read(&mut b, &hw, 1, 0xA0) & 0xFF, 0x11); // MSI-X emulated
        assert_eq!(cfg_read(&mut b, &hw, 1, 0xA0) >> 8 & 0xFF, 0xC8); // chain intact
                                                                      // cmd: INTx disabled is forced
        assert_eq!(cfg_read(&mut b, &hw, 1, 4) & 0xFFFF, 0x0406);
    }

    #[test]
    fn bar_sizing_and_fixed_address() {
        let (hw, mut b) = setup();
        assert_eq!(cfg_read(&mut b, &hw, 1, 0x10), 0xC100_0000);
        cfg_write(&mut b, &hw, 1, 0x10, 0xFFFF_FFFF);
        assert_eq!(cfg_read(&mut b, &hw, 1, 0x10), 0xFFFE_0000);
        cfg_write(&mut b, &hw, 1, 0x10, 0xC100_0000);
        assert_eq!(cfg_read(&mut b, &hw, 1, 0x10), 0xC100_0000);
        // the real BAR was never touched by the guest
        assert_eq!(hw.0.borrow()[4], 0xC100_0000);
        // a relocation attempt is ignored
        cfg_write(&mut b, &hw, 1, 0x10, 0xD000_0000);
        assert_eq!(cfg_read(&mut b, &hw, 1, 0x10), 0xC100_0000);
        assert_eq!(b.device().unwrap().ignored_relocations, 1);
    }

    #[test]
    fn command_register_is_filtered() {
        let (hw, mut b) = setup();
        // guest tries to clear INTx-disable and set SERR/parity bits
        cfg_write(&mut b, &hw, 1, 4, 0x0000_0147);
        assert_eq!(cfg_read(&mut b, &hw, 1, 4) & 0xFFFF, 0x0407);
        assert_eq!(hw.0.borrow()[1] & 0xFFFF, 0x0407); // status half written as zero (no W1C side effect)
    }

    #[test]
    fn msix_table_is_trapped_and_emulated() {
        let hw = fake();
        // MSI-X cap at 0xA0: control size 8; table in BAR3 offset 0; PBA ignored
        hw.0.borrow_mut()[0xA0 / 4] = 0x11 | (0xC8 << 8) | (7 << 16);
        let mut d = PassDev::probe(&hw);
        assert_eq!(d.msix_size(), 8);
        // table occupies the first page of BAR3; the rest stays mapped
        assert_eq!(d.msix_trap(), Some((0xC104_0000, 0xC104_1000)));
        let w = d.windows();
        assert!(w.contains(&BarWindow {
            index: 3,
            base: 0xC104_1000,
            size: 0x2_0000 - 0x1000
        }));
        assert!(!w.iter().any(|x| x.index == 3 && x.base == 0xC104_0000));
        // entries start masked
        assert_eq!(d.msix_read(0x0C), 1);
        assert_eq!(d.msix_write(0x10, 0xFEE0_1000), Some(PciEvent::Msix));
        assert_eq!(d.msix_write(0x18, 0x41), Some(PciEvent::Msix));
        assert_eq!(d.msix_write(0x1C, 0), Some(PciEvent::Msix));
        assert_eq!(d.msix_write(0x1C, 0), None); // no change
        let e = d.msix_entry(1).unwrap();
        assert_eq!((e.addr, e.data, e.masked), (0xFEE0_1000, 0x41, false));
        assert_eq!(d.msix_read(0x10), 0xFEE0_1000);
        assert_eq!(d.msix_read(0x400), 0); // beyond the table
        assert_eq!(d.msix_write(0x400, 1), None);
        // enable bit through config space
        let r = d.write(&hw, 0xA0, 0x8000 << 16, 0b1100);
        assert_eq!(r, Some(PciEvent::Msix));
        assert_eq!(d.msix_control(), (true, false));
        assert_eq!(d.read(&hw, 0xA0) >> 16, 0x8007);
    }

    #[test]
    fn msi_is_emulated() {
        let (hw, mut b) = setup();
        let ctl = cfg_read(&mut b, &hw, 1, 0xD0) >> 16;
        assert_eq!(ctl & 0x71, 0); // single message only
        assert_eq!(ctl & 0x80, 0x80); // still 64-bit capable
        assert!(cfg_write(&mut b, &hw, 1, 0xD4, 0xFEE0_1000).is_some()); // address low
        let ev = cfg_write(&mut b, &hw, 1, 0xDC, 0x0041);
        assert!(matches!(ev, Some(PciEvent::Msi(m)) if m.data == 0x41 && !m.enabled));
        let ev = cfg_write(&mut b, &hw, 1, 0xD0, (ctl | 1) << 16 | 0x05 | 0xE000);
        match ev {
            Some(PciEvent::Msi(m)) => {
                assert!(m.enabled);
                assert_eq!((m.addr, m.data), (0xFEE0_1000, 0x41));
            }
            other => panic!("{other:?}"),
        }
        // the real capability registers were not touched by the guest
        assert_eq!(hw.0.borrow()[0xD4 / 4], 0);
    }
}
