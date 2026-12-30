//! Device-specific resets (like Linux's `pci_dev_specific_reset`, drivers/pci/quirks.c): for passthrough
//! functions that have no Function Level Reset and no bridge of their own for a secondary bus reset. The
//! generic D3hot->D0 cycle is the last resort and is not reliable (QEMU's e1000e ignores it: receive stays
//! enabled with the previous owner's ring). Every vendor/device-specific detail lives here (the table) and
//! in `hv/src/platform/pci_quirks.rs` (the register access).

/// A device-specific way to reset a function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResetQuirk {
    /// Intel e1000 / e1000e / igb: device reset bit in the CTRL register (BAR0).
    IntelCtrlRst,
}

/// Registers of the Intel gigabit MACs (identical in the 8254x, 8257x, ICH/PCH I217-I219 and
/// 82575/82576/82580/I350/I210 datasheets, e.g. 82574 datasheet §10.2.2 and §10.2.5).
pub mod intel {
    /// Device Control
    pub const CTRL: u64 = 0x0000;
    /// CTRL.RST: resets the MAC (DMA engines, rings, interrupt state); self-clearing.
    pub const CTRL_RST: u32 = 1 << 26;
    /// Device Status (a read flushes posted writes)
    pub const STATUS: u64 = 0x0008;
    /// Receive Control
    pub const RCTL: u64 = 0x0100;
    /// Transmit Control
    pub const TCTL: u64 = 0x0400;
    /// RCTL.EN / TCTL.EN
    pub const EN: u32 = 1 << 1;
    /// Bytes of BAR0 the reset touches
    pub const BAR_LEN: u64 = 0x1000;
}

const INTEL: u16 = 0x8086;

/// Device ids with CTRL.RST at bit 26 of BAR0 + 0 (Linux: e1000/e1000_hw.h, e1000e/hw.h, igb/e1000_hw.h).
/// Not listed: 82542 (other reset sequence), igc (I225/I226: CTRL.DEV_RST), ixgbe/i40e/ice.
const INTEL_CTRL_RST: &[u16] = &[
    // e1000: 82540 .. 82547 (QEMU `e1000` = 0x100E)
    0x100E, 0x100F, 0x1010, 0x1011, 0x1013, 0x1015, 0x1016, 0x1017, 0x1018, 0x1019, 0x101A, 0x101D,
    0x101E, 0x1026, 0x1027, 0x1028, 0x1075, 0x1076, 0x1077, 0x1078, 0x1079, 0x107A, 0x107B, 0x107C,
    0x108A, 0x1099, 0x10B5,
    // e1000e: 82571/82572/82573/82574/82583, 80003ES2LAN (QEMU `e1000e` = 0x10D3)
    0x105E, 0x105F, 0x10A4, 0x10A5, 0x10BC, 0x10D5, 0x10D9, 0x10DA, 0x107D, 0x107E, 0x107F, 0x10B9,
    0x108B, 0x108C, 0x109A, 0x10D3, 0x10F6, 0x150C, 0x1096, 0x1098, 0x10BA, 0x10BB,
    // e1000e: ICH8/ICH9/ICH10, PCH, PCH2
    0x1049, 0x104A, 0x104B, 0x104C, 0x104D, 0x10C4, 0x10C5, 0x10BF, 0x10F5, 0x10CB, 0x10BD, 0x10E5,
    0x294C, 0x10C0, 0x10C2, 0x10C3, 0x10CC, 0x10CD, 0x10CE, 0x10DE, 0x10DF, 0x1501, 0x10EA, 0x10EB,
    0x10EF, 0x10F0, 0x1502, 0x1503, // e1000e: I217, I218
    0x153A, 0x153B, 0x155A, 0x1559, 0x15A0, 0x15A1, 0x15A2, 0x15A3,
    // e1000e: I219 (SPT, LBG, CNP, ICP, CMP, TGP, ADP, MTP, LNP); 0x0D4C = I219-LM11 (a 10th-generation Core desktop)
    0x156F, 0x1570, 0x15B7, 0x15B8, 0x15B9, 0x15D7, 0x15D8, 0x15E3, 0x15D6, 0x15BD, 0x15BE, 0x15BB,
    0x15BC, 0x15DF, 0x15E0, 0x15E1, 0x15E2, 0x0D4E, 0x0D4F, 0x0D4C, 0x0D4D, 0x0D53, 0x0D55, 0x15FB,
    0x15FC, 0x15F9, 0x15FA, 0x15F4, 0x15F5, 0x1A1E, 0x1A1F, 0x1A1C, 0x1A1D, 0x550A, 0x550B, 0x550C,
    0x550D, 0x550E, 0x550F, 0x5510, 0x5511,
    // igb: 82575, 82576 (QEMU `igb` = 0x10C9), 82580, I350, I210, I211, I354, DH89xxCC
    0x10A7, 0x10A9, 0x10D6, 0x10C9, 0x10E6, 0x10E7, 0x10E8, 0x1526, 0x150A, 0x1518, 0x150D, 0x150E,
    0x150F, 0x1510, 0x1511, 0x1516, 0x1527, 0x1521, 0x1522, 0x1523, 0x1524, 0x1533, 0x1534, 0x1535,
    0x1536, 0x1537, 0x1538, 0x157B, 0x157C, 0x1539, 0x1F40, 0x1F41, 0x1F45, 0x0438, 0x043A, 0x043C,
    0x0440,
];

/// The device-specific reset for `vendor:device`, if there is one.
pub fn reset_quirk(vendor: u16, device: u16) -> Option<ResetQuirk> {
    (vendor == INTEL && INTEL_CTRL_RST.contains(&device)).then_some(ResetQuirk::IntelCtrlRst)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intel_gigabit_nics_have_the_ctrl_rst_quirk() {
        for d in [0x10D3, 0x100E, 0x10C9, 0x0D4C, 0x15B8, 0x1533] {
            assert_eq!(
                reset_quirk(0x8086, d),
                Some(ResetQuirk::IntelCtrlRst),
                "{d:#x}"
            );
        }
    }

    #[test]
    fn other_devices_have_none() {
        assert_eq!(reset_quirk(0x8086, 0x15F2), None); // I225-LM (igc)
        assert_eq!(reset_quirk(0x8086, 0x10FB), None); // 82599 (ixgbe)
        assert_eq!(reset_quirk(0x10EC, 0x8168), None); // RTL8168
        assert_eq!(reset_quirk(0x1AF4, 0x10D3), None); // right id, wrong vendor
    }

    #[test]
    fn table_has_no_duplicates() {
        for (i, a) in INTEL_CTRL_RST.iter().enumerate() {
            assert!(!INTEL_CTRL_RST[i + 1..].contains(a), "{a:#x} twice");
        }
    }
}
