//! PCI configuration space helpers (PCI Local Bus 3.0, PCIe ECAM).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bdf {
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
}

impl core::fmt::Display for Bdf {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:02x}:{:02x}.{}", self.bus, self.dev, self.func)
    }
}

// config space offsets
pub const VENDOR_ID: u16 = 0x00;
pub const DEVICE_ID: u16 = 0x02;
pub const COMMAND: u16 = 0x04;
pub const STATUS: u16 = 0x06;
pub const CLASS_REV: u16 = 0x08; // class << 24 | subclass << 16 | prog_if << 8 | revision
pub const HEADER_TYPE: u16 = 0x0E;
pub const BAR0: u16 = 0x10;
pub const SECONDARY_BUS: u16 = 0x19; // type 1 headers
pub const SUBORDINATE_BUS: u16 = 0x1A; // type 1 headers
pub const BRIDGE_CONTROL: u16 = 0x3E; // type 1 headers, 16 bit
/// Bridge Control: Secondary Bus Reset (PCI-to-PCI Bridge spec 1.2 §3.2.5.17)
pub const BRIDGE_CTL_SBR: u16 = 1 << 6;
pub const CAP_PTR: u16 = 0x34;

pub const CMD_MEM: u16 = 1 << 1;
pub const CMD_BUS_MASTER: u16 = 1 << 2;
pub const CMD_INTX_DISABLE: u16 = 1 << 10;
pub const STATUS_CAP_LIST: u16 = 1 << 4;
pub const CAP_MSIX: u8 = 0x11;

/// Read access to the configuration space of functions. The `hv` glue implements it over ECAM;
/// tests implement it over a byte array.
pub trait ConfigRead {
    fn read32(&self, bdf: Bdf, off: u16) -> u32;
    fn read16(&self, bdf: Bdf, off: u16) -> u16 {
        (self.read32(bdf, off & !3) >> ((off & 2) * 8)) as u16
    }
    fn read8(&self, bdf: Bdf, off: u16) -> u8 {
        (self.read32(bdf, off & !3) >> ((off & 3) * 8)) as u8
    }
}

pub const CAP_PCIE: u8 = 0x10;
pub const EXT_CAP_ACS: u16 = 0x000D;
/// PCIe Device Capabilities: Function Level Reset capable (PCIe 5.0 §7.5.3.3)
pub const PCIE_DEVCAP_FLR: u32 = 1 << 28;

/// Walk the capability list: `(offset, id)` in list order (bounded, loop-safe).
pub fn caps<C: ConfigRead + ?Sized>(c: &C, bdf: Bdf) -> alloc::vec::Vec<(u16, u8)> {
    let mut v = alloc::vec::Vec::new();
    if c.read16(bdf, STATUS) & STATUS_CAP_LIST == 0 {
        return v;
    }
    let mut p = c.read8(bdf, CAP_PTR) as u16 & !3;
    for _ in 0..48 {
        if p < 0x40 {
            break;
        }
        v.push((p, c.read8(bdf, p)));
        p = c.read8(bdf, p + 1) as u16 & !3;
    }
    v
}

/// Offset of the first capability with `id`.
pub fn find_cap<C: ConfigRead + ?Sized>(c: &C, bdf: Bdf, id: u8) -> Option<u16> {
    caps(c, bdf)
        .into_iter()
        .find(|&(_, i)| i == id)
        .map(|(o, _)| o)
}

/// Is PCIe extended capability `id` present (walk of the list at 0x100)?
pub fn has_ext_cap<C: ConfigRead + ?Sized>(c: &C, bdf: Bdf, id: u16) -> bool {
    let mut p = 0x100u16;
    for _ in 0..64 {
        let h = c.read32(bdf, p);
        if h == 0 || h == 0xFFFF_FFFF {
            return false;
        }
        if h as u16 == id {
            return true;
        }
        p = ((h >> 20) as u16) & !3;
        if p < 0x100 {
            return false;
        }
    }
    false
}

/// PCIe port type from the PCIe capability's flags register (PCIe 5.0 §7.5.3.2).
pub fn pcie_port_type(flags: u16) -> &'static str {
    match (flags >> 4) & 0xF {
        0 => "endpoint",
        1 => "legacy endpoint",
        4 => "root port",
        5 => "switch upstream port",
        6 => "switch downstream port",
        7 => "PCIe-to-PCI bridge",
        8 => "PCI-to-PCIe bridge",
        9 => "root complex endpoint",
        10 => "event collector",
        _ => "pcie",
    }
}

/// Link speed code (Link Capabilities / Status bits 3:0) in GT/s.
pub fn link_speed(v: u32) -> &'static str {
    match v & 0xF {
        1 => "2.5",
        2 => "5",
        3 => "8",
        4 => "16",
        5 => "32",
        _ => "?",
    }
}

/// What the hierarchy log adds after the ids of one function: PCIe port type, link, FLR, and for
/// a bridge its bus range and Bridge Control. Starts with a space when non-empty.
pub fn describe_function<C: ConfigRead + ?Sized>(
    c: &C,
    bdf: Bdf,
    bridge: Option<(u8, u8)>,
) -> alloc::string::String {
    use alloc::format;
    let mut info = alloc::string::String::new();
    if let Some(e) = find_cap(c, bdf, CAP_PCIE) {
        let flags = c.read16(bdf, e + 2);
        let lc = c.read32(bdf, e + 0x0C);
        let ls = c.read16(bdf, e + 0x12);
        info += &format!(
            " pcie={} link=x{}@{}GT/s (max x{}@{}GT/s{})",
            pcie_port_type(flags),
            (ls >> 4) & 0x3F,
            link_speed(ls as u32),
            (lc >> 4) & 0x3F,
            link_speed(lc),
            if ls & (1 << 13) != 0 { ", dll up" } else { "" }
        );
        if c.read32(bdf, e + 4) & PCIE_DEVCAP_FLR != 0 {
            info += " flr";
        }
    }
    if let Some((sec, sub)) = bridge {
        let bc = c.read16(bdf, BRIDGE_CONTROL);
        info += &format!(" bridge sec={sec:02x} sub={sub:02x} bctl={bc:#06x}");
    }
    info
}

/// One function found by the bus scan, reduced to what the topology rules need.
#[derive(Debug, Clone, Copy)]
pub struct TopoNode {
    pub bdf: Bdf,
    /// `Some((secondary, subordinate))` for a PCI-to-PCI bridge (header type 1)
    pub bridge: Option<(u8, u8)>,
}

/// The bridge whose Secondary Bus Reset resets exactly `target` and nothing else.
///
/// The reset hits every function on the bridge's secondary bus and below, so it is only allowed
/// when `target` is the only function there: no sibling function, no second device and no further
/// bridge. Err carries the reason for the log.
pub fn sbr_bridge(nodes: &[TopoNode], target: Bdf) -> Result<Bdf, &'static str> {
    let parent = nodes
        .iter()
        .find_map(|n| match n.bridge {
            Some((sec, sub)) if sec == target.bus && sec != 0 && sub >= sec => {
                Some((n.bdf, sec, sub))
            }
            _ => None,
        })
        .ok_or("not behind a bridge")?;
    let (bridge, sec, sub) = parent;
    let behind = nodes
        .iter()
        .filter(|n| n.bdf.bus >= sec && n.bdf.bus <= sub && n.bdf != target)
        .count();
    if behind != 0 {
        return Err("other functions share the bridge's secondary bus");
    }
    Ok(bridge)
}

/// How a bridge presents the transactions of the functions behind it to the IOMMU (the requester
/// id of their DMA and interrupts), from its PCIe capability: Linux `pci_for_each_dma_alias`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeRole {
    /// PCIe root port or switch port: the function's own requester id reaches the IOMMU
    Transparent,
    /// PCIe-to-PCI/PCI-X bridge: requester id (secondary bus, 0, 0) (PCIe-to-PCI/PCI-X Bridge
    /// spec 1.0 §2.3)
    PcieToPci,
    /// conventional PCI bridge (no PCIe capability) or PCI-to-PCIe bridge: the bridge's own id
    Own,
}

/// The role from the PCIe capability's port type (flags bits 7:4, PCIe 5.0 §7.5.3.2), `None` =
/// the bridge has no PCIe capability (conventional PCI-to-PCI bridge, e.g. QEMU's `pci-bridge`).
pub fn bridge_role(pcie_port_type: Option<u8>) -> BridgeRole {
    match pcie_port_type {
        None | Some(8) => BridgeRole::Own,
        Some(7) => BridgeRole::PcieToPci,
        Some(_) => BridgeRole::Transparent,
    }
}

/// One function found by the bus scan, reduced to what the requester-id rules need.
#[derive(Debug, Clone, Copy)]
pub struct AliasNode {
    pub bdf: Bdf,
    /// `Some((secondary, subordinate))` for a PCI-to-PCI bridge (header type 1)
    pub bridge: Option<(u8, u8)>,
    pub role: BridgeRole,
}

/// Requester ids other than its own under which the IOMMU may see DMA and interrupts of `target`:
/// one per bridge between it and the root bus that replaces the requester id (nearest bridge
/// first, the last entry is the id the root complex sees). Every function behind the same bridge
/// shares such an id, so the IOMMU cannot tell them apart: they all need the same domain.
pub fn dma_aliases(nodes: &[AliasNode], target: Bdf) -> alloc::vec::Vec<Bdf> {
    let mut out = alloc::vec::Vec::new();
    let mut bus = target.bus;
    // the hierarchy is at most 255 buses deep; a malformed one (bridge loops) ends here
    for _ in 0..256 {
        let Some(b) = nodes.iter().find(|n| {
            matches!(n.bridge, Some((sec, sub)) if sec == bus && sec != 0 && sub >= sec && n.bdf.bus != bus)
        }) else {
            break;
        };
        let alias = match b.role {
            BridgeRole::Transparent => None,
            BridgeRole::PcieToPci => Some(Bdf {
                bus,
                dev: 0,
                func: 0,
            }),
            BridgeRole::Own => Some(b.bdf),
        };
        if let Some(a) = alias.filter(|a| *a != target && !out.contains(a)) {
            out.push(a);
        }
        bus = b.bdf.bus;
    }
    out
}

/// ECAM address of a config register (PCI Firmware 3.x §4.1.2), `None` if the bus is outside
/// the MCFG window.
pub fn ecam_addr(base: u64, start_bus: u8, end_bus: u8, bdf: Bdf, off: u16) -> Option<u64> {
    if bdf.bus < start_bus || bdf.bus > end_bus || bdf.dev > 31 || bdf.func > 7 || off > 0xFFF {
        return None;
    }
    Some(
        base + (((bdf.bus - start_bus) as u64) << 20
            | (bdf.dev as u64) << 15
            | (bdf.func as u64) << 12
            | off as u64),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BarKind {
    Io,
    Mem32,
    Mem64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bar {
    pub kind: BarKind,
    pub prefetchable: bool,
    /// current base address (as programmed by firmware)
    pub base: u64,
    pub size: u64,
}

/// Decode a BAR from the original value(s) and the values read back after writing all-ones.
/// `*_hi` are only used for 64-bit memory BARs. Returns `None` for an unimplemented BAR.
pub fn decode_bar(orig_lo: u32, orig_hi: u32, probe_lo: u32, probe_hi: u32) -> Option<Bar> {
    if probe_lo == 0 {
        return None;
    }
    if probe_lo & 1 != 0 {
        let mask = probe_lo & !0x3;
        let size = (!mask).wrapping_add(1) & 0xFFFF; // I/O BARs are 16 bit in practice
        return Some(Bar {
            kind: BarKind::Io,
            prefetchable: false,
            base: (orig_lo & !0x3) as u64,
            size: size as u64,
        });
    }
    let kind = if (probe_lo >> 1) & 3 == 2 {
        BarKind::Mem64
    } else {
        BarKind::Mem32
    };
    let prefetchable = probe_lo & 8 != 0;
    let (base, size) = if kind == BarKind::Mem64 {
        let mask = ((probe_hi as u64) << 32) | (probe_lo & !0xF) as u64;
        (
            ((orig_hi as u64) << 32) | (orig_lo & !0xF) as u64,
            (!mask).wrapping_add(1),
        )
    } else {
        let mask = (probe_lo & !0xF) as u64 | 0xFFFF_FFFF_0000_0000;
        ((orig_lo & !0xF) as u64, (!mask).wrapping_add(1))
    };
    if size == 0 {
        return None;
    }
    Some(Bar {
        kind,
        prefetchable,
        base,
        size,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn ecam_addresses() {
        let b = Bdf {
            bus: 2,
            dev: 3,
            func: 1,
        };
        assert_eq!(
            ecam_addr(0xB000_0000, 0, 255, b, 0x10),
            Some(0xB000_0000 + (2 << 20) + (3 << 15) + (1 << 12) + 0x10)
        );
        assert_eq!(ecam_addr(0xB000_0000, 4, 255, b, 0), None); // below start bus
        assert_eq!(ecam_addr(0, 0, 1, b, 0), None); // above end bus
        assert_eq!(
            ecam_addr(
                0,
                0,
                255,
                Bdf {
                    bus: 0,
                    dev: 32,
                    func: 0
                },
                0
            ),
            None
        );
        assert_eq!(ecam_addr(0, 0, 255, b, 0x1000), None);
        assert_eq!(b.to_string(), "02:03.1");
    }

    fn bridge(bus: u8, dev: u8, sec: u8, sub: u8) -> TopoNode {
        TopoNode {
            bdf: Bdf { bus, dev, func: 0 },
            bridge: Some((sec, sub)),
        }
    }
    fn ep(bus: u8, dev: u8, func: u8) -> TopoNode {
        TopoNode {
            bdf: Bdf { bus, dev, func },
            bridge: None,
        }
    }

    fn anode(bus: u8, dev: u8, sec: u8, sub: u8, role: BridgeRole) -> AliasNode {
        AliasNode {
            bdf: Bdf { bus, dev, func: 0 },
            bridge: Some((sec, sub)),
            role,
        }
    }
    fn bd(bus: u8, dev: u8) -> Bdf {
        Bdf { bus, dev, func: 0 }
    }

    #[test]
    fn aliases_behind_a_conventional_bridge() {
        // QEMU/Proxmox q35: pci-bridge at 00:1e.0 (no PCIe capability), NIC behind it
        let v = [anode(0, 0x1e, 1, 1, BridgeRole::Own)];
        assert_eq!(dma_aliases(&v, bd(1, 0x12)), [bd(0, 0x1e)]);
    }

    #[test]
    fn aliases_nested_conventional_bridges_nearest_first() {
        let v = [
            anode(0, 0x1e, 1, 2, BridgeRole::Own),
            anode(1, 3, 2, 2, BridgeRole::Own),
        ];
        assert_eq!(dma_aliases(&v, bd(2, 0)), [bd(1, 3), bd(0, 0x1e)]);
    }

    #[test]
    fn no_alias_behind_pcie_root_and_switch_ports() {
        // the lab box: NIC alone behind root port 1c.0; also a switch below a root port
        let v = [
            anode(0, 0x1c, 2, 2, BridgeRole::Transparent),
            anode(0, 0x1d, 1, 3, BridgeRole::Transparent),
            anode(1, 0, 3, 3, BridgeRole::Transparent),
        ];
        assert!(dma_aliases(&v, bd(2, 0)).is_empty());
        assert!(dma_aliases(&v, bd(3, 0)).is_empty());
        // a function on the root bus has no bridge above it
        assert!(dma_aliases(&v, bd(0, 3)).is_empty());
    }

    #[test]
    fn pcie_to_pci_bridge_uses_secondary_bus_devfn_0() {
        let v = [
            anode(0, 0x1c, 1, 2, BridgeRole::Transparent),
            anode(1, 0, 2, 2, BridgeRole::PcieToPci),
        ];
        assert_eq!(dma_aliases(&v, bd(2, 5)), [bd(2, 0)]);
        // a conventional bridge behind a PCIe-to-PCI bridge adds its own id, the bridge above wins last
        let v = [
            anode(0, 0x1c, 1, 3, BridgeRole::Transparent),
            anode(1, 0, 2, 3, BridgeRole::PcieToPci),
            anode(2, 4, 3, 3, BridgeRole::Own),
        ];
        assert_eq!(dma_aliases(&v, bd(3, 1)), [bd(2, 4), bd(2, 0)]);
    }

    #[test]
    fn pci_to_pcie_bridge_is_its_own_alias_and_ids_are_not_repeated() {
        let v = [anode(0, 0x1c, 1, 1, BridgeRole::Own)];
        assert_eq!(dma_aliases(&v, bd(1, 0)), [bd(0, 0x1c)]);
        // the target never aliases itself (a bridge as the target, behind its own kind)
        assert!(dma_aliases(&v, bd(0, 0x1c)).is_empty());
        assert_eq!(bridge_role(None), BridgeRole::Own);
        assert_eq!(bridge_role(Some(8)), BridgeRole::Own);
        assert_eq!(bridge_role(Some(7)), BridgeRole::PcieToPci);
        assert_eq!(bridge_role(Some(4)), BridgeRole::Transparent);
        assert_eq!(bridge_role(Some(6)), BridgeRole::Transparent);
    }

    #[test]
    fn malformed_hierarchy_terminates() {
        // a bridge that claims the bus it sits on as its secondary bus, and a two-bridge loop
        let v = [anode(1, 0, 1, 1, BridgeRole::Own)];
        assert!(dma_aliases(&v, bd(1, 2)).is_empty());
        let v = [
            anode(1, 0, 2, 2, BridgeRole::Own),
            anode(2, 0, 1, 1, BridgeRole::Own),
        ];
        let a = dma_aliases(&v, bd(1, 3));
        assert!(a.len() <= 2);
    }

    #[test]
    fn sbr_only_for_sole_device() {
        let nic = ep(2, 0, 0);
        // the lab box layout: NIC alone behind root port 1c.0, NVMe alone behind 1d.0
        let v = [
            ep(0, 0, 0),
            bridge(0, 0x1c, 2, 2),
            bridge(0, 0x1d, 1, 1),
            ep(1, 0, 0),
            nic,
        ];
        assert_eq!(
            sbr_bridge(&v, nic.bdf).unwrap(),
            Bdf {
                bus: 0,
                dev: 0x1c,
                func: 0
            }
        );
        assert_eq!(sbr_bridge(&v, v[3].bdf).unwrap().dev, 0x1d);
        // a second function of the same device
        let mut w = v.to_vec();
        w.push(ep(2, 0, 1));
        assert!(sbr_bridge(&w, nic.bdf).is_err());
        // a second device (switch downstream port without its own bridge entry: plain sibling)
        let mut w = v.to_vec();
        w.push(ep(2, 1, 0));
        assert!(sbr_bridge(&w, nic.bdf).is_err());
        // a bridge below the port: its subtree would be reset too
        let w = [bridge(0, 0x1c, 2, 3), bridge(2, 0, 3, 3), ep(3, 0, 0)];
        assert!(sbr_bridge(
            &w,
            Bdf {
                bus: 3,
                dev: 0,
                func: 0
            }
        )
        .is_ok()); // the inner bridge covers bus 3
        assert!(sbr_bridge(
            &w,
            Bdf {
                bus: 2,
                dev: 0,
                func: 0
            }
        )
        .is_err()); // bus 2 holds bridge + subtree
                    // devices on the root bus have no bridge to reset
        assert_eq!(sbr_bridge(&v, v[0].bdf), Err("not behind a bridge"));
    }

    #[test]
    fn bar_decoding() {
        // 64-bit prefetchable 16 KiB at 0x8_0000_0000
        let b = decode_bar(0x0000_000C, 0x8, 0xFFFF_C00C, 0xFFFF_FFFF).unwrap();
        assert_eq!(b.kind, BarKind::Mem64);
        assert!(b.prefetchable);
        assert_eq!(b.size, 0x4000);
        assert_eq!(b.base, 0x8_0000_0000);
        // 32-bit 4 KiB memory BAR
        let b = decode_bar(0xFEBF_0000, 0, 0xFFFF_F000, 0).unwrap();
        assert_eq!(
            (b.kind, b.size, b.base),
            (BarKind::Mem32, 0x1000, 0xFEBF_0000)
        );
        // I/O BAR, 32 ports
        let b = decode_bar(0xC041, 0, 0xFFFF_FFE1, 0).unwrap();
        assert_eq!((b.kind, b.size, b.base), (BarKind::Io, 0x20, 0xC040));
        // unimplemented
        assert_eq!(decode_bar(0, 0, 0, 0), None);
    }

    struct Cfg(std::collections::HashMap<(u8, u8, u8), [u32; 1024]>);
    impl ConfigRead for Cfg {
        fn read32(&self, b: Bdf, off: u16) -> u32 {
            self.0
                .get(&(b.bus, b.dev, b.func))
                .map_or(0xFFFF_FFFF, |s| s[(off / 4) as usize])
        }
    }

    #[test]
    fn describes_a_pcie_root_port() {
        let b = Bdf {
            bus: 0,
            dev: 0x1c,
            func: 0,
        };
        let mut s = [0u32; 1024];
        s[1] = 0x0010 << 16; // status: capability list
        s[0x34 / 4] = 0x40;
        // cap 0x40: id 0x10 (PCIe), next 0, flags: version 2, port type 4 (root port)
        s[0x40 / 4] = 0x10 | (((4u32 << 4) | 2) << 16);
        s[0x44 / 4] = 1 << 28; // devcap FLR
        s[0x4C / 4] = (1 << 4) | 3; // link cap x1 @ 8
        s[0x50 / 4] = ((1u32 << 4) | 3 | (1 << 13)) << 16; // link status x1 @ 8, dll up
        let c = Cfg([((0, 0x1c, 0), s)].into_iter().collect());
        let d = describe_function(&c, b, Some((1, 1)));
        assert!(d.contains("pcie=root port"), "{d}");
        assert!(d.contains("link=x1@8GT/s (max x1@8GT/s, dll up)"), "{d}");
        assert!(d.contains(" flr"), "{d}");
        assert!(d.contains("bridge sec=01 sub=01"), "{d}");
        assert_eq!(find_cap(&c, b, CAP_PCIE), Some(0x40));
        assert!(!has_ext_cap(&c, b, EXT_CAP_ACS));
    }

    #[test]
    fn capability_loop_terminates() {
        let b = Bdf {
            bus: 0,
            dev: 1,
            func: 0,
        };
        let mut s = [0u32; 1024];
        s[1] = 0x0010 << 16;
        s[0x34 / 4] = 0x40;
        s[0x40 / 4] = 0x05 | (0x40 << 8); // points to itself
        let c = Cfg([((0, 1, 0), s)].into_iter().collect());
        assert_eq!(caps(&c, b).len(), 48);
        assert_eq!(find_cap(&c, b, 0x10), None);
    }
}
