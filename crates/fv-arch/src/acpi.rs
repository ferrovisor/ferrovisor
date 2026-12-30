//! Static ACPI table parsing (ADR-005: no AML). All parsers work on byte slices with
//! bounds-checked reads and never panic on hostile input.
//! References: ACPI 6.5 §5.2 (RSDP/XSDT/MADT/FADT), MCFG (PCI FW 3.x), Intel VT-d spec §8.

pub trait AcpiMem {
    /// Copy `out.len()` bytes from physical address `pa`; false if not readable.
    fn read(&self, pa: u64, out: &mut [u8]) -> bool;
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum AcpiError {
    BadSignature,
    BadChecksum,
    Truncated,
    Unreadable,
}

fn rd<const N: usize>(b: &[u8], o: usize) -> Option<[u8; N]> {
    b.get(o..o.checked_add(N)?)?.try_into().ok()
}
pub fn u8_at(b: &[u8], o: usize) -> Option<u8> {
    b.get(o).copied()
}
pub fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    rd::<2>(b, o).map(u16::from_le_bytes)
}
pub fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    rd::<4>(b, o).map(u32::from_le_bytes)
}
pub fn u64_at(b: &[u8], o: usize) -> Option<u64> {
    rd::<8>(b, o).map(u64::from_le_bytes)
}

fn checksum_ok(b: &[u8]) -> bool {
    b.iter().fold(0u8, |a, &x| a.wrapping_add(x)) == 0
}

// ---------------------------------------------------------------- RSDP
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rsdp {
    pub revision: u8,
    pub rsdt: u32,
    pub xsdt: u64,
}

pub fn parse_rsdp(mem: &dyn AcpiMem, pa: u64) -> Result<Rsdp, AcpiError> {
    let mut b = [0u8; 36];
    if !mem.read(pa, &mut b[..20]) {
        return Err(AcpiError::Unreadable);
    }
    if &b[0..8] != b"RSD PTR " {
        return Err(AcpiError::BadSignature);
    }
    if !checksum_ok(&b[..20]) {
        return Err(AcpiError::BadChecksum);
    }
    let revision = b[15];
    let rsdt = u32_at(&b, 16).ok_or(AcpiError::Truncated)?;
    let mut xsdt = 0;
    if revision >= 2 {
        if !mem.read(pa, &mut b) {
            return Err(AcpiError::Unreadable);
        }
        let len = u32_at(&b, 20).ok_or(AcpiError::Truncated)? as usize;
        if len != 36 || !checksum_ok(&b) {
            return Err(AcpiError::BadChecksum);
        }
        xsdt = u64_at(&b, 24).ok_or(AcpiError::Truncated)?;
    }
    Ok(Rsdp {
        revision,
        rsdt,
        xsdt,
    })
}

// ---------------------------------------------------------------- SDT header
pub const SDT_HEADER_LEN: usize = 36;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdtHeader {
    pub sig: [u8; 4],
    pub length: u32,
    pub revision: u8,
}

pub fn parse_header(b: &[u8]) -> Result<SdtHeader, AcpiError> {
    if b.len() < SDT_HEADER_LEN {
        return Err(AcpiError::Truncated);
    }
    let length = u32_at(b, 4).ok_or(AcpiError::Truncated)?;
    Ok(SdtHeader {
        sig: b[0..4].try_into().unwrap_or([0; 4]),
        length,
        revision: b[8],
    })
}

/// Validate a complete table image (header length matches slice, checksum).
pub fn validate_table(b: &[u8]) -> Result<SdtHeader, AcpiError> {
    let h = parse_header(b)?;
    if (h.length as usize) < SDT_HEADER_LEN || h.length as usize > b.len() {
        return Err(AcpiError::Truncated);
    }
    if !checksum_ok(&b[..h.length as usize]) {
        return Err(AcpiError::BadChecksum);
    }
    Ok(h)
}

/// Upper bound for table sizes we are willing to read (guards hostile lengths).
pub const MAX_TABLE_LEN: u32 = 1 << 20;

/// Read the header at `pa` and return it (length not yet trusted beyond MAX_TABLE_LEN).
pub fn read_header(mem: &dyn AcpiMem, pa: u64) -> Result<SdtHeader, AcpiError> {
    let mut b = [0u8; SDT_HEADER_LEN];
    if !mem.read(pa, &mut b) {
        return Err(AcpiError::Unreadable);
    }
    let h = parse_header(&b)?;
    if h.length > MAX_TABLE_LEN {
        return Err(AcpiError::Truncated);
    }
    Ok(h)
}

/// Enumerate the table physical addresses listed by the XSDT (preferred) or RSDT.
pub fn for_each_table_addr(
    mem: &dyn AcpiMem,
    rsdp: &Rsdp,
    mut f: impl FnMut(u64),
) -> Result<(), AcpiError> {
    let (root, wide) = if rsdp.xsdt != 0 {
        (rsdp.xsdt, true)
    } else {
        (rsdp.rsdt as u64, false)
    };
    let h = read_header(mem, root)?;
    let expect: &[u8; 4] = if wide { b"XSDT" } else { b"RSDT" };
    if &h.sig != expect {
        return Err(AcpiError::BadSignature);
    }
    let n = (h.length as usize).saturating_sub(SDT_HEADER_LEN) / if wide { 8 } else { 4 };
    for i in 0..n {
        let mut e = [0u8; 8];
        let sz = if wide { 8 } else { 4 };
        let off = SDT_HEADER_LEN as u64 + (i * sz) as u64;
        if !mem.read(root + off, &mut e[..sz]) {
            return Err(AcpiError::Unreadable);
        }
        let addr = if wide {
            u64::from_le_bytes(e)
        } else {
            u32::from_le_bytes([e[0], e[1], e[2], e[3]]) as u64
        };
        f(addr);
    }
    Ok(())
}

// ---------------------------------------------------------------- MADT
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MadtEntry {
    /// Processor Local APIC (type 0)
    LocalApic {
        uid: u8,
        apic_id: u8,
        enabled: bool,
        online_capable: bool,
    },
    /// I/O APIC (type 1)
    IoApic {
        id: u8,
        addr: u32,
        gsi_base: u32,
    },
    /// Interrupt source override (type 2)
    IntSourceOverride {
        bus: u8,
        source: u8,
        gsi: u32,
        flags: u16,
    },
    /// Processor Local x2APIC (type 9)
    LocalX2Apic {
        uid: u32,
        apic_id: u32,
        enabled: bool,
        online_capable: bool,
    },
    Other {
        ty: u8,
    },
}

/// Parse the MADT; returns the local APIC base address and calls `f` per entry.
pub fn parse_madt(table: &[u8], mut f: impl FnMut(MadtEntry)) -> Result<u32, AcpiError> {
    let h = validate_table(table)?;
    if &h.sig != b"APIC" {
        return Err(AcpiError::BadSignature);
    }
    let lapic = u32_at(table, 36).ok_or(AcpiError::Truncated)?;
    let end = h.length as usize;
    let mut off = 44;
    while off + 2 <= end {
        let ty = table[off];
        let len = table[off + 1] as usize;
        if len < 2 || off + len > end {
            return Err(AcpiError::Truncated);
        }
        let e = &table[off..off + len];
        let entry = match ty {
            0 if len >= 8 => {
                let fl = u32_at(e, 4).unwrap_or(0);
                MadtEntry::LocalApic {
                    uid: e[2],
                    apic_id: e[3],
                    enabled: fl & 1 != 0,
                    online_capable: fl & 2 != 0,
                }
            }
            1 if len >= 12 => MadtEntry::IoApic {
                id: e[2],
                addr: u32_at(e, 4).unwrap_or(0),
                gsi_base: u32_at(e, 8).unwrap_or(0),
            },
            2 if len >= 10 => MadtEntry::IntSourceOverride {
                bus: e[2],
                source: e[3],
                gsi: u32_at(e, 4).unwrap_or(0),
                flags: u16_at(e, 8).unwrap_or(0),
            },
            9 if len >= 16 => {
                let fl = u32_at(e, 8).unwrap_or(0);
                MadtEntry::LocalX2Apic {
                    uid: u32_at(e, 12).unwrap_or(0),
                    apic_id: u32_at(e, 4).unwrap_or(0),
                    enabled: fl & 1 != 0,
                    online_capable: fl & 2 != 0,
                }
            }
            _ => MadtEntry::Other { ty },
        };
        f(entry);
        off += len;
    }
    Ok(lapic)
}

// ---------------------------------------------------------------- MCFG
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McfgEntry {
    pub base: u64,
    pub segment: u16,
    pub start_bus: u8,
    pub end_bus: u8,
}

pub fn parse_mcfg(table: &[u8], mut f: impl FnMut(McfgEntry)) -> Result<(), AcpiError> {
    let h = validate_table(table)?;
    if &h.sig != b"MCFG" {
        return Err(AcpiError::BadSignature);
    }
    let mut off = 44;
    while off + 16 <= h.length as usize {
        f(McfgEntry {
            base: u64_at(table, off).ok_or(AcpiError::Truncated)?,
            segment: u16_at(table, off + 8).unwrap_or(0),
            start_bus: table[off + 10],
            end_bus: table[off + 11],
        });
        off += 16;
    }
    Ok(())
}

// ---------------------------------------------------------------- FADT
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Fadt {
    pub pm_tmr_blk: u32,
    pub flags: u32,
    /// reset register (GAS): space id (1 = I/O), address, value
    pub reset_space: u8,
    pub reset_addr: u64,
    pub reset_value: u8,
}

pub fn parse_fadt(table: &[u8]) -> Result<Fadt, AcpiError> {
    let h = validate_table(table)?;
    if &h.sig != b"FACP" {
        return Err(AcpiError::BadSignature);
    }
    let mut f = Fadt {
        pm_tmr_blk: u32_at(table, 76).ok_or(AcpiError::Truncated)?,
        flags: u32_at(table, 112).unwrap_or(0),
        ..Default::default()
    };
    if h.length >= 129 {
        f.reset_space = table[116];
        f.reset_addr = u64_at(table, 120).unwrap_or(0);
        f.reset_value = table[128];
    }
    Ok(f)
}

// ---------------------------------------------------------------- HPET
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HpetInfo {
    pub base: u64,
    pub id: u32,
}

pub fn parse_hpet(table: &[u8]) -> Result<HpetInfo, AcpiError> {
    let h = validate_table(table)?;
    if &h.sig != b"HPET" {
        return Err(AcpiError::BadSignature);
    }
    // event timer block id @36, GAS @40 (address at +4)
    Ok(HpetInfo {
        id: u32_at(table, 36).ok_or(AcpiError::Truncated)?,
        base: u64_at(table, 44).ok_or(AcpiError::Truncated)?,
    })
}

// ---------------------------------------------------------------- SPCR
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spcr {
    pub interface_type: u8,
    /// GAS space id (0 = memory, 1 = I/O) and address of the register block
    pub space: u8,
    pub address: u64,
}

pub fn parse_spcr(table: &[u8]) -> Result<Spcr, AcpiError> {
    let h = validate_table(table)?;
    if &h.sig != b"SPCR" {
        return Err(AcpiError::BadSignature);
    }
    Ok(Spcr {
        interface_type: u8_at(table, 36).ok_or(AcpiError::Truncated)?,
        space: u8_at(table, 40).ok_or(AcpiError::Truncated)?,
        address: u64_at(table, 44).ok_or(AcpiError::Truncated)?,
    })
}

// ---------------------------------------------------------------- DMAR
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmarEntry {
    /// DRHD (type 0): DMA remapping hardware unit
    Drhd {
        segment: u16,
        base: u64,
        include_pci_all: bool,
    },
    /// RMRR (type 1)
    Rmrr {
        segment: u16,
        base: u64,
        limit: u64,
    },
    /// Device scope (type 1 = PCI endpoint, 2 = PCI sub-hierarchy, 3 = IOAPIC, 4 = HPET, 5 = ACPI)
    /// of the DRHD (`rmrr == false`) or RMRR (`true`) that precedes it. Only the first path
    /// element is kept (devices directly on `bus`).
    Scope {
        rmrr: bool,
        ty: u8,
        enumeration_id: u8,
        bus: u8,
        dev: u8,
        func: u8,
    },
    Other {
        ty: u16,
    },
}

/// The DRHD the single-unit VT-d driver must program: the one with `INCLUDE_PCI_ALL` (the spec
/// requires exactly one per segment). On client parts the *first* DRHD is usually the iGPU's own
/// unit (scope 00:02.0 only) — enabling translation there blocks the display and leaves everything
/// else untouched. Falls back to the first unit of the segment if none claims all devices.
pub fn dmar_select_unit(entries: &[DmarEntry]) -> Option<(u64, bool)> {
    let drhds = || {
        entries.iter().filter_map(|e| match *e {
            DmarEntry::Drhd {
                segment: 0,
                base,
                include_pci_all,
            } => Some((base, include_pci_all)),
            _ => None,
        })
    };
    drhds().find(|&(_, all)| all).or_else(|| drhds().next())
}

/// Walk the segment-0 RMRRs: `f(base, limit, None)` once per region, then
/// `f(base, limit, Some((bus, dev, func)))` for each PCI endpoint (scope type 1) that needs it.
pub fn dmar_rmrr_devices(entries: &[DmarEntry], mut f: impl FnMut(u64, u64, Option<(u8, u8, u8)>)) {
    let mut cur: Option<(u64, u64)> = None;
    for e in entries {
        match *e {
            DmarEntry::Rmrr {
                segment,
                base,
                limit,
            } => {
                cur = (segment == 0).then_some((base, limit));
                if let Some((b, l)) = cur {
                    f(b, l, None);
                }
            }
            DmarEntry::Scope {
                rmrr: true,
                ty: 1,
                bus,
                dev,
                func,
                ..
            } => {
                if let Some((b, l)) = cur {
                    f(b, l, Some((bus, dev, func)));
                }
            }
            DmarEntry::Scope { .. } => {}
            _ => cur = None,
        }
    }
}

/// Returns (host address width, flags).
pub fn parse_dmar(table: &[u8], mut f: impl FnMut(DmarEntry)) -> Result<(u8, u8), AcpiError> {
    let h = validate_table(table)?;
    if &h.sig != b"DMAR" {
        return Err(AcpiError::BadSignature);
    }
    let haw = u8_at(table, 36).ok_or(AcpiError::Truncated)? + 1;
    let flags = u8_at(table, 37).ok_or(AcpiError::Truncated)?;
    let mut off = 48;
    let end = h.length as usize;
    while off + 4 <= end {
        let ty = u16_at(table, off).ok_or(AcpiError::Truncated)?;
        let len = u16_at(table, off + 2).ok_or(AcpiError::Truncated)? as usize;
        if len < 4 || off + len > end {
            return Err(AcpiError::Truncated);
        }
        let e = &table[off..off + len];
        f(match ty {
            0 if len >= 16 => DmarEntry::Drhd {
                segment: u16_at(e, 6).unwrap_or(0),
                base: u64_at(e, 8).unwrap_or(0),
                include_pci_all: e[4] & 1 != 0,
            },
            1 if len >= 24 => DmarEntry::Rmrr {
                segment: u16_at(e, 6).unwrap_or(0),
                base: u64_at(e, 8).unwrap_or(0),
                limit: u64_at(e, 16).unwrap_or(0),
            },
            _ => DmarEntry::Other { ty },
        });
        if ty == 0 || ty == 1 {
            // device scopes follow the fixed part (16 bytes for DRHD, 24 for RMRR)
            let mut so = if ty == 0 { 16 } else { 24 };
            while so + 6 <= len {
                let sl = e[so + 1] as usize;
                if sl < 6 || so + sl > len {
                    break;
                }
                let (dev, func) = if sl >= 8 {
                    (e[so + 6], e[so + 7])
                } else {
                    (0, 0)
                };
                f(DmarEntry::Scope {
                    rmrr: ty == 1,
                    ty: e[so],
                    enumeration_id: e[so + 4],
                    bus: e[so + 5],
                    dev,
                    func,
                });
                so += sl;
            }
        }
        off += len;
    }
    Ok((haw, flags))
}

#[cfg(test)]
mod tests {
    #[test]
    fn dmar_unit_selection_and_rmrr_walk_real_layout() {
        // a 10th-generation Core desktop: DRHD0 = iGPU only, DRHD1 = pci_all, three RMRRs
        let sc = |rmrr, ty, bus, dev, func| DmarEntry::Scope {
            rmrr,
            ty,
            enumeration_id: 0,
            bus,
            dev,
            func,
        };
        let v = [
            DmarEntry::Drhd {
                segment: 0,
                base: 0xfed9_0000,
                include_pci_all: false,
            },
            sc(false, 1, 0, 2, 0),
            DmarEntry::Drhd {
                segment: 0,
                base: 0xfed9_1000,
                include_pci_all: true,
            },
            sc(false, 3, 0, 0x1e, 7),
            sc(false, 4, 0, 0x1e, 6),
            DmarEntry::Rmrr {
                segment: 0,
                base: 0xcbc0_c000,
                limit: 0xcbc2_bfff,
            },
            sc(true, 1, 0, 0x14, 0),
            DmarEntry::Rmrr {
                segment: 0,
                base: 0xd000_0000,
                limit: 0xd47f_ffff,
            },
            sc(true, 1, 0, 2, 0),
        ];
        assert_eq!(dmar_select_unit(&v), Some((0xfed9_1000, true)));
        let mut seen = std::vec::Vec::new();
        dmar_rmrr_devices(&v, |b, l, d| seen.push((b, l, d)));
        assert_eq!(seen.len(), 4);
        assert_eq!(seen[1], (0xcbc0_c000, 0xcbc2_bfff, Some((0, 0x14, 0))));
        assert_eq!(seen[3].2, Some((0, 2, 0)));
        // no pci_all unit: fall back to the first one
        assert_eq!(dmar_select_unit(&v[..2]), Some((0xfed9_0000, false)));
        assert_eq!(dmar_select_unit(&[]), None);
    }

    use super::*;
    use std::vec::Vec;

    pub fn fix_checksum(t: &mut [u8]) {
        t[9] = 0;
        let s = t.iter().fold(0u8, |a, &x| a.wrapping_add(x));
        t[9] = 0u8.wrapping_sub(s);
    }

    fn table(sig: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut t = std::vec![0u8; 36];
        t[0..4].copy_from_slice(sig);
        t.extend_from_slice(body);
        let len = t.len() as u32;
        t[4..8].copy_from_slice(&len.to_le_bytes());
        fix_checksum(&mut t);
        t
    }

    #[test]
    fn madt_synthetic() {
        let mut body = std::vec![0u8; 8];
        body[0..4].copy_from_slice(&0xFEE0_0000u32.to_le_bytes());
        body.extend_from_slice(&[0, 8, 0, 0, 1, 0, 0, 0]); // lapic id0 enabled
        body.extend_from_slice(&[0, 8, 1, 1, 0, 0, 0, 0]); // lapic id1 disabled
        body.extend_from_slice(&[1, 12, 2, 0, 0, 0, 0xC0, 0xFE, 0, 0, 0, 0]);
        body.extend_from_slice(&[9, 16, 0, 0, 0x34, 0x12, 0, 0, 1, 0, 0, 0, 7, 0, 0, 0]);
        body.extend_from_slice(&[0x80, 2]); // unknown, minimal length
        let t = table(b"APIC", &body);
        let mut v = Vec::new();
        assert_eq!(parse_madt(&t, |e| v.push(e)), Ok(0xFEE0_0000));
        assert_eq!(
            v[0],
            MadtEntry::LocalApic {
                uid: 0,
                apic_id: 0,
                enabled: true,
                online_capable: false
            }
        );
        assert!(matches!(v[1], MadtEntry::LocalApic { enabled: false, .. }));
        assert_eq!(
            v[2],
            MadtEntry::IoApic {
                id: 2,
                addr: 0xFEC0_0000,
                gsi_base: 0
            }
        );
        assert_eq!(
            v[3],
            MadtEntry::LocalX2Apic {
                uid: 7,
                apic_id: 0x1234,
                enabled: true,
                online_capable: false
            }
        );
        assert_eq!(v[4], MadtEntry::Other { ty: 0x80 });
    }

    #[test]
    fn hostile_input_is_rejected_not_panicking() {
        // entry claiming a length past the table end
        let mut body = std::vec![0u8; 8];
        body.extend_from_slice(&[0, 200, 0, 0]);
        let t = table(b"APIC", &body);
        assert_eq!(parse_madt(&t, |_| {}), Err(AcpiError::Truncated));
        // zero-length entry must not loop forever
        let mut body = std::vec![0u8; 8];
        body.extend_from_slice(&[0, 0, 0, 0]);
        assert_eq!(
            parse_madt(&table(b"APIC", &body), |_| {}),
            Err(AcpiError::Truncated)
        );
        // bad checksum / signature / truncated
        let mut t = table(b"APIC", &[0u8; 8]);
        t[40] ^= 1;
        assert_eq!(parse_madt(&t, |_| {}), Err(AcpiError::BadChecksum));
        assert_eq!(
            parse_mcfg(&table(b"APIC", &[0u8; 8]), |_| {}),
            Err(AcpiError::BadSignature)
        );
        assert_eq!(validate_table(&[0u8; 10]), Err(AcpiError::Truncated));
        // header says longer than slice
        let mut t = table(b"HPET", &[0u8; 40]);
        t.truncate(50);
        assert_eq!(parse_hpet(&t), Err(AcpiError::Truncated));
        // every prefix of a valid table parses without panic
        let full = table(b"MCFG", &[0u8; 24]);
        for n in 0..full.len() {
            let _ = parse_mcfg(&full[..n], |_| {});
        }
    }

    #[test]
    fn rsdp_and_xsdt() {
        struct M(Vec<(u64, Vec<u8>)>);
        impl AcpiMem for M {
            fn read(&self, pa: u64, out: &mut [u8]) -> bool {
                for (base, d) in &self.0 {
                    if pa >= *base && (pa - base) as usize + out.len() <= d.len() {
                        out.copy_from_slice(&d[(pa - base) as usize..][..out.len()]);
                        return true;
                    }
                }
                false
            }
        }
        let mut rsdp = std::vec![0u8; 36];
        rsdp[0..8].copy_from_slice(b"RSD PTR ");
        rsdp[15] = 2;
        rsdp[20..24].copy_from_slice(&36u32.to_le_bytes());
        rsdp[24..32].copy_from_slice(&0x2000u64.to_le_bytes());
        let s: u8 = rsdp[..20].iter().fold(0u8, |a, &x| a.wrapping_add(x));
        rsdp[8] = 0u8.wrapping_sub(s);
        let s: u8 = rsdp.iter().fold(0u8, |a, &x| a.wrapping_add(x));
        rsdp[32] = 0u8.wrapping_sub(s);
        let mut body = Vec::new();
        body.extend_from_slice(&0x3000u64.to_le_bytes());
        body.extend_from_slice(&0x4000u64.to_le_bytes());
        let xsdt = table(b"XSDT", &body);
        let mem = M(std::vec![(0x1000, rsdp), (0x2000, xsdt)]);
        let r = parse_rsdp(&mem, 0x1000).unwrap();
        assert_eq!((r.revision, r.xsdt), (2, 0x2000));
        let mut v = Vec::new();
        for_each_table_addr(&mem, &r, |a| v.push(a)).unwrap();
        assert_eq!(v, [0x3000, 0x4000]);
        assert_eq!(parse_rsdp(&mem, 0x2000), Err(AcpiError::BadSignature));
        assert_eq!(parse_rsdp(&mem, 0x9000), Err(AcpiError::Unreadable));
    }
}
