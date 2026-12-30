//! Glue: read ACPI tables from physical memory and expose parsed results.

use alloc::vec::Vec;
use fv_arch::acpi::{self, AcpiMem, MadtEntry};

struct PhysAcpi;
impl AcpiMem for PhysAcpi {
    fn read(&self, pa: u64, out: &mut [u8]) -> bool {
        // Only addresses inside the identity-mapped RAM map are read; a stray pointer in a
        // hostile/buggy table would fault, so restrict to mapped addresses first.
        if crate::mem::translate(pa).is_none()
            || crate::mem::translate(pa + out.len() as u64 - 1).is_none()
        {
            return false;
        }
        // SAFETY: both ends of the range are mapped (identity, readable) per the check above.
        unsafe { core::ptr::copy_nonoverlapping(pa as *const u8, out.as_mut_ptr(), out.len()) };
        true
    }
}

#[derive(Debug, Clone, Copy)]
pub struct CpuEntry {
    pub apic_id: u32,
    pub enabled: bool,
}

#[derive(Default)]
pub struct AcpiInfo {
    pub tables: Vec<([u8; 4], Vec<u8>)>,
    pub cpus: Vec<CpuEntry>,
    pub ioapics: Vec<(u8, u32, u32)>,
    pub lapic_base: u32,
    pub mcfg: Vec<acpi::McfgEntry>,
    pub hpet: Option<acpi::HpetInfo>,
    pub fadt: Option<acpi::Fadt>,
    pub spcr: Option<acpi::Spcr>,
    pub drhd: Vec<acpi::DmarEntry>,
}

pub static INFO: spin::Once<AcpiInfo> = spin::Once::new();

pub fn init(rsdp_pa: u64) -> Result<&'static AcpiInfo, acpi::AcpiError> {
    let mem = PhysAcpi;
    let rsdp = acpi::parse_rsdp(&mem, rsdp_pa)?;
    let mut addrs = Vec::new();
    acpi::for_each_table_addr(&mem, &rsdp, |a| addrs.push(a))?;
    let mut info = AcpiInfo::default();
    for a in addrs {
        let Ok(h) = acpi::read_header(&mem, a) else {
            log::warn!("acpi: unreadable table header at {a:#x}");
            continue;
        };
        let mut buf = alloc::vec![0u8; h.length as usize];
        if !mem.read(a, &mut buf) {
            continue;
        }
        let r = match &h.sig {
            b"APIC" => acpi::parse_madt(&buf, |e| match e {
                MadtEntry::LocalApic {
                    apic_id,
                    enabled,
                    online_capable,
                    ..
                } => info.cpus.push(CpuEntry {
                    apic_id: apic_id as u32,
                    enabled: enabled || online_capable,
                }),
                MadtEntry::LocalX2Apic {
                    apic_id,
                    enabled,
                    online_capable,
                    ..
                } => info.cpus.push(CpuEntry {
                    apic_id,
                    enabled: enabled || online_capable,
                }),
                MadtEntry::IoApic { id, addr, gsi_base } => info.ioapics.push((id, addr, gsi_base)),
                _ => {}
            })
            .map(|b| info.lapic_base = b),
            b"MCFG" => acpi::parse_mcfg(&buf, |e| info.mcfg.push(e)),
            b"HPET" => acpi::parse_hpet(&buf).map(|x| info.hpet = Some(x)),
            b"FACP" => acpi::parse_fadt(&buf).map(|x| info.fadt = Some(x)),
            b"SPCR" => acpi::parse_spcr(&buf).map(|x| info.spcr = Some(x)),
            b"DMAR" => acpi::parse_dmar(&buf, |e| info.drhd.push(e)).map(|_| ()),
            _ => Ok(()),
        };
        if let Err(e) = r {
            log::warn!(
                "acpi: table {} invalid: {e:?}",
                core::str::from_utf8(&h.sig).unwrap_or("?")
            );
        }
        info.tables.push((h.sig, buf));
    }
    Ok(INFO.call_once(|| info))
}
