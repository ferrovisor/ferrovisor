//! Intel MultiProcessor Specification 1.4 tables: floating pointer + configuration table
//! with processor, bus, I/O APIC and I/O interrupt entries (ADR-007: `acpi=off`).

use alloc::vec::Vec;

pub const FLOAT_LEN: usize = 16;

fn checksum_fix(b: &mut [u8], at: usize) {
    b[at] = 0;
    let s = b.iter().fold(0u8, |a, &x| a.wrapping_add(x));
    b[at] = 0u8.wrapping_sub(s);
}

pub struct MpConfig<'a> {
    /// local APIC IDs, first one is the BSP
    pub apic_ids: &'a [u8],
    pub ioapic_id: u8,
    pub ioapic_addr: u32,
    pub lapic_addr: u32,
    /// number of IOAPIC input pins to describe as ISA interrupts (identity routed)
    pub pins: u8,
}

/// Build the two tables. `float_gpa` is where the 16-byte floating pointer will live;
/// the configuration table is placed directly behind it. Returns the bytes to be written
/// contiguously at `float_gpa`.
pub fn build(cfg: &MpConfig, float_gpa: u64) -> Vec<u8> {
    let conf_gpa = float_gpa + FLOAT_LEN as u64;
    // ---- configuration table
    let mut t = alloc::vec![0u8; 44];
    t[0..4].copy_from_slice(b"PCMP");
    t[6] = 4; // spec revision 1.4
    t[8..16].copy_from_slice(b"FERROVIS");
    t[16..28].copy_from_slice(b"VIRTUAL-PC  ");
    t[36..40].copy_from_slice(&cfg.lapic_addr.to_le_bytes());
    let mut entries = 0u16;
    for (i, id) in cfg.apic_ids.iter().enumerate() {
        let mut e = [0u8; 20];
        e[0] = 0; // processor
        e[1] = *id;
        e[2] = 0x14; // local APIC version
        e[3] = 1 | if i == 0 { 2 } else { 0 }; // EN, BP
        e[4..8].copy_from_slice(&0x0000_06F0u32.to_le_bytes()); // CPU signature
        e[8..12].copy_from_slice(&0x0000_0001u32.to_le_bytes()); // feature flags (FPU)
        t.extend_from_slice(&e);
        entries += 1;
    }
    let mut bus = [0u8; 8];
    bus[0] = 1;
    bus[1] = 0; // bus id 0
    bus[2..8].copy_from_slice(b"ISA   ");
    t.extend_from_slice(&bus);
    entries += 1;
    let mut io = [0u8; 8];
    io[0] = 2;
    io[1] = cfg.ioapic_id;
    io[2] = 0x20;
    io[3] = 1; // enabled
    io[4..8].copy_from_slice(&cfg.ioapic_addr.to_le_bytes());
    t.extend_from_slice(&io);
    entries += 1;
    for pin in 0..cfg.pins {
        let mut e = [0u8; 8];
        e[0] = 3; // I/O interrupt
        e[1] = 0; // INT
        e[2..4].copy_from_slice(&0u16.to_le_bytes()); // polarity/trigger: conforms to bus
        e[4] = 0; // source bus = ISA
        e[5] = pin; // source bus irq
        e[6] = cfg.ioapic_id;
        e[7] = pin; // destination IOAPIC INTIN
        t.extend_from_slice(&e);
        entries += 1;
    }
    let len = t.len() as u16;
    t[4..6].copy_from_slice(&len.to_le_bytes());
    t[34..36].copy_from_slice(&entries.to_le_bytes());
    checksum_fix(&mut t, 7);

    // ---- floating pointer
    let mut f = [0u8; FLOAT_LEN];
    f[0..4].copy_from_slice(b"_MP_");
    f[4..8].copy_from_slice(&(conf_gpa as u32).to_le_bytes());
    f[8] = 1; // length in paragraphs
    f[9] = 4; // spec revision
    checksum_fix(&mut f, 10);
    let mut out = Vec::from(f);
    out.extend_from_slice(&t);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sum(b: &[u8]) -> u8 {
        b.iter().fold(0u8, |a, &x| a.wrapping_add(x))
    }

    #[test]
    fn tables_are_valid() {
        let cfg = MpConfig {
            apic_ids: &[0, 1, 2],
            ioapic_id: 3,
            ioapic_addr: 0xFEC0_0000,
            lapic_addr: 0xFEE0_0000,
            pins: 24,
        };
        let b = build(&cfg, 0xF_0000);
        assert_eq!(&b[0..4], b"_MP_");
        assert_eq!(sum(&b[0..16]), 0);
        assert_eq!(u32::from_le_bytes(b[4..8].try_into().unwrap()), 0xF_0010);
        let t = &b[16..];
        assert_eq!(&t[0..4], b"PCMP");
        assert_eq!(
            u16::from_le_bytes(t[4..6].try_into().unwrap()) as usize,
            t.len()
        );
        assert_eq!(sum(t), 0);
        // 3 cpus + bus + ioapic + 24 irqs
        assert_eq!(
            u16::from_le_bytes(t[34..36].try_into().unwrap()),
            3 + 1 + 1 + 24
        );
        assert_eq!(t.len(), 44 + 3 * 20 + 8 + 8 + 24 * 8);
        // BSP flag only on the first processor
        assert_eq!(t[44 + 3] & 2, 2);
        assert_eq!(t[44 + 20 + 3] & 2, 0);
        // IOAPIC entry carries the address
        let io = 44 + 60 + 8;
        assert_eq!(t[io], 2);
        assert_eq!(
            u32::from_le_bytes(t[io + 4..io + 8].try_into().unwrap()),
            0xFEC0_0000
        );
    }
}
