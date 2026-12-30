//! Parser tests against tables captured from QEMU q35 (`cargo xtask test acpi_dump` prints
//! them; fixtures were extracted from that log; machine: -smp 4, intel-iommu present).
use fv_arch::acpi::*;

fn fx(sig: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/qemu-q35-{sig}.bin",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

#[test]
fn madt_four_cpus() {
    let mut cpus = vec![];
    let mut io = vec![];
    let base = parse_madt(&fx("APIC"), |e| match e {
        MadtEntry::LocalApic {
            apic_id, enabled, ..
        } => cpus.push((apic_id, enabled)),
        MadtEntry::IoApic { addr, .. } => io.push(addr),
        _ => {}
    })
    .unwrap();
    assert_eq!(base, 0xFEE0_0000);
    assert_eq!(cpus, [(0, true), (1, true), (2, true), (3, true)]);
    assert_eq!(io, [0xFEC0_0000]);
}

#[test]
fn mcfg_hpet_fadt_dmar() {
    let mut m = vec![];
    parse_mcfg(&fx("MCFG"), |e| m.push(e)).unwrap();
    assert_eq!(
        (m[0].base, m[0].start_bus, m[0].end_bus),
        (0xE000_0000, 0, 255)
    );
    assert_eq!(parse_hpet(&fx("HPET")).unwrap().base, 0xFED0_0000);
    let f = parse_fadt(&fx("FACP")).unwrap();
    assert_eq!(f.pm_tmr_blk, 0x608);
    assert_eq!(
        (f.reset_space, f.reset_addr, f.reset_value),
        (1, 0xCF9, 0x0F)
    );
    let mut d = vec![];
    let (haw, _) = parse_dmar(&fx("DMAR"), |e| d.push(e)).unwrap();
    assert!(haw >= 39);
    assert!(d.iter().any(|e| matches!(
        e,
        DmarEntry::Drhd {
            base: 0xFED9_0000,
            ..
        }
    )));
}

#[test]
fn all_fixtures_survive_truncation() {
    for sig in ["APIC", "BGRT", "DMAR", "FACP", "HPET", "MCFG", "WAET"] {
        let t = fx(sig);
        assert!(validate_table(&t).is_ok(), "{sig}");
        for n in 0..t.len() {
            let _ = parse_madt(&t[..n], |_| {});
            let _ = parse_mcfg(&t[..n], |_| {});
            let _ = parse_dmar(&t[..n], |_| {});
            let _ = parse_fadt(&t[..n]);
            let _ = parse_hpet(&t[..n]);
            let _ = parse_spcr(&t[..n]);
        }
    }
}
