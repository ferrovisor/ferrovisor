//! Fuzz target: the Linux boot-protocol builder fed with hostile kernels (bzImage and ELF),
//! initrds, command lines, RAM sizes and CPU lists, plus the hypervisor boot-argument parser.
//! Properties: no panic; a successful load leaves every structure inside the guest's RAM.

#[path = "common.rs"]
mod common;
use common::{drive, Rng};
use fv_boot::linux::{self, BootConfig};
use fv_mm::VecGuestMemory;

fn bz_like(r: &mut Rng) -> Vec<u8> {
    let n = [0usize, 100, 500, 1100, 1536, 4096, 20_000, 70_000][r.below(8) as usize];
    let mut b = r.bytes(n);
    if b.len() > 0x270 {
        b[0x1FE] = 0x55;
        b[0x1FF] = 0xAA;
        b[0x202..0x206].copy_from_slice(b"HdrS");
        // version 2.0f..2.14 mostly
        let v = 0x0200u16 + r.below(0x20) as u16;
        b[0x206..0x208].copy_from_slice(&v.to_le_bytes());
        if r.chance(80) {
            b[0x1F1] = r.below(40) as u8; // setup sectors
        }
        for off in [0x230usize, 0x238, 0x260, 0x22C] {
            if r.chance(60) {
                b[off..off + 4].copy_from_slice(&(r.nasty() as u32).to_le_bytes());
            }
        }
        if r.chance(60) {
            b[0x258..0x260].copy_from_slice(&r.nasty().to_le_bytes());
        }
        if r.chance(60) {
            b[0x236..0x238].copy_from_slice(&(r.below(4) as u16).to_le_bytes());
        }
    }
    b
}

fn elf_like(r: &mut Rng) -> Vec<u8> {
    let phnum = 1 + r.below(4) as usize;
    let mut b = vec![0u8; 64 + 56 * phnum + r.below(256) as usize];
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2;
    b[5] = 1;
    b[18..20].copy_from_slice(&62u16.to_le_bytes());
    b[24..32].copy_from_slice(
        &(if r.chance(60) {
            0x100_0000 + r.below(0x1000)
        } else {
            r.nasty()
        })
        .to_le_bytes(),
    );
    b[32..40].copy_from_slice(&64u64.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&(phnum as u16).to_le_bytes());
    for i in 0..phnum {
        let o = 64 + 56 * i;
        b[o..o + 4].copy_from_slice(
            &(if r.chance(85) {
                1u32
            } else {
                r.below(8) as u32
            })
            .to_le_bytes(),
        );
        let off = if r.chance(60) {
            64 + 56 * phnum
        } else {
            r.nasty() as usize
        };
        b[o + 8..o + 16].copy_from_slice(&(off as u64).to_le_bytes());
        let paddr = if r.chance(60) {
            0x100_0000 + r.below(0x10_0000)
        } else {
            r.nasty()
        };
        b[o + 24..o + 32].copy_from_slice(&paddr.to_le_bytes());
        let fsz = if r.chance(60) {
            r.below(256)
        } else {
            r.nasty()
        };
        b[o + 32..o + 40].copy_from_slice(&fsz.to_le_bytes());
        let msz = if r.chance(60) {
            fsz.wrapping_add(r.below(0x10_0000))
        } else {
            r.nasty()
        };
        b[o + 40..o + 48].copy_from_slice(&msz.to_le_bytes());
    }
    b
}

fn one(seed: u64) {
    let mut r = Rng(seed | 1);
    for _ in 0..8 {
        let kernel = match r.below(3) {
            0 => bz_like(&mut r),
            1 => elf_like(&mut r),
            _ => {
                let n = r.below(3000) as usize;
                r.bytes(n)
            }
        };
        let initrd_len = [0usize, 1, 4096, 100_000, 1 << 20][r.below(5) as usize];
        let initrd = vec![0x55u8; initrd_len];
        let cmd: String = (0..[0usize, 10, 100, 2047, 4000, 6000][r.below(6) as usize])
            .map(|_| (0x20 + r.below(0x5f) as u8) as char)
            .collect();
        let ncpu = r.below(70) as usize;
        let ids: Vec<u8> = (0..ncpu).map(|i| i as u8).collect();
        let ram = [
            0u64,
            1 << 20,
            31 << 20,
            32 << 20,
            64 << 20,
            200 << 20,
            u64::MAX,
        ][r.below(7) as usize];
        let mem_size = [16usize << 20, 64 << 20][r.below(2) as usize];
        let mut mem = VecGuestMemory::new(mem_size);
        let regions = [(0, ram), (1u64 << 32, 64 << 20)];
        let nreg = r.below(2) as usize + 1;
        let cfg = BootConfig {
            ram: &regions[..nreg],
            cmdline: &cmd,
            apic_ids: &ids,
            ioapic_id: r.below(256) as u8,
            ioapic_addr: 0xFEC0_0000,
            lapic_addr: 0xFEE0_0000,
        };
        if let Ok(st) = linux::load(&mut mem, &kernel, &initrd, &cfg) {
            assert!(
                ram <= mem_size as u64,
                "accepted RAM larger than guest memory"
            );
            assert!(st.initrd.0 + st.initrd.1 <= ram);
            assert!(st.rip < ram, "entry outside RAM: {:#x}", st.rip);
        }
        // hypervisor boot arguments (fv.cfg lines)
        let line: String = (0..r.below(200))
            .map(|_| {
                if r.chance(10) {
                    ['=', ' ', '\n', ','][r.below(4) as usize]
                } else {
                    (0x20 + r.below(0x5f) as u8) as char
                }
            })
            .collect();
        let u16s: Vec<u16> = line.encode_utf16().collect();
        let _ = fv_boot::args::BootArgs::parse_ucs2(&u16s);
        let _ = fv_boot::args::BootArgs::parse(&line);
    }
}

fn main() {
    drive("bootparams", one);
}
