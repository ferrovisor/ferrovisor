//! Linux x86-64 boot-protocol loader (ADR-006): places kernel, initrd, command line,
//! boot_params (zero page), e820, MP table, GDT and identity page tables in guest memory
//! and returns the CPU entry state. Documentation/arch/x86/boot.rst, zero-page.rst.

use crate::bzimage::{self, off, BzError, BzHeader};
use crate::mptable;
use alloc::vec::Vec;
use fv_mm::{GuestMemError, GuestMemory};

// ---- fixed low-memory layout (all inside the e820-reserved range below 64 KiB / BIOS area)
pub const PML4: u64 = 0x1000;
pub const PDPT: u64 = 0x2000;
pub const PD_BASE: u64 = 0x3000; // 4 PDs: 0x3000..0x7000
pub const GDT: u64 = 0x7000;
pub const BOOT_PARAMS: u64 = 0x8000;
pub const CMDLINE: u64 = 0x9000;
pub const CMDLINE_MAX: usize = 0x1000;
pub const MP_FLOAT: u64 = 0xF_0000;
pub const LOW_USABLE_START: u64 = 0x1_0000;
pub const LOW_USABLE_END: u64 = 0x9_F000;
pub const HIGH_START: u64 = 0x10_0000;

/// GDT selectors required by the 64-bit boot protocol: __BOOT_CS = 0x10, __BOOT_DS = 0x18.
pub const BOOT_CS: u16 = 0x10;
pub const BOOT_DS: u16 = 0x18;
pub const GDT_LIMIT: u16 = 4 * 8 - 1;

pub const E820_RAM: u32 = 1;
pub const E820_RESERVED: u32 = 2;

#[derive(Debug, PartialEq, Eq)]
pub enum BootError {
    Bz(BzError),
    Mem(GuestMemError),
    RamTooSmall,
    KernelDoesNotFit,
    InitrdDoesNotFit,
    CmdlineTooLong,
    TooManyCpus,
    Elf,
}
impl From<BzError> for BootError {
    fn from(e: BzError) -> Self {
        BootError::Bz(e)
    }
}
impl From<GuestMemError> for BootError {
    fn from(e: GuestMemError) -> Self {
        BootError::Mem(e)
    }
}

pub struct BootConfig<'a> {
    /// guest RAM regions (`(gpa, len)`, ascending): the first one starts at 0 and holds kernel,
    /// initrd and boot data; further ones (above the MMIO hole) only appear in the e820 map
    pub ram: &'a [(u64, u64)],
    pub cmdline: &'a str,
    /// local APIC IDs of the vCPUs (first = BSP)
    pub apic_ids: &'a [u8],
    pub ioapic_id: u8,
    pub ioapic_addr: u32,
    pub lapic_addr: u32,
}

/// CPU state to enter the kernel with.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct BootState {
    pub rip: u64,
    pub rsi: u64,
    pub cr3: u64,
    pub gdt_base: u64,
    pub gdt_limit: u16,
    pub cs: u16,
    pub ds: u16,
    pub kernel_load: u64,
    pub initrd: (u64, u64),
}

/// Most RAM regions a guest may have (the e820 table in boot_params has 128 entries).
pub const MAX_RAM_REGIONS: usize = 8;

impl BootConfig<'_> {
    /// End of the RAM region from GPA 0 (0 if there is none).
    pub fn low_end(&self) -> u64 {
        match self.ram.first() {
            Some(&(0, len)) => len,
            _ => 0,
        }
    }
}

/// The e820 map we hand to the guest for RAM `ram` (validated by `check_ram`: the first region
/// starts at 0 and is larger than 1 MiB).
pub fn e820_map(ram: &[(u64, u64)]) -> Vec<(u64, u64, u32)> {
    let low = ram.first().map_or(HIGH_START, |r| r.1.max(HIGH_START));
    let mut m = alloc::vec![
        (0, LOW_USABLE_START, E820_RESERVED),
        (
            LOW_USABLE_START,
            LOW_USABLE_END - LOW_USABLE_START,
            E820_RAM
        ),
        (LOW_USABLE_END, HIGH_START - LOW_USABLE_END, E820_RESERVED),
        (HIGH_START, low - HIGH_START, E820_RAM),
    ];
    for &(g, l) in ram.iter().skip(1) {
        m.push((g, l, E820_RAM));
    }
    m
}

/// The RAM regions are usable: the first starts at 0 with at least 32 MiB, they ascend without
/// overlap and all lie in the guest memory (`mem_size` = its span).
fn check_ram(ram: &[(u64, u64)], mem_size: u64) -> Result<(), BootError> {
    let low = match ram.first() {
        Some(&(0, len)) => len,
        _ => return Err(BootError::RamTooSmall),
    };
    if low < 32 << 20 || ram.len() > MAX_RAM_REGIONS {
        return Err(BootError::RamTooSmall);
    }
    let mut prev_end = 0u64;
    for &(g, l) in ram {
        let end = g.checked_add(l).ok_or(BootError::RamTooSmall)?;
        if g < prev_end || l == 0 || end > mem_size {
            return Err(BootError::RamTooSmall);
        }
        prev_end = end;
    }
    Ok(())
}

/// Round `v` up to a multiple of `a`. Saturates instead of overflowing for values near
/// `u64::MAX` (image-controlled; found by the overflow-checking fuzz profile): the caller's bounds
/// checks then reject the result.
fn align_up(v: u64, a: u64) -> u64 {
    v.div_ceil(a).saturating_mul(a)
}

/// Identity-map the first 4 GiB with 2 MiB pages at the fixed low-memory addresses.
pub fn identity_map_4g(mem: &mut impl GuestMemory) -> Result<(), GuestMemError> {
    mem.write_u64(PML4, PDPT | 3)?;
    for i in 0..4u64 {
        mem.write_u64(PDPT + i * 8, (PD_BASE + i * 0x1000) | 3)?;
        for j in 0..512u64 {
            mem.write_u64(PD_BASE + i * 0x1000 + j * 8, (((i << 9) + j) << 21) | 0x83)?;
        }
    }
    Ok(())
}

/// Load a kernel: an ELF `vmlinux` is booted directly (no decompression), anything else must be
/// a bzImage.
pub fn load(
    mem: &mut impl GuestMemory,
    kernel: &[u8],
    initrd: &[u8],
    cfg: &BootConfig,
) -> Result<BootState, BootError> {
    if crate::elf::is_elf(kernel) {
        return load_elf(mem, kernel, initrd, cfg);
    }
    load_bzimage(mem, kernel, initrd, cfg)
}

fn check_common(cfg: &BootConfig, mem_size: u64) -> Result<(), BootError> {
    check_ram(cfg.ram, mem_size)?;
    if cfg.apic_ids.is_empty() || cfg.apic_ids.len() > 64 {
        return Err(BootError::TooManyCpus);
    }
    Ok(())
}

/// Everything after the kernel is placed: MP table, GDT, identity page tables, zero page.
fn finish(
    mem: &mut impl GuestMemory,
    cfg: &BootConfig,
    mut bp: Vec<u8>,
    initrd_at: u64,
    initrd_len: u64,
) -> Result<(), BootError> {
    bp[off::CMD_LINE_PTR..off::CMD_LINE_PTR + 4].copy_from_slice(&(CMDLINE as u32).to_le_bytes());
    bp[off::EXT_CMD_LINE_PTR..off::EXT_CMD_LINE_PTR + 4].copy_from_slice(&0u32.to_le_bytes());
    bp[off::RAMDISK_IMAGE..off::RAMDISK_IMAGE + 4]
        .copy_from_slice(&(initrd_at as u32).to_le_bytes());
    bp[off::RAMDISK_SIZE..off::RAMDISK_SIZE + 4]
        .copy_from_slice(&(initrd_len as u32).to_le_bytes());
    bp[off::EXT_RAMDISK_IMAGE..off::EXT_RAMDISK_IMAGE + 4]
        .copy_from_slice(&((initrd_at >> 32) as u32).to_le_bytes());
    bp[off::EXT_RAMDISK_SIZE..off::EXT_RAMDISK_SIZE + 4]
        .copy_from_slice(&((initrd_len >> 32) as u32).to_le_bytes());
    let map = e820_map(cfg.ram);
    bp[off::E820_ENTRIES] = map.len() as u8;
    for (i, (addr, size, ty)) in map.iter().enumerate() {
        let o = off::E820_TABLE + i * 20;
        bp[o..o + 8].copy_from_slice(&addr.to_le_bytes());
        bp[o + 8..o + 16].copy_from_slice(&size.to_le_bytes());
        bp[o + 16..o + 20].copy_from_slice(&ty.to_le_bytes());
    }
    mem.write(BOOT_PARAMS, &bp)?;
    let mp = mptable::build(
        &mptable::MpConfig {
            apic_ids: cfg.apic_ids,
            ioapic_id: cfg.ioapic_id,
            ioapic_addr: cfg.ioapic_addr,
            lapic_addr: cfg.lapic_addr,
            pins: 8,
        },
        MP_FLOAT,
    );
    mem.write(MP_FLOAT, &mp)?;
    mem.write_u64(GDT, 0)?;
    mem.write_u64(GDT + 8, 0)?;
    mem.write_u64(GDT + 16, 0x00AF_9B00_0000_FFFF)?;
    mem.write_u64(GDT + 24, 0x00CF_9300_0000_FFFF)?;
    Ok(identity_map_4g(mem)?)
}

/// Boot an uncompressed vmlinux: PT_LOAD segments go to their physical load addresses and the CPU
/// enters at `e_entry` (`phys_startup_64`) in 64-bit mode with `rsi` = boot_params, exactly the
/// 64-bit boot protocol state, so the kernel's own `startup_64` runs (no decompressor).
fn load_elf(
    mem: &mut impl GuestMemory,
    kernel: &[u8],
    initrd: &[u8],
    cfg: &BootConfig,
) -> Result<BootState, BootError> {
    check_common(cfg, mem.size())?;
    let elf = crate::elf::parse(kernel).map_err(|_| BootError::Elf)?;
    let cmd = cfg.cmdline.as_bytes();
    if cmd.len() + 1 > CMDLINE_MAX || cmd.len() + 1 > ELF_CMDLINE_SIZE as usize {
        return Err(BootError::CmdlineTooLong);
    }
    let mut end = 0u64;
    let mut lowest = u64::MAX;
    for s in &elf.segments {
        let seg_end = s.paddr + s.mem_size;
        if s.paddr < HIGH_START || seg_end > cfg.low_end() {
            return Err(BootError::KernelDoesNotFit);
        }
        mem.write(s.paddr, &kernel[s.file_off..s.file_off + s.file_size])?;
        // .bss: the guest RAM block is zeroed by the pool, but be explicit about the tail
        let bss = s.mem_size - s.file_size as u64;
        if bss > 0 {
            let mut done = 0u64;
            let zeros = [0u8; 4096];
            while done < bss {
                let n = (bss - done).min(4096) as usize;
                mem.write(s.paddr + s.file_size as u64 + done, &zeros[..n])?;
                done += n as u64;
            }
        }
        end = end.max(seg_end);
        lowest = lowest.min(s.paddr);
    }
    let load = lowest;
    let mut initrd_at = 0;
    if !initrd.is_empty() {
        let max_end = 0x8000_0000u64.min(cfg.low_end());
        let start = (max_end
            .checked_sub(initrd.len() as u64)
            .ok_or(BootError::InitrdDoesNotFit)?)
            & !0xFFF;
        if start < end {
            return Err(BootError::InitrdDoesNotFit);
        }
        mem.write(start, initrd)?;
        initrd_at = start;
    }
    mem.write(CMDLINE, cmd)?;
    mem.write(CMDLINE + cmd.len() as u64, &[0])?;
    // there is no setup header in a vmlinux: synthesize the fields the kernel looks at
    let mut bp = alloc::vec![0u8; 4096];
    bp[off::HEADER..off::HEADER + 4].copy_from_slice(b"HdrS");
    bp[off::VERSION..off::VERSION + 2].copy_from_slice(&0x020Fu16.to_le_bytes());
    bp[off::TYPE_OF_LOADER] = 0xFF;
    bp[off::LOADFLAGS] = bzimage::LOADED_HIGH | bzimage::CAN_USE_HEAP;
    bp[off::HEAP_END_PTR..off::HEAP_END_PTR + 2].copy_from_slice(&0xFE00u16.to_le_bytes());
    bp[off::VID_MODE..off::VID_MODE + 2].copy_from_slice(&0xFFFFu16.to_le_bytes());
    bp[off::KERNEL_ALIGNMENT..off::KERNEL_ALIGNMENT + 4]
        .copy_from_slice(&0x20_0000u32.to_le_bytes());
    bp[off::RELOCATABLE] = 1;
    bp[off::MIN_ALIGNMENT] = 21;
    bp[off::CMDLINE_SIZE..off::CMDLINE_SIZE + 4].copy_from_slice(&ELF_CMDLINE_SIZE.to_le_bytes());
    bp[off::INITRD_ADDR_MAX..off::INITRD_ADDR_MAX + 4]
        .copy_from_slice(&0x7FFF_FFFFu32.to_le_bytes());
    bp[off::PREF_ADDRESS..off::PREF_ADDRESS + 8].copy_from_slice(&load.to_le_bytes());
    bp[off::INIT_SIZE..off::INIT_SIZE + 4]
        .copy_from_slice(&(align_up(end - load, 0x20_0000) as u32).to_le_bytes());
    finish(mem, cfg, bp, initrd_at, initrd.len() as u64)?;
    Ok(BootState {
        rip: elf.entry,
        rsi: BOOT_PARAMS,
        cr3: PML4,
        gdt_base: GDT,
        gdt_limit: GDT_LIMIT,
        cs: BOOT_CS,
        ds: BOOT_DS,
        kernel_load: load,
        initrd: (initrd_at, initrd.len() as u64),
    })
}

/// Command line limit we advertise for ELF kernels (the bzImage header carries its own).
const ELF_CMDLINE_SIZE: u32 = 2047;

fn load_bzimage(
    mem: &mut impl GuestMemory,
    kernel: &[u8],
    initrd: &[u8],
    cfg: &BootConfig,
) -> Result<BootState, BootError> {
    let hdr: BzHeader = bzimage::parse(kernel)?;
    check_ram(cfg.ram, mem.size())?;
    if cfg.apic_ids.is_empty() || cfg.apic_ids.len() > 64 {
        return Err(BootError::TooManyCpus);
    }
    let cmd = cfg.cmdline.as_bytes();
    if cmd.len() + 1 > CMDLINE_MAX || cmd.len() + 1 > hdr.cmdline_size as usize + 1 {
        return Err(BootError::CmdlineTooLong);
    }

    // ---- kernel: protected-mode part right after the real-mode setup code
    let pm = &kernel[hdr.setup_size()..];
    let align = (hdr.kernel_alignment as u64).max(0x1000);
    let mut load = if hdr.pref_address >= HIGH_START {
        hdr.pref_address
    } else {
        HIGH_START
    };
    load = align_up(load, align);
    let need = (hdr.init_size as u64).max(pm.len() as u64);
    let fits = |at: u64| at.checked_add(need).is_some_and(|end| end <= cfg.low_end());
    if !fits(load) {
        load = align_up(HIGH_START, align);
        if !fits(load) {
            return Err(BootError::KernelDoesNotFit);
        }
    }
    mem.write(load, pm)?;

    // ---- initrd: top of RAM, below initrd_addr_max, above the decompression area
    let mut initrd_at = 0;
    if !initrd.is_empty() {
        let max_end = (hdr.initrd_addr_max as u64)
            .saturating_add(1)
            .min(cfg.low_end());
        let start = (max_end
            .checked_sub(initrd.len() as u64)
            .ok_or(BootError::InitrdDoesNotFit)?)
            & !0xFFF;
        // `load + need` fits in RAM (checked above)
        if start < load.saturating_add(need) {
            return Err(BootError::InitrdDoesNotFit);
        }
        mem.write(start, initrd)?;
        initrd_at = start;
    }

    // ---- command line
    mem.write(CMDLINE, cmd)?;
    mem.write(CMDLINE + cmd.len() as u64, &[0])?;

    // ---- boot_params
    let mut bp = alloc::vec![0u8; 4096];
    bp[off::SETUP_SECTS..hdr.header_end].copy_from_slice(&kernel[off::SETUP_SECTS..hdr.header_end]);
    bp[off::TYPE_OF_LOADER] = 0xFF;
    bp[off::LOADFLAGS] = hdr.loadflags | bzimage::LOADED_HIGH | bzimage::CAN_USE_HEAP;
    bp[off::HEAP_END_PTR..off::HEAP_END_PTR + 2].copy_from_slice(&0xFE00u16.to_le_bytes());
    bp[off::VID_MODE..off::VID_MODE + 2].copy_from_slice(&0xFFFFu16.to_le_bytes());
    bp[off::CMD_LINE_PTR..off::CMD_LINE_PTR + 4].copy_from_slice(&(CMDLINE as u32).to_le_bytes());
    bp[off::EXT_CMD_LINE_PTR..off::EXT_CMD_LINE_PTR + 4].copy_from_slice(&0u32.to_le_bytes());
    bp[off::RAMDISK_IMAGE..off::RAMDISK_IMAGE + 4]
        .copy_from_slice(&(initrd_at as u32).to_le_bytes());
    bp[off::RAMDISK_SIZE..off::RAMDISK_SIZE + 4]
        .copy_from_slice(&(initrd.len() as u32).to_le_bytes());
    bp[off::EXT_RAMDISK_IMAGE..off::EXT_RAMDISK_IMAGE + 4]
        .copy_from_slice(&((initrd_at >> 32) as u32).to_le_bytes());
    bp[off::EXT_RAMDISK_SIZE..off::EXT_RAMDISK_SIZE + 4]
        .copy_from_slice(&((initrd.len() as u64 >> 32) as u32).to_le_bytes());
    let map = e820_map(cfg.ram);
    bp[off::E820_ENTRIES] = map.len() as u8;
    for (i, (addr, size, ty)) in map.iter().enumerate() {
        let o = off::E820_TABLE + i * 20;
        bp[o..o + 8].copy_from_slice(&addr.to_le_bytes());
        bp[o + 8..o + 16].copy_from_slice(&size.to_le_bytes());
        bp[o + 16..o + 20].copy_from_slice(&ty.to_le_bytes());
    }
    mem.write(BOOT_PARAMS, &bp)?;

    // ---- MP table (in the BIOS area, reserved in e820)
    let mp = mptable::build(
        &mptable::MpConfig {
            apic_ids: cfg.apic_ids,
            ioapic_id: cfg.ioapic_id,
            ioapic_addr: cfg.ioapic_addr,
            lapic_addr: cfg.lapic_addr,
            pins: 8,
        },
        MP_FLOAT,
    );
    mem.write(MP_FLOAT, &mp)?;

    // ---- GDT (null, null, __BOOT_CS, __BOOT_DS) and page tables
    mem.write_u64(GDT, 0)?;
    mem.write_u64(GDT + 8, 0)?;
    mem.write_u64(GDT + 16, 0x00AF_9B00_0000_FFFF)?;
    mem.write_u64(GDT + 24, 0x00CF_9300_0000_FFFF)?;
    identity_map_4g(mem)?;

    Ok(BootState {
        rip: load + 0x200,
        rsi: BOOT_PARAMS,
        cr3: PML4,
        gdt_base: GDT,
        gdt_limit: GDT_LIMIT,
        cs: BOOT_CS,
        ds: BOOT_DS,
        kernel_load: load,
        initrd: (initrd_at, initrd.len() as u64),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bzimage::{synthetic, XLF_KERNEL_64};
    use fv_mm::VecGuestMemory;

    fn img() -> Vec<u8> {
        let mut k = synthetic(0x020F, XLF_KERNEL_64, true, 0x40_0000);
        k.resize(1024 + 0x2000, 0xCC); // setup (2 sectors) + 8 KiB payload
        k[1024..].fill(0xCC);
        k
    }

    fn cfg<'a>(cmd: &'a str, ids: &'a [u8]) -> BootConfig<'a> {
        BootConfig {
            ram: &[(0, 64 << 20)],
            cmdline: cmd,
            apic_ids: ids,
            ioapic_id: 1,
            ioapic_addr: 0xFEC0_0000,
            lapic_addr: 0xFEE0_0000,
        }
    }

    #[test]
    fn full_layout() {
        let mut m = VecGuestMemory::new(64 << 20);
        let initrd = alloc::vec![0x55u8; 5000];
        let st = load(
            &mut m,
            &img(),
            &initrd,
            &cfg("console=ttyS0 panic=-1", &[0]),
        )
        .unwrap();
        assert_eq!(st.kernel_load, 0x100_0000);
        assert_eq!(st.rip, 0x100_0200);
        assert_eq!(st.rsi, BOOT_PARAMS);
        // kernel payload copied
        let mut b = [0u8; 4];
        m.read(st.kernel_load, &mut b).unwrap();
        assert_eq!(b, [0xCC; 4]);
        // initrd at top of RAM, page aligned, below max
        assert_eq!(st.initrd.1, 5000);
        assert_eq!(st.initrd.0 % 4096, 0);
        assert!(st.initrd.0 + 5000 <= 64 << 20 && st.initrd.0 > 0x140_0000);
        // zero page
        let mut bp = [0u8; 4096];
        m.read(BOOT_PARAMS, &mut bp).unwrap();
        assert_eq!(&bp[off::HEADER..off::HEADER + 4], b"HdrS");
        assert_eq!(bp[off::TYPE_OF_LOADER], 0xFF);
        assert_eq!(bp[off::LOADFLAGS] & 0x81, 0x81);
        assert_eq!(bp[off::E820_ENTRIES], 4);
        let ram_off = off::E820_TABLE + 3 * 20;
        assert_eq!(
            u64::from_le_bytes(bp[ram_off..ram_off + 8].try_into().unwrap()),
            HIGH_START
        );
        assert_eq!(
            u32::from_le_bytes(bp[ram_off + 16..ram_off + 20].try_into().unwrap()),
            E820_RAM
        );
        assert_eq!(
            u32::from_le_bytes(
                bp[off::RAMDISK_SIZE..off::RAMDISK_SIZE + 4]
                    .try_into()
                    .unwrap()
            ),
            5000
        );
        // cmdline NUL terminated
        let mut c = [0u8; 23];
        m.read(CMDLINE, &mut c).unwrap();
        assert_eq!(&c[..22], b"console=ttyS0 panic=-1");
        assert_eq!(c[22], 0);
        // MP table reachable from the BIOS area
        let mut f = [0u8; 4];
        m.read(MP_FLOAT, &mut f).unwrap();
        assert_eq!(&f, b"_MP_");
        // GDT: boot CS/DS
        assert_eq!(m.read_u64(GDT + 16).unwrap(), 0x00AF_9B00_0000_FFFF);
    }

    #[test]
    fn elf_vmlinux_boot_state() {
        let mut m = VecGuestMemory::new(64 << 20);
        let text = [0x90u8; 64];
        let img = crate::elf::synthetic(0x100_0040, &[(0x100_0000, &text, 0x4000)]);
        let initrd = alloc::vec![0x55u8; 5000];
        let st = load(&mut m, &img, &initrd, &cfg("console=ttyS0", &[0, 1])).unwrap();
        assert_eq!(st.rip, 0x100_0040); // e_entry, not +0x200
        assert_eq!(st.kernel_load, 0x100_0000);
        assert_eq!(st.rsi, BOOT_PARAMS);
        let mut b = [0u8; 4];
        m.read(0x100_0000, &mut b).unwrap();
        assert_eq!(b, [0x90; 4]);
        let mut bp = [0u8; 4096];
        m.read(BOOT_PARAMS, &mut bp).unwrap();
        assert_eq!(&bp[off::HEADER..off::HEADER + 4], b"HdrS");
        assert_eq!(bp[off::TYPE_OF_LOADER], 0xFF);
        assert_eq!(bp[off::E820_ENTRIES], 4);
        assert_eq!(
            u32::from_le_bytes(
                bp[off::RAMDISK_SIZE..off::RAMDISK_SIZE + 4]
                    .try_into()
                    .unwrap()
            ),
            5000
        );
        assert!(st.initrd.0 > 0x100_4000);
        let mut f = [0u8; 4];
        m.read(MP_FLOAT, &mut f).unwrap();
        assert_eq!(&f, b"_MP_");
        // segments outside RAM or below 1 MiB are refused
        let low = crate::elf::synthetic(0x1000, &[(0x1000, &text, 64)]);
        assert_eq!(
            load(&mut m, &low, &[], &cfg("x", &[0])),
            Err(BootError::KernelDoesNotFit)
        );
        let high = crate::elf::synthetic(0x1_0000_0000, &[(0x1_0000_0000, &text, 64)]);
        assert_eq!(
            load(&mut m, &high, &[], &cfg("x", &[0])),
            Err(BootError::KernelDoesNotFit)
        );
        assert_eq!(
            load(&mut m, &img, &[], &cfg(&"a".repeat(3000), &[0])),
            Err(BootError::CmdlineTooLong)
        );
    }

    #[test]
    fn e820_map_properties() {
        let m = e820_map(&[(0, 128 << 20)]);
        let mut end = 0;
        for (a, s, _) in &m {
            assert_eq!(*a, end, "contiguous");
            end = a + s;
        }
        assert_eq!(end, 128 << 20);
        // a high region above the MMIO hole is one more RAM entry
        let h = e820_map(&[(0, 128 << 20), (1 << 32, 256 << 20)]);
        assert_eq!(h.len(), m.len() + 1);
        assert_eq!(h.last(), Some(&(1 << 32, 256 << 20, E820_RAM)));
        // everything below 1 MiB that we use for boot structures is reserved
        assert!(m
            .iter()
            .any(|&(a, s, t)| a == 0 && s >= 0x10000 && t == E820_RESERVED));
        assert!(m
            .iter()
            .any(|&(a, _, t)| a == 0x9F000 && t == E820_RESERVED));
    }

    #[test]
    fn hostile_inputs_are_errors() {
        let mut m = VecGuestMemory::new(64 << 20);
        assert_eq!(
            load(&mut m, &[0u8; 10], &[], &cfg("x", &[0])),
            Err(BootError::Bz(BzError::TooShort))
        );
        let long = "a".repeat(5000);
        assert_eq!(
            load(&mut m, &img(), &[], &cfg(&long, &[0])),
            Err(BootError::CmdlineTooLong)
        );
        assert_eq!(
            load(&mut m, &img(), &[], &cfg("x", &[])),
            Err(BootError::TooManyCpus)
        );
        let huge = alloc::vec![0u8; 63 << 20];
        assert_eq!(
            load(&mut m, &img(), &huge, &cfg("x", &[0])),
            Err(BootError::InitrdDoesNotFit)
        );
        let mut small = BootConfig {
            ram: &[(0, 16 << 20)],
            ..cfg("x", &[0])
        };
        assert_eq!(
            load(&mut m, &img(), &[], &small),
            Err(BootError::RamTooSmall)
        );
        small.ram = &[(0, 65 << 20)]; // more than the backing memory
        assert_eq!(
            load(&mut m, &img(), &[], &small),
            Err(BootError::RamTooSmall)
        );
        // no region from 0, overlapping or unordered regions
        for bad in [
            &[(1 << 20, 63 << 20)][..],
            &[(0, 32 << 20), (16 << 20, 16 << 20)],
            &[(0, 32 << 20), (40 << 20, 0)],
        ] {
            small.ram = bad;
            assert_eq!(
                load(&mut m, &img(), &[], &small),
                Err(BootError::RamTooSmall)
            );
        }
        // kernel needing more than RAM
        let mut k = synthetic(0x020F, XLF_KERNEL_64, true, 100 << 20);
        k.resize(2048, 0);
        assert_eq!(
            load(&mut m, &k, &[], &cfg("x", &[0])),
            Err(BootError::KernelDoesNotFit)
        );
    }

    #[test]
    fn real_bzimage_if_available() {
        let p = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../target/guest/out/worker-bzImage"
        );
        let Ok(k) = std::fs::read(p) else {
            std::eprintln!("(skipped: build the guest kernel with `cargo xtask guest-kernel`)");
            return;
        };
        let h = bzimage::parse(&k).expect("real bzImage parses");
        assert!(h.version >= 0x020C && h.init_size > 0);
        let mut m = VecGuestMemory::new(128 << 20);
        let st = load(
            &mut m,
            &k,
            &[1, 2, 3],
            &BootConfig {
                ram: &[(0, 128 << 20)],
                cmdline: "console=ttyS0",
                apic_ids: &[0],
                ioapic_id: 1,
                ioapic_addr: 0xFEC0_0000,
                lapic_addr: 0xFEE0_0000,
            },
        )
        .unwrap();
        assert_eq!(st.rip & 0xFFF, 0x200);
    }

    #[test]
    fn align_up_saturates() {
        // fuzz finding: an image-controlled value near u64::MAX overflowed
        assert_eq!(align_up(0x1001, 0x1000), 0x2000);
        assert_eq!(align_up(u64::MAX - 5, 0x1000), u64::MAX);
    }

    #[test]
    fn split_ram_keeps_everything_in_the_low_region() {
        use fv_mm::ramlayout::SparseGuestMemory;
        // 48 MiB low, 80 MiB above 4 GiB
        let mut m = SparseGuestMemory::new(128 << 20, 48 << 20);
        let ram = m.map.regions();
        let initrd = alloc::vec![7u8; 1 << 20];
        let c = BootConfig {
            ram: &ram,
            ..cfg("x", &[0])
        };
        let st = load(&mut m, &img(), &initrd, &c).unwrap();
        assert!(st.initrd.0 + st.initrd.1 <= 48 << 20);
        assert!(st.kernel_load < 48 << 20);
        // the e820 table in boot_params names the high region
        let mut bp = alloc::vec![0u8; 4096];
        m.read(BOOT_PARAMS, &mut bp).unwrap();
        let n = bp[off::E820_ENTRIES] as usize;
        let o = off::E820_TABLE + (n - 1) * 20;
        assert_eq!(
            u64::from_le_bytes(bp[o..o + 8].try_into().unwrap()),
            1 << 32
        );
        assert_eq!(
            u64::from_le_bytes(bp[o + 8..o + 16].try_into().unwrap()),
            80 << 20
        );
    }
}
