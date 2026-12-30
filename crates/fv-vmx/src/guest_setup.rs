//! Build the memory image for a tiny 64-bit guest: identity-mapped page tables (4 GiB,
//! 2 MiB pages), a GDT, the code blob and a stack. Pure and host-testable. The test guests
//! themselves are assembly in the `fv-scenarios` crate of the test repository.

use fv_mm::{GuestMemError, GuestMemory};

pub const PML4: u64 = 0x1000;
pub const PDPT: u64 = 0x2000;
pub const PD_BASE: u64 = 0x3000; // 4 page directories: 0x3000..0x7000
pub const GDT: u64 = 0x7000;
pub const GDT_LIMIT: u16 = 3 * 8 - 1;
pub const BLOB: u64 = 0x1_0000;
pub const STACK_TOP: u64 = 0x2_0000;
pub const MIN_RAM: u64 = 0x3_0000;

pub const CODE64: u64 = 0x00AF_9B00_0000_FFFF;
pub const DATA: u64 = 0x00CF_9300_0000_FFFF;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Layout {
    pub cr3: u64,
    pub gdt_base: u64,
    pub gdt_limit: u16,
    pub entry: u64,
    pub stack_top: u64,
    /// code / data selectors for the flat segments (0x08/0x10 here; Linux uses 0x10/0x18)
    pub cs: u16,
    pub ds: u16,
    /// initial RSI (boot_params pointer for Linux)
    pub rsi: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SetupError {
    RamTooSmall,
    BlobTooLarge,
    Mem(GuestMemError),
}
impl From<GuestMemError> for SetupError {
    fn from(e: GuestMemError) -> Self {
        SetupError::Mem(e)
    }
}

pub fn build_long_mode_guest(
    mem: &mut impl GuestMemory,
    blob: &[u8],
) -> Result<Layout, SetupError> {
    if mem.size() < MIN_RAM {
        return Err(SetupError::RamTooSmall);
    }
    if BLOB + blob.len() as u64 > STACK_TOP - 0x1000 {
        return Err(SetupError::BlobTooLarge);
    }
    // PML4[0] -> PDPT; PDPT[i] -> PD_i; PD_i[j] = 2 MiB page identity
    mem.write_u64(PML4, PDPT | 3)?;
    for i in 0..4u64 {
        mem.write_u64(PDPT + i * 8, (PD_BASE + i * 0x1000) | 3)?;
        for j in 0..512u64 {
            let pa = (i * 512 + j) << 21;
            mem.write_u64(PD_BASE + i * 0x1000 + j * 8, pa | 0x83)?;
        }
    }
    mem.write_u64(GDT, 0)?;
    mem.write_u64(GDT + 8, CODE64)?;
    mem.write_u64(GDT + 16, DATA)?;
    mem.write(BLOB, blob)?;
    Ok(Layout {
        cr3: PML4,
        gdt_base: GDT,
        gdt_limit: GDT_LIMIT,
        entry: BLOB,
        stack_top: STACK_TOP,
        cs: 0x08,
        ds: 0x10,
        rsi: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fv_mm::VecGuestMemory;

    #[test]
    fn builds_tables_gdt_blob() {
        let mut m = VecGuestMemory::new(0x40000);
        // mov dx,0x3f8; mov al,'H'; out dx,al; hlt
        let blob = [0x66, 0xBA, 0xF8, 0x03, 0xB0, 0x48, 0xEE, 0xF4];
        let l = build_long_mode_guest(&mut m, &blob).unwrap();
        assert_eq!(l.entry, 0x10000);
        assert_eq!(m.read_u64(PML4).unwrap(), PDPT | 3);
        // VA 0x3000_0000: 2 MiB page 384 -> entry 384 of PD0 (each PD covers 1 GiB)
        assert_eq!(m.read_u64(PD_BASE + 384 * 8).unwrap(), 0x3000_0000 | 0x83);
        assert_eq!(m.read_u64(GDT + 8).unwrap(), CODE64);
        let mut b = [0u8; 4];
        m.read(BLOB, &mut b).unwrap();
        assert_eq!(b, [0x66, 0xBA, 0xF8, 0x03]);
    }

    #[test]
    fn errors_not_panics() {
        let mut small = VecGuestMemory::new(0x1000);
        assert_eq!(
            build_long_mode_guest(&mut small, &[0xF4]),
            Err(SetupError::RamTooSmall)
        );
        let mut m = VecGuestMemory::new(0x40000);
        let big = [0u8; 0x10000];
        assert_eq!(
            build_long_mode_guest(&mut m, &big),
            Err(SetupError::BlobTooLarge)
        );
    }
}
