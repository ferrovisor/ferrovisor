//! x86 Linux bzImage setup-header parsing (Documentation/arch/x86/boot.rst).

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum BzError {
    TooShort,
    BadMagic,
    /// boot protocol older than 2.12 (we need xloadflags / init_size / pref_address)
    OldProtocol(u16),
    /// kernel has no 64-bit entry point (XLF_KERNEL_64 clear)
    No64BitEntry,
    NotRelocatable,
    BadSetupSects,
}

pub const XLF_KERNEL_64: u16 = 1 << 0;
pub const LOADED_HIGH: u8 = 1 << 0;
pub const CAN_USE_HEAP: u8 = 1 << 7;

/// Offsets inside the image / boot_params (boot.rst §"The Real-Mode Kernel Header").
pub mod off {
    pub const SETUP_SECTS: usize = 0x1F1;
    pub const BOOT_FLAG: usize = 0x1FE;
    pub const JUMP: usize = 0x200;
    pub const HEADER: usize = 0x202;
    pub const VERSION: usize = 0x206;
    pub const TYPE_OF_LOADER: usize = 0x210;
    pub const LOADFLAGS: usize = 0x211;
    pub const CODE32_START: usize = 0x214;
    pub const RAMDISK_IMAGE: usize = 0x218;
    pub const RAMDISK_SIZE: usize = 0x21C;
    pub const HEAP_END_PTR: usize = 0x224;
    pub const CMD_LINE_PTR: usize = 0x228;
    pub const INITRD_ADDR_MAX: usize = 0x22C;
    pub const KERNEL_ALIGNMENT: usize = 0x230;
    pub const RELOCATABLE: usize = 0x234;
    pub const MIN_ALIGNMENT: usize = 0x235;
    pub const XLOADFLAGS: usize = 0x236;
    pub const CMDLINE_SIZE: usize = 0x238;
    pub const PREF_ADDRESS: usize = 0x258;
    pub const INIT_SIZE: usize = 0x260;
    pub const VID_MODE: usize = 0x1FA;
    // boot_params (zero page) fields outside the setup header
    pub const EXT_RAMDISK_IMAGE: usize = 0x0C0;
    pub const EXT_RAMDISK_SIZE: usize = 0x0C4;
    pub const EXT_CMD_LINE_PTR: usize = 0x0C8;
    pub const E820_ENTRIES: usize = 0x1E8;
    pub const E820_TABLE: usize = 0x2D0;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BzHeader {
    pub version: u16,
    pub setup_sects: u8,
    pub loadflags: u8,
    pub xloadflags: u16,
    pub kernel_alignment: u32,
    pub pref_address: u64,
    pub init_size: u32,
    pub cmdline_size: u32,
    pub initrd_addr_max: u32,
    /// end of the setup header inside the image (0x202 + jump byte)
    pub header_end: usize,
}

impl BzHeader {
    /// Size of real-mode part (boot sector + setup sectors) in bytes.
    pub fn setup_size(&self) -> usize {
        let s = if self.setup_sects == 0 {
            4
        } else {
            self.setup_sects as usize
        };
        (s + 1) * 512
    }
}

fn le16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn le32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
fn le64(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

pub fn parse(img: &[u8]) -> Result<BzHeader, BzError> {
    if img.len() < 0x270 {
        return Err(BzError::TooShort);
    }
    if le16(img, off::BOOT_FLAG) != Some(0xAA55)
        || img.get(off::HEADER..off::HEADER + 4) != Some(b"HdrS")
    {
        return Err(BzError::BadMagic);
    }
    let version = le16(img, off::VERSION).ok_or(BzError::TooShort)?;
    if version < 0x020C {
        return Err(BzError::OldProtocol(version));
    }
    let xloadflags = le16(img, off::XLOADFLAGS).ok_or(BzError::TooShort)?;
    if xloadflags & XLF_KERNEL_64 == 0 {
        return Err(BzError::No64BitEntry);
    }
    if img[off::RELOCATABLE] == 0 {
        return Err(BzError::NotRelocatable);
    }
    let h = BzHeader {
        version,
        setup_sects: img[off::SETUP_SECTS],
        loadflags: img[off::LOADFLAGS],
        xloadflags,
        kernel_alignment: le32(img, off::KERNEL_ALIGNMENT).ok_or(BzError::TooShort)?,
        pref_address: le64(img, off::PREF_ADDRESS).ok_or(BzError::TooShort)?,
        init_size: le32(img, off::INIT_SIZE).ok_or(BzError::TooShort)?,
        cmdline_size: le32(img, off::CMDLINE_SIZE).ok_or(BzError::TooShort)?,
        initrd_addr_max: le32(img, off::INITRD_ADDR_MAX).ok_or(BzError::TooShort)?,
        header_end: off::JUMP + 2, // placeholder replaced below
    };
    let hdr_end = 0x202 + *img.get(off::JUMP + 1).ok_or(BzError::TooShort)? as usize;
    let h = BzHeader {
        header_end: hdr_end,
        ..h
    };
    if h.setup_size() >= img.len() || hdr_end > 0x400 {
        return Err(BzError::BadSetupSects);
    }
    Ok(h)
}

/// Build a synthetic header for tests (also used by other crates' tests).
pub fn synthetic(
    version: u16,
    xloadflags: u16,
    relocatable: bool,
    init_size: u32,
) -> alloc::vec::Vec<u8> {
    let mut b = alloc::vec![0u8; 4096];
    b[off::SETUP_SECTS] = 1;
    b[off::BOOT_FLAG..off::BOOT_FLAG + 2].copy_from_slice(&0xAA55u16.to_le_bytes());
    b[off::JUMP] = 0xEB;
    b[off::JUMP + 1] = 0x6A; // header ends at 0x202 + 0x6A = 0x26C
    b[off::HEADER..off::HEADER + 4].copy_from_slice(b"HdrS");
    b[off::VERSION..off::VERSION + 2].copy_from_slice(&version.to_le_bytes());
    b[off::XLOADFLAGS..off::XLOADFLAGS + 2].copy_from_slice(&xloadflags.to_le_bytes());
    b[off::RELOCATABLE] = relocatable as u8;
    b[off::KERNEL_ALIGNMENT..off::KERNEL_ALIGNMENT + 4]
        .copy_from_slice(&0x20_0000u32.to_le_bytes());
    b[off::PREF_ADDRESS..off::PREF_ADDRESS + 8].copy_from_slice(&0x100_0000u64.to_le_bytes());
    b[off::INIT_SIZE..off::INIT_SIZE + 4].copy_from_slice(&init_size.to_le_bytes());
    b[off::CMDLINE_SIZE..off::CMDLINE_SIZE + 4].copy_from_slice(&2048u32.to_le_bytes());
    b[off::INITRD_ADDR_MAX..off::INITRD_ADDR_MAX + 4]
        .copy_from_slice(&0x37FF_FFFFu32.to_le_bytes());
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_synthetic() {
        let img = synthetic(0x020F, XLF_KERNEL_64, true, 0x80_0000);
        let h = parse(&img).unwrap();
        assert_eq!(
            (h.version, h.pref_address, h.init_size),
            (0x020F, 0x100_0000, 0x80_0000)
        );
        assert_eq!(h.setup_size(), 1024);
        assert_eq!(h.header_end, 0x26C);
    }

    #[test]
    fn rejects_bad_inputs() {
        assert_eq!(parse(&[0u8; 100]), Err(BzError::TooShort));
        assert_eq!(parse(&alloc::vec![0u8; 4096]), Err(BzError::BadMagic));
        assert_eq!(
            parse(&synthetic(0x020A, XLF_KERNEL_64, true, 1)),
            Err(BzError::OldProtocol(0x020A))
        );
        assert_eq!(
            parse(&synthetic(0x020F, 0, true, 1)),
            Err(BzError::No64BitEntry)
        );
        assert_eq!(
            parse(&synthetic(0x020F, XLF_KERNEL_64, false, 1)),
            Err(BzError::NotRelocatable)
        );
        let mut img = synthetic(0x020F, XLF_KERNEL_64, true, 1);
        img[off::SETUP_SECTS] = 200;
        assert_eq!(parse(&img), Err(BzError::BadSetupSects));
    }

    #[test]
    fn fuzz_prefixes_do_not_panic() {
        let img = synthetic(0x020F, XLF_KERNEL_64, true, 1);
        for n in 0..img.len().min(700) {
            let _ = parse(&img[..n]);
        }
        let mut x = img.clone();
        for i in 0..x.len() {
            x[i] = x[i].wrapping_add(0x5B);
            let _ = parse(&x);
        }
    }
}
