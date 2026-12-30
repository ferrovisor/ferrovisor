//! fv-block — block backends (see docs/04-architecture.md § 14). The `BlockBackend` trait is
//! what virtio-blk talks to; RAM-backed implementations here, NVMe volumes in `volume`.
#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

use alloc::vec::Vec;

pub mod volume;

/// Deterministic test data shared by xtask (image builder), the guest `/init` and the hypervisor
/// scenarios, so each side can verify the other without parsing a filesystem.
pub mod testdata {
    pub const FILE_LEN: usize = 256 * 1024;

    pub fn pattern_byte(i: usize) -> u8 {
        (i.wrapping_mul(31).wrapping_add(i / 251)) as u8
    }

    /// FNV-1a, 64 bit.
    pub fn fnv1a64(data: impl IntoIterator<Item = u8>) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in data {
            h ^= b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h
    }

    pub fn expected_checksum() -> u64 {
        fnv1a64((0..FILE_LEN).map(pattern_byte))
    }
}

pub const SECTOR: usize = 512;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum BlockError {
    /// access beyond the end of the device
    OutOfRange,
    /// buffer length is not a multiple of the sector size
    Misaligned,
    ReadOnly,
    Io,
}

/// A block device with 512-byte sectors. Implementations must bounds-check every access:
/// `sector` and `buf.len()` come straight from the guest.
pub trait BlockBackend: Send {
    fn sectors(&self) -> u64;
    fn read_only(&self) -> bool;
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), BlockError>;
    fn write(&mut self, sector: u64, buf: &[u8]) -> Result<(), BlockError>;
    fn flush(&mut self) -> Result<(), BlockError>;
}

/// Validate an access and return the byte offset.
pub fn check_range(total_sectors: u64, sector: u64, len: usize) -> Result<usize, BlockError> {
    if !len.is_multiple_of(SECTOR) {
        return Err(BlockError::Misaligned);
    }
    let n = (len / SECTOR) as u64;
    let end = sector.checked_add(n).ok_or(BlockError::OutOfRange)?;
    if end > total_sectors {
        return Err(BlockError::OutOfRange);
    }
    Ok((sector as usize) * SECTOR)
}

/// Read-only backend over a static image (e.g. an embedded erofs). A trailing partial sector is
/// not addressable.
pub struct SliceDisk {
    data: &'static [u8],
}

impl SliceDisk {
    pub fn new(data: &'static [u8]) -> Self {
        SliceDisk { data }
    }
}

impl BlockBackend for SliceDisk {
    fn sectors(&self) -> u64 {
        (self.data.len() / SECTOR) as u64
    }
    fn read_only(&self) -> bool {
        true
    }
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        let o = check_range(self.sectors(), sector, buf.len())?;
        buf.copy_from_slice(&self.data[o..o + buf.len()]);
        Ok(())
    }
    fn write(&mut self, _: u64, _: &[u8]) -> Result<(), BlockError> {
        Err(BlockError::ReadOnly)
    }
    fn flush(&mut self) -> Result<(), BlockError> {
        Ok(())
    }
}

/// Writable heap-backed disk.
pub struct RamDisk {
    data: Vec<u8>,
    pub flushes: u32,
}

impl RamDisk {
    pub fn new(sectors: u64) -> Self {
        RamDisk {
            data: alloc::vec![0; sectors as usize * SECTOR],
            flushes: 0,
        }
    }
}

impl BlockBackend for RamDisk {
    fn sectors(&self) -> u64 {
        (self.data.len() / SECTOR) as u64
    }
    fn read_only(&self) -> bool {
        false
    }
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        let o = check_range(self.sectors(), sector, buf.len())?;
        buf.copy_from_slice(&self.data[o..o + buf.len()]);
        Ok(())
    }
    fn write(&mut self, sector: u64, buf: &[u8]) -> Result<(), BlockError> {
        let o = check_range(self.sectors(), sector, buf.len())?;
        self.data[o..o + buf.len()].copy_from_slice(buf);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), BlockError> {
        self.flushes += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ram_disk_bounds_and_roundtrip() {
        let mut d = RamDisk::new(8);
        let w = [0xABu8; 1024];
        d.write(6, &w).unwrap();
        let mut r = [0u8; 1024];
        d.read(6, &mut r).unwrap();
        assert_eq!(r, w);
        assert_eq!(d.write(7, &w), Err(BlockError::OutOfRange));
        assert_eq!(d.read(u64::MAX, &mut r), Err(BlockError::OutOfRange));
        assert_eq!(d.read(0, &mut r[..100]), Err(BlockError::Misaligned));
        assert_eq!(d.read(8, &mut r[..0]), Ok(()));
    }

    #[test]
    fn slice_disk_is_read_only() {
        static IMG: [u8; 1024] = [7; 1024];
        let mut d = SliceDisk::new(&IMG);
        assert!(d.read_only());
        assert_eq!(d.write(0, &[0; 512]), Err(BlockError::ReadOnly));
        let mut b = [0u8; 512];
        d.read(1, &mut b).unwrap();
        assert_eq!(b[0], 7);
    }
}
