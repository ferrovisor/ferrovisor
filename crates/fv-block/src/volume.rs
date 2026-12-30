//! FVVOL: header + volume table on a raw block device, a first-fit extent allocator and a
//! bounds-checked [`BlockBackend`] view of one volume.
//!
//! Layout (512-byte sectors): sector 0..8 = header (4 KiB), sectors 8..16 = volume table
//! (32 entries x 64 bytes), data area from sector [`DATA_START`]. Header and table are covered by
//! CRC-32s. Safety rule: nothing here ever *initialises* a device unless the caller proves it
//! knows the serial number; an unformatted or corrupt device is never written to.

use crate::{BlockBackend, BlockError, SECTOR};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

pub const MAGIC: [u8; 8] = *b"FVVOL\0\0\0";
pub const VERSION: u32 = 1;
pub const HEADER_SECTORS: u64 = 8;
pub const TABLE_SECTORS: u64 = 8;
pub const DATA_START: u64 = HEADER_SECTORS + TABLE_SECTORS;
pub const META_BYTES: usize = (DATA_START as usize) * SECTOR;
pub const MAX_VOLUMES: usize = 32;
const ENTRY_LEN: usize = 64;
const NAME_LEN: usize = 32;
pub const SERIAL_LEN: usize = 20;

#[derive(Debug, PartialEq, Eq, Clone)]
pub enum VolError {
    /// no FVVOL header: the device is blank or foreign — refuse to touch it
    NoHeader,
    UnsupportedVersion(u32),
    BadHeaderCrc,
    BadTableCrc,
    /// table entry outside the data area or overlapping another entry
    BadExtent,
    SerialMismatch,
    NoSpace,
    TableFull,
    NameInUse,
    NotFound,
    BadName,
    Io(BlockError),
}

impl From<BlockError> for VolError {
    fn from(e: BlockError) -> Self {
        VolError::Io(e)
    }
}

pub fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
        }
    }
    !c
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Volume {
    pub id: u32,
    pub name: String,
    pub start: u64,
    pub sectors: u64,
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct VolumeStore {
    pub total_sectors: u64,
    pub serial: String,
    pub generation: u64,
    vols: Vec<Volume>,
    next_id: u32,
}

fn put_str(buf: &mut [u8], s: &str) {
    let b = s.as_bytes();
    let n = b.len().min(buf.len());
    buf[..n].copy_from_slice(&b[..n]);
}

fn get_str(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

fn rd32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn rd64(b: &[u8], o: usize) -> u64 {
    let mut x = [0u8; 8];
    x.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(x)
}

impl VolumeStore {
    /// A fresh, empty store for a device with `total_sectors` sectors and the given serial.
    pub fn format(total_sectors: u64, serial: &str) -> Result<VolumeStore, VolError> {
        if total_sectors <= DATA_START || serial.is_empty() || serial.len() > SERIAL_LEN {
            return Err(VolError::NoSpace);
        }
        Ok(VolumeStore {
            total_sectors,
            serial: serial.into(),
            generation: 1,
            vols: Vec::new(),
            next_id: 1,
        })
    }

    pub fn volumes(&self) -> &[Volume] {
        &self.vols
    }

    pub fn find(&self, name: &str) -> Option<&Volume> {
        self.vols.iter().find(|v| v.name == name)
    }

    pub fn free_sectors(&self) -> u64 {
        let used: u64 = self.vols.iter().map(|v| v.sectors).sum();
        self.total_sectors - DATA_START - used
    }

    /// Allocate a contiguous extent (first fit) and add a volume.
    pub fn create(&mut self, name: &str, sectors: u64) -> Result<Volume, VolError> {
        if name.is_empty() || name.len() >= NAME_LEN || sectors == 0 {
            return Err(VolError::BadName);
        }
        if self.find(name).is_some() {
            return Err(VolError::NameInUse);
        }
        if self.vols.len() >= MAX_VOLUMES {
            return Err(VolError::TableFull);
        }
        let mut sorted: Vec<(u64, u64)> = self.vols.iter().map(|v| (v.start, v.sectors)).collect();
        sorted.sort();
        let mut cursor = DATA_START;
        let mut found = None;
        for (s, n) in sorted
            .iter()
            .copied()
            .chain(core::iter::once((self.total_sectors, 0)))
        {
            if s - cursor >= sectors {
                found = Some(cursor);
                break;
            }
            cursor = s + n;
        }
        let start = found.ok_or(VolError::NoSpace)?;
        let v = Volume {
            id: self.next_id,
            name: name.into(),
            start,
            sectors,
        };
        self.next_id += 1;
        self.vols.push(v.clone());
        self.generation += 1;
        Ok(v)
    }

    pub fn delete(&mut self, name: &str) -> Result<(), VolError> {
        let i = self
            .vols
            .iter()
            .position(|v| v.name == name)
            .ok_or(VolError::NotFound)?;
        self.vols.remove(i);
        self.generation += 1;
        Ok(())
    }

    /// Serialise header + table (`META_BYTES`).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut m = alloc::vec![0u8; META_BYTES];
        let t0 = HEADER_SECTORS as usize * SECTOR;
        for (i, v) in self.vols.iter().enumerate() {
            let e = &mut m[t0 + i * ENTRY_LEN..t0 + (i + 1) * ENTRY_LEN];
            e[0..4].copy_from_slice(&v.id.to_le_bytes());
            e[4..8].copy_from_slice(&1u32.to_le_bytes()); // in use
            put_str(&mut e[8..8 + NAME_LEN], &v.name);
            e[40..48].copy_from_slice(&v.start.to_le_bytes());
            e[48..56].copy_from_slice(&v.sectors.to_le_bytes());
        }
        let tcrc = crc32(&m[t0..t0 + TABLE_SECTORS as usize * SECTOR]);
        m[0..8].copy_from_slice(&MAGIC);
        m[8..12].copy_from_slice(&VERSION.to_le_bytes());
        m[12..16].copy_from_slice(&(DATA_START as u32).to_le_bytes());
        m[16..24].copy_from_slice(&self.total_sectors.to_le_bytes());
        m[24..32].copy_from_slice(&self.generation.to_le_bytes());
        m[32..36].copy_from_slice(&tcrc.to_le_bytes());
        m[36..40].copy_from_slice(&self.next_id.to_le_bytes());
        put_str(&mut m[40..40 + SERIAL_LEN], &self.serial);
        let hcrc = crc32(&m[0..60]);
        m[60..64].copy_from_slice(&hcrc.to_le_bytes());
        m
    }

    /// Parse and fully validate. Never trusts anything on the disk.
    pub fn from_bytes(m: &[u8]) -> Result<VolumeStore, VolError> {
        if m.len() < META_BYTES || m[0..8] != MAGIC {
            return Err(VolError::NoHeader);
        }
        let version = rd32(m, 8);
        if version != VERSION {
            return Err(VolError::UnsupportedVersion(version));
        }
        if crc32(&m[0..60]) != rd32(m, 60) {
            return Err(VolError::BadHeaderCrc);
        }
        let t0 = HEADER_SECTORS as usize * SECTOR;
        if crc32(&m[t0..t0 + TABLE_SECTORS as usize * SECTOR]) != rd32(m, 32) {
            return Err(VolError::BadTableCrc);
        }
        let total = rd64(m, 16);
        let mut vols = Vec::new();
        for i in 0..MAX_VOLUMES {
            let e = &m[t0 + i * ENTRY_LEN..t0 + (i + 1) * ENTRY_LEN];
            if rd32(e, 4) & 1 == 0 {
                continue;
            }
            let v = Volume {
                id: rd32(e, 0),
                name: get_str(&e[8..8 + NAME_LEN]),
                start: rd64(e, 40),
                sectors: rd64(e, 48),
            };
            let end = v.start.checked_add(v.sectors).ok_or(VolError::BadExtent)?;
            if v.sectors == 0 || v.start < DATA_START || end > total {
                return Err(VolError::BadExtent);
            }
            if vols
                .iter()
                .any(|o: &Volume| v.start < o.start + o.sectors && o.start < end)
            {
                return Err(VolError::BadExtent);
            }
            if v.name.is_empty() || vols.iter().any(|o: &Volume| o.name == v.name) {
                return Err(VolError::BadName);
            }
            vols.push(v);
        }
        Ok(VolumeStore {
            total_sectors: total,
            serial: get_str(&m[40..40 + SERIAL_LEN]),
            generation: rd64(m, 24),
            vols,
            next_id: rd32(m, 36).max(1),
        })
    }
}

/// A raw device with a validated FVVOL header. Only way to get volume backends; blank or
/// corrupt devices cannot be turned into one without [`VolDisk::init`] and the right serial.
pub struct VolDisk<D: BlockBackend> {
    dev: D,
    pub store: VolumeStore,
}

impl<D: BlockBackend> VolDisk<D> {
    /// Open an already formatted device. A blank/foreign/corrupt device is an error and is not
    /// written to.
    pub fn open(mut dev: D) -> Result<Self, (VolError, D)> {
        let mut meta = alloc::vec![0u8; META_BYTES];
        if let Err(e) = dev.read(0, &mut meta) {
            return Err((e.into(), dev));
        }
        match VolumeStore::from_bytes(&meta) {
            Ok(store) if store.total_sectors <= dev.sectors() => Ok(VolDisk { dev, store }),
            Ok(_) => Err((VolError::BadExtent, dev)),
            Err(e) => Err((e, dev)),
        }
    }

    /// Format an *unformatted-or-not* device. Requires the operator to name the device's serial
    /// number (`VOL_INIT`): a typo can never wipe the wrong disk.
    pub fn init(
        mut dev: D,
        actual_serial: &str,
        expected_serial: &str,
    ) -> Result<Self, (VolError, D)> {
        if actual_serial != expected_serial {
            return Err((VolError::SerialMismatch, dev));
        }
        let store = match VolumeStore::format(dev.sectors(), actual_serial) {
            Ok(s) => s,
            Err(e) => return Err((e, dev)),
        };
        if let Err(e) = dev.write(0, &store.to_bytes()) {
            return Err((e.into(), dev));
        }
        Ok(VolDisk { dev, store })
    }

    /// Persist the table (after create/delete).
    pub fn commit(&mut self) -> Result<(), VolError> {
        let b = self.store.to_bytes();
        self.dev.write(0, &b)?;
        self.dev.flush()?;
        Ok(())
    }

    pub fn create(&mut self, name: &str, sectors: u64) -> Result<Volume, VolError> {
        let v = self.store.create(name, sectors)?;
        self.commit()?;
        Ok(v)
    }

    pub fn into_device(self) -> D {
        self.dev
    }
}

/// Shared handle to the device so several volumes (and the table owner) can coexist.
pub type SharedDev = alloc::sync::Arc<spin::Mutex<Box<dyn BlockBackend>>>;

/// One volume as a block device: offset translation plus bounds checks on every access.
pub struct VolumeBackend {
    dev: SharedDev,
    start: u64,
    sectors: u64,
    read_only: bool,
}

impl VolumeBackend {
    pub fn new(dev: SharedDev, vol: &Volume, read_only: bool) -> Self {
        VolumeBackend {
            dev,
            start: vol.start,
            sectors: vol.sectors,
            read_only,
        }
    }
}

impl BlockBackend for VolumeBackend {
    fn sectors(&self) -> u64 {
        self.sectors
    }
    fn read_only(&self) -> bool {
        self.read_only
    }
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        crate::check_range(self.sectors, sector, buf.len())?;
        self.dev.lock().read(self.start + sector, buf)
    }
    fn write(&mut self, sector: u64, buf: &[u8]) -> Result<(), BlockError> {
        if self.read_only {
            return Err(BlockError::ReadOnly);
        }
        crate::check_range(self.sectors, sector, buf.len())?;
        self.dev.lock().write(self.start + sector, buf)
    }
    fn flush(&mut self) -> Result<(), BlockError> {
        self.dev.lock().flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RamDisk;

    fn store() -> VolumeStore {
        VolumeStore::format(4096, "SN12345").unwrap()
    }

    #[test]
    fn roundtrip_and_first_fit() {
        let mut s = store();
        let a = s.create("a", 100).unwrap();
        let b = s.create("b", 200).unwrap();
        assert_eq!(a.start, DATA_START);
        assert_eq!(b.start, DATA_START + 100);
        s.delete("a").unwrap();
        let c = s.create("c", 50).unwrap();
        assert_eq!(c.start, DATA_START); // reuses the hole
        let d = s.create("d", 60).unwrap();
        assert_eq!(d.start, DATA_START + 300); // does not fit into the 50-sector hole
        let bytes = s.to_bytes();
        assert_eq!(bytes.len(), META_BYTES);
        assert_eq!(VolumeStore::from_bytes(&bytes).unwrap(), s);
    }

    #[test]
    fn space_and_name_limits() {
        let mut s = store();
        assert_eq!(s.create("big", 1 << 40), Err(VolError::NoSpace));
        s.create("x", 10).unwrap();
        assert_eq!(s.create("x", 10), Err(VolError::NameInUse));
        assert_eq!(s.create("", 10), Err(VolError::BadName));
        assert_eq!(s.create("zero", 0), Err(VolError::BadName));
        for i in 0..MAX_VOLUMES - 1 {
            s.create(&alloc::format!("v{i}"), 1).unwrap();
        }
        assert_eq!(s.create("one-too-many", 1), Err(VolError::TableFull));
        assert_eq!(s.delete("nope"), Err(VolError::NotFound));
    }

    #[test]
    fn corruption_is_detected() {
        let mut s = store();
        s.create("a", 10).unwrap();
        let good = s.to_bytes();
        // blank / foreign
        assert_eq!(
            VolumeStore::from_bytes(&[0u8; META_BYTES]),
            Err(VolError::NoHeader)
        );
        assert_eq!(
            VolumeStore::from_bytes(&good[..100]),
            Err(VolError::NoHeader)
        );
        // header bit flip
        let mut b = good.clone();
        b[16] ^= 1;
        assert_eq!(VolumeStore::from_bytes(&b), Err(VolError::BadHeaderCrc));
        // table bit flip
        let mut b = good.clone();
        b[HEADER_SECTORS as usize * SECTOR + 8] ^= 1;
        assert_eq!(VolumeStore::from_bytes(&b), Err(VolError::BadTableCrc));
    }

    fn with_fixed_crcs(mut b: Vec<u8>) -> Vec<u8> {
        let t0 = HEADER_SECTORS as usize * SECTOR;
        let tcrc = crc32(&b[t0..t0 + TABLE_SECTORS as usize * SECTOR]);
        b[32..36].copy_from_slice(&tcrc.to_le_bytes());
        let hcrc = crc32(&b[0..60]);
        b[60..64].copy_from_slice(&hcrc.to_le_bytes());
        b
    }

    #[test]
    fn version_mismatch_and_bad_extents() {
        let mut s = store();
        s.create("a", 10).unwrap();
        s.create("b", 10).unwrap();
        let good = s.to_bytes();
        // future version (CRC recomputed so only the version differs)
        let mut b = good.clone();
        b[8..12].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            VolumeStore::from_bytes(&with_fixed_crcs(b)),
            Err(VolError::UnsupportedVersion(2))
        );
        let t0 = HEADER_SECTORS as usize * SECTOR;
        // overlapping extents: move b onto a
        let mut b = good.clone();
        b[t0 + ENTRY_LEN + 40..t0 + ENTRY_LEN + 48]
            .copy_from_slice(&(DATA_START + 5).to_le_bytes());
        assert_eq!(
            VolumeStore::from_bytes(&with_fixed_crcs(b)),
            Err(VolError::BadExtent)
        );
        // extent beyond the device
        let mut b = good.clone();
        b[t0 + 48..t0 + 56].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(
            VolumeStore::from_bytes(&with_fixed_crcs(b)),
            Err(VolError::BadExtent)
        );
        // extent inside the metadata area
        let mut b = good.clone();
        b[t0 + 40..t0 + 48].copy_from_slice(&1u64.to_le_bytes());
        assert_eq!(
            VolumeStore::from_bytes(&with_fixed_crcs(b)),
            Err(VolError::BadExtent)
        );
        // duplicate names
        let mut b = good.clone();
        let (n0, n1) = (t0 + 8, t0 + ENTRY_LEN + 8);
        let name: Vec<u8> = b[n0..n0 + NAME_LEN].to_vec();
        b[n1..n1 + NAME_LEN].copy_from_slice(&name);
        assert_eq!(
            VolumeStore::from_bytes(&with_fixed_crcs(b)),
            Err(VolError::BadName)
        );
    }

    #[test]
    fn blank_device_is_never_written_without_init() {
        let dev = RamDisk::new(4096);
        let Err((e, dev)) = VolDisk::open(dev) else {
            panic!("blank disk opened")
        };
        assert_eq!(e, VolError::NoHeader);
        // wrong serial: still untouched
        let Err((e, mut dev)) = VolDisk::init(dev, "SN1", "SN2") else {
            panic!("init with wrong serial")
        };
        assert_eq!(e, VolError::SerialMismatch);
        let mut s0 = [0u8; 512];
        dev.read(0, &mut s0).unwrap();
        assert_eq!(s0, [0u8; 512]);
        // correct serial formats it
        let Ok(mut d) = VolDisk::init(dev, "SN1", "SN1") else {
            panic!("init failed")
        };
        d.create("vol0", 64).unwrap();
        let dev = d.into_device();
        let Ok(d2) = VolDisk::open(dev) else {
            panic!("reopen failed")
        };
        assert_eq!(d2.store.find("vol0").unwrap().sectors, 64);
    }

    #[test]
    fn volume_backend_translates_and_bounds_checks() {
        let raw: SharedDev = alloc::sync::Arc::new(spin::Mutex::new(
            Box::new(RamDisk::new(4096)) as Box<dyn BlockBackend>
        ));
        let v1 = Volume {
            id: 1,
            name: "a".into(),
            start: 100,
            sectors: 8,
        };
        let v2 = Volume {
            id: 2,
            name: "b".into(),
            start: 108,
            sectors: 8,
        };
        let mut a = VolumeBackend::new(raw.clone(), &v1, false);
        let mut b = VolumeBackend::new(raw.clone(), &v2, true);
        a.write(7, &[0xAA; 512]).unwrap();
        let mut buf = [0u8; 512];
        b.read(0, &mut buf).unwrap();
        assert_eq!(buf, [0u8; 512]); // a's last sector did not bleed into b
        raw.lock().read(107, &mut buf).unwrap();
        assert_eq!(buf, [0xAA; 512]);
        assert_eq!(a.write(8, &[0; 512]), Err(BlockError::OutOfRange));
        assert_eq!(a.write(7, &[0; 1024]), Err(BlockError::OutOfRange));
        assert_eq!(a.read(u64::MAX, &mut buf), Err(BlockError::OutOfRange));
        assert_eq!(b.write(0, &[0; 512]), Err(BlockError::ReadOnly));
    }
}
