//! virtio-blk (device id 2, virtio 1.2 §5.2) over a [`BlockBackend`].

use crate::virtio::{VirtioDevice, F_VERSION_1, ID_BLK};
use crate::virtq::{Chain, QueueError, Virtq};
use alloc::boxed::Box;
use fv_block::{BlockBackend, BlockError, SECTOR};
use fv_mm::GuestMemory;

pub const F_SIZE_MAX: u64 = 1 << 1;
pub const F_SEG_MAX: u64 = 1 << 2;
pub const F_RO: u64 = 1 << 5;
pub const F_BLK_SIZE: u64 = 1 << 6;
pub const F_FLUSH: u64 = 1 << 9;

pub const T_IN: u32 = 0;
pub const T_OUT: u32 = 1;
pub const T_FLUSH: u32 = 4;
pub const T_GET_ID: u32 = 8;

pub const S_OK: u8 = 0;
pub const S_IOERR: u8 = 1;
pub const S_UNSUPP: u8 = 2;

/// Maximum data descriptors per request we advertise (chain limit minus header and status).
pub const SEG_MAX: u32 = (crate::virtq::MAX_CHAIN - 2) as u32;
/// Largest data segment we advertise (`size_max`); with [`SEG_MAX`] it bounds a request to
/// [`REQ_MAX`] bytes, so one request is a bounded amount of polled I/O (ADR-034).
pub const SIZE_MAX: u32 = 16 << 10;
/// Larger requests are refused with an I/O error (a driver honouring the config never sends one).
pub const REQ_MAX: u64 = SEG_MAX as u64 * SIZE_MAX as u64;
const CHUNK: usize = 4096;

pub struct VirtioBlk {
    backend: Box<dyn BlockBackend>,
    id: [u8; 20],
    pub reads: u64,
    pub writes: u64,
    pub flushes: u64,
    pub errors: u64,
}

impl VirtioBlk {
    pub fn new(backend: Box<dyn BlockBackend>) -> Self {
        let mut id = [0u8; 20];
        id[..8].copy_from_slice(b"fv-blk-0");
        VirtioBlk {
            backend,
            id,
            reads: 0,
            writes: 0,
            flushes: 0,
            errors: 0,
        }
    }

    pub fn backend_mut(&mut self) -> &mut dyn BlockBackend {
        &mut *self.backend
    }

    /// Execute one request chain; returns (status, bytes written to the guest).
    fn handle(&mut self, c: &Chain, mem: &mut dyn GuestMemory) -> Result<(u8, u32), QueueError> {
        let bufs = c.bufs();
        // header (16 readable bytes) .. data .. status (1 writable byte, the very last byte)
        if bufs.len() < 2 || c.readable_len() < 16 {
            return Ok((S_IOERR, 0)); // malformed: nothing sensible to report where
        }
        let mut hdr = [0u8; 16];
        let n = c.read_into(mem, &mut hdr)?;
        if n < 16 || bufs[0].write {
            return Ok((S_IOERR, 0));
        }
        let ty = u32::from_le_bytes(hdr[0..4].try_into().unwrap_or([0; 4]));
        let sector = u64::from_le_bytes(hdr[8..16].try_into().unwrap_or([0; 8]));
        let last = bufs[bufs.len() - 1];
        if !last.write || last.len < 1 {
            return Ok((S_IOERR, 0));
        }
        let status_addr = last.addr + last.len as u64 - 1;
        // data buffers: everything between the header buffer and the status byte
        let mut data_arr = [crate::virtq::Buf::default(); crate::virtq::MAX_CHAIN];
        let mut nd = bufs.len() - 1;
        data_arr[..nd].copy_from_slice(&bufs[1..]);
        data_arr[nd - 1].len -= 1; // the status byte is not data
        if data_arr[nd - 1].len == 0 {
            nd -= 1;
        }
        let data = &data_arr[..nd];
        if data.iter().map(|b| b.len as u64).sum::<u64>() > REQ_MAX {
            mem.write(status_addr, &[S_IOERR])?;
            return Ok((S_IOERR, 1));
        }
        let mut written = 0u32;
        let status = match ty {
            T_IN => {
                self.reads += 1;
                self.rw(mem, data, sector, false, &mut written)
            }
            T_OUT => {
                self.writes += 1;
                self.rw(mem, data, sector, true, &mut written)
            }
            T_FLUSH => {
                self.flushes += 1;
                match self.backend.flush() {
                    Ok(()) => S_OK,
                    Err(_) => S_IOERR,
                }
            }
            T_GET_ID => {
                let mut w = 0;
                for b in data.iter().filter(|b| b.write) {
                    let n = (b.len as usize).min(self.id.len() - w);
                    if n == 0 {
                        break;
                    }
                    mem.write(b.addr, &self.id[w..w + n])?;
                    w += n;
                }
                written = w as u32;
                S_OK
            }
            _ => S_UNSUPP,
        };
        if status != S_OK {
            self.errors += 1;
        }
        mem.write(status_addr, &[status])?;
        Ok((status, written + 1))
    }

    fn rw(
        &mut self,
        mem: &mut dyn GuestMemory,
        data: &[crate::virtq::Buf],
        mut sector: u64,
        write: bool,
        written: &mut u32,
    ) -> u8 {
        let mut tmp = [0u8; CHUNK];
        for b in data.iter() {
            let len = b.len as usize;
            // direction check: reads fill device-writable buffers, writes consume readable ones
            if b.write == write {
                return S_IOERR;
            }
            let mut off = 0usize;
            while off < len {
                let n = (len - off).min(CHUNK);
                if !n.is_multiple_of(SECTOR) {
                    return S_IOERR;
                }
                let addr = b.addr + off as u64;
                let r: Result<(), BlockError> = if write {
                    if mem.read(addr, &mut tmp[..n]).is_err() {
                        return S_IOERR;
                    }
                    self.backend.write(sector, &tmp[..n])
                } else {
                    let r = self.backend.read(sector, &mut tmp[..n]);
                    if r.is_ok() && mem.write(addr, &tmp[..n]).is_err() {
                        return S_IOERR;
                    }
                    r
                };
                if r.is_err() {
                    return S_IOERR;
                }
                if !write {
                    *written += n as u32;
                }
                sector += (n / SECTOR) as u64;
                off += n;
            }
        }
        S_OK
    }
}

impl VirtioDevice for VirtioBlk {
    fn device_id(&self) -> u32 {
        ID_BLK
    }
    fn as_any(&mut self) -> &mut dyn core::any::Any {
        self
    }
    fn features(&self) -> u64 {
        F_VERSION_1
            | F_SIZE_MAX
            | F_SEG_MAX
            | F_BLK_SIZE
            | F_FLUSH
            | if self.backend.read_only() { F_RO } else { 0 }
    }
    fn num_queues(&self) -> usize {
        1
    }
    fn queue_max(&self, _: usize) -> u16 {
        128
    }
    fn config_read(&self, off: u64, out: &mut [u8]) {
        let mut cfg = [0u8; 24];
        cfg[0..8].copy_from_slice(&self.backend.sectors().to_le_bytes());
        cfg[8..12].copy_from_slice(&SIZE_MAX.to_le_bytes());
        cfg[12..16].copy_from_slice(&SEG_MAX.to_le_bytes());
        cfg[20..24].copy_from_slice(&(SECTOR as u32).to_le_bytes());
        for (i, o) in out.iter_mut().enumerate() {
            *o = cfg.get(off as usize + i).copied().unwrap_or(0);
        }
    }
    fn notify(
        &mut self,
        _q: usize,
        queues: &mut [Virtq],
        mem: &mut dyn GuestMemory,
    ) -> Result<bool, QueueError> {
        let mut any = false;
        // B10: at most NOTIFY_BUDGET_BYTES of data (at least one request) per notify
        let mut bytes = 0u64;
        for _ in 0..crate::virtio::NOTIFY_BUDGET_CHAINS {
            if bytes >= crate::virtio::NOTIFY_BUDGET_BYTES as u64 {
                break;
            }
            let Some(c) = queues[0].pop(mem)? else { break };
            bytes += c.bufs().iter().map(|b| b.len as u64).sum::<u64>();
            let (_, len) = self.handle(&c, mem)?;
            queues[0].push_used(mem, c.head, len)?;
            any = true;
        }
        Ok(any && queues[0].wants_interrupt(mem))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtq::testutil::*;
    use crate::virtq::{DESC_F_NEXT, DESC_F_WRITE};
    use alloc::vec::Vec;
    use fv_block::{RamDisk, SliceDisk};

    fn q() -> Vec<Virtq> {
        std::vec![Virtq::with_rings(8, DESC, AVAIL, USED)]
    }

    /// Build header/data/status chain at descriptors 0..3 and publish it as request `n`.
    fn request(
        m: &mut fv_mm::VecGuestMemory,
        n: u16,
        ty: u32,
        sector: u64,
        data_len: u32,
        data_write: bool,
    ) {
        let h = DATA;
        let d = DATA + 0x1000;
        let s = DATA + 0x8000;
        m.write_u32(h, ty).unwrap();
        m.write_u32(h + 4, 0).unwrap();
        m.write_u64(h + 8, sector).unwrap();
        let base = (n % 2) * 3;
        set_desc(m, base, h, 16, DESC_F_NEXT, base + 1);
        if data_len > 0 {
            set_desc(
                m,
                base + 1,
                d,
                data_len,
                DESC_F_NEXT | if data_write { DESC_F_WRITE } else { 0 },
                base + 2,
            );
            set_desc(m, base + 2, s, 1, DESC_F_WRITE, 0);
        } else {
            set_desc(m, base + 1, s, 1, DESC_F_WRITE, 0);
        }
        publish(m, 8, n, base);
    }

    fn status_of(m: &fv_mm::VecGuestMemory) -> u8 {
        let mut b = [0u8; 1];
        m.read(DATA + 0x8000, &mut b).unwrap();
        b[0]
    }

    #[test]
    fn write_then_read_back() {
        let mut d = VirtioBlk::new(Box::new(RamDisk::new(16)));
        let (mut m, _) = setup(8);
        let mut qs = q();
        let pat: Vec<u8> = (0..1024u32).map(|i| (i * 7) as u8).collect();
        m.write(DATA + 0x1000, &pat).unwrap();
        request(&mut m, 0, T_OUT, 4, 1024, false);
        assert!(d.notify(0, &mut qs, &mut m).unwrap());
        assert_eq!(status_of(&m), S_OK);
        m.write(DATA + 0x1000, &[0; 1024]).unwrap();
        request(&mut m, 1, T_IN, 4, 1024, true);
        d.notify(0, &mut qs, &mut m).unwrap();
        assert_eq!(status_of(&m), S_OK);
        let mut r = std::vec![0u8; 1024];
        m.read(DATA + 0x1000, &mut r).unwrap();
        assert_eq!(r, pat);
        assert_eq!(used_entry(&m, 8, 1), (3, 1025));
    }

    #[test]
    fn out_of_range_and_unaligned_requests_fail_cleanly() {
        let mut d = VirtioBlk::new(Box::new(RamDisk::new(4)));
        let (mut m, _) = setup(8);
        let mut qs = q();
        request(&mut m, 0, T_IN, 3, 1024, true); // sector 3 + 2 > 4
        d.notify(0, &mut qs, &mut m).unwrap();
        assert_eq!(status_of(&m), S_IOERR);
        request(&mut m, 1, T_IN, u64::MAX - 1, 512, true);
        d.notify(0, &mut qs, &mut m).unwrap();
        assert_eq!(status_of(&m), S_IOERR);
        request(&mut m, 2, T_IN, 0, 100, true); // not a sector multiple
        d.notify(0, &mut qs, &mut m).unwrap();
        assert_eq!(status_of(&m), S_IOERR);
        request(&mut m, 3, 77, 0, 0, false); // unknown type
        d.notify(0, &mut qs, &mut m).unwrap();
        assert_eq!(status_of(&m), S_UNSUPP);
        assert_eq!(d.errors, 4);
    }

    #[test]
    fn wrong_direction_is_an_error() {
        let mut d = VirtioBlk::new(Box::new(RamDisk::new(4)));
        let (mut m, _) = setup(8);
        let mut qs = q();
        request(&mut m, 0, T_IN, 0, 512, false); // read into a device-readable buffer
        d.notify(0, &mut qs, &mut m).unwrap();
        assert_eq!(status_of(&m), S_IOERR);
    }

    #[test]
    fn read_only_backend() {
        static IMG: [u8; 2048] = [0x5A; 2048];
        let mut d = VirtioBlk::new(Box::new(SliceDisk::new(&IMG)));
        assert_ne!(d.features() & F_RO, 0);
        let (mut m, _) = setup(8);
        let mut qs = q();
        request(&mut m, 0, T_OUT, 0, 512, false);
        d.notify(0, &mut qs, &mut m).unwrap();
        assert_eq!(status_of(&m), S_IOERR);
        request(&mut m, 1, T_IN, 1, 512, true);
        d.notify(0, &mut qs, &mut m).unwrap();
        assert_eq!(status_of(&m), S_OK);
        let mut b = [0u8; 1];
        m.read(DATA + 0x1000, &mut b).unwrap();
        assert_eq!(b[0], 0x5A);
    }

    #[test]
    fn flush_and_config_space() {
        let mut d = VirtioBlk::new(Box::new(RamDisk::new(100)));
        let mut cap = [0u8; 8];
        d.config_read(0, &mut cap);
        assert_eq!(u64::from_le_bytes(cap), 100);
        let mut sm = [0u8; 4];
        d.config_read(12, &mut sm);
        assert_eq!(u32::from_le_bytes(sm), SEG_MAX);
        d.config_read(1000, &mut sm);
        assert_eq!(sm, [0; 4]);
        let (mut m, _) = setup(8);
        let mut qs = q();
        request(&mut m, 0, T_FLUSH, 0, 0, false);
        d.notify(0, &mut qs, &mut m).unwrap();
        assert_eq!(status_of(&m), S_OK);
        assert_eq!(d.flushes, 1);
    }

    #[test]
    fn malformed_requests_do_not_panic() {
        let mut d = VirtioBlk::new(Box::new(RamDisk::new(4)));
        let (mut m, _) = setup(8);
        let mut qs = q();
        // single-descriptor chain
        set_desc(&mut m, 0, DATA, 4, 0, 0);
        publish(&mut m, 8, 0, 0);
        assert!(d.notify(0, &mut qs, &mut m).unwrap());
        // header marked device-writable
        set_desc(&mut m, 1, DATA, 16, DESC_F_WRITE | DESC_F_NEXT, 2);
        set_desc(&mut m, 2, DATA + 0x100, 1, DESC_F_WRITE, 0);
        publish(&mut m, 8, 1, 1);
        assert!(d.notify(0, &mut qs, &mut m).unwrap());
    }

    #[test]
    fn requests_are_size_limited_and_batched() {
        use crate::virtq::DESC_F_NEXT;
        // a request larger than REQ_MAX is refused without any I/O
        let mut m = fv_mm::VecGuestMemory::new(0x20_0000);
        let mut qs = q();
        let mut d = VirtioBlk::new(Box::new(RamDisk::new(64)));
        m.write_u32(DATA, T_IN).unwrap();
        set_desc(&mut m, 0, DATA, 16, DESC_F_NEXT, 1);
        set_desc(
            &mut m,
            1,
            DATA + 0x1000,
            (REQ_MAX + 512) as u32,
            DESC_F_NEXT | DESC_F_WRITE,
            2,
        );
        set_desc(&mut m, 2, DATA + 0x8000, 1, DESC_F_WRITE, 0);
        publish(&mut m, 8, 0, 0);
        d.notify(0, &mut qs, &mut m).unwrap();
        let mut st = [0u8];
        m.read(DATA + 0x8000, &mut st).unwrap();
        assert_eq!(st[0], S_IOERR);
        assert_eq!(d.reads, 0);
        // the advertised limits allow at most REQ_MAX per request
        let mut cfg = [0u8; 16];
        d.config_read(0, &mut cfg);
        let size_max = u32::from_le_bytes(cfg[8..12].try_into().unwrap()) as u64;
        let seg_max = u32::from_le_bytes(cfg[12..16].try_into().unwrap()) as u64;
        assert!(d.features() & F_SIZE_MAX != 0 && size_max * seg_max <= REQ_MAX);
    }
}
