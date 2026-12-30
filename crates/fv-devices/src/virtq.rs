//! Split virtqueue processing over a [`GuestMemory`] (virtio 1.2 §2.7). Everything the guest
//! controls (ring indices, descriptor contents, addresses) is validated: malformed queues
//! produce a [`QueueError`], never a panic, an unbounded loop or an out-of-range access.
//!
//! No unchecked arithmetic on guest values here (ADR-035): the lint below makes clippy
//! (`cargo xtask clippy`, -D warnings) refuse a plain `+`/`*` that could overflow.
#![warn(clippy::arithmetic_side_effects)]

use fv_mm::{GuestMemError, GuestMemory};

/// `base + off` for a guest-chosen ring address: an overflow is an out-of-range access.
fn at(base: u64, off: u64) -> Result<u64, QueueError> {
    base.checked_add(off)
        .ok_or(QueueError::Memory(GuestMemError::OutOfRange))
}

pub const DESC_F_NEXT: u16 = 1;
pub const DESC_F_WRITE: u16 = 2;
pub const DESC_F_INDIRECT: u16 = 4;
pub const AVAIL_F_NO_INTERRUPT: u16 = 1;
pub const MAX_QUEUE_SIZE: u16 = 256;
/// Longest descriptor chain a device will walk.
pub const MAX_CHAIN: usize = 64;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum QueueError {
    NotReady,
    /// the guest published more buffers than the ring can hold
    AvailOverrun,
    BadDescriptorIndex(u16),
    /// chain longer than [`MAX_CHAIN`] or longer than the queue (a loop)
    ChainTooLong,
    /// indirect descriptors were not negotiated
    Indirect,
    /// device-readable descriptor after a device-writable one
    BadOrder,
    Memory(GuestMemError),
}

impl From<GuestMemError> for QueueError {
    fn from(e: GuestMemError) -> Self {
        QueueError::Memory(e)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Buf {
    pub addr: u64,
    pub len: u32,
    /// device-writable
    pub write: bool,
}

/// One popped descriptor chain.
#[derive(Debug, Clone, Copy)]
pub struct Chain {
    pub head: u16,
    pub n: usize,
    pub bufs: [Buf; MAX_CHAIN],
}

impl Chain {
    pub fn bufs(&self) -> &[Buf] {
        &self.bufs[..self.n]
    }
    pub fn readable_len(&self) -> u64 {
        self.bufs()
            .iter()
            .filter(|b| !b.write)
            .map(|b| b.len as u64)
            .sum()
    }
    pub fn writable_len(&self) -> u64 {
        self.bufs()
            .iter()
            .filter(|b| b.write)
            .map(|b| b.len as u64)
            .sum()
    }
    /// Copy the device-readable part (up to `out.len()` bytes) into `out`; returns the count.
    pub fn read_into(&self, mem: &dyn GuestMemory, out: &mut [u8]) -> Result<usize, QueueError> {
        let total = out.len();
        let mut rest = out;
        for b in self.bufs().iter().filter(|b| !b.write) {
            if rest.is_empty() {
                break;
            }
            let n = (b.len as usize).min(rest.len());
            let (now, later) = rest.split_at_mut(n);
            mem.read(b.addr, now)?;
            rest = later;
        }
        Ok(total.saturating_sub(rest.len()))
    }
    /// Copy `data` into the device-writable part; returns the bytes written (≤ capacity).
    pub fn write_from(&self, mem: &mut dyn GuestMemory, data: &[u8]) -> Result<usize, QueueError> {
        let mut rest = data;
        for b in self.bufs().iter().filter(|b| b.write) {
            if rest.is_empty() {
                break;
            }
            let n = (b.len as usize).min(rest.len());
            let (now, later) = rest.split_at(n);
            mem.write(b.addr, now)?;
            rest = later;
        }
        Ok(data.len().saturating_sub(rest.len()))
    }
}

#[derive(Debug, Clone, Default)]
pub struct Virtq {
    pub size: u16,
    pub ready: bool,
    pub desc: u64,
    pub avail: u64,
    pub used: u64,
    last_avail: u16,
    used_idx: u16,
}

impl Virtq {
    pub fn new() -> Self {
        Self::default()
    }

    /// A ready queue with the given ring addresses (tests, fuzzing).
    pub fn with_rings(size: u16, desc: u64, avail: u64, used: u64) -> Self {
        Virtq {
            size,
            ready: true,
            desc,
            avail,
            used,
            ..Default::default()
        }
    }

    pub fn reset(&mut self) {
        *self = Self::default();
    }

    pub fn last_avail(&self) -> u16 {
        self.last_avail
    }

    /// Is `size` a legal queue size (power of two, 1..=256)?
    pub fn valid_size(size: u16) -> bool {
        size != 0 && size <= MAX_QUEUE_SIZE && size.is_power_of_two()
    }

    /// Anything for the device to do?
    pub fn has_work(&self, mem: &dyn GuestMemory) -> Result<bool, QueueError> {
        if !self.ready {
            return Err(QueueError::NotReady);
        }
        let idx = read_u16(mem, at(self.avail, 2)?)?;
        Ok(idx != self.last_avail)
    }

    /// Take the next available chain, if any.
    pub fn pop(&mut self, mem: &dyn GuestMemory) -> Result<Option<Chain>, QueueError> {
        if !self.ready || !Self::valid_size(self.size) {
            return Err(QueueError::NotReady);
        }
        let avail_idx = read_u16(mem, at(self.avail, 2)?)?;
        let pending = avail_idx.wrapping_sub(self.last_avail);
        if pending == 0 {
            return Ok(None);
        }
        if pending > self.size {
            return Err(QueueError::AvailOverrun);
        }
        let slot = self
            .last_avail
            .checked_rem(self.size)
            .ok_or(QueueError::NotReady)?;
        // slot < size <= 256: the offset cannot overflow
        let head = read_u16(
            mem,
            at(self.avail, (slot as u64).wrapping_mul(2).wrapping_add(4))?,
        )?;
        let chain = self.walk(mem, head)?;
        self.last_avail = self.last_avail.wrapping_add(1);
        Ok(Some(chain))
    }

    fn walk(&self, mem: &dyn GuestMemory, head: u16) -> Result<Chain, QueueError> {
        let mut chain = Chain {
            head,
            n: 0,
            bufs: [Buf::default(); MAX_CHAIN],
        };
        let mut idx = head;
        let mut seen_write = false;
        loop {
            if idx >= self.size {
                return Err(QueueError::BadDescriptorIndex(idx));
            }
            if chain.n >= MAX_CHAIN || chain.n >= self.size as usize {
                return Err(QueueError::ChainTooLong);
            }
            let base = at(self.desc, 16 * idx as u64)?;
            let mut raw = [0u8; 16];
            mem.read(base, &mut raw)?;
            let addr = u64::from_le_bytes(raw[0..8].try_into().unwrap_or([0; 8]));
            let len = u32::from_le_bytes(raw[8..12].try_into().unwrap_or([0; 4]));
            let flags = u16::from_le_bytes([raw[12], raw[13]]);
            let next = u16::from_le_bytes([raw[14], raw[15]]);
            if flags & DESC_F_INDIRECT != 0 {
                return Err(QueueError::Indirect);
            }
            let write = flags & DESC_F_WRITE != 0;
            if seen_write && !write {
                return Err(QueueError::BadOrder);
            }
            seen_write |= write;
            // the buffer itself must lie inside guest memory
            let end = addr.checked_add(len as u64);
            if end.is_none_or(|e| e > mem.size()) {
                return Err(QueueError::Memory(GuestMemError::OutOfRange));
            }
            chain.bufs[chain.n] = Buf { addr, len, write };
            chain.n = chain.n.saturating_add(1); // < MAX_CHAIN, checked above
            if flags & DESC_F_NEXT == 0 {
                return Ok(chain);
            }
            idx = next;
        }
    }

    /// Publish a completed chain: `len` = bytes written into device-writable buffers.
    pub fn push_used(
        &mut self,
        mem: &mut dyn GuestMemory,
        head: u16,
        len: u32,
    ) -> Result<(), QueueError> {
        if !self.ready || !Self::valid_size(self.size) {
            return Err(QueueError::NotReady);
        }
        let slot = self
            .used_idx
            .checked_rem(self.size)
            .ok_or(QueueError::NotReady)?;
        // slot < size <= 256: the offset cannot overflow
        let e = at(self.used, (slot as u64).wrapping_mul(8).wrapping_add(4))?;
        mem.write_u32(e, head as u32)?;
        mem.write_u32(at(e, 4)?, len)?;
        self.used_idx = self.used_idx.wrapping_add(1);
        mem.write_u16(at(self.used, 2)?, self.used_idx)?;
        Ok(())
    }

    /// Should the device interrupt the driver for what it just published?
    pub fn wants_interrupt(&self, mem: &dyn GuestMemory) -> bool {
        match read_u16(mem, self.avail) {
            Ok(flags) => flags & AVAIL_F_NO_INTERRUPT == 0,
            Err(_) => true,
        }
    }
}

fn read_u16(mem: &dyn GuestMemory, gpa: u64) -> Result<u16, QueueError> {
    let mut b = [0u8; 2];
    mem.read(gpa, &mut b)?;
    Ok(u16::from_le_bytes(b))
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
pub mod testutil {
    //! A tiny driver-side helper to build queues in a `VecGuestMemory` for tests.
    use super::*;
    use fv_mm::VecGuestMemory;

    pub const DESC: u64 = 0x1000;
    pub const AVAIL: u64 = 0x2000;
    pub const USED: u64 = 0x3000;
    pub const DATA: u64 = 0x8000;

    pub fn setup(size: u16) -> (VecGuestMemory, Virtq) {
        let mem = VecGuestMemory::new(0x10_0000);
        let q = Virtq {
            size,
            ready: true,
            desc: DESC,
            avail: AVAIL,
            used: USED,
            ..Default::default()
        };
        (mem, q)
    }

    pub fn set_desc(m: &mut VecGuestMemory, i: u16, addr: u64, len: u32, flags: u16, next: u16) {
        let b = DESC + 16 * i as u64;
        m.write_u64(b, addr).unwrap();
        m.write_u32(b + 8, len).unwrap();
        m.write_u16(b + 12, flags).unwrap();
        m.write_u16(b + 14, next).unwrap();
    }

    /// Driver: publish chain `head` (slot = running counter `n`).
    pub fn publish(m: &mut VecGuestMemory, size: u16, n: u16, head: u16) {
        m.write_u16(AVAIL + 4 + 2 * (n % size) as u64, head)
            .unwrap();
        m.write_u16(AVAIL + 2, n.wrapping_add(1)).unwrap();
    }

    pub fn used_idx(m: &VecGuestMemory) -> u16 {
        let mut b = [0u8; 2];
        m.read(USED + 2, &mut b).unwrap();
        u16::from_le_bytes(b)
    }

    pub fn used_entry(m: &VecGuestMemory, size: u16, i: u16) -> (u32, u32) {
        let e = USED + 4 + 8 * (i % size) as u64;
        let mut a = [0u8; 4];
        let mut b = [0u8; 4];
        m.read(e, &mut a).unwrap();
        m.read(e + 4, &mut b).unwrap();
        (u32::from_le_bytes(a), u32::from_le_bytes(b))
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::testutil::*;
    use super::*;

    #[test]
    fn pops_a_three_descriptor_chain() {
        let (mut m, mut q) = setup(8);
        set_desc(&mut m, 0, DATA, 16, DESC_F_NEXT, 1);
        set_desc(&mut m, 1, DATA + 0x100, 512, DESC_F_NEXT | DESC_F_WRITE, 2);
        set_desc(&mut m, 2, DATA + 0x400, 1, DESC_F_WRITE, 0);
        assert!(q.pop(&m).unwrap().is_none());
        publish(&mut m, 8, 0, 0);
        let c = q.pop(&m).unwrap().unwrap();
        assert_eq!(c.head, 0);
        assert_eq!(c.n, 3);
        assert_eq!(c.readable_len(), 16);
        assert_eq!(c.writable_len(), 513);
        assert!(q.pop(&m).unwrap().is_none());
        q.push_used(&mut m, 0, 513).unwrap();
        assert_eq!(used_idx(&m), 1);
        assert_eq!(used_entry(&m, 8, 0), (0, 513));
    }

    #[test]
    fn descriptor_loop_is_detected() {
        let (mut m, mut q) = setup(4);
        set_desc(&mut m, 0, DATA, 8, DESC_F_NEXT, 1);
        set_desc(&mut m, 1, DATA, 8, DESC_F_NEXT, 0);
        publish(&mut m, 4, 0, 0);
        assert_eq!(q.pop(&m).unwrap_err(), QueueError::ChainTooLong);
    }

    #[test]
    fn hostile_queue_state_is_an_error() {
        let (mut m, mut q) = setup(4);
        // head index out of range
        publish(&mut m, 4, 0, 9);
        assert_eq!(q.pop(&m).unwrap_err(), QueueError::BadDescriptorIndex(9));
        // avail index far ahead of last_avail
        let (mut m, mut q) = setup(4);
        m.write_u16(AVAIL + 2, 100).unwrap();
        assert_eq!(q.pop(&m).unwrap_err(), QueueError::AvailOverrun);
        // buffer outside RAM
        let (mut m, mut q) = setup(4);
        set_desc(&mut m, 0, 0xFFFF_FFFF_FFFF_F000, 0x2000, 0, 0);
        publish(&mut m, 4, 0, 0);
        assert!(matches!(q.pop(&m), Err(QueueError::Memory(_))));
        // indirect not negotiated
        let (mut m, mut q) = setup(4);
        set_desc(&mut m, 0, DATA, 16, DESC_F_INDIRECT, 0);
        publish(&mut m, 4, 0, 0);
        assert_eq!(q.pop(&m).unwrap_err(), QueueError::Indirect);
        // readable after writable
        let (mut m, mut q) = setup(4);
        set_desc(&mut m, 0, DATA, 8, DESC_F_NEXT | DESC_F_WRITE, 1);
        set_desc(&mut m, 1, DATA, 8, 0, 0);
        publish(&mut m, 4, 0, 0);
        assert_eq!(q.pop(&m).unwrap_err(), QueueError::BadOrder);
        // ring in unmapped memory
        let mut q = Virtq {
            size: 4,
            ready: true,
            desc: 0xFFFF_0000,
            avail: 0xFFFF_1000,
            used: 0xFFFF_2000,
            ..Default::default()
        };
        let m = fv_mm::VecGuestMemory::new(0x1000);
        assert!(matches!(q.pop(&m), Err(QueueError::Memory(_))));
        // not ready / bad size
        let mut q = Virtq::new();
        assert_eq!(q.pop(&m).unwrap_err(), QueueError::NotReady);
    }

    #[test]
    fn index_wraparound() {
        let (mut m, mut q) = setup(2);
        set_desc(&mut m, 0, DATA, 4, 0, 0);
        q.last_avail = 65535;
        q.used_idx = 65535;
        m.write_u16(AVAIL + 4 + 2, 0).unwrap(); // slot 65535 % 2 = 1
        m.write_u16(AVAIL + 2, 0).unwrap();
        let c = q.pop(&m).unwrap().unwrap();
        q.push_used(&mut m, c.head, 0).unwrap();
        assert_eq!(used_idx(&m), 0);
        assert_eq!(q.last_avail(), 0);
    }

    #[test]
    fn chain_copy_helpers() {
        let (mut m, mut q) = setup(4);
        m.write(DATA, b"hello ").unwrap();
        m.write(DATA + 0x10, b"world").unwrap();
        set_desc(&mut m, 0, DATA, 6, DESC_F_NEXT, 1);
        set_desc(&mut m, 1, DATA + 0x10, 5, DESC_F_NEXT, 2);
        set_desc(&mut m, 2, DATA + 0x100, 4, DESC_F_NEXT | DESC_F_WRITE, 3);
        set_desc(&mut m, 3, DATA + 0x200, 4, DESC_F_WRITE, 0);
        publish(&mut m, 4, 0, 0);
        let c = q.pop(&m).unwrap().unwrap();
        let mut out = [0u8; 32];
        assert_eq!(c.read_into(&m, &mut out).unwrap(), 11);
        assert_eq!(&out[..11], b"hello world");
        assert_eq!(c.write_from(&mut m, b"abcdefghXX").unwrap(), 8);
        let mut r = [0u8; 4];
        m.read(DATA + 0x200, &mut r).unwrap();
        assert_eq!(&r, b"efgh");
    }

    #[test]
    fn interrupt_suppression_flag() {
        let (mut m, q) = setup(4);
        assert!(q.wants_interrupt(&m));
        m.write_u16(AVAIL, AVAIL_F_NO_INTERRUPT).unwrap();
        assert!(!q.wants_interrupt(&m));
    }

    #[test]
    fn rings_at_the_top_of_the_address_space_are_errors() {
        // B9: guest-chosen ring addresses near u64::MAX used to overflow (panic in debug builds)
        let (mut m, _) = setup(8);
        publish(&mut m, 8, 0, 1);
        let mut q = Virtq::with_rings(8, u64::MAX - 8, AVAIL, USED);
        assert!(q.pop(&m).is_err());
        let mut q = Virtq::with_rings(8, DESC, u64::MAX - 1, USED);
        assert!(q.pop(&m).is_err());
        assert!(q.has_work(&m).is_err());
        let mut q = Virtq::with_rings(8, DESC, AVAIL, u64::MAX - 2);
        assert!(q.push_used(&mut m, 0, 0).is_err());
    }
}
