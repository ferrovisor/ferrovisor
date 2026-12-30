//! Fixed-capacity byte ring with a stream offset (guest console output, ADR-027).
//!
//! The buffer grows on demand up to `cap` and then overwrites the oldest bytes, so a VM that
//! never prints costs nothing and a flooding VM costs at most `cap`. Readers address bytes by
//! stream offset (`0..total`); bytes before [`ByteRing::start`] are gone.

use alloc::vec::Vec;

pub struct ByteRing {
    buf: Vec<u8>,
    cap: usize,
    total: u64,
}

impl ByteRing {
    pub fn new(cap: usize) -> Self {
        ByteRing {
            buf: Vec::new(),
            cap,
            total: 0,
        }
    }

    pub fn cap(&self) -> usize {
        self.cap
    }

    /// Bytes ever written.
    pub fn total(&self) -> u64 {
        self.total
    }

    /// Oldest stream offset still stored.
    pub fn start(&self) -> u64 {
        self.total - self.buf.len() as u64
    }

    /// Bytes stored now (`<= cap`).
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn push(&mut self, b: u8) {
        if self.cap == 0 {
        } else if self.buf.len() < self.cap {
            self.buf.push(b);
        } else {
            let i = (self.total % self.cap as u64) as usize;
            self.buf[i] = b;
        }
        self.total += 1;
    }

    pub fn extend(&mut self, data: &[u8]) {
        for &b in data {
            self.push(b);
        }
    }

    /// Copy stored bytes from stream offset `offset` (raised to [`ByteRing::start`] if older)
    /// into `out`. Returns the offset actually read from and the number of bytes copied.
    pub fn read(&self, offset: u64, out: &mut [u8]) -> (u64, usize) {
        let from = offset.clamp(self.start(), self.total);
        let n = ((self.total - from) as usize).min(out.len());
        for (k, o) in out.iter_mut().take(n).enumerate() {
            *o = self.buf[self.index(from + k as u64)];
        }
        (from, n)
    }

    fn index(&self, off: u64) -> usize {
        if self.buf.len() < self.cap {
            off as usize // not wrapped yet: offset == index
        } else {
            (off % self.cap as u64) as usize
        }
    }

    /// The stored bytes, oldest first.
    pub fn to_vec(&self) -> Vec<u8> {
        let mut v = alloc::vec![0u8; self.buf.len()];
        let (_, n) = self.read(self.start(), &mut v);
        v.truncate(n);
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grows_lazily_then_wraps() {
        let mut r = ByteRing::new(4);
        assert!(r.is_empty());
        r.extend(b"ab");
        assert_eq!((r.len(), r.start(), r.total()), (2, 0, 2));
        assert_eq!(r.to_vec(), b"ab");
        r.extend(b"cdef");
        assert_eq!((r.len(), r.start(), r.total()), (4, 2, 6));
        assert_eq!(r.to_vec(), b"cdef");
        r.extend(b"ghij");
        assert_eq!(r.to_vec(), b"ghij");
        assert_eq!(r.start(), 6);
    }

    #[test]
    fn read_by_offset_reports_lost_bytes() {
        let mut r = ByteRing::new(4);
        r.extend(b"0123456789");
        let mut out = [0u8; 8];
        // offset 2 is gone: reading starts at 6
        assert_eq!(r.read(2, &mut out), (6, 4));
        assert_eq!(&out[..4], b"6789");
        assert_eq!(r.read(8, &mut out), (8, 2));
        assert_eq!(&out[..2], b"89");
        // at or past the end: nothing
        assert_eq!(r.read(10, &mut out), (10, 0));
        assert_eq!(r.read(99, &mut out), (10, 0));
        // short output buffer
        let mut two = [0u8; 2];
        assert_eq!(r.read(0, &mut two), (6, 2));
        assert_eq!(&two, b"67");
    }

    #[test]
    fn zero_capacity_only_counts() {
        let mut r = ByteRing::new(0);
        r.extend(b"abc");
        assert_eq!((r.len(), r.total(), r.start()), (0, 3, 3));
        assert_eq!(r.read(0, &mut [0u8; 4]), (3, 0));
    }
}
