//! Guest physical memory access, as a trait so builders (boot params, page tables,
//! virtqueues) are host-testable. Never panics on guest-controlled addresses.
// guest-controlled addresses: no unchecked arithmetic (ADR-035)
#![warn(clippy::arithmetic_side_effects)]

use alloc::vec::Vec;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum GuestMemError {
    OutOfRange,
}

pub trait GuestMemory {
    /// One past the highest guest RAM byte. RAM may have holes (`regions`); accesses that touch a
    /// hole fail with `OutOfRange`.
    fn size(&self) -> u64;
    /// The guest-physical ranges that are RAM (`(gpa, len)`, ascending).
    fn regions(&self) -> Vec<(u64, u64)> {
        alloc::vec![(0, self.size())]
    }
    fn read(&self, gpa: u64, buf: &mut [u8]) -> Result<(), GuestMemError>;
    fn write(&mut self, gpa: u64, data: &[u8]) -> Result<(), GuestMemError>;

    fn read_u64(&self, gpa: u64) -> Result<u64, GuestMemError> {
        let mut b = [0u8; 8];
        self.read(gpa, &mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn write_u64(&mut self, gpa: u64, v: u64) -> Result<(), GuestMemError> {
        self.write(gpa, &v.to_le_bytes())
    }
    fn write_u32(&mut self, gpa: u64, v: u32) -> Result<(), GuestMemError> {
        self.write(gpa, &v.to_le_bytes())
    }
    fn write_u16(&mut self, gpa: u64, v: u16) -> Result<(), GuestMemError> {
        self.write(gpa, &v.to_le_bytes())
    }
}

fn check(size: u64, gpa: u64, len: usize) -> Result<usize, GuestMemError> {
    let end = gpa
        .checked_add(len as u64)
        .ok_or(GuestMemError::OutOfRange)?;
    if end > size {
        return Err(GuestMemError::OutOfRange);
    }
    Ok(gpa as usize)
}

/// Heap-backed guest memory for host tests.
pub struct VecGuestMemory(pub Vec<u8>);

impl VecGuestMemory {
    pub fn new(size: usize) -> Self {
        Self(alloc::vec![0; size])
    }
}

impl GuestMemory for VecGuestMemory {
    fn size(&self) -> u64 {
        self.0.len() as u64
    }
    fn read(&self, gpa: u64, buf: &mut [u8]) -> Result<(), GuestMemError> {
        let o = check(self.size(), gpa, buf.len())?;
        let src = self.0.get(o..).and_then(|s| s.get(..buf.len()));
        buf.copy_from_slice(src.ok_or(GuestMemError::OutOfRange)?);
        Ok(())
    }
    fn write(&mut self, gpa: u64, data: &[u8]) -> Result<(), GuestMemError> {
        let o = check(self.size(), gpa, data.len())?;
        let dst = self.0.get_mut(o..).and_then(|s| s.get_mut(..data.len()));
        dst.ok_or(GuestMemError::OutOfRange)?.copy_from_slice(data);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_are_enforced() {
        let mut m = VecGuestMemory::new(4096);
        assert!(m.write_u64(4088, 7).is_ok());
        assert_eq!(m.read_u64(4088), Ok(7));
        assert_eq!(m.write_u64(4089, 7), Err(GuestMemError::OutOfRange));
        assert_eq!(m.read_u64(u64::MAX - 3), Err(GuestMemError::OutOfRange));
        let mut b = [0u8; 1];
        assert_eq!(m.read(4096, &mut b), Err(GuestMemError::OutOfRange));
    }
}
