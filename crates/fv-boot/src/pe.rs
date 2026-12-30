//! Minimal PE32+ section table reader: the hypervisor maps its own image W^X using the
//! section characteristics of the PE it was loaded from.

pub const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const SCN_MEM_READ: u32 = 0x4000_0000;
pub const SCN_MEM_WRITE: u32 = 0x8000_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Section {
    /// RVA (relative to the image base)
    pub rva: u32,
    pub size: u32,
    pub flags: u32,
}

impl Section {
    pub fn exec(&self) -> bool {
        self.flags & SCN_MEM_EXECUTE != 0
    }
    pub fn write(&self) -> bool {
        self.flags & SCN_MEM_WRITE != 0
    }
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

/// Parse the section table from the start of a loaded image (`headers` must cover at
/// least the PE headers + section table). Calls `f` for each section; returns the count,
/// or `None` if the headers are malformed.
pub fn sections(headers: &[u8], mut f: impl FnMut(Section)) -> Option<usize> {
    if headers.get(0..2)? != b"MZ" {
        return None;
    }
    let pe = u32_at(headers, 0x3C)? as usize;
    if headers.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let nsec = u16_at(headers, pe + 6)? as usize;
    let opt_size = u16_at(headers, pe + 20)? as usize;
    let mut off = pe + 24 + opt_size;
    for _ in 0..nsec {
        let vsize = u32_at(headers, off + 8)?;
        let rva = u32_at(headers, off + 12)?;
        let raw = u32_at(headers, off + 16)?;
        let flags = u32_at(headers, off + 36)?;
        f(Section {
            rva,
            size: vsize.max(raw),
            flags,
        });
        off += 40;
    }
    Some(nsec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    fn image() -> Vec<u8> {
        let mut b = vec![0u8; 0x200];
        b[0] = b'M';
        b[1] = b'Z';
        b[0x3C] = 0x80;
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        b[0x80 + 6] = 2; // sections
        b[0x80 + 20] = 0xF0; // optional header size
        let s0 = 0x80 + 24 + 0xF0;
        let mut put = |o: usize, rva: u32, vs: u32, fl: u32| {
            b[o + 8..o + 12].copy_from_slice(&vs.to_le_bytes());
            b[o + 12..o + 16].copy_from_slice(&rva.to_le_bytes());
            b[o + 36..o + 40].copy_from_slice(&fl.to_le_bytes());
        };
        put(s0, 0x1000, 0x2345, SCN_MEM_EXECUTE | SCN_MEM_READ);
        put(s0 + 40, 0x4000, 0x100, SCN_MEM_READ | SCN_MEM_WRITE);
        b
    }

    #[test]
    fn reads_sections() {
        let img = image();
        let mut v = Vec::new();
        assert_eq!(sections(&img, |s| v.push(s)), Some(2));
        assert!(v[0].exec() && !v[0].write() && v[0].rva == 0x1000);
        assert!(!v[1].exec() && v[1].write());
    }

    #[test]
    fn rejects_garbage() {
        assert_eq!(sections(&[0u8; 64], |_| {}), None);
        assert_eq!(sections(b"MZ", |_| {}), None);
        let mut img = image();
        img.truncate(0x100); // section table cut off
        assert_eq!(sections(&img, |_| {}), None);
    }
}
