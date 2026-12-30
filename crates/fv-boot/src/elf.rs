//! Minimal ELF64 reader for booting an uncompressed `vmlinux` directly (skips the bzImage
//! decompressor, which dominates boot time under nested virtualization — ADR-024).

use alloc::vec::Vec;

#[derive(Debug, PartialEq, Eq)]
pub enum ElfError {
    TooShort,
    NotElf,
    Unsupported,
    BadSegment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment {
    pub file_off: usize,
    pub file_size: usize,
    pub paddr: u64,
    pub mem_size: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Elf {
    /// physical entry point (`phys_startup_64` for a Linux vmlinux)
    pub entry: u64,
    pub segments: Vec<Segment>,
}

pub fn is_elf(b: &[u8]) -> bool {
    b.len() >= 4 && &b[..4] == b"\x7fELF"
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
fn u64_at(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

/// Parse program headers. Hostile input yields errors; all offsets/sizes are range-checked.
pub fn parse(b: &[u8]) -> Result<Elf, ElfError> {
    if b.len() < 64 {
        return Err(ElfError::TooShort);
    }
    if !is_elf(b) {
        return Err(ElfError::NotElf);
    }
    // 64-bit, little endian, x86-64
    if b[4] != 2 || b[5] != 1 || u16_at(b, 18) != Some(62) {
        return Err(ElfError::Unsupported);
    }
    let entry = u64_at(b, 24).ok_or(ElfError::TooShort)?;
    let phoff = u64_at(b, 32).ok_or(ElfError::TooShort)? as usize;
    let phentsize = u16_at(b, 54).ok_or(ElfError::TooShort)? as usize;
    let phnum = u16_at(b, 56).ok_or(ElfError::TooShort)? as usize;
    if phentsize < 56 || phnum == 0 || phnum > 64 {
        return Err(ElfError::Unsupported);
    }
    let mut segments = Vec::new();
    for i in 0..phnum {
        let o = phoff
            .checked_add(i * phentsize)
            .ok_or(ElfError::BadSegment)?;
        let ty = u32_at(b, o).ok_or(ElfError::TooShort)?;
        if ty != 1 {
            continue; // PT_LOAD only
        }
        let off = u64_at(b, o + 8).ok_or(ElfError::TooShort)? as usize;
        let paddr = u64_at(b, o + 24).ok_or(ElfError::TooShort)?;
        let filesz = u64_at(b, o + 32).ok_or(ElfError::TooShort)? as usize;
        let memsz = u64_at(b, o + 40).ok_or(ElfError::TooShort)?;
        if filesz as u64 > memsz
            || off.checked_add(filesz).is_none_or(|e| e > b.len())
            || paddr.checked_add(memsz).is_none()
        {
            return Err(ElfError::BadSegment);
        }
        if memsz > 0 {
            segments.push(Segment {
                file_off: off,
                file_size: filesz,
                paddr,
                mem_size: memsz,
            });
        }
    }
    if segments.is_empty() {
        return Err(ElfError::BadSegment);
    }
    // the entry point must lie inside a loaded segment
    if !segments
        .iter()
        .any(|s| entry >= s.paddr && entry < s.paddr + s.mem_size)
    {
        return Err(ElfError::BadSegment);
    }
    Ok(Elf { entry, segments })
}

#[cfg(test)]
pub fn synthetic(entry: u64, segs: &[(u64, &[u8], u64)]) -> Vec<u8> {
    // header (64) + one phdr (56) per segment + data
    let mut v = alloc::vec![0u8; 64 + 56 * segs.len()];
    v[0..4].copy_from_slice(b"\x7fELF");
    v[4] = 2;
    v[5] = 1;
    v[18..20].copy_from_slice(&62u16.to_le_bytes());
    v[24..32].copy_from_slice(&entry.to_le_bytes());
    v[32..40].copy_from_slice(&64u64.to_le_bytes());
    v[54..56].copy_from_slice(&56u16.to_le_bytes());
    v[56..58].copy_from_slice(&(segs.len() as u16).to_le_bytes());
    let mut data_off = v.len();
    let mut data = Vec::new();
    for (i, (paddr, bytes, memsz)) in segs.iter().enumerate() {
        let o = 64 + 56 * i;
        v[o..o + 4].copy_from_slice(&1u32.to_le_bytes());
        v[o + 8..o + 16].copy_from_slice(&(data_off as u64).to_le_bytes());
        v[o + 24..o + 32].copy_from_slice(&paddr.to_le_bytes());
        v[o + 32..o + 40].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
        v[o + 40..o + 48].copy_from_slice(&memsz.to_le_bytes());
        data.extend_from_slice(bytes);
        data_off += bytes.len();
    }
    v.extend_from_slice(&data);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_load_segments() {
        let img = synthetic(
            0x100_0000,
            &[
                (0x100_0000, &[1, 2, 3, 4], 0x1000),
                (0x200_0000, &[9; 8], 8),
            ],
        );
        let e = parse(&img).unwrap();
        assert_eq!(e.entry, 0x100_0000);
        assert_eq!(e.segments.len(), 2);
        assert_eq!(e.segments[0].mem_size, 0x1000);
        assert_eq!(
            &img[e.segments[1].file_off..e.segments[1].file_off + 8],
            &[9; 8]
        );
    }

    #[test]
    fn hostile_input_is_rejected() {
        assert_eq!(parse(&[0; 10]), Err(ElfError::TooShort));
        assert_eq!(parse(&[0; 100]), Err(ElfError::NotElf));
        let good = synthetic(0x100_0000, &[(0x100_0000, &[1; 16], 16)]);
        // truncated data
        assert!(parse(&good[..good.len() - 4]).is_err());
        // entry outside every segment
        let bad_entry = synthetic(0x5000, &[(0x100_0000, &[1; 16], 16)]);
        assert_eq!(parse(&bad_entry), Err(ElfError::BadSegment));
        // 32-bit / wrong machine
        let mut w = good.clone();
        w[4] = 1;
        assert_eq!(parse(&w), Err(ElfError::Unsupported));
        let mut w = good.clone();
        w[18] = 3;
        assert_eq!(parse(&w), Err(ElfError::Unsupported));
        // absurd phnum / phentsize
        let mut w = good.clone();
        w[56] = 0xFF;
        assert!(parse(&w).is_err());
        let mut w = good.clone();
        w[54] = 8;
        assert!(parse(&w).is_err());
        // filesz > memsz, huge offsets
        let mut w = good.clone();
        w[64 + 40..64 + 48].copy_from_slice(&1u64.to_le_bytes());
        assert_eq!(parse(&w), Err(ElfError::BadSegment));
        let mut w = good;
        w[64 + 8..64 + 16].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(parse(&w).is_err());
    }
}
