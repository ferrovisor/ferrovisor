//! fv-logring — a text ring buffer inside a raw memory region that can survive a warm reset.
//!
//! Layout: a 64-byte header followed by `cap` data bytes. The header carries a magic, a version,
//! the boot sequence number, the data capacity and a checksum over those fixed fields; the
//! monotonically growing `written` counter is *not* covered by the checksum, so a crash in the
//! middle of an append never invalidates the log. Byte at stream offset `s` lives at
//! `HEADER + s % cap`. Pure logic: the hypervisor wraps the raw region (the only `unsafe`).
#![no_std]

pub const HEADER: usize = 64;
const MAGIC: u64 = u64::from_le_bytes(*b"FVLOGRNG");
const VERSION: u32 = 1;

const O_VERSION: usize = 8;
const O_BOOT: usize = 12;
const O_CAP: usize = 16;
const O_WRITTEN: usize = 24;
const O_SUM: usize = 32;
// crash bookkeeping (host failure policy): outside the checksum, like `written`, so that updating it
// in a dying machine never invalidates the log
const O_CRASHES: usize = 40;
const O_STATE: usize = 44;
/// Counters above this are garbage (a torn write or foreign data) and read as 0.
const CRASHES_SANE: u32 = 1000;

fn rd32(m: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([m[o], m[o + 1], m[o + 2], m[o + 3]])
}
fn rd64(m: &[u8], o: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&m[o..o + 8]);
    u64::from_le_bytes(b)
}
fn wr32(m: &mut [u8], o: usize, v: u32) {
    m[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn wr64(m: &mut [u8], o: usize, v: u64) {
    m[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

/// FNV-1a over the static header fields.
fn checksum(m: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in m[..O_WRITTEN].iter() {
        h = (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

pub struct Ring<'a> {
    mem: &'a mut [u8],
}

impl<'a> Ring<'a> {
    /// Format `mem` as an empty ring (needs room for the header and at least 64 data bytes).
    pub fn init(mem: &'a mut [u8], boot_seq: u32) -> Option<Ring<'a>> {
        if mem.len() < HEADER + 64 {
            return None;
        }
        mem[..HEADER].fill(0);
        let cap = (mem.len() - HEADER) as u64;
        wr64(mem, 0, MAGIC);
        wr32(mem, O_VERSION, VERSION);
        wr32(mem, O_BOOT, boot_seq);
        wr64(mem, O_CAP, cap);
        wr64(mem, O_WRITTEN, 0);
        let s = checksum(mem);
        wr64(mem, O_SUM, s);
        Some(Ring { mem })
    }

    /// Validate an existing ring (e.g. left by the previous boot).
    pub fn attach(mem: &'a mut [u8]) -> Option<Ring<'a>> {
        if mem.len() < HEADER + 64 || rd64(mem, 0) != MAGIC || rd32(mem, O_VERSION) != VERSION {
            return None;
        }
        if rd64(mem, O_CAP) != (mem.len() - HEADER) as u64 || rd64(mem, O_SUM) != checksum(mem) {
            return None;
        }
        Some(Ring { mem })
    }

    /// `(ended in a host crash, consecutive crashed boots including that one)`; garbage reads as
    /// `(false, 0)`.
    pub fn crash_state(&self) -> (bool, u32) {
        let (state, n) = (rd32(self.mem, O_STATE), rd32(self.mem, O_CRASHES));
        if state > 1 || n > CRASHES_SANE {
            return (false, 0);
        }
        (state == 1, n)
    }

    /// Record the crash bookkeeping: `crashed` = this boot ended in `fatal_stop`.
    pub fn set_crash_state(&mut self, crashed: bool, crashes: u32) {
        wr32(self.mem, O_CRASHES, crashes);
        wr32(self.mem, O_STATE, crashed as u32);
    }

    pub fn boot_seq(&self) -> u32 {
        rd32(self.mem, O_BOOT)
    }
    pub fn cap(&self) -> u64 {
        rd64(self.mem, O_CAP)
    }
    /// Total bytes ever appended (stream length).
    pub fn written(&self) -> u64 {
        rd64(self.mem, O_WRITTEN)
    }
    /// Lowest stream offset that is still in the buffer.
    pub fn oldest(&self) -> u64 {
        self.written().saturating_sub(self.cap())
    }

    pub fn append(&mut self, data: &[u8]) {
        let cap = self.cap();
        let start = self.written();
        // only the last `cap` bytes can matter; they keep their stream positions
        let skip = data.len().saturating_sub(cap as usize);
        for (w, &b) in (start + skip as u64..).zip(&data[skip..]) {
            self.mem[HEADER + (w % cap) as usize] = b;
        }
        wr64(self.mem, O_WRITTEN, start + data.len() as u64);
    }

    /// Copy bytes starting at stream offset `from` (clamped to the oldest retained byte) into
    /// `out`. Returns `(actual start offset, bytes copied)`.
    pub fn read(&self, from: u64, out: &mut [u8]) -> (u64, usize) {
        let (cap, written) = (self.cap(), self.written());
        let start = from.max(self.oldest()).min(written);
        let n = ((written - start) as usize).min(out.len());
        for (i, o) in out[..n].iter_mut().enumerate() {
            *o = self.mem[HEADER + ((start + i as u64) % cap) as usize];
        }
        (start, n)
    }
}

/// The last `FV-CRASH:` line of a log text (the crash record `fatal_stop` leaves), trimmed.
pub fn last_crash_line(text: &str) -> Option<&str> {
    text.lines()
        .rev()
        .find_map(|l| l.find("FV-CRASH:").map(|i| l[i..].trim_end()))
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec;
    use std::vec::Vec;

    fn all(r: &Ring) -> Vec<u8> {
        let mut v = vec![0u8; r.cap() as usize];
        let (_, n) = r.read(0, &mut v);
        v.truncate(n);
        v
    }

    #[test]
    fn append_and_read() {
        let mut m = vec![0u8; HEADER + 128];
        let mut r = Ring::init(&mut m, 7).unwrap();
        r.append(b"hello ");
        r.append(b"world");
        assert_eq!(all(&r), b"hello world");
        assert_eq!((r.boot_seq(), r.written(), r.oldest()), (7, 11, 0));
        let mut out = [0u8; 5];
        assert_eq!(r.read(6, &mut out), (6, 5));
        assert_eq!(&out, b"world");
    }

    #[test]
    fn wraps_and_keeps_the_tail() {
        let mut m = vec![0u8; HEADER + 64];
        let mut r = Ring::init(&mut m, 1).unwrap();
        for i in 0..40u8 {
            r.append(&[b'a' + i % 26, b'\n']);
        }
        assert_eq!(r.written(), 80);
        assert_eq!(r.oldest(), 16);
        let v = all(&r);
        assert_eq!(v.len(), 64);
        assert_eq!(v[0], b'a' + 8);
        // reading from before the oldest byte is clamped
        let mut out = [0u8; 4];
        assert_eq!(r.read(0, &mut out).0, 16);
        // one huge append keeps only the last `cap` bytes
        let big: Vec<u8> = (0..300u32).map(|i| i as u8).collect();
        r.append(&big);
        assert_eq!(r.written(), 380);
        assert_eq!(all(&r), &big[300 - 64..]);
    }

    #[test]
    fn attach_survives_and_rejects_garbage() {
        let mut m = vec![0u8; HEADER + 100];
        {
            let mut r = Ring::init(&mut m, 3).unwrap();
            r.append(b"previous boot");
        }
        let r = Ring::attach(&mut m).unwrap();
        assert_eq!(
            (r.boot_seq(), all(&r).as_slice()),
            (3, &b"previous boot"[..])
        );
        // a torn `written` counter does not invalidate the ring
        m[O_WRITTEN] ^= 0xFF;
        assert!(Ring::attach(&mut m).is_some());
        // corrupting a static field does
        m[O_BOOT] ^= 1;
        assert!(Ring::attach(&mut m).is_none());
        let mut junk = vec![0xAAu8; HEADER + 100];
        assert!(Ring::attach(&mut junk).is_none());
        let mut zero = vec![0u8; HEADER + 100];
        assert!(Ring::attach(&mut zero).is_none());
        assert!(Ring::init(&mut [0u8; 10], 1).is_none());
    }

    #[test]
    fn insane_written_counter_never_reads_out_of_bounds() {
        let mut m = vec![0u8; HEADER + 64];
        Ring::init(&mut m, 1).unwrap();
        wr64(&mut m, O_WRITTEN, u64::MAX - 3);
        let r = Ring::attach(&mut m).unwrap();
        let mut out = [0u8; 200];
        let (_, n) = r.read(0, &mut out);
        assert!(n <= 64);
    }

    #[test]
    fn crash_state_roundtrip_and_garbage() {
        let mut m = vec![0u8; HEADER + 64];
        let mut r = Ring::init(&mut m, 1).unwrap();
        assert_eq!(r.crash_state(), (false, 0));
        r.set_crash_state(true, 2);
        r.append(b"x");
        assert_eq!(r.crash_state(), (true, 2));
        // the counters survive attach and do not invalidate the ring
        let r = Ring::attach(&mut m).unwrap();
        assert_eq!(r.crash_state(), (true, 2));
        wr32(&mut m, O_CRASHES, 5_000_000);
        assert_eq!(Ring::attach(&mut m).unwrap().crash_state(), (false, 0));
        wr32(&mut m, O_CRASHES, 1);
        wr32(&mut m, O_STATE, 77);
        assert_eq!(Ring::attach(&mut m).unwrap().crash_state(), (false, 0));
        // `init` clears the bookkeeping of an older ring in the same memory
        let mut r = Ring::init(&mut m, 2).unwrap();
        assert_eq!(r.crash_state(), (false, 0));
        r.set_crash_state(false, 0);
    }

    #[test]
    fn finds_the_last_crash_line() {
        let t = "boot\n[1] cpu0 FV-CRASH: kind=panic cpu=0 old\nmore\n[2] cpu1 FV-CRASH: kind=watchdog cpu=1 new  \ntail\n";
        assert_eq!(
            last_crash_line(t),
            Some("FV-CRASH: kind=watchdog cpu=1 new")
        );
        assert_eq!(last_crash_line("nothing\nhere"), None);
    }
}
