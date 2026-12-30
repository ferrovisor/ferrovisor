//! NVMe 1.4 register layout, command construction, completion decoding, queue arithmetic and
//! PRP construction. No MMIO, no DMA memory: the caller supplies both.

use alloc::vec::Vec;

// controller registers (NVMe 1.4 §3.1)
pub const REG_CAP: usize = 0x00;
pub const REG_VS: usize = 0x08;
pub const REG_INTMS: usize = 0x0C;
pub const REG_CC: usize = 0x14;
pub const REG_CSTS: usize = 0x1C;
pub const REG_AQA: usize = 0x24;
pub const REG_ASQ: usize = 0x28;
pub const REG_ACQ: usize = 0x30;
pub const DOORBELLS: usize = 0x1000;

pub const CC_EN: u32 = 1;
pub const CSTS_RDY: u32 = 1;
pub const CSTS_CFS: u32 = 1 << 1;

pub const PAGE: u64 = 4096;
pub const SQE_SIZE: usize = 64;
pub const CQE_SIZE: usize = 16;

// admin opcodes
pub const ADMIN_DELETE_SQ: u8 = 0x00;
pub const ADMIN_CREATE_SQ: u8 = 0x01;
pub const ADMIN_DELETE_CQ: u8 = 0x04;
pub const ADMIN_CREATE_CQ: u8 = 0x05;
pub const ADMIN_IDENTIFY: u8 = 0x06;
pub const ADMIN_SET_FEATURES: u8 = 0x09;
// I/O opcodes
pub const IO_FLUSH: u8 = 0x00;
pub const IO_WRITE: u8 = 0x01;
pub const IO_READ: u8 = 0x02;

pub const FEAT_NUM_QUEUES: u8 = 0x07;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cap {
    /// maximum queue entries supported (0's based value + 1)
    pub max_queue_entries: u32,
    pub contiguous_required: bool,
    /// worst-case ready timeout in milliseconds
    pub timeout_ms: u32,
    /// doorbell stride in bytes
    pub doorbell_stride: usize,
    /// NVM command set supported
    pub nvm_css: bool,
    /// smallest / largest memory page size in bytes
    pub mpsmin: u64,
    pub mpsmax: u64,
}

impl Cap {
    pub fn decode(cap: u64) -> Cap {
        Cap {
            max_queue_entries: (cap & 0xFFFF) as u32 + 1,
            contiguous_required: cap >> 16 & 1 != 0,
            timeout_ms: ((cap >> 24 & 0xFF) as u32 + 1) * 500,
            doorbell_stride: 4 << (cap >> 32 & 0xF),
            nvm_css: cap >> 37 & 1 != 0,
            mpsmin: 4096u64 << (cap >> 48 & 0xF),
            mpsmax: 4096u64 << (cap >> 52 & 0xF),
        }
    }

    /// Byte offset of the SQ tail doorbell of queue `qid`; the CQ head doorbell follows by one stride.
    pub fn sq_doorbell(&self, qid: u16) -> usize {
        DOORBELLS + 2 * qid as usize * self.doorbell_stride
    }
    pub fn cq_doorbell(&self, qid: u16) -> usize {
        DOORBELLS + (2 * qid as usize + 1) * self.doorbell_stride
    }
}

/// CC for: enabled, NVM command set, 4 KiB pages, round-robin, SQE 64 B (6), CQE 16 B (4).
pub fn cc_enable() -> u32 {
    CC_EN | (6 << 16) | (4 << 20)
}

/// A 64-byte submission queue entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Sqe {
    pub opcode: u8,
    pub cid: u16,
    pub nsid: u32,
    pub prp1: u64,
    pub prp2: u64,
    pub cdw10: u32,
    pub cdw11: u32,
    pub cdw12: u32,
}

impl Sqe {
    pub fn to_bytes(&self) -> [u8; SQE_SIZE] {
        let mut b = [0u8; SQE_SIZE];
        b[0] = self.opcode;
        b[2..4].copy_from_slice(&self.cid.to_le_bytes());
        b[4..8].copy_from_slice(&self.nsid.to_le_bytes());
        b[24..32].copy_from_slice(&self.prp1.to_le_bytes());
        b[32..40].copy_from_slice(&self.prp2.to_le_bytes());
        b[40..44].copy_from_slice(&self.cdw10.to_le_bytes());
        b[44..48].copy_from_slice(&self.cdw11.to_le_bytes());
        b[48..52].copy_from_slice(&self.cdw12.to_le_bytes());
        b
    }

    /// Identify: `cns` 1 = controller, 0 = namespace `nsid`.
    pub fn identify(cid: u16, nsid: u32, cns: u32, buf: u64) -> Sqe {
        Sqe {
            opcode: ADMIN_IDENTIFY,
            cid,
            nsid,
            prp1: buf,
            cdw10: cns,
            ..Default::default()
        }
    }
    pub fn set_num_queues(cid: u16, sq: u16, cq: u16) -> Sqe {
        Sqe {
            opcode: ADMIN_SET_FEATURES,
            cid,
            cdw10: FEAT_NUM_QUEUES as u32,
            cdw11: ((cq as u32 - 1) << 16) | (sq as u32 - 1),
            ..Default::default()
        }
    }
    /// Physically contiguous CQ, interrupts disabled (polling).
    pub fn create_cq(cid: u16, qid: u16, entries: u16, base: u64) -> Sqe {
        Sqe {
            opcode: ADMIN_CREATE_CQ,
            cid,
            prp1: base,
            cdw10: ((entries as u32 - 1) << 16) | qid as u32,
            cdw11: 1, // PC, IEN = 0
            ..Default::default()
        }
    }
    pub fn create_sq(cid: u16, qid: u16, entries: u16, base: u64, cqid: u16) -> Sqe {
        Sqe {
            opcode: ADMIN_CREATE_SQ,
            cid,
            prp1: base,
            cdw10: ((entries as u32 - 1) << 16) | qid as u32,
            cdw11: ((cqid as u32) << 16) | 1, // PC
            ..Default::default()
        }
    }
    pub fn rw(
        write: bool,
        cid: u16,
        nsid: u32,
        lba: u64,
        blocks: u32,
        prp1: u64,
        prp2: u64,
    ) -> Sqe {
        Sqe {
            opcode: if write { IO_WRITE } else { IO_READ },
            cid,
            nsid,
            prp1,
            prp2,
            cdw10: lba as u32,
            cdw11: (lba >> 32) as u32,
            cdw12: blocks - 1, // 0's based
        }
    }
    pub fn flush(cid: u16, nsid: u32) -> Sqe {
        Sqe {
            opcode: IO_FLUSH,
            cid,
            nsid,
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cqe {
    pub dw0: u32,
    pub sq_head: u16,
    pub sq_id: u16,
    pub cid: u16,
    pub phase: bool,
    /// status code type (3 bits) and status code (8 bits); 0/0 = success
    pub sct: u8,
    pub sc: u8,
}

impl Cqe {
    pub fn parse(b: &[u8; CQE_SIZE]) -> Cqe {
        let st = u16::from_le_bytes([b[14], b[15]]);
        Cqe {
            dw0: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            sq_head: u16::from_le_bytes([b[8], b[9]]),
            sq_id: u16::from_le_bytes([b[10], b[11]]),
            cid: u16::from_le_bytes([b[12], b[13]]),
            phase: st & 1 != 0,
            sc: (st >> 1) as u8,
            sct: ((st >> 9) & 7) as u8,
        }
    }
    pub fn ok(&self) -> bool {
        self.sct == 0 && self.sc == 0
    }
}

/// Ring pointers of one SQ/CQ pair (no memory: the caller writes the entry at `sq_tail`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueState {
    pub depth: u16,
    pub sq_tail: u16,
    pub sq_head: u16,
    pub cq_head: u16,
    pub phase: bool,
}

impl QueueState {
    pub fn new(depth: u16) -> Self {
        QueueState {
            depth,
            sq_tail: 0,
            sq_head: 0,
            cq_head: 0,
            phase: true,
        }
    }
    pub fn sq_full(&self) -> bool {
        (self.sq_tail + 1) % self.depth == self.sq_head
    }
    /// Slot for the next command; advances the tail. `None` if the ring is full.
    pub fn push(&mut self) -> Option<u16> {
        if self.sq_full() {
            return None;
        }
        let slot = self.sq_tail;
        self.sq_tail = (self.sq_tail + 1) % self.depth;
        Some(slot)
    }
    /// Is the CQE at `cq_head` new (its phase tag matches)?
    pub fn is_new(&self, cqe: &Cqe) -> bool {
        cqe.phase == self.phase
    }
    /// Consume the CQE at `cq_head`.
    pub fn pop(&mut self, cqe: &Cqe) {
        self.sq_head = cqe.sq_head % self.depth;
        self.cq_head += 1;
        if self.cq_head == self.depth {
            self.cq_head = 0;
            self.phase = !self.phase;
        }
    }
}

/// PRP plan for a physically contiguous buffer `[addr, addr+len)` (NVMe 1.4 §4.3): the pages
/// after the first one, which go into PRP2 (one page) or a PRP list (more than one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrpPlan {
    pub prp1: u64,
    /// addresses of the 2nd.. pages (all page aligned)
    pub rest: Vec<u64>,
}

pub fn plan_prps(addr: u64, len: usize) -> PrpPlan {
    let first_len = (PAGE - (addr & (PAGE - 1))) as usize;
    let mut rest = Vec::new();
    if len > first_len {
        let mut a = (addr & !(PAGE - 1)) + PAGE;
        let mut left = len - first_len;
        while left > 0 {
            rest.push(a);
            a += PAGE;
            left = left.saturating_sub(PAGE as usize);
        }
    }
    PrpPlan { prp1: addr, rest }
}

/// PRP2 value plus `(list page address, entries)` to write.
pub type PrpLists = (u64, Vec<(u64, Vec<u64>)>);

/// Entries per PRP list page; the last one chains to the next list page when more follow.
pub const PRP_LIST_ENTRIES: usize = (PAGE / 8) as usize;

impl PrpPlan {
    /// Number of 4 KiB PRP list pages needed (0 when PRP2 holds the single remaining page).
    pub fn list_pages(&self) -> usize {
        let n = self.rest.len();
        if n <= 1 {
            return 0;
        }
        // each list page carries 511 data entries + 1 chain entry, the last one 512 data entries
        let mut pages = 1;
        let mut left = n;
        while left > PRP_LIST_ENTRIES {
            left -= PRP_LIST_ENTRIES - 1;
            pages += 1;
        }
        pages
    }

    /// Fill the list pages (`list_pages[i]` = physical address of the i-th list page) and return
    /// the PRP2 value plus `(page address, entries)` to write.
    pub fn build_lists(&self, list_pages: &[u64]) -> Option<PrpLists> {
        match self.rest.len() {
            0 => return Some((0, Vec::new())),
            1 => return Some((self.rest[0], Vec::new())),
            _ => {}
        }
        if list_pages.len() < self.list_pages() {
            return None;
        }
        let mut out = Vec::new();
        let mut idx = 0;
        for (i, &page) in list_pages.iter().enumerate().take(self.list_pages()) {
            let remaining = self.rest.len() - idx;
            let take = if remaining > PRP_LIST_ENTRIES {
                PRP_LIST_ENTRIES - 1
            } else {
                remaining
            };
            let mut entries: Vec<u64> = self.rest[idx..idx + take].to_vec();
            idx += take;
            if remaining > PRP_LIST_ENTRIES {
                entries.push(list_pages[i + 1]);
            }
            out.push((page, entries));
        }
        Some((list_pages[0], out))
    }
}

/// Fields of the Identify Controller structure we use.
pub fn ident_ctrl_strings(b: &[u8]) -> (alloc::string::String, alloc::string::String) {
    let s =
        |r: core::ops::Range<usize>| alloc::string::String::from_utf8_lossy(&b[r]).trim().into();
    (s(4..24), s(24..64)) // (serial number, model number)
}

/// Namespace size in blocks and LBA data size in bytes (Identify Namespace).
pub fn ident_ns(b: &[u8]) -> (u64, u32) {
    let nsze = u64::from_le_bytes(b[0..8].try_into().unwrap_or([0; 8]));
    let flbas = (b[26] & 0xF) as usize; // low 4 bits index the LBA format (<= 16 formats)
    let lbaf = u32::from_le_bytes(
        b[128 + 4 * flbas..132 + 4 * flbas]
            .try_into()
            .unwrap_or([0; 4]),
    );
    let ds = (lbaf >> 16) & 0xFF;
    (
        nsze,
        if (9..=20).contains(&ds) {
            1u32 << ds
        } else {
            0
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cap_decoding_and_doorbells() {
        // MQES=1023, TO=40 (20 s), DSTRD=0, CSS bit 37, MPSMIN=0
        let cap = 1023u64 | (40 << 24) | (1 << 37);
        let c = Cap::decode(cap);
        assert_eq!(c.max_queue_entries, 1024);
        assert_eq!(c.timeout_ms, 20_500);
        assert_eq!((c.doorbell_stride, c.mpsmin), (4, 4096));
        assert!(c.nvm_css);
        assert_eq!(c.sq_doorbell(0), 0x1000);
        assert_eq!(c.cq_doorbell(0), 0x1004);
        assert_eq!(c.sq_doorbell(3), 0x1018);
        let c = Cap::decode(2u64 << 32);
        assert_eq!(c.doorbell_stride, 16);
        assert_eq!(c.cq_doorbell(1), 0x1000 + 3 * 16);
    }

    #[test]
    fn command_encoding() {
        let s = Sqe::rw(true, 7, 1, 0x1_0000_0002, 8, 0x1000, 0x2000).to_bytes();
        assert_eq!(s[0], IO_WRITE);
        assert_eq!(u16::from_le_bytes([s[2], s[3]]), 7);
        assert_eq!(u32::from_le_bytes(s[4..8].try_into().unwrap()), 1);
        assert_eq!(u64::from_le_bytes(s[24..32].try_into().unwrap()), 0x1000);
        assert_eq!(u32::from_le_bytes(s[40..44].try_into().unwrap()), 2);
        assert_eq!(u32::from_le_bytes(s[44..48].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(s[48..52].try_into().unwrap()), 7);
        let q = Sqe::create_cq(1, 2, 64, 0x5000);
        assert_eq!(q.cdw10, (63 << 16) | 2);
        let q = Sqe::create_sq(2, 2, 64, 0x6000, 2);
        assert_eq!(q.cdw11, (2 << 16) | 1);
        assert_eq!(Sqe::set_num_queues(3, 4, 4).cdw11, (3 << 16) | 3);
        assert_eq!(Sqe::identify(1, 0, 1, 0x7000).cdw10, 1);
        assert_eq!(cc_enable(), 1 | (6 << 16) | (4 << 20));
    }

    #[test]
    fn cqe_decoding() {
        let mut b = [0u8; CQE_SIZE];
        b[8..10].copy_from_slice(&5u16.to_le_bytes());
        b[10..12].copy_from_slice(&1u16.to_le_bytes());
        b[12..14].copy_from_slice(&9u16.to_le_bytes());
        b[14..16].copy_from_slice(&(1u16 | (0x80 << 1) | (1 << 9)).to_le_bytes());
        let c = Cqe::parse(&b);
        assert_eq!((c.sq_head, c.sq_id, c.cid), (5, 1, 9));
        assert!(c.phase);
        assert_eq!((c.sct, c.sc), (1, 0x80));
        assert!(!c.ok());
        b[14..16].copy_from_slice(&1u16.to_le_bytes());
        assert!(Cqe::parse(&b).ok());
    }

    #[test]
    fn queue_wraparound_and_phase() {
        let mut q = QueueState::new(4);
        assert_eq!(q.push(), Some(0));
        assert_eq!(q.push(), Some(1));
        assert_eq!(q.push(), Some(2));
        assert_eq!(q.push(), None); // full: one slot is kept free
        let mut cqe = Cqe {
            dw0: 0,
            sq_head: 1,
            sq_id: 1,
            cid: 0,
            phase: true,
            sct: 0,
            sc: 0,
        };
        assert!(q.is_new(&cqe));
        q.pop(&cqe);
        assert_eq!(q.sq_head, 1);
        assert_eq!(q.push(), Some(3));
        for h in 2..=4 {
            cqe.sq_head = h % 4;
            q.pop(&cqe);
        }
        assert_eq!(q.cq_head, 0);
        assert!(!q.phase); // wrapped once
        assert!(!q.is_new(&cqe)); // old phase tag no longer matches
    }

    #[test]
    fn prp_planning() {
        // within one page
        let p = plan_prps(0x10_0200, 512);
        assert_eq!((p.prp1, p.rest.len(), p.list_pages()), (0x10_0200, 0, 0));
        // crossing exactly into a second page: PRP2 is that page
        let p = plan_prps(0x10_0e00, 1024);
        assert_eq!(p.rest, [0x10_1000]);
        assert_eq!(p.build_lists(&[]), Some((0x10_1000, Vec::new())));
        // aligned 16 KiB: prp1 + list of 3
        let p = plan_prps(0x20_0000, 16384);
        assert_eq!(p.rest, [0x20_1000, 0x20_2000, 0x20_3000]);
        assert_eq!(p.list_pages(), 1);
        let (prp2, lists) = p.build_lists(&[0x90_0000]).unwrap();
        assert_eq!(prp2, 0x90_0000);
        assert_eq!(lists, [(0x90_0000, p.rest.clone())]);
        assert_eq!(p.build_lists(&[]), None); // caller must provide list pages
                                              // unaligned start with a 5-byte spill into the next page
        assert_eq!(plan_prps(0x20_0ffb, 9).rest, [0x20_1000]);
    }

    #[test]
    fn prp_list_chaining() {
        // 2 MiB buffer = 511 pages after the first -> one list page of 511 entries
        let p = plan_prps(0x4000_0000, 2 << 20);
        assert_eq!(p.rest.len(), 511);
        assert_eq!(p.list_pages(), 1);
        // 4 MiB = 1023 rest pages -> 2 list pages (511 + chain, 512)
        let p = plan_prps(0x4000_0000, 4 << 20);
        assert_eq!(p.rest.len(), 1023);
        assert_eq!(p.list_pages(), 2);
        let (prp2, lists) = p.build_lists(&[0xA000, 0xB000]).unwrap();
        assert_eq!(prp2, 0xA000);
        assert_eq!(lists[0].1.len(), 512);
        assert_eq!(lists[0].1[511], 0xB000); // chain pointer
        assert_eq!(lists[0].1[510], p.rest[510]);
        assert_eq!(lists[1].1.len(), 512);
        assert_eq!(lists[1].1[0], p.rest[511]);
        assert_eq!(*lists[1].1.last().unwrap(), *p.rest.last().unwrap());
        // every data page appears exactly once
        let mut all: Vec<u64> = lists
            .iter()
            .flat_map(|(_, e)| e.iter().copied())
            .filter(|&a| a != 0xB000)
            .collect();
        all.sort();
        assert_eq!(all, p.rest);
    }

    #[test]
    fn identify_parsing() {
        let mut c = [b' '; 4096];
        c[4..14].copy_from_slice(b"FVNVME0001");
        c[24..40].copy_from_slice(b"QEMU NVMe Ctrl  ");
        let (sn, model) = ident_ctrl_strings(&c);
        assert_eq!(
            (sn.as_str(), model.as_str()),
            ("FVNVME0001", "QEMU NVMe Ctrl")
        );
        let mut ns = [0u8; 4096];
        ns[0..8].copy_from_slice(&131072u64.to_le_bytes());
        ns[26] = 1; // FLBAS selects format 1
        ns[132..136].copy_from_slice(&(9u32 << 16).to_le_bytes());
        assert_eq!(ident_ns(&ns), (131072, 512));
        ns[132..136].copy_from_slice(&(3u32 << 16).to_le_bytes()); // absurd data size
        assert_eq!(ident_ns(&ns).1, 0);
    }
}
