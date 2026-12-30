//! Fuzz target: the MMIO instruction decoder and the guest page-table walker that fetches the
//! instruction. Hostile guest code and hostile page tables may only produce `None`.

#[path = "common.rs"]
mod common;
use common::{drive, Rng};
use fv_mm::{GuestMemory, VecGuestMemory};
use fv_vmx::mmio::{
    decode, decode_mode, is_movzx, matches_exit, paging_mode, translate, translate_gva, CodeMode,
};

const PREFIX: &[u8] = &[0x66, 0x67, 0xF2, 0xF3, 0x2E, 0x3E, 0x64, 0x65, 0xF0];
const OPCODES: &[u8] = &[
    0x88, 0x89, 0x8A, 0x8B, 0xC6, 0xC7, 0x0F, 0xB6, 0xB7, 0xA0, 0xA1, 0xA2, 0xA3,
];

fn one(seed: u64) {
    let mut r = Rng(seed | 1);
    // instruction bytes: structured prefix soup + opcode + random tail
    for _ in 0..64 {
        let mut b = Vec::new();
        for _ in 0..r.below(4) {
            b.push(PREFIX[r.below(PREFIX.len() as u64) as usize]);
        }
        if r.chance(60) {
            b.push(0x40 | r.below(16) as u8); // REX
        }
        b.push(OPCODES[r.below(OPCODES.len() as u64) as usize]);
        if r.chance(50) {
            b.push(0xB6 + r.below(2) as u8);
        }
        let tail = r.below(14) as usize;
        b.extend(r.bytes(tail));
        let cut = r.below(b.len() as u64 + 1) as usize;
        let b = &b[..cut];
        if let Some(i) = decode(b) {
            assert!(
                i.len >= 1 && i.len <= b.len() && i.len <= 15,
                "bad length {i:?} for {b:x?}"
            );
        }
        let mode = CodeMode {
            long: r.chance(50),
            default16: r.chance(50),
        };
        if let Some(i) = decode_mode(b, mode) {
            assert!(
                i.len >= 1 && i.len <= b.len() && i.len <= 15,
                "bad length {i:?} for {b:x?} in {mode:?}"
            );
            let _ = matches_exit(&i.op, r.nasty());
        }
        let _ = is_movzx(b);
        // completely random buffers too, including empty
        let n = r.below(20) as usize;
        let junk = r.bytes(n);
        let _ = decode(&junk);
        let _ = is_movzx(&junk);
    }
    // page-table walker over random "page tables"
    let mut mem = VecGuestMemory::new(1 << 16);
    for _ in 0..r.below(300) {
        let off = (r.below(1 << 13) * 8) & !7;
        let v = if r.chance(50) {
            // plausible entry: present + frame inside memory
            (r.below(16) << 12) | (r.below(0x100) & 0xFF) | 1
        } else {
            r.nasty()
        };
        let _ = mem.write_u64(off, v);
    }
    for _ in 0..32 {
        let cr3 = if r.chance(70) {
            r.below(16) << 12
        } else {
            r.nasty()
        };
        let _ = translate_gva(&mem, cr3, r.nasty());
        // every paging mode, with random control registers and PDPTEs
        let pdptes = [
            r.nasty(),
            (r.below(16) << 12) | 1,
            r.nasty(),
            (r.below(16) << 12) | 1,
        ];
        if let Some(m) = paging_mode(r.nasty(), r.nasty(), r.nasty(), pdptes) {
            let _ = translate(&mem, m, cr3, r.nasty());
        }
    }
}

fn main() {
    drive("mmio_decode", one);
}
