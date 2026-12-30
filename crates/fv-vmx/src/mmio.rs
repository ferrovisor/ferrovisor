//! Minimal x86 decoder for MMIO accesses that fault with an EPT violation
//! (MOV r/m<->r, MOV r/m,imm, MOVZX) and a guest page-table walker for every paging mode to
//! fetch the instruction bytes (ADR-030). Hostile guest code can only produce `None`, never a
//! panic.

use fv_mm::GuestMemory;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Operand {
    /// general register index 0..15 (rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8..r15)
    Reg(u8),
    Imm(u64),
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Op {
    /// memory -> register. `zero_extend_from` is set for MOVZX (source size differs).
    Load { dst: u8, size: u8, high_byte: bool },
    Store {
        src: Operand,
        size: u8,
        high_byte: bool,
    },
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Insn {
    pub len: usize,
    pub op: Op,
}

/// The code segment the instruction runs in.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct CodeMode {
    /// 64-bit mode (IA-32e and CS.L): REX prefixes exist
    pub long: bool,
    /// CS.D = 0 outside 64-bit mode: default operand size 16 (0x66 selects 32)
    pub default16: bool,
}

impl CodeMode {
    pub const LONG: CodeMode = CodeMode {
        long: true,
        default16: false,
    };
}

/// Decode a single 64-bit-mode instruction from `b` (at most 15 bytes are looked at).
pub fn decode(b: &[u8]) -> Option<Insn> {
    decode_mode(b, CodeMode::LONG)
}

/// Decode a single instruction from `b` for the given code segment. `b` may be shorter than 15
/// bytes (the fetch stops at an unmapped page); a truncated instruction is `None`.
pub fn decode_mode(b: &[u8], mode: CodeMode) -> Option<Insn> {
    // fuzz finding (P1.11): displacement/immediate bytes were counted without checking they exist
    let insn = decode_inner(b, mode)?;
    (insn.len <= b.len() && insn.len <= 15).then_some(insn)
}

/// Does the decoded instruction match the EPT violation (qualification bit 0 = read, 1 = write,
/// 2 = instruction fetch)? Another vCPU may have rewritten the code between the exit and the
/// fetch; then the access must not be emulated (ADR-030).
pub fn matches_exit(op: &Op, qual: u64) -> bool {
    let (read, write, fetch) = (qual & 1 != 0, qual & 2 != 0, qual & 4 != 0);
    !fetch
        && match op {
            Op::Store { .. } => write,
            Op::Load { .. } => read && !write,
        }
}

fn decode_inner(b: &[u8], mode: CodeMode) -> Option<Insn> {
    let mut i = 0;
    let mut opsize16 = false;
    // legacy prefixes
    loop {
        match *b.get(i)? {
            0x66 => opsize16 = true,
            0x2E | 0x36 | 0x3E | 0x26 | 0x64 | 0x65 | 0x67 => {}
            0xF0 | 0xF2 | 0xF3 => return None,
            _ => break,
        }
        i += 1;
        if i > 4 {
            return None;
        }
    }
    let mut rex = 0u8;
    // outside 64-bit mode 0x40-0x4F are INC/DEC, never a MOV to MMIO
    if mode.long && (0x40..=0x4F).contains(b.get(i)?) {
        rex = b[i];
        i += 1;
    }
    let (w, r, _x, bb) = (rex & 8 != 0, rex & 4 != 0, rex & 2 != 0, rex & 1 != 0);
    let osz = if w {
        8
    } else if opsize16 != mode.default16 {
        2
    } else {
        4
    };
    let op = *b.get(i)?;
    i += 1;
    // helper: parse modrm (+SIB+disp), return (reg field extended, bytes consumed)
    let modrm = |i: usize| -> Option<(u8, usize)> {
        let m = *b.get(i)?;
        let md = m >> 6;
        let reg = ((m >> 3) & 7) | if r { 8 } else { 0 };
        let rm = m & 7;
        let mut n = 1;
        if md == 3 {
            return None; // register-register: not a memory access
        }
        if rm == 4 {
            let sib = *b.get(i + n)?;
            n += 1;
            if md == 0 && sib & 7 == 5 {
                n += 4;
            }
        } else if md == 0 && rm == 5 {
            n += 4; // RIP-relative disp32
        }
        match md {
            1 => n += 1,
            2 => n += 4,
            _ => {}
        }
        let _ = bb;
        Some((reg, n))
    };
    let high = |reg: u8, size: u8| size == 1 && rex == 0 && (4..8).contains(&reg);
    match op {
        0x88 | 0x89 => {
            let size = if op == 0x88 { 1 } else { osz };
            let (reg, n) = modrm(i)?;
            Some(Insn {
                len: i + n,
                op: Op::Store {
                    src: Operand::Reg(reg),
                    size,
                    high_byte: high(reg, size),
                },
            })
        }
        0x8A | 0x8B => {
            let size = if op == 0x8A { 1 } else { osz };
            let (reg, n) = modrm(i)?;
            Some(Insn {
                len: i + n,
                op: Op::Load {
                    dst: reg,
                    size,
                    high_byte: high(reg, size),
                },
            })
        }
        0xC6 | 0xC7 => {
            let size = if op == 0xC6 { 1 } else { osz };
            let (_, n) = modrm(i)?;
            let immlen = match size {
                1 => 1,
                2 => 2,
                _ => 4,
            };
            let at = i + n;
            let raw = b.get(at..at + immlen)?;
            let mut v = 0u64;
            for (k, byte) in raw.iter().enumerate() {
                v |= (*byte as u64) << (8 * k);
            }
            if size == 8 {
                v = v as u32 as i32 as i64 as u64; // imm32 sign-extended
            }
            Some(Insn {
                len: at + immlen,
                op: Op::Store {
                    src: Operand::Imm(v),
                    size,
                    high_byte: false,
                },
            })
        }
        0x0F => {
            let op2 = *b.get(i)?;
            i += 1;
            match op2 {
                0xB6 | 0xB7 => {
                    let (reg, n) = modrm(i)?;
                    // loads 1 or 2 bytes, zero-extends into the destination register
                    let src = if op2 == 0xB6 { 1 } else { 2 };
                    Some(Insn {
                        len: i + n,
                        op: Op::Load {
                            dst: reg,
                            size: src,
                            high_byte: false,
                        },
                    })
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// Is the load a zero-extending one (MOVZX)? Plain `MOV` of 1/2 bytes preserves the
/// upper register bits, MOVZX clears them. The caller knows from the opcode byte;
/// to keep `Op` small we expose it separately.
pub fn is_movzx(b: &[u8]) -> bool {
    let mut i = 0;
    while matches!(
        b.get(i),
        Some(0x66 | 0x2E | 0x36 | 0x3E | 0x26 | 0x64 | 0x65 | 0x67)
    ) {
        i += 1;
    }
    if matches!(b.get(i), Some(0x40..=0x4F)) {
        i += 1;
    }
    b.get(i) == Some(&0x0F) && matches!(b.get(i + 1), Some(0xB6 | 0xB7))
}

/// The guest's paging mode (SDM Vol 3A §4.1.1).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum PagingMode {
    /// CR0.PG = 0: linear = physical
    Off,
    /// 32-bit paging; `pse` = CR4.PSE (4 MiB pages)
    Bits32 { pse: bool },
    /// PAE paging; the CPU holds the four PDPTEs (VMCS guest PDPTE fields)
    Pae { pdptes: [u64; 4] },
    /// 4-level paging (IA-32e)
    Long4,
}

const CR0_PG: u64 = 1 << 31;
const CR4_PSE: u64 = 1 << 4;
const CR4_PAE: u64 = 1 << 5;
const CR4_LA57: u64 = 1 << 12;
const EFER_LMA: u64 = 1 << 10;
const ADDR: u64 = 0x000F_FFFF_FFFF_F000;

/// Paging mode from guest CR0/CR4/EFER. `None` for 5-level paging, which the guest CPU model
/// does not offer (ADR-029).
pub fn paging_mode(cr0: u64, cr4: u64, efer: u64, pdptes: [u64; 4]) -> Option<PagingMode> {
    Some(if cr0 & CR0_PG == 0 {
        PagingMode::Off
    } else if cr4 & CR4_PAE == 0 {
        PagingMode::Bits32 {
            pse: cr4 & CR4_PSE != 0,
        }
    } else if efer & EFER_LMA == 0 {
        PagingMode::Pae { pdptes }
    } else if cr4 & CR4_LA57 != 0 {
        return None;
    } else {
        PagingMode::Long4
    })
}

fn read_u32(mem: &impl GuestMemory, gpa: u64) -> Option<u64> {
    let mut b = [0u8; 4];
    mem.read(gpa, &mut b).ok()?;
    Some(u32::from_le_bytes(b) as u64)
}

/// Translate linear address `la` in the given paging mode. Only presence and page size matter
/// (the hardware already checked permissions when it executed the access); reserved encodings
/// (PS in a PML4E) are refused.
#[warn(clippy::arithmetic_side_effects)] // guest page tables (N4): no unchecked arithmetic
pub fn translate(mem: &impl GuestMemory, mode: PagingMode, cr3: u64, la: u64) -> Option<u64> {
    match mode {
        PagingMode::Off => Some(la & 0xFFFF_FFFF),
        PagingMode::Bits32 { pse } => {
            let la = la & 0xFFFF_FFFF;
            // a 32-bit table base plus an index below 4 KiB cannot overflow
            let pde = read_u32(mem, (cr3 & 0xFFFF_F000) | (((la >> 22) & 0x3FF) << 2))?;
            if pde & 1 == 0 {
                return None;
            }
            if pse && pde & 0x80 != 0 {
                // 4 MiB page; PSE-36: PDE bits 20:13 are physical address bits 39:32
                let base = (pde & 0xFFC0_0000) | (((pde >> 13) & 0xFF) << 32);
                return Some(base | (la & 0x3F_FFFF));
            }
            let pte = read_u32(mem, (pde & 0xFFFF_F000) | (((la >> 12) & 0x3FF) << 2))?;
            (pte & 1 != 0).then_some((pte & 0xFFFF_F000) | (la & 0xFFF))
        }
        PagingMode::Pae { pdptes } => {
            let la = la & 0xFFFF_FFFF;
            let pdpte = pdptes[((la >> 30) & 3) as usize];
            if pdpte & 1 == 0 {
                return None;
            }
            walk(mem, pdpte & ADDR, la, 2)
        }
        PagingMode::Long4 => walk(mem, cr3 & ADDR, la, 4),
    }
}

/// 64-bit-entry walk from `table` at `top` level (4 = PML4, 2 = page directory).
#[warn(clippy::arithmetic_side_effects)]
fn walk(mem: &impl GuestMemory, mut table: u64, la: u64, top: u32) -> Option<u64> {
    for level in (1..=top).rev() {
        // level is 1..=4: the shift is 12..=39; a 4 KiB-aligned table plus an index below
        // 4 KiB is an OR, not an addition
        let shift = level.saturating_sub(1).saturating_mul(9).saturating_add(12);
        let idx = (la >> shift) & 0x1FF;
        let e = mem.read_u64(table | (idx << 3)).ok()?;
        if e & 1 == 0 {
            return None;
        }
        let large = e & 0x80 != 0;
        if large && level == 4 {
            return None; // PS is reserved in a PML4E
        }
        if level == 1 || (level <= 3 && large) {
            let off_mask = (1u64 << shift).wrapping_sub(1);
            return Some((e & ADDR & !off_mask) | (la & off_mask));
        }
        table = e & ADDR;
    }
    None
}

/// Walk 4-level long-mode guest page tables (CR3 = PML4 base).
pub fn translate_gva(mem: &impl GuestMemory, cr3: u64, gva: u64) -> Option<u64> {
    translate(mem, PagingMode::Long4, cr3, gva)
}

#[cfg(test)]
mod tests {
    #[test]
    fn truncated_instructions_are_rejected() {
        // mov r12d, [rbp+disp32] with the displacement cut off (fuzz finding)
        assert!(super::decode(&[0x46, 0x8b, 0xa6, 0x4d, 0x67]).is_none());
        // the complete instruction decodes
        assert!(super::decode(&[0x46, 0x8b, 0xa6, 0x4d, 0x67, 0, 0, 0x90]).is_some());
    }

    use super::*;
    use fv_mm::VecGuestMemory;

    #[test]
    fn mov_store_load_forms() {
        // mov %eax,(%rdi)         89 07
        assert_eq!(
            decode(&[0x89, 0x07]),
            Some(Insn {
                len: 2,
                op: Op::Store {
                    src: Operand::Reg(0),
                    size: 4,
                    high_byte: false
                }
            })
        );
        // mov %esi,0x10(%rdi)     89 77 10
        assert_eq!(
            decode(&[0x89, 0x77, 0x10]),
            Some(Insn {
                len: 3,
                op: Op::Store {
                    src: Operand::Reg(6),
                    size: 4,
                    high_byte: false
                }
            })
        );
        // mov (%rdi),%eax         8b 07
        assert_eq!(
            decode(&[0x8B, 0x07]),
            Some(Insn {
                len: 2,
                op: Op::Load {
                    dst: 0,
                    size: 4,
                    high_byte: false
                }
            })
        );
        // mov %r9d,(%rdi)         44 89 0f
        assert_eq!(
            decode(&[0x44, 0x89, 0x0F]),
            Some(Insn {
                len: 3,
                op: Op::Store {
                    src: Operand::Reg(9),
                    size: 4,
                    high_byte: false
                }
            })
        );
        // mov %rax,(%rcx)         48 89 01
        assert_eq!(
            decode(&[0x48, 0x89, 0x01]),
            Some(Insn {
                len: 3,
                op: Op::Store {
                    src: Operand::Reg(0),
                    size: 8,
                    high_byte: false
                }
            })
        );
        // mov %al,(%rdx)  88 02 ; mov %ah,(%rdx)  88 22
        assert_eq!(
            decode(&[0x88, 0x02]).unwrap().op,
            Op::Store {
                src: Operand::Reg(0),
                size: 1,
                high_byte: false
            }
        );
        assert_eq!(
            decode(&[0x88, 0x22]).unwrap().op,
            Op::Store {
                src: Operand::Reg(4),
                size: 1,
                high_byte: true
            }
        );
        // with REX the same reg field means %spl, not %ah
        assert_eq!(
            decode(&[0x40, 0x88, 0x22]).unwrap().op,
            Op::Store {
                src: Operand::Reg(4),
                size: 1,
                high_byte: false
            }
        );
        // 16-bit: 66 89 07
        assert_eq!(
            decode(&[0x66, 0x89, 0x07]).unwrap().op,
            Op::Store {
                src: Operand::Reg(0),
                size: 2,
                high_byte: false
            }
        );
    }

    #[test]
    fn modrm_lengths() {
        // SIB, disp8:   89 44 24 08   mov %eax,0x8(%rsp)
        assert_eq!(decode(&[0x89, 0x44, 0x24, 0x08]).unwrap().len, 4);
        // RIP-relative: 8b 05 <disp32>
        assert_eq!(decode(&[0x8B, 0x05, 1, 2, 3, 4]).unwrap().len, 6);
        // disp32: 89 87 <disp32>
        assert_eq!(decode(&[0x89, 0x87, 1, 2, 3, 4]).unwrap().len, 6);
        // SIB with no base: 8b 04 25 <disp32>
        assert_eq!(
            decode(&[0x8B, 0x04, 0x25, 0, 0, 0xC0, 0xFE]).unwrap().len,
            7
        );
    }

    #[test]
    fn immediate_stores_and_movzx() {
        // movl $0x1234,(%rax)  c7 00 34 12 00 00
        assert_eq!(
            decode(&[0xC7, 0x00, 0x34, 0x12, 0, 0]),
            Some(Insn {
                len: 6,
                op: Op::Store {
                    src: Operand::Imm(0x1234),
                    size: 4,
                    high_byte: false
                }
            })
        );
        // movq $-1,(%rax)  48 c7 00 ff ff ff ff
        assert_eq!(
            decode(&[0x48, 0xC7, 0x00, 0xFF, 0xFF, 0xFF, 0xFF])
                .unwrap()
                .op,
            Op::Store {
                src: Operand::Imm(u64::MAX),
                size: 8,
                high_byte: false
            }
        );
        // movb $5,(%rax)  c6 00 05
        assert_eq!(decode(&[0xC6, 0x00, 0x05]).unwrap().len, 3);
        // movzbl (%rdi),%eax  0f b6 07
        let z = [0x0F, 0xB6, 0x07];
        assert_eq!(
            decode(&z),
            Some(Insn {
                len: 3,
                op: Op::Load {
                    dst: 0,
                    size: 1,
                    high_byte: false
                }
            })
        );
        assert!(is_movzx(&z));
        assert!(!is_movzx(&[0x8A, 0x07]));
    }

    #[test]
    fn unsupported_and_hostile() {
        assert_eq!(decode(&[]), None);
        assert_eq!(decode(&[0x90]), None);
        assert_eq!(decode(&[0x89, 0xC0]), None, "register-register is not MMIO");
        assert_eq!(decode(&[0xF3, 0x89, 0x07]), None);
        assert_eq!(decode(&[0x66; 20]), None);
        assert_eq!(decode(&[0x89]), None, "truncated modrm");
        assert_eq!(decode(&[0xC7, 0x00, 1]), None, "truncated immediate");
        // every prefix of valid instructions and all 2-byte combos terminate without panic
        for a in 0..=255u8 {
            for c in 0..=255u8 {
                let _ = decode(&[a, c, 0x24, 0x08, 0, 0, 0, 0]);
                let _ = decode(&[0x48, a, c, 0x24, 0x08, 0, 0, 0]);
            }
        }
    }

    #[test]
    fn gva_walk() {
        let mut m = VecGuestMemory::new(0x10000);
        // PML4 @0x1000 -> PDPT @0x2000 -> PD @0x3000 -> PT @0x4000
        m.write_u64(0x1000 + 8, 0x2000 | 3).unwrap(); // PML4[1]
        m.write_u64(0x2000, 0x3000 | 3).unwrap();
        m.write_u64(0x3000, 0x4000 | 3).unwrap();
        m.write_u64(0x4000 + 5 * 8, 0x7000 | 3).unwrap();
        let gva = (1u64 << 39) | (5 << 12) | 0x123;
        assert_eq!(translate_gva(&m, 0x1000, gva), Some(0x7123));
        assert_eq!(translate_gva(&m, 0x1000, gva + 0x1000), None);
        // 2 MiB page at PD[1]
        m.write_u64(0x3000 + 8, 0x20_0000 | 0x83).unwrap();
        assert_eq!(
            translate_gva(&m, 0x1000, (1u64 << 39) | (1 << 21) | 0x1234),
            Some(0x20_1234)
        );
        // garbage CR3 outside memory: None, no panic
        assert_eq!(translate_gva(&m, 0xFFFF_0000_0000, 0), None);
    }

    #[test]
    fn paging_modes() {
        let pd = [0; 4];
        assert_eq!(paging_mode(0, 0, 0, pd), Some(PagingMode::Off));
        assert_eq!(
            paging_mode(1 << 31, 1 << 4, 0, pd),
            Some(PagingMode::Bits32 { pse: true })
        );
        assert_eq!(
            paging_mode(1 << 31, 1 << 5, 0, [1, 2, 3, 4]),
            Some(PagingMode::Pae {
                pdptes: [1, 2, 3, 4]
            })
        );
        assert_eq!(
            paging_mode(1 << 31, 1 << 5, 1 << 10, pd),
            Some(PagingMode::Long4)
        );
        assert_eq!(
            paging_mode(1 << 31, (1 << 5) | (1 << 12), 1 << 10, pd),
            None
        );
    }

    #[test]
    fn walk_32bit_and_pae() {
        let mut m = VecGuestMemory::new(0x10_0000);
        let w32 = |m: &mut VecGuestMemory, a: u64, v: u32| m.write(a, &v.to_le_bytes()).unwrap();
        // 32-bit: PD @0x1000, PT @0x2000; la 0x0040_5123 -> PDE[1] -> PTE[5] -> 0x9000
        w32(&mut m, 0x1000 + 4, 0x2000 | 3);
        w32(&mut m, 0x2000 + 5 * 4, 0x9000 | 3);
        let m32 = PagingMode::Bits32 { pse: true };
        assert_eq!(translate(&m, m32, 0x1000, 0x0040_5123), Some(0x9123));
        assert_eq!(translate(&m, m32, 0x1000, 0x0040_6123), None);
        // 4 MiB page with PSE-36 bits (PDE[2] -> 0x1_0080_0000)
        w32(&mut m, 0x1000 + 8, 0x0080_0000 | (1 << 13) | 0x83);
        assert_eq!(translate(&m, m32, 0x1000, 0x0080_1234), Some(0x1_0080_1234));
        // without CR4.PSE the PS bit is ignored: the entry points to a page table
        assert_eq!(
            translate(&m, PagingMode::Bits32 { pse: false }, 0x1000, 0x0080_1234),
            None
        );
        // PAE: PDPTE[1] -> PD @0x3000; PDE[0] 2 MiB, PDE[1] -> PT @0x4000
        m.write_u64(0x3000, 0x20_0000 | 0x83).unwrap();
        m.write_u64(0x3008, 0x4000 | 3).unwrap();
        m.write_u64(0x4000 + 3 * 8, 0xA000 | 3).unwrap();
        let pae = PagingMode::Pae {
            pdptes: [0, 0x3000 | 1, 0, 0],
        };
        assert_eq!(translate(&m, pae, 0, 0x4000_1234), Some(0x20_1234));
        assert_eq!(translate(&m, pae, 0, 0x4020_3456), Some(0xA456));
        assert_eq!(
            translate(&m, pae, 0, 0x0000_1234),
            None,
            "PDPTE[0] not present"
        );
        // paging off: identity, 32-bit
        assert_eq!(
            translate(&m, PagingMode::Off, 0, 0x1_2345_6789),
            Some(0x2345_6789)
        );
    }

    #[test]
    fn long_mode_large_pages() {
        let mut m = VecGuestMemory::new(0x10000);
        m.write_u64(0x1000, 0x2000 | 3).unwrap();
        // 1 GiB page at PDPT[1]
        m.write_u64(0x2008, 0x4000_0000 | 0x83).unwrap();
        assert_eq!(translate_gva(&m, 0x1000, 0x4123_4567), Some(0x4123_4567));
        // PS in a PML4E is reserved
        m.write_u64(0x1008, 0x8000_0000 | 0x83).unwrap();
        assert_eq!(translate_gva(&m, 0x1000, 1 << 39), None);
    }

    #[test]
    fn decode_modes() {
        // 66 89 07: 16-bit store in 64/32-bit code, 32-bit store in 16-bit code
        let st = |size| Op::Store {
            src: Operand::Reg(0),
            size,
            high_byte: false,
        };
        assert_eq!(decode(&[0x66, 0x89, 0x07]).unwrap().op, st(2));
        let m16 = CodeMode {
            long: false,
            default16: true,
        };
        let m32 = CodeMode {
            long: false,
            default16: false,
        };
        assert_eq!(decode_mode(&[0x66, 0x89, 0x07], m16).unwrap().op, st(4));
        assert_eq!(decode_mode(&[0x89, 0x07], m16).unwrap().op, st(2));
        // 0x48 is REX.W only in 64-bit mode
        assert_eq!(
            decode(&[0x48, 0x8B, 0x03]).unwrap().op,
            Op::Load {
                dst: 0,
                size: 8,
                high_byte: false
            }
        );
        assert_eq!(decode_mode(&[0x48, 0x8B, 0x03], m32), None);
        // a short buffer is fine when the instruction is complete
        assert_eq!(decode(&[0x8B, 0x03]).unwrap().len, 2);
        assert_eq!(decode(&[0x8B]), None);
    }

    #[test]
    fn exit_direction_must_match() {
        let load = Op::Load {
            dst: 0,
            size: 4,
            high_byte: false,
        };
        let store = Op::Store {
            src: Operand::Reg(0),
            size: 4,
            high_byte: false,
        };
        assert!(matches_exit(&load, 0x181));
        assert!(matches_exit(&store, 0x182));
        assert!(
            !matches_exit(&load, 0x182),
            "code changed: write exit, load decoded"
        );
        assert!(!matches_exit(&store, 0x181));
        assert!(!matches_exit(&load, 0x184), "instruction fetch from MMIO");
    }
}
