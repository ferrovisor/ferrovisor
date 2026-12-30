//! Machine-check banks (SDM Vol 3B, chapter "Machine-Check Architecture"): what the hardware says about an error.
//!
//! A machine check always stops the host (ADR-036 as amended): it reports an uncorrected error, Intel processors signal it to
//! every logical CPU, and memory with such an error must not go back to the pool for the next VM. This module only reads
//! and prints, so that the log says what failed.

use crate::msr::rdmsr;
use core::fmt;

pub const MCG_CAP: u32 = 0x179;
pub const MCG_STATUS: u32 = 0x17A;
/// IA32_MCi_STATUS of bank 0; four registers per bank (CTL, STATUS, ADDR, MISC).
const MC0_STATUS: u32 = 0x401;
/// Banks an x86 CPU can have (MCG_CAP bits 7:0; the register space ends after 32).
const MAX_BANKS: u32 = 32;

const VAL: u64 = 1 << 63;
const OVER: u64 = 1 << 62;
const UC: u64 = 1 << 61;
const MISCV: u64 = 1 << 59;
const ADDRV: u64 = 1 << 58;
const PCC: u64 = 1 << 57;

/// A bank with a valid error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bank {
    pub n: u32,
    pub status: u64,
    pub addr: Option<u64>,
    pub misc: Option<u64>,
}

/// The valid banks, read with `rd` (the MSR, tests: a table). ADDR and MISC exist only if STATUS says so: reading them
/// otherwise may fault.
pub fn banks(cap: u64, rd: impl Fn(u32) -> u64) -> impl Iterator<Item = Bank> {
    (0..(cap as u32 & 0xFF).min(MAX_BANKS)).filter_map(move |n| {
        let reg = MC0_STATUS + 4 * n;
        let status = rd(reg);
        (status & VAL != 0).then(|| Bank {
            n,
            status,
            addr: (status & ADDRV != 0).then(|| rd(reg + 1)),
            misc: (status & MISCV != 0).then(|| rd(reg + 2)),
        })
    })
}

/// The banks of this CPU.
pub fn read() -> (u64, impl Iterator<Item = Bank>) {
    (rdmsr(MCG_STATUS), banks(rdmsr(MCG_CAP), rdmsr))
}

impl fmt::Display for Bank {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.status;
        write!(
            f,
            "bank {} status={s:#018x} code={:#06x}",
            self.n,
            s & 0xFFFF
        )?;
        for (bit, name) in [
            (UC, " uncorrected"),
            (PCC, " context-corrupt"),
            (OVER, " overflow"),
        ] {
            if s & bit != 0 {
                f.write_str(name)?;
            }
        }
        if let Some(a) = self.addr {
            write!(f, " addr={a:#x}")?;
        }
        if let Some(m) = self.misc {
            write!(f, " misc={m:#x}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;
    use std::vec::Vec;

    #[test]
    fn valid_banks_with_the_registers_they_have() {
        let rd = |r: u32| match r {
            0x401 => UC | 5, // not valid
            0x405 => VAL | UC | PCC | ADDRV | 0x136,
            0x406 => 0x1234_5000,
            0x409 => VAL | OVER | MISCV,
            0x40B => 7,
            0x40D => VAL, // bank 3: beyond the count
            r => panic!("register {r:#x} must not be read"),
        };
        let b: Vec<Bank> = banks(0x0F00_0003, rd).collect();
        assert_eq!(b.len(), 2);
        assert_eq!(
            b[0].to_string(),
            "bank 1 status=0xa600000000000136 code=0x0136 uncorrected context-corrupt addr=0x12345000"
        );
        assert_eq!(
            b[1].to_string(),
            "bank 2 status=0xc800000000000000 code=0x0000 overflow misc=0x7"
        );
        // a nonsense count does not leave the register space
        assert_eq!(banks(0xFF, |_| 0).count(), 0);
        let max = core::cell::Cell::new(0);
        banks(0xFF, |r| {
            max.set(max.get().max(r));
            0
        })
        .count();
        assert_eq!(max.get(), 0x401 + 4 * 31);
    }
}
