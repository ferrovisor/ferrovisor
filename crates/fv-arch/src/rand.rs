//! Entropy for the configuration blob of new VMs (ADR-046): RDSEED, then RDRAND, with a
//! TSC-based mixer as the last resort. The fallback is weak (the TSC and a salt are guessable) and
//! reported as such so the caller can log it; every output word also carries a TSC/salt mix, so a
//! broken hardware source that returns a constant still gives different words per VM.

/// A source of random words; [`Hw`] on the real CPU, a fake in tests.
pub trait Source {
    fn rdseed(&mut self) -> Option<u64>;
    fn rdrand(&mut self) -> Option<u64>;
    fn tsc(&mut self) -> u64;
}

/// How good the result is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quality {
    /// every word came from RDSEED or RDRAND
    Hardware,
    /// at least one word is only a mix of TSC and salt
    Weak,
}

/// splitmix64 finalizer.
fn mix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

const RETRIES: u32 = 10;

/// Fill `out` with random bytes. `salt` (for example the VM id) is mixed into every word.
pub fn fill(src: &mut impl Source, salt: u64, out: &mut [u8]) -> Quality {
    let mut q = Quality::Hardware;
    let mut prev = salt;
    for (i, chunk) in out.chunks_mut(8).enumerate() {
        let mut hw = None;
        for _ in 0..RETRIES {
            hw = src.rdseed();
            if hw.is_some() {
                break;
            }
        }
        if hw.is_none() {
            for _ in 0..RETRIES {
                hw = src.rdrand();
                if hw.is_some() {
                    break;
                }
            }
        }
        if hw.is_none() {
            q = Quality::Weak;
        }
        let m = mix(src.tsc() ^ mix(salt.wrapping_add(i as u64)) ^ prev);
        let w = hw.unwrap_or(0) ^ m;
        prev = w;
        chunk.copy_from_slice(&w.to_le_bytes()[..chunk.len()]);
    }
    q
}

/// The CPU's own instructions (checks CPUID once per call).
pub struct Hw {
    rdseed: bool,
    rdrand: bool,
}

impl Hw {
    pub fn detect() -> Hw {
        let (_, _, c1, _) = crate::regs::cpuid(1, 0);
        let (max, ..) = crate::regs::cpuid(0, 0);
        let b7 = if max >= 7 {
            crate::regs::cpuid(7, 0).1
        } else {
            0
        };
        Hw {
            rdrand: c1 & (1 << 30) != 0,
            rdseed: b7 & (1 << 18) != 0,
        }
    }
}

impl Source for Hw {
    fn rdseed(&mut self) -> Option<u64> {
        if !self.rdseed {
            return None;
        }
        let (v, ok): (u64, u8);
        // SAFETY: RDSEED is only executed when CPUID reports it; it writes a register and CF.
        unsafe {
            core::arch::asm!("rdseed {v}", "setc {ok}", v = out(reg) v, ok = out(reg_byte) ok,
                options(nomem, nostack));
        }
        (ok != 0).then_some(v)
    }
    fn rdrand(&mut self) -> Option<u64> {
        if !self.rdrand {
            return None;
        }
        let (v, ok): (u64, u8);
        // SAFETY: RDRAND is only executed when CPUID reports it; it writes a register and CF.
        unsafe {
            core::arch::asm!("rdrand {v}", "setc {ok}", v = out(reg) v, ok = out(reg_byte) ok,
                options(nomem, nostack));
        }
        (ok != 0).then_some(v)
    }
    fn tsc(&mut self) -> u64 {
        crate::regs::rdtsc()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    struct Fake {
        seed: Vec<Option<u64>>,
        rand: Vec<Option<u64>>,
        t: u64,
    }
    impl Source for Fake {
        fn rdseed(&mut self) -> Option<u64> {
            if self.seed.is_empty() {
                None
            } else {
                self.seed.remove(0)
            }
        }
        fn rdrand(&mut self) -> Option<u64> {
            if self.rand.is_empty() {
                None
            } else {
                self.rand.remove(0)
            }
        }
        fn tsc(&mut self) -> u64 {
            self.t += 1000;
            self.t
        }
    }

    #[test]
    fn hardware_words_and_retry() {
        let mut f = Fake {
            seed: vec![None, None, Some(1), Some(2), Some(3), Some(4)],
            rand: vec![],
            t: 0,
        };
        let mut a = [0u8; 32];
        assert_eq!(fill(&mut f, 7, &mut a), Quality::Hardware);
        assert_ne!(a, [0u8; 32]);
    }

    #[test]
    fn falls_back_to_rdrand_then_weak() {
        let mut f = Fake {
            seed: vec![],
            rand: vec![Some(5); 4],
            t: 0,
        };
        let mut a = [0u8; 32];
        assert_eq!(fill(&mut f, 1, &mut a), Quality::Hardware);
        let mut f = Fake {
            seed: vec![],
            rand: vec![],
            t: 0,
        };
        assert_eq!(fill(&mut f, 1, &mut a), Quality::Weak);
        assert_ne!(a, [0u8; 32]);
    }

    #[test]
    fn constant_hardware_still_differs_per_salt_and_time() {
        let run = |salt| {
            let mut f = Fake {
                seed: vec![Some(9); 8],
                rand: vec![],
                t: 0,
            };
            let mut a = [0u8; 32];
            fill(&mut f, salt, &mut a);
            a
        };
        assert_ne!(run(1), run(2));
        // words of one output differ from each other
        let a = run(1);
        assert_ne!(a[..8], a[8..16]);
    }

    #[test]
    fn odd_lengths() {
        let mut f = Fake {
            seed: vec![],
            rand: vec![],
            t: 0,
        };
        let mut a = [0u8; 13];
        fill(&mut f, 3, &mut a);
        assert!(a.iter().any(|&b| b != 0));
    }
}
