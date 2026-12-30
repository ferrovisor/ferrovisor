//! Shared plumbing of the fuzz targets: a seeded xorshift generator and the time-boxed driver.
//! No nightly, no libFuzzer; every iteration is reproducible from its printed seed.
#![allow(dead_code)]

use std::time::{Duration, Instant};

pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next() % n
        }
    }
    pub fn chance(&mut self, pct: u64) -> bool {
        self.below(100) < pct
    }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
    /// Values that tend to break arithmetic: 0, 1, powers of two, all-ones, near the limits.
    pub fn nasty(&mut self) -> u64 {
        match self.below(9) {
            0 => 0,
            1 => 1,
            2 => u64::MAX,
            3 => u64::MAX - self.below(64),
            4 => 1 << self.below(64),
            5 => (1u64 << self.below(64)).wrapping_sub(1),
            6 => self.below(0x1_0000),
            7 => 0x8000_0000 + self.below(0x100),
            _ => self.next(),
        }
    }
}

/// Run `one(seed)` repeatedly for `--time` seconds (default 10); a panic is a finding and exits 1
/// with the seed that reproduces it (`--seed N --once`).
pub fn drive(name: &str, one: fn(u64)) {
    let mut secs = 10u64;
    let mut seed = 0x1234_5678_9abc_def1u64;
    let mut once = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--time" => secs = args.next().and_then(|v| v.parse().ok()).unwrap_or(secs),
            "--seed" => seed = args.next().and_then(|v| v.parse().ok()).unwrap_or(seed),
            "--once" => once = true,
            _ => {}
        }
    }
    if once {
        one(seed);
        println!("fuzz {name}: seed {seed} ok");
        return;
    }
    println!("fuzz {name}: {secs} s, seed {seed}");
    let end = Instant::now() + Duration::from_secs(secs);
    let mut iters = 0u64;
    let mut gen = Rng(seed | 1);
    while Instant::now() < end {
        let s = gen.next();
        if std::panic::catch_unwind(|| one(s)).is_err() {
            eprintln!("FUZZ FINDING in {name}: panic, reproduce with --seed {s} --once");
            std::process::exit(1);
        }
        iters += 1;
    }
    println!("fuzz {name}: {iters} iterations, no findings");
}
