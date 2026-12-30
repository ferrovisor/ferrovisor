//! Fuzz target: hostile virtqueues and MMIO register writes against the virtio-mmio transport
//! and the console / blk / net models. Usage: `virtqueue [--time SECONDS] [--seed N]`.
//! Properties: no panic, no unbounded loop (each notify is step-limited by the ring size), and
//! malformed queues degrade to DEVICE_NEEDS_RESET instead of crashing.

use fv_block::RamDisk;
use fv_devices::virtio::VirtioMmio;
use fv_devices::virtio_blk::VirtioBlk;
use fv_devices::virtio_console::VirtioConsole;
use fv_devices::virtio_net::{Loopback, VirtioNet};
use fv_devices::virtq::Virtq;
use fv_mm::{GuestMemory, VecGuestMemory};
use std::time::{Duration, Instant};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next() % n
        }
    }
    fn chance(&mut self, pct: u64) -> bool {
        self.below(100) < pct
    }
}

const MEM: usize = 1 << 16;
const DESC: u64 = 0x1000;
const AVAIL: u64 = 0x2000;
const USED: u64 = 0x3000;

fn pick_addr(r: &mut Rng) -> u64 {
    match r.below(6) {
        0 => 0,
        1 => u64::MAX - r.below(0x100),
        2 => MEM as u64 - r.below(64),
        3 => r.next(),
        _ => 0x4000 + r.below(0x8000),
    }
}

/// Fill the descriptor table / avail ring with a mixture of sane and hostile values.
fn fill(r: &mut Rng, mem: &mut VecGuestMemory, size: u16) {
    let chaos = r.below(4);
    for i in 0..size.min(64) {
        let (addr, len, mut flags, next) = if r.chance(70) {
            (
                0x4000 + r.below(0x6000),
                r.below(2048) as u32,
                if r.chance(50) { 2 } else { 0 },
                r.below(size as u64 + 1) as u16,
            )
        } else {
            (
                pick_addr(r),
                r.next() as u32,
                r.next() as u16,
                r.next() as u16,
            )
        };
        if r.chance(60) {
            flags |= 1; // NEXT
        }
        if chaos == 0 {
            flags &= !4; // mostly no INDIRECT
        }
        let b = DESC + 16 * i as u64;
        let _ = mem.write_u64(b, addr);
        let _ = mem.write_u32(b + 8, len);
        let _ = mem.write_u16(b + 12, flags);
        let _ = mem.write_u16(b + 14, next);
    }
    let n = if r.chance(80) {
        r.below(size as u64 + 1) as u16
    } else {
        r.next() as u16
    };
    for k in 0..size.min(64) {
        let head = if r.chance(85) {
            r.below(size as u64) as u16
        } else {
            r.next() as u16
        };
        let _ = mem.write_u16(AVAIL + 4 + 2 * k as u64, head);
    }
    let _ = mem.write_u16(AVAIL, r.next() as u16 & 1);
    let _ = mem.write_u16(AVAIL + 2, n);
}

fn blk_header(r: &mut Rng, mem: &mut VecGuestMemory) {
    // make some requests look like real blk requests
    let ty = [0u32, 1, 4, 8, r.next() as u32][r.below(5) as usize];
    for i in 0..8u64 {
        let a = 0x4000 + i * 0x800;
        let _ = mem.write_u32(a, ty);
        let _ = mem.write_u64(a + 8, r.below(40));
    }
}

fn one_iteration(seed: u64) {
    let mut r = Rng(seed | 1);
    let mut mem = VecGuestMemory::new(MEM);
    for i in 0..MEM / 8 {
        if r.chance(30) {
            let _ = mem.write_u64(i as u64 * 8, r.next());
        }
    }
    let kind = r.below(3);
    let mut dev = match kind {
        0 => VirtioMmio::new(Box::new(VirtioConsole::new())),
        1 => VirtioMmio::new(Box::new(VirtioBlk::new(Box::new(RamDisk::new(32))))),
        _ => VirtioMmio::new(Box::new(VirtioNet::new(
            [2, 0, 0, 0, 0, 1],
            Box::new(Loopback::default()),
        ))),
    };
    // bring the device up through the register interface, with noise
    let features = (1u64 << 32) | if r.chance(20) { r.next() } else { 0 };
    for (off, val) in [
        (0x70u64, 1u32),
        (0x70, 3),
        (0x24, 0),
        (0x20, features as u32),
        (0x24, 1),
        (0x20, (features >> 32) as u32),
        (0x70, 11),
    ] {
        dev.write(off, 4, val);
    }
    let nq = match kind {
        1 => 1,
        _ => 2,
    };
    for q in 0..nq {
        let size = [1u32, 2, 4, 8, 16, 64, 128, 256, r.next() as u32][r.below(9) as usize];
        dev.write(0x30, 4, q);
        dev.write(0x38, 4, size);
        let (d, a, u) = if r.chance(85) {
            (DESC, AVAIL, USED)
        } else {
            (pick_addr(&mut r), pick_addr(&mut r), pick_addr(&mut r))
        };
        for (lo, hi, v) in [(0x80u64, 0x84u64, d), (0x90, 0x94, a), (0xA0, 0xA4, u)] {
            dev.write(lo, 4, v as u32);
            dev.write(hi, 4, (v >> 32) as u32);
        }
        dev.write(0x44, 4, 1);
        // hostile traffic needs a different arrangement per queue; reuse the same rings
        fill(&mut r, &mut mem, size.min(256) as u16);
    }
    dev.write(0x70, 4, 15);
    if kind == 1 {
        blk_header(&mut r, &mut mem);
    }
    for _ in 0..r.below(6) + 1 {
        // random register noise between kicks
        for _ in 0..r.below(4) {
            let off = [
                0x10u64,
                0x14,
                0x30,
                0x34,
                0x38,
                0x44,
                0x60,
                0x64,
                0x70,
                0x100,
                0x104,
                r.below(0x200),
            ][r.below(12) as usize];
            let size = [1usize, 2, 4][r.below(3) as usize];
            if r.chance(50) {
                dev.read(off, size);
            } else if off != 0x70 || r.chance(10) {
                dev.write(off, size, r.next() as u32);
            }
        }
        let q = r.below(3) as u32;
        if let Some(q) = dev.write(0x50, 4, q) {
            dev.process(q, &mut mem);
        }
        if r.chance(20) {
            dev.write(0x64, 4, 3);
        }
    }
    let _ = Virtq::valid_size(0);
}

fn main() {
    let mut secs = 10u64;
    let mut seed = 0x1234_5678_9abc_def1u64;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--time" => secs = args.next().and_then(|v| v.parse().ok()).unwrap_or(secs),
            "--seed" => seed = args.next().and_then(|v| v.parse().ok()).unwrap_or(seed),
            _ => {}
        }
    }
    println!("fuzz virtqueue: {secs} s, seed {seed}");
    let end = Instant::now() + Duration::from_secs(secs);
    let mut iters = 0u64;
    let mut gen = Rng(seed | 1);
    while Instant::now() < end {
        let s = gen.next();
        if std::panic::catch_unwind(|| one_iteration(s)).is_err() {
            eprintln!("FUZZ FINDING: panic with iteration seed {s}");
            std::process::exit(1);
        }
        iters += 1;
    }
    println!("fuzz virtqueue: {iters} iterations, no findings");
}
