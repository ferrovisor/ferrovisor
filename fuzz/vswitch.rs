//! Fuzz target: the vswitch under hostile frames and port churn. Invariants: receive queues stay
//! bounded, a worker's frame never reaches anyone but the hub, frames with a foreign source MAC
//! never leave their port, hub frames only reach the addressed worker (or all on broadcast).

#[path = "common.rs"]
mod common;
use common::{drive, Rng};
use fv_net::{mac_for_vm, Vswitch, HUB, MAX_FRAME, RX_DEPTH};

fn frame(r: &mut Rng, macs: &[[u8; 6]]) -> Vec<u8> {
    let len = [0usize, 5, 13, 14, 60, 1500, 9000, MAX_FRAME, MAX_FRAME + 1][r.below(9) as usize];
    let mut f = r.bytes(len);
    if len >= 14 {
        let pick = |r: &mut Rng| -> [u8; 6] {
            match r.below(4) {
                0 => [0xFF; 6],
                1 => [0x01, 0, 0x5E, 0, 0, 1],
                2 => macs[r.below(macs.len() as u64) as usize],
                _ => {
                    let mut m = [0u8; 6];
                    m.copy_from_slice(&r.bytes(6));
                    m
                }
            }
        };
        let (d, s) = (pick(r), pick(r));
        f[0..6].copy_from_slice(&d);
        f[6..12].copy_from_slice(&s);
    }
    f
}

fn one(seed: u64) {
    let mut r = Rng(seed | 1);
    let mut sw = Vswitch::new();
    let mut macs = vec![[0x02, 0, 0, 0, 0, 0xAA]];
    let hub = sw.add_port(macs[0]);
    assert_eq!(hub, HUB);
    let mut ports = vec![hub];
    for _ in 0..400 {
        match r.below(10) {
            0 if ports.len() < 12 => {
                let m = mac_for_vm(2 + r.below(40) as u32);
                macs.push(m);
                ports.push(sw.add_port(m));
            }
            1 if ports.len() > 1 => {
                let i = 1 + r.below(ports.len() as u64 - 1) as usize;
                sw.remove_port(ports[i]);
                ports.remove(i);
            }
            2..=7 => {
                let from = if r.chance(90) {
                    ports[r.below(ports.len() as u64) as usize]
                } else {
                    r.below(40) as usize
                };
                let f = frame(&mut r, &macs);
                let woke = sw.send(from, &f);
                let src_assigned = sw.mac(from);
                if from != HUB && f.len() >= 14 && src_assigned.is_some_and(|m| m != f[6..12]) {
                    assert!(woke.is_empty(), "spoofed frame was forwarded");
                }
                if from != HUB && sw.has_port(from) {
                    assert!(
                        woke.iter().all(|&p| p == HUB),
                        "worker frame left the hub path"
                    );
                }
                if from == HUB && f.len() >= 14 && f[0] & 1 == 0 {
                    assert!(
                        woke.len() <= 1,
                        "unicast from the hub reached several ports"
                    );
                }
            }
            _ => {
                let p = ports[r.below(ports.len() as u64) as usize];
                let _ = sw.recv(p);
            }
        }
        for &p in &ports {
            let mut n = 0;
            let mut tmp = Vswitch::new();
            let _ = &mut tmp;
            while n <= RX_DEPTH + 1 && sw.has_rx(p) {
                let _ = sw.recv(p);
                n += 1;
            }
            assert!(n <= RX_DEPTH, "receive queue exceeded its bound");
        }
    }
    let _ = sw.totals();
}

fn main() {
    drive("vswitch", one);
}
