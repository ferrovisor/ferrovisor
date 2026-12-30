//! Fuzz target: the sandbox protocol (`fv-exec`). The daemon decodes what untrusted code in a guest sends: any bytes give
//! a message or an error, never a panic, and a message that decodes encodes to the same bytes.

#[path = "common.rs"]
mod common;
use common::{drive, Rng};
use fv_exec::*;

fn check(ty: u8, payload: &[u8]) {
    if let Ok(m) = Message::decode(ty, payload) {
        let mut b = Vec::new();
        m.encode(&mut b).expect("a decoded message encodes");
        assert_eq!((b[0], &b[HEADER..]), (ty, payload));
    }
}

fn one(seed: u64) {
    let mut r = Rng(seed | 1);
    for _ in 0..64 {
        let mut h = [0u8; HEADER];
        h.copy_from_slice(&r.bytes(HEADER));
        if let Ok((_, len)) = decode_header(&h) {
            assert!(len <= MAX_PAYLOAD);
        }
        let n = r.below(96) as usize;
        check(r.below(14) as u8, &r.bytes(n));
        // a valid command with a few bytes changed
        let args: Vec<Vec<u8>> = (0..r.below(5))
            .map(|_| {
                let n = r.below(9) as usize;
                r.bytes(n).iter().map(|b| b | 1).collect()
            })
            .collect();
        let m = Message::Exec(Exec {
            timeout_ms: r.nasty() as u32,
            cwd: b"/w",
            argv: args.iter().map(Vec::as_slice).collect(),
            env: vec![b"A=b"],
        });
        let mut b = Vec::new();
        m.encode(&mut b).expect("valid");
        let mut p = b.split_off(HEADER);
        for _ in 0..r.below(4) {
            let i = r.below(p.len() as u64) as usize;
            p[i] = r.next() as u8;
        }
        check(2, &p);
        p.truncate(r.below(p.len() as u64 + 1) as usize);
        check(2, &p);
        // a stream of garbage ends in an error, not in a hang or a huge allocation
        let n = r.below(256) as usize;
        let g = r.bytes(n);
        let (mut s, mut buf) = (&g[..], Vec::new());
        while read_message(&mut s, &mut buf).is_ok() {}
        assert!(buf.len() <= MAX_PAYLOAD);
    }
}

fn main() {
    drive("exec", one);
}
