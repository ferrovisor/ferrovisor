//! Fuzz target: hypercall argument parsing (`fv-hypercall` codecs) and the management daemon's
//! HTTP request parser. Hostile input must produce errors, never panics; valid structures must
//! survive an encode/decode round trip.

#[path = "common.rs"]
mod common;
use common::{drive, Rng};
use fv_hypercall::*;

fn one(seed: u64) {
    let mut r = Rng(seed | 1);
    for _ in 0..64 {
        // RAX decoding and errno mapping over arbitrary registers
        let rax = r.nasty();
        if let Some(n) = decode_rax(rax) {
            assert_eq!(rax & !0xFFFF, MAGIC);
            let _ = Nr::from_u32(n).map(|nr| (nr.privileged(), encode_rax(nr)));
        }
        let _ = Errno::from_ret(r.nasty());

        // VmSpec: random buffers of random length, and mutated valid ones
        let n = [
            0usize,
            4,
            8,
            40,
            VmSpec::SIZE - 1,
            VmSpec::SIZE,
            VmSpec::SIZE + 7,
        ][r.below(7) as usize];
        let mut buf = r.bytes(n);
        let _ = VmSpec::decode(&buf);
        let mut good = vec![0u8; VmSpec::SIZE];
        let cmd: String = (0..r.below(300))
            .map(|_| (0x20 + r.below(0x5f) as u8) as char)
            .collect();
        let mut spec = VmSpec::new(
            r.below(2048) as u32 + 1,
            r.below(8) as u32 + 1,
            r.below(8) as u32,
            &cmd,
        );
        spec.blk_volume = r.next() as u32;
        // the owner blob: any bytes up to the limit round-trip, anything longer is refused
        let ob_len = r.below(OWNER_MAX as u64 + 40) as usize;
        let ob = r.bytes(ob_len);
        match Owner::new(&ob) {
            Some(o) => {
                assert!(ob.len() <= OWNER_MAX);
                spec.owner = o;
            }
            None => assert!(ob.len() > OWNER_MAX),
        }
        spec.encode(&mut good).unwrap();
        let dec = VmSpec::decode(&good).expect("a valid spec must decode");
        assert_eq!(
            (dec.mem_mib, dec.vcpus, dec.flags),
            (spec.mem_mib, spec.vcpus, spec.flags)
        );
        assert_eq!(dec.owner.as_bytes(), spec.owner.as_bytes());
        let _ = dec.cmdline_str();
        // configuration blob and fork spec: arbitrary bytes never panic; accepted ones round-trip
        let cl = r.below(Config::SIZE as u64 + 20) as usize;
        let cb = r.bytes(cl);
        let _ = Config::decode(&cb);
        let _ = ConfigIn::decode(&cb);
        let _ = ForkSpec::decode(&cb);
        // image records: arbitrary bytes never panic; accepted ones round-trip
        if let Ok(st) = ImgStatus::decode(&cb) {
            let mut again = vec![0u8; ImgStatus::SIZE];
            st.encode(&mut again).unwrap();
            assert_eq!(ImgStatus::decode(&again).unwrap(), st);
        }
        let _ = img_name_ok(&cb);
        let ul = r.below(USERDATA_MAX as u64 + 1) as usize;
        let mut fb = vec![0u8; ForkSpec::SIZE];
        let fs = ForkSpec {
            config: ConfigIn::new("h-1", &r.bytes(ul)).unwrap(),
            ..Default::default()
        };
        fs.encode(&mut fb).unwrap();
        assert_eq!(ForkSpec::decode(&fb).unwrap(), fs);
        for _ in 0..r.below(4) {
            let i = r.below(fb.len() as u64) as usize;
            fb[i] = r.next() as u8;
        }
        if let Ok(f) = ForkSpec::decode(&fb) {
            let mut again = vec![0u8; ForkSpec::SIZE];
            f.encode(&mut again).unwrap();
            assert_eq!(ForkSpec::decode(&again).unwrap(), f);
        }
        for _ in 0..r.below(6) {
            let i = r.below(good.len() as u64) as usize;
            good[i] = r.next() as u8;
        }
        if let Ok(s) = VmSpec::decode(&good) {
            assert!(s.mem_mib != 0 && s.vcpus != 0 && s.cmdline_len as usize <= CMDLINE_MAX - 4);
            let _ = s.cmdline_str();
        }
        buf.truncate(r.below(buf.len() as u64 + 1) as usize);
        let _ = VmStatus::decode(&buf);
        let _ = Owner::decode(&buf);
        let _ = HvStats::decode(&buf);
        // too-short output buffers are errors
        let mut small = vec![0u8; r.below(40) as usize];
        assert!(VmStatus::default().encode(&mut small).is_err() || small.len() >= VmStatus::SIZE);
    }
    // HTTP request parser over hostile bytes
    for _ in 0..16 {
        let mut req: Vec<u8> = Vec::new();
        let m = ["GET", "POST", "DELETE", "", "G\0T", "POST\r"][r.below(6) as usize];
        req.extend_from_slice(m.as_bytes());
        req.extend_from_slice(b" /vms HTTP/1.1\r\n");
        for _ in 0..r.below(5) {
            let k = ["Content-Length", "content-length", "X", "Host"][r.below(4) as usize];
            let v = if r.chance(50) {
                r.below(100).to_string()
            } else {
                format!("{}", r.nasty())
            };
            req.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
        }
        req.extend_from_slice(b"\r\n");
        let extra = r.below(120) as usize;
        req.extend(r.bytes(extra));
        if r.chance(30) {
            let cut = r.below(req.len() as u64 + 1) as usize;
            req.truncate(cut);
        }
        let _ = fvctl_daemon::http::read_request(&req[..]);
    }
}

fn main() {
    drive("hypercall", one);
}
