//! Access to the hypervisor: a trait (so the API layer is testable) and the real backend that goes
//! through the management VM kernel's hypercall device `/dev/fvhv` (ADR-037).

use fv_hypercall::*;

/// Largest piece of an image per `IMG_WRITE`: what the kernel driver's buffer takes (64 KiB).
pub const IMG_CHUNK: usize = 64 << 10;

pub trait Hv {
    fn version(&mut self) -> Result<u64, Errno>;
    fn create(&mut self, spec: &VmSpec) -> Result<u32, Errno>;
    /// A new image of `size` bytes (`IMG_CREATE`); returns its id.
    fn img_create(&mut self, name: &str, size: u64) -> Result<u32, Errno>;
    /// Append `data` at `offset` (the bytes written so far; at most [`IMG_CHUNK`] per call).
    fn img_write(&mut self, img: u32, offset: u64, data: &[u8]) -> Result<(), Errno>;
    fn img_seal(&mut self, img: u32) -> Result<(), Errno>;
    fn img_delete(&mut self, img: u32) -> Result<(), Errno>;
    /// All images, in id order.
    fn img_list(&mut self) -> Result<Vec<ImgStatus>, Errno>;
    fn start(&mut self, vm: u32) -> Result<(), Errno>;
    fn stop(&mut self, vm: u32) -> Result<(), Errno>;
    fn destroy(&mut self, vm: u32) -> Result<(), Errno>;
    /// Arm a snapshot at the guest's next FV_READY.
    fn snapshot(&mut self, vm: u32) -> Result<(), Errno>;
    /// Fork the VM's snapshot, with the owner blob for the fork; returns the new VM id.
    fn fork(&mut self, vm: u32, spec: &ForkSpec) -> Result<u32, Errno>;
    /// All live VMs (including the management VM itself, flagged privileged), in id order.
    fn list(&mut self) -> Result<Vec<VmStatus>, Errno>;
    /// Ask the hypervisor to restart the management VM (planned restart; does not return on success
    /// before the VM is stopped).
    fn restart_mgmt(&mut self) -> Result<(), Errno>;
    fn status(&mut self, vm: u32) -> Result<VmStatus, Errno>;
    /// Console bytes of `vm` from stream offset `offset` (the hypervisor keeps only the last
    /// bytes: `start` > `offset` when output was overwritten).
    fn console(&mut self, vm: u32, offset: u64) -> Result<HvLogChunk, Errno>;
    fn stats(&mut self) -> Result<HvStats, Errno>;
    /// Warm-reset the machine (does not return on success).
    fn reset(&mut self) -> Result<(), Errno>;
    /// Hypervisor log ring (`LOG_CUR` / `LOG_PREV`) from stream offset `offset`.
    fn hvlog(&mut self, which: u64, offset: u64) -> Result<HvLogChunk, Errno>;
    /// `HV_HEARTBEAT`: the daemon is alive (the supervisor relaunches a management VM that stops sending it).
    /// Test doubles need not care.
    fn heartbeat(&mut self) -> Result<(), Errno> {
        Ok(())
    }
}

/// One chunk of a byte stream (hypervisor log, VM console): `data` starts at stream offset
/// `start`; `total` is the current stream length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HvLogChunk {
    pub start: u64,
    pub total: u64,
    pub data: Vec<u8>,
}

/// Parse a `[start][total][data]` reply (`LOG_READ`, `VM_CONSOLE`).
fn chunk(b: Vec<u8>) -> Result<HvLogChunk, Errno> {
    let u = |o: usize| -> Result<u64, Errno> {
        b.get(o..o + 8)
            .and_then(|s| s.try_into().ok())
            .map(u64::from_le_bytes)
            .ok_or(Errno::Inval)
    };
    Ok(HvLogChunk {
        start: u(0)?,
        total: u(8)?,
        data: b.get(LOG_HDR..).unwrap_or_default().to_vec(),
    })
}

fn check(r: u64) -> Result<u64, Errno> {
    if (r as i64) < 0 {
        Err(Errno::from_ret(r).unwrap_or(Errno::Inval))
    } else {
        Ok(r)
    }
}

pub struct RealHv {
    dev: std::fs::File,
}

impl RealHv {
    /// The hypercall device of the management VM's kernel (ADR-037): the hypervisor accepts
    /// hypercalls from CPL 0 only.
    pub fn open() -> std::io::Result<RealHv> {
        let dev = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(dev::PATH)?;
        Ok(RealHv { dev })
    }

    fn ioctl(&self, mut c: dev::Call) -> Result<u64, Errno> {
        use std::os::fd::AsRawFd;
        // SAFETY: `dev` is an open /dev/fvhv; the buffer of `c` (if any) is borrowed by the caller
        // for the duration of this call with the length given.
        match unsafe { dev::ioctl(self.dev.as_raw_fd(), &mut c) } {
            Ok(r) => check(r),
            Err(e) => {
                eprintln!("fvctl: /dev/fvhv ioctl: errno {}", -e);
                Err(if e == -7 { Errno::TooBig } else { Errno::Fault })
            }
        }
    }

    fn call(&self, nr: Nr, a: [u64; 4]) -> Result<u64, Errno> {
        self.ioctl(dev::plain(nr, a))
    }

    /// A call whose argument `arg` is a buffer the hypervisor reads (`data`).
    fn call_in(&self, nr: Nr, a: [u64; 4], arg: u32, data: &[u8]) -> Result<u64, Errno> {
        self.ioctl(dev::with_buf(
            nr,
            a,
            arg,
            data.as_ptr(),
            data.len(),
            dev::IN,
        ))
    }

    /// A call whose argument `arg` is a buffer of `len` bytes the hypervisor writes.
    fn call_out(&self, nr: Nr, a: [u64; 4], arg: u32, len: usize) -> Result<(u64, Vec<u8>), Errno> {
        let mut v = vec![0u8; len];
        // the driver writes into `v`: the pointer comes from a mutable borrow
        let r = self.ioctl(dev::with_buf(
            nr,
            a,
            arg,
            v.as_mut_ptr().cast_const(),
            len,
            dev::OUT,
        ))?;
        Ok((r, v))
    }
}

impl Hv for RealHv {
    fn version(&mut self) -> Result<u64, Errno> {
        self.call(Nr::Version, [0; 4])
    }
    fn create(&mut self, spec: &VmSpec) -> Result<u32, Errno> {
        let mut b = vec![0u8; VmSpec::SIZE];
        spec.encode(&mut b).map_err(|_| Errno::Inval)?;
        self.call_in(Nr::VmCreate, [0; 4], 0, &b).map(|v| v as u32)
    }
    fn img_create(&mut self, name: &str, size: u64) -> Result<u32, Errno> {
        self.call_in(
            Nr::ImgCreate,
            [size, 0, name.len() as u64, 0],
            1,
            name.as_bytes(),
        )
        .map(|v| v as u32)
    }
    fn img_write(&mut self, img: u32, offset: u64, data: &[u8]) -> Result<(), Errno> {
        if data.len() > IMG_CHUNK {
            return Err(Errno::TooBig);
        }
        self.call_in(
            Nr::ImgWrite,
            [img as u64, offset, 0, data.len() as u64],
            2,
            data,
        )
        .map(|_| ())
    }
    fn img_seal(&mut self, img: u32) -> Result<(), Errno> {
        self.call(Nr::ImgSeal, [img as u64, 0, 0, 0]).map(|_| ())
    }
    fn img_delete(&mut self, img: u32) -> Result<(), Errno> {
        self.call(Nr::ImgDelete, [img as u64, 0, 0, 0]).map(|_| ())
    }
    fn img_list(&mut self) -> Result<Vec<ImgStatus>, Errno> {
        const PAGE: usize = 16;
        let mut all: Vec<ImgStatus> = Vec::new();
        let mut after = 0u64;
        loop {
            let (n, b) = self.call_out(
                Nr::ImgList,
                [0, (PAGE * ImgStatus::SIZE) as u64, after, 0],
                0,
                PAGE * ImgStatus::SIZE,
            )?;
            let n = n as usize;
            for rec in b.chunks(ImgStatus::SIZE).take(n) {
                all.push(ImgStatus::decode(rec).map_err(|_| Errno::Inval)?);
            }
            match all.last() {
                Some(last) if n == PAGE => after = last.id as u64,
                _ => return Ok(all),
            }
        }
    }
    fn start(&mut self, vm: u32) -> Result<(), Errno> {
        self.call(Nr::VmStart, [vm as u64, 0, 0, 0]).map(|_| ())
    }
    fn stop(&mut self, vm: u32) -> Result<(), Errno> {
        self.call(Nr::VmStop, [vm as u64, 0, 0, 0]).map(|_| ())
    }
    fn destroy(&mut self, vm: u32) -> Result<(), Errno> {
        for _ in 0..100 {
            match self.call(Nr::VmDestroy, [vm as u64, 0, 0, 0]) {
                Err(Errno::Busy) => std::thread::sleep(std::time::Duration::from_millis(20)),
                r => return r.map(|_| ()),
            }
        }
        Err(Errno::Busy)
    }
    fn snapshot(&mut self, vm: u32) -> Result<(), Errno> {
        self.call(Nr::VmSnapshot, [vm as u64, 0, 0, 0]).map(|_| ())
    }
    fn fork(&mut self, vm: u32, spec: &ForkSpec) -> Result<u32, Errno> {
        let mut b = vec![0u8; ForkSpec::SIZE];
        spec.encode(&mut b).map_err(|_| Errno::Inval)?;
        self.call_in(Nr::VmFork, [vm as u64, 0, 0, 0], 1, &b)
            .map(|v| v as u32)
    }
    fn list(&mut self) -> Result<Vec<VmStatus>, Errno> {
        const PAGE: usize = 16;
        let mut all = Vec::new();
        let mut after = 0u64;
        loop {
            let (n, b) = self.call_out(
                Nr::VmList,
                [0, (PAGE * VmStatus::SIZE) as u64, after, 0],
                0,
                PAGE * VmStatus::SIZE,
            )?;
            let n = n as usize;
            for rec in b.chunks(VmStatus::SIZE).take(n) {
                all.push(VmStatus::decode(rec).map_err(|_| Errno::Inval)?);
            }
            match all.last() {
                Some(last) if n == PAGE => after = last.vm_id as u64,
                _ => return Ok(all),
            }
        }
    }
    fn restart_mgmt(&mut self) -> Result<(), Errno> {
        self.call(Nr::HvRestartMgmt, [0; 4]).map(|_| ())
    }
    fn heartbeat(&mut self) -> Result<(), Errno> {
        self.call(Nr::HvHeartbeat, [0; 4]).map(|_| ())
    }
    fn status(&mut self, vm: u32) -> Result<VmStatus, Errno> {
        let (_, b) = self.call_out(Nr::VmStatus, [vm as u64, 0, 0, 0], 1, VmStatus::SIZE)?;
        VmStatus::decode(&b).map_err(|_| Errno::Inval)
    }
    fn console(&mut self, vm: u32, offset: u64) -> Result<HvLogChunk, Errno> {
        const LEN: usize = 0x10000;
        let (n, mut b) =
            self.call_out(Nr::VmConsole, [vm as u64, offset, 0, LEN as u64], 2, LEN)?;
        b.truncate(LOG_HDR + n as usize);
        chunk(b)
    }
    fn reset(&mut self) -> Result<(), Errno> {
        self.call(Nr::HvReset, [0; 4]).map(|_| ())
    }
    fn hvlog(&mut self, which: u64, offset: u64) -> Result<HvLogChunk, Errno> {
        const LEN: usize = 0x10000;
        let (n, mut b) = self.call_out(Nr::LogRead, [which, offset, 0, LEN as u64], 2, LEN)?;
        b.truncate(LOG_HDR + n as usize);
        chunk(b)
    }
    fn stats(&mut self) -> Result<HvStats, Errno> {
        let (_, b) = self.call_out(Nr::HvStats, [0; 4], 0, HvStats::SIZE)?;
        HvStats::decode(&b).map_err(|_| Errno::Inval)
    }
}
