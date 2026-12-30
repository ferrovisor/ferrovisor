//! The agent's effects on a Linux guest (`fv_agent::Sys` for a musl userspace): `/dev/fvhv`,
//! `/dev/random`, `sethostname(2)`, `getrandom(2)`, the NIC ioctls. Shared by every guest `/init` that
//! runs the post-fork agent (the test init, the pilot database template).
use std::fs;
use std::io::Write;

/// # Safety
/// The caller must pass arguments valid for syscall `nr` (pointers must be valid for the
/// kernel to read/write for the duration of the call).
pub unsafe fn syscall(nr: usize, a: [usize; 6]) -> isize {
    let ret: isize;
    // SAFETY: forwarded from the caller; the syscall instruction clobbers rcx and r11.
    unsafe {
        std::arch::asm!("syscall", inlateout("rax") nr as isize => ret, in("rdi") a[0], in("rsi") a[1], in("rdx") a[2], in("r10") a[3], in("r8") a[4], in("r9") a[5], lateout("rcx") _, lateout("r11") _, options(nostack));
    }
    ret
}

/// One argument-less hypercall through the kernel's hypercall device (ADR-037).
pub fn fvhv(nr: fv_hypercall::Nr) -> Option<u64> {
    use std::os::fd::AsRawFd;
    let f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(fv_hypercall::dev::PATH)
        .ok()?;
    let mut c = fv_hypercall::dev::plain(nr, [0; 4]);
    // SAFETY: `f` is an open /dev/fvhv and the call has no buffer.
    unsafe { fv_hypercall::dev::ioctl(f.as_raw_fd(), &mut c) }.ok()
}

/// The agent's effects on this guest: `/dev/fvhv`, `/dev/random`, `sethostname(2)`, `getrandom(2)`.
/// A program the guest implements itself: `Some(exit code)` when it handled `prog` with `args`.
pub type Builtin = dyn Fn(&str, &[&str]) -> Option<i32>;

pub struct LinuxSys<'a, W: Write> {
    pub out: &'a mut W,
    /// programs the guest implements itself: called with the program and its arguments before anything
    /// is executed; `Some(code)` means handled
    builtin: Option<&'a Builtin>,
}

impl<'a, W: Write> LinuxSys<'a, W> {
    pub fn new(out: &'a mut W) -> Self {
        LinuxSys { out, builtin: None }
    }
    pub fn with_builtin(mut self, f: &'a Builtin) -> Self {
        self.builtin = Some(f);
        self
    }
    fn dev_call(&self, c: &mut fv_hypercall::dev::Call) -> Result<u64, i64> {
        use std::os::fd::AsRawFd;
        let f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(fv_hypercall::dev::PATH)
            .map_err(|e| -(e.raw_os_error().unwrap_or(5) as i64))?;
        // SAFETY: `f` is an open /dev/fvhv; `c` points to buffers owned by the caller for the call.
        unsafe { fv_hypercall::dev::ioctl(f.as_raw_fd(), c) }
    }
    fn random_ioctl(&self, req: usize, arg: usize) -> Result<(), i64> {
        use std::os::fd::AsRawFd;
        let f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/random")
            .map_err(|e| -(e.raw_os_error().unwrap_or(5) as i64))?;
        // SAFETY: SYS_ioctl on an open fd; `arg` is 0 or points to a buffer that outlives the call.
        let r = unsafe { syscall(16, [f.as_raw_fd() as usize, req, arg, 0, 0, 0]) };
        if r < 0 {
            Err(r as i64)
        } else {
            Ok(())
        }
    }
}

impl<W: Write> fv_agent::Sys for LinuxSys<'_, W> {
    fn config_read(&mut self, buf: &mut [u8]) -> Result<usize, i64> {
        let mut c = fv_hypercall::dev::with_buf(
            fv_hypercall::Nr::ConfigRead,
            [0, buf.len() as u64, 0, 0],
            0,
            buf.as_mut_ptr().cast_const(),
            buf.len(),
            fv_hypercall::dev::OUT,
        );
        self.dev_call(&mut c).map(|n| n as usize)
    }
    fn add_entropy(&mut self, bytes: &[u8]) -> Result<(), i64> {
        // struct rand_pool_info { int entropy_count (bits); int buf_size; u32 buf[]; }
        let mut v = Vec::with_capacity(8 + bytes.len());
        v.extend_from_slice(&((bytes.len() * 8) as i32).to_ne_bytes());
        v.extend_from_slice(&(bytes.len() as i32).to_ne_bytes());
        v.extend_from_slice(bytes);
        self.random_ioctl(0x4008_5203, v.as_ptr() as usize)
    }
    fn reseed_crng(&mut self) -> Result<(), i64> {
        self.random_ioctl(0x5207, 0)
    }
    fn random_sample(&mut self, out: &mut [u8]) -> Result<(), i64> {
        // SAFETY: SYS_getrandom writes at most `out.len()` bytes into `out`.
        let r = unsafe { syscall(318, [out.as_mut_ptr() as usize, out.len(), 0, 0, 0, 0]) };
        if r < 0 {
            Err(r as i64)
        } else {
            Ok(())
        }
    }
    fn set_hostname(&mut self, name: &[u8]) -> Result<(), i64> {
        // SAFETY: SYS_sethostname reads `name.len()` bytes from `name`.
        let r = unsafe { syscall(170, [name.as_ptr() as usize, name.len(), 0, 0, 0, 0]) };
        if r < 0 {
            Err(r as i64)
        } else {
            Ok(())
        }
    }
    fn set_net(&mut self, mac: [u8; 6], ip: [u8; 4], gateway: [u8; 4]) -> Result<(), i64> {
        // an AF_INET datagram socket carries the interface ioctls
        // SAFETY: socket(2) with constant arguments.
        let fd = unsafe { syscall(41, [2, 2, 0, 0, 0, 0]) };
        if fd < 0 {
            return Err(fd as i64);
        }
        let fd = fd as usize;
        let ioctl = |req: usize, buf: &mut [u8]| -> Result<(), i64> {
            // SAFETY: ioctl on a socket we own; `buf` is a live buffer at least as large as the
            // structure the request reads or writes (struct ifreq 40 bytes, struct rtentry 120).
            let r = unsafe { syscall(16, [fd, req, buf.as_mut_ptr() as usize, 0, 0, 0]) };
            if r < 0 {
                Err(r as i64)
            } else {
                Ok(())
            }
        };
        let sockaddr = |b: &mut [u8], a: [u8; 4]| {
            b[..2].copy_from_slice(&2u16.to_ne_bytes()); // AF_INET
            b[4..8].copy_from_slice(&a);
        };
        let mut ifr = [0u8; 40];
        ifr[..4].copy_from_slice(b"eth0");
        // SIOCSIFHWADDR: sa_family ARPHRD_ETHER + the address
        ifr[16..18].copy_from_slice(&1u16.to_ne_bytes());
        ifr[18..24].copy_from_slice(&mac);
        let mut res = ioctl(0x8924, &mut ifr);
        // the link up (a template without `ip=` on its command line has eth0 down): SIOCGIFFLAGS / SIOCSIFFLAGS
        ifr[16..].fill(0);
        res = res.and(ioctl(0x8913, &mut ifr));
        let flags = u16::from_ne_bytes([ifr[16], ifr[17]]) | 1; // IFF_UP
        ifr[16..18].copy_from_slice(&flags.to_ne_bytes());
        res = res.and(ioctl(0x8914, &mut ifr));
        // SIOCSIFADDR, SIOCSIFNETMASK (the worker network is a /16)
        ifr[16..].fill(0);
        sockaddr(&mut ifr[16..32], ip);
        res = res.and(ioctl(0x8916, &mut ifr));
        ifr[16..].fill(0);
        sockaddr(&mut ifr[16..32], [255, 255, 0, 0]);
        res = res.and(ioctl(0x891C, &mut ifr));
        // the default route: the kernel may have dropped the template's with its address; remove
        // whatever is left (errors ignored) and add it again. RTF_UP | RTF_GATEWAY
        let mut rt = [0u8; 120];
        sockaddr(&mut rt[8..24], [0; 4]);
        sockaddr(&mut rt[24..40], gateway);
        sockaddr(&mut rt[40..56], [0; 4]);
        rt[56..58].copy_from_slice(&3u16.to_ne_bytes());
        let _ = ioctl(0x890C, &mut rt); // SIOCDELRT
        res = res.and(ioctl(0x890B, &mut rt)); // SIOCADDRT
                                               // SAFETY: close(2) of the socket opened above.
        unsafe { syscall(3, [fd, 0, 0, 0, 0, 0]) };
        res
    }
    fn run_command(&mut self, cmd: &[u8]) -> Result<i32, i64> {
        let text = String::from_utf8_lossy(cmd).into_owned();
        let mut parts = text.split(' ').filter(|p| !p.is_empty());
        let prog = parts.next().ok_or(-22i64)?;
        let args: Vec<&str> = parts.collect();
        if let Some(code) = self.builtin.and_then(|f| f(prog, &args)) {
            return Ok(code);
        }
        let st = std::process::Command::new(prog)
            .args(&args)
            .status()
            .map_err(|e| -(e.raw_os_error().unwrap_or(2) as i64))?;
        Ok(st.code().unwrap_or(-1))
    }
    fn realtime_secs(&mut self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
    fn set_realtime(&mut self, secs: u64) -> Result<(), i64> {
        // clock_settime(CLOCK_REALTIME, {secs, 0})
        let ts = [secs as i64, 0i64];
        // SAFETY: SYS_clock_settime reads one 16-byte timespec from `ts`, which outlives the call.
        let r = unsafe { syscall(227, [0, ts.as_ptr() as usize, 0, 0, 0, 0]) };
        if r < 0 {
            Err(r as i64)
        } else {
            Ok(())
        }
    }
    fn state_ready(&mut self) -> Result<(), i64> {
        let mut c = fv_hypercall::dev::plain(
            fv_hypercall::Nr::State,
            [fv_hypercall::GUEST_STATE_READY, 0, 0, 0],
        );
        self.dev_call(&mut c).map(|_| ())
    }
    fn line(&mut self, args: std::fmt::Arguments<'_>) {
        let _ = writeln!(self.out, "{args}");
        let _ = self.out.flush();
    }
}
