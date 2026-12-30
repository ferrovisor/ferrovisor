//! The few system calls `std` has no function for.

use fv_agent_linux::syscall;
use std::ffi::CStr;
use std::io;

fn check(r: isize) -> io::Result<usize> {
    if r < 0 {
        Err(io::Error::from_raw_os_error(-r as i32))
    } else {
        Ok(r as usize)
    }
}

/// `SIGKILL` to a process group. The caller makes sure that `pgid` is a group of its own (0 and 1 are refused).
pub fn kill_group(pgid: u32) {
    if let Some(p) = i32::try_from(pgid).ok().filter(|&p| p > 1) {
        // SAFETY: SYS_kill takes numbers only.
        let _ = unsafe { syscall(62, [-(p as isize) as usize, 9, 0, 0, 0, 0]) };
    }
}

/// Block until the child `pid` has ended, without reaping it: its number stays its own.
pub fn wait_exit_unreaped(pid: u32) {
    const P_PID: usize = 1;
    const WEXITED_WNOWAIT: usize = 4 | 0x0100_0000;
    loop {
        // SAFETY: SYS_waitid with a null siginfo and a null rusage writes nothing.
        let r = unsafe { syscall(247, [P_PID, pid as usize, 0, WEXITED_WNOWAIT, 0, 0]) };
        if check(r).err().map(|e| e.kind()) != Some(io::ErrorKind::Interrupted) {
            return;
        }
    }
}

/// Reap any child: `Ok(pid)`, or the error (`ECHILD` without children).
pub fn reap_any() -> io::Result<u32> {
    // SAFETY: SYS_wait4 with null status and rusage writes nothing.
    check(unsafe { syscall(61, [usize::MAX, 0, 0, 0, 0, 0]) }).map(|p| p as u32)
}

pub fn mount(fs: &CStr, at: &CStr) -> io::Result<()> {
    let (f, a) = (fs.as_ptr() as usize, at.as_ptr() as usize);
    // SAFETY: SYS_mount reads the NUL-terminated strings, which outlive the call; no flags, no data.
    check(unsafe { syscall(165, [f, a, f, 0, 0, 0]) }).map(|_| ())
}

/// Bring the loopback interface up (the kernel gives it 127.0.0.1 then).
pub fn loopback_up() -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let s = std::net::UdpSocket::bind("0.0.0.0:0")?;
    let mut ifr = [0u8; 40]; // struct ifreq: name (16), flags (2)
    ifr[..2].copy_from_slice(b"lo");
    ifr[16] = 1; // IFF_UP
    let a = [
        s.as_raw_fd() as usize,
        0x8914, // SIOCSIFFLAGS
        ifr.as_mut_ptr() as usize,
        0,
        0,
        0,
    ];
    // SAFETY: ioctl on a socket we own with a live buffer of the size of struct ifreq.
    check(unsafe { syscall(16, a) }).map(|_| ())
}
