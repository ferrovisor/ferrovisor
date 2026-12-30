//! `/init` of a sandbox guest (ADR-061), made by `cargo xtask oci-image --agent`.
//!
//! PID 1 mounts the pseudo file systems, starts itself again as `/init serve` and from then on only reaps processes: the
//! server waits for its commands itself, which a parent that reaps everything would disturb. The server listens, reports
//! `FV_READY` (a template is frozen there, each fork goes on from it), applies the fork's configuration (`fv-agent`)
//! and serves the management VM.

use fv_agent::Sys;
use fv_agent_linux::{fvhv, LinuxSys};
use fv_guest_agent::{serve, sys, Defaults};
use fv_hypercall::{Config, Nr};
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

/// The management VM on the worker network.
const MGMT: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 200, 0, 1));
/// Environment and directory of the image: one encoded `fv_exec::Message::Exec`.
const DEFAULTS: &str = "/.fv/defaults";

fn main() {
    if std::process::id() == 1 {
        init()
    } else {
        server()
    }
}

fn init() -> ! {
    for (fs, at) in [
        (c"proc", c"/proc"),
        (c"sysfs", c"/sys"),
        (c"devtmpfs", c"/dev"),
        (c"tmpfs", c"/tmp"),
        (c"tmpfs", c"/run"),
        (c"devpts", c"/dev/pts"),
        (c"tmpfs", c"/dev/shm"),
    ] {
        let _ = std::fs::create_dir_all(at.to_string_lossy().as_ref());
        // devtmpfs may be mounted by the kernel already
        if let Err(e) = sys::mount(fs, at) {
            if e.raw_os_error() != Some(16) {
                println!("FV-SANDBOX: WARN mount {at:?}: {e}");
            }
        }
    }
    for (to, name) in [
        ("", "fd"),
        ("/0", "stdin"),
        ("/1", "stdout"),
        ("/2", "stderr"),
    ] {
        let _ = std::os::unix::fs::symlink(format!("/proc/self/fd{to}"), format!("/dev/{name}"));
    }
    if let Err(e) = sys::loopback_up() {
        println!("FV-SANDBOX: WARN loopback: {e}");
    }
    let server = match Command::new("/proc/self/exe").arg("serve").spawn() {
        Ok(c) => c.id(),
        Err(e) => {
            println!("FV-SANDBOX: FAIL the agent does not start: {e}");
            0
        }
    };
    loop {
        match sys::reap_any() {
            // not started again: it would run after code that could kill it, in a guest that is only good for the bin
            Ok(p) if p == server => println!("FV-SANDBOX: the agent ended, this sandbox is over"),
            Ok(_) => {}
            Err(_) => std::thread::sleep(Duration::from_secs(1)),
        }
    }
}

fn server() {
    let defaults = match std::fs::read(DEFAULTS).and_then(|f| Defaults::parse(&f)) {
        Ok(d) => d,
        Err(e) => {
            println!("FV-SANDBOX: WARN {DEFAULTS}: {e}");
            Defaults::default()
        }
    };
    let l = match TcpListener::bind((Ipv4Addr::UNSPECIFIED, fv_exec::PORT)) {
        Ok(l) => l,
        Err(e) => return println!("FV-SANDBOX: FAIL port {}: {e}", fv_exec::PORT),
    };
    static VM: AtomicU32 = AtomicU32::new(0);
    // a template never comes back from this; a fork does, with its id; a VM without snapshot gets 0
    let id = fvhv(Nr::Ready);
    let mut out = std::io::stdout();
    let mut s = LinuxSys::new(&mut out);
    match id {
        Some(id) if id != 0 => {
            VM.store(id as u32, Ordering::Release);
            fv_agent::run_after_fork(&mut s, id);
        }
        _ => {
            let mut buf = [0u8; Config::SIZE];
            let cfg = s
                .config_read(&mut buf)
                .ok()
                .and_then(|n| Config::decode(buf.get(..n)?).ok());
            VM.store(cfg.map_or(0, |c| c.vm_id), Ordering::Release);
            let _ = s.state_ready();
        }
    }
    println!(
        "FV-SANDBOX: vm{} serves port {}",
        VM.load(Ordering::Acquire),
        fv_exec::PORT
    );
    serve(&l, MGMT, || VM.load(Ordering::Acquire), defaults);
}
