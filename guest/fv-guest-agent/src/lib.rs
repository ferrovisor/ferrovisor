//! The server side of the sandbox protocol (`fv-exec`, ADR-061): runs commands and moves files in this guest.
//! [`handle`] serves one connection; the program (`main.rs`) is the guest's `/init` around it.

mod files;
mod run;
pub mod sys;

use fv_exec::{read_message, write_message, ErrorKind, Exec, Message, VERSION};
use std::io::{self, BufReader, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Operations at once; the next one gets [`ErrorKind::Busy`].
pub const MAX_OPS: usize = 16;
/// The daemon must take or send bytes within this once a transfer runs.
const STALL: Duration = Duration::from_secs(30);

/// What every command gets unless the request says otherwise.
#[derive(Debug, Clone, Default)]
pub struct Defaults {
    /// `NAME=value`, applied in order
    pub env: Vec<Vec<u8>>,
    /// working directory, empty for `/`
    pub cwd: Vec<u8>,
}

impl Defaults {
    /// From a file with one encoded [`Message::Exec`] (written by `cargo xtask oci-image --agent`).
    pub fn parse(file: &[u8]) -> io::Result<Defaults> {
        let mut buf = Vec::new();
        match read_message(&mut &file[..], &mut buf)? {
            Message::Exec(e) => Ok(Defaults {
                env: e.env.iter().map(|v| v.to_vec()).collect(),
                cwd: e.cwd.to_vec(),
            }),
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }
}

/// Accept forever, one thread per connection. Connections from another address than `peer` are closed.
pub fn serve(l: &TcpListener, peer: IpAddr, vm_id: impl Fn() -> u32, d: Defaults) {
    let d = Arc::new(d);
    let live = Arc::new(AtomicUsize::new(0));
    for s in l.incoming() {
        let Ok(s) = s else {
            // out of file descriptors, for example: do not spin
            std::thread::sleep(Duration::from_millis(50));
            continue;
        };
        if s.peer_addr().map(|a| a.ip()).ok() != Some(peer) {
            continue;
        }
        let busy = live.fetch_add(1, Ordering::AcqRel) >= MAX_OPS;
        let (d, live, id) = (d.clone(), live.clone(), vm_id());
        let live2 = live.clone();
        let t = std::thread::Builder::new().spawn(move || {
            let _ = handle(&s, id, &d, busy);
            live.fetch_sub(1, Ordering::AcqRel);
        });
        if t.is_err() {
            live2.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// An operation that failed: what the daemon is told.
pub(crate) struct Refused(pub ErrorKind, pub String);

impl From<io::Error> for Refused {
    fn from(e: io::Error) -> Refused {
        let kind = match e.kind() {
            io::ErrorKind::NotFound => ErrorKind::NotFound,
            io::ErrorKind::PermissionDenied => ErrorKind::Denied,
            io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => ErrorKind::Invalid,
            _ => ErrorKind::Io,
        };
        Refused(kind, e.to_string())
    }
}

/// One connection: greeting, one request, its data, the result.
pub fn handle(s: &TcpStream, vm_id: u32, d: &Defaults, busy: bool) -> io::Result<()> {
    s.set_nodelay(true)?;
    s.set_write_timeout(Some(STALL))?;
    s.set_read_timeout(Some(STALL))?;
    let mut w = s;
    write_message(
        &mut w,
        &Message::Hello {
            version: VERSION,
            vm_id,
        },
    )?;
    let mut rd = BufReader::new(s.try_clone()?);
    let mut buf = Vec::new();
    let r = match read_message(&mut rd, &mut buf) {
        _ if busy => Err(Refused(ErrorKind::Busy, "too many operations".into())),
        Ok(Message::Exec(e)) => run::exec(s, rd, &e, d),
        Ok(Message::Put { path, mode, size }) => files::put(&mut rd, path, mode, size)
            .and_then(|size| Ok(write_message(&mut w, &Message::Done { size })?)),
        Ok(Message::Get { path, max }) => files::get(&mut w, path, max)
            .and_then(|size| Ok(write_message(&mut w, &Message::Done { size })?)),
        Ok(_) => Err(Refused(ErrorKind::Invalid, "not a request".into())),
        Err(e) => Err(e.into()),
    };
    if let Err(Refused(kind, text)) = r {
        let t = text.as_bytes();
        let text = &t[..t.len().min(1024)];
        write_message(&mut w, &Message::Error { kind, text })?;
    }
    w.flush()?;
    // the result must not be lost to a reset because of unread input
    s.shutdown(std::net::Shutdown::Write)?;
    s.set_read_timeout(Some(Duration::from_secs(2)))?;
    let _ = io::copy(&mut io::Read::take(s, 1 << 20), &mut io::sink());
    Ok(())
}

/// The environment of a command: a usable minimum, the image's, the request's; later entries win.
pub(crate) fn environment(d: &Defaults, e: &Exec<'_>) -> Vec<(Vec<u8>, Vec<u8>)> {
    let base: [&[u8]; 3] = [
        b"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        b"HOME=/root",
        b"TERM=dumb",
    ];
    base.into_iter()
        .chain(d.env.iter().map(Vec::as_slice))
        .chain(e.env.iter().copied())
        .filter_map(|v| {
            let i = v.iter().position(|&b| b == b'=')?;
            Some((v[..i].to_vec(), v[i + 1..].to_vec()))
        })
        .collect()
}
