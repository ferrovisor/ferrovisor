//! One command: its pipes, its time limit, its end.

use crate::{environment, sys, Defaults, Refused};
use fv_exec::{read_message, write_message, ErrorKind, Exec, Message, Status, MAX_PAYLOAD};
use std::ffi::OsStr;
use std::io::{self, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// After the command ended, output that a process it left in the background still holds open is waited for this long
/// without a byte.
const QUIET: Duration = Duration::from_millis(200);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The process group of the command while its leader is not reaped: only then the number is surely its own.
struct Group(Mutex<Option<u32>>);
impl Group {
    fn kill(&self) {
        if let Some(pid) = *lock(&self.0) {
            sys::kill_group(pid);
        }
    }
}

struct Out {
    /// the connection, `None` once the result was sent: nothing may follow it
    to: Option<TcpStream>,
    /// when output last moved
    last: Instant,
}

/// Copy one output pipe to the connection until it ends. Goes on reading when nobody listens any more, so that a
/// process left in the background does not block or die on it.
fn pump(mut from: impl Read, out: &Mutex<Out>, group: &Group, stderr: bool) {
    let mut buf = vec![0; MAX_PAYLOAD];
    while let Ok(n @ 1..) = from.read(&mut buf) {
        let mut o = lock(out);
        let m = if stderr {
            Message::Stderr(&buf[..n])
        } else {
            Message::Stdout(&buf[..n])
        };
        if o.to.as_mut().is_some_and(|s| write_message(s, &m).is_err()) {
            o.to = None;
            group.kill();
        }
        o.last = Instant::now();
    }
}

/// Feed standard input from the connection. When the connection ends before the command did, the command is killed.
fn feed(mut rd: BufReader<TcpStream>, stdin: ChildStdin, group: &Group) {
    let mut stdin = Some(stdin);
    let mut buf = Vec::new();
    loop {
        match read_message(&mut rd, &mut buf) {
            Ok(Message::Data(d)) => {
                // a command that closed its input is no error
                if stdin.as_mut().is_some_and(|s| s.write_all(d).is_err()) {
                    stdin = None;
                }
            }
            Ok(Message::DataEnd) => stdin = None,
            // gone, or not speaking the protocol. After the end of the command this kills nothing
            _ => return group.kill(),
        }
    }
}

pub(crate) fn exec(
    s: &TcpStream,
    rd: BufReader<TcpStream>,
    e: &Exec<'_>,
    d: &Defaults,
) -> Result<(), Refused> {
    let Some((prog, args)) = e.argv.split_first().filter(|(p, _)| !p.is_empty()) else {
        return Err(Refused(ErrorKind::Invalid, "no command".into()));
    };
    let cwd = [e.cwd, &d.cwd, b"/"]
        .into_iter()
        .find(|c| !c.is_empty())
        .unwrap_or(b"/");
    // a missing directory would look like a missing program
    if !std::path::Path::new(OsStr::from_bytes(cwd)).is_dir() {
        let c = String::from_utf8_lossy(cwd).into_owned();
        return Err(Refused(ErrorKind::NotFound, format!("no directory {c}")));
    }
    let mut child = Command::new(OsStr::from_bytes(prog))
        .args(args.iter().map(|a| OsStr::from_bytes(a)))
        .env_clear()
        .envs(
            environment(d, e)
                .iter()
                .map(|(k, v)| (OsStr::from_bytes(k), OsStr::from_bytes(v))),
        )
        .current_dir(OsStr::from_bytes(cwd))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()?;
    let group = Arc::new(Group(Mutex::new(Some(child.id()))));
    let (Some(stdin), Some(stdout), Some(stderr)) =
        (child.stdin.take(), child.stdout.take(), child.stderr.take())
    else {
        return Err(Refused(ErrorKind::Io, "no pipes".into()));
    };
    let out = Arc::new(Mutex::new(Out {
        to: Some(s.try_clone()?),
        last: Instant::now(),
    }));
    // an idle command is no stalled transfer: the time limit and the end of the connection bound it
    s.set_read_timeout(None)?;
    let g = group.clone();
    std::thread::spawn(move || feed(rd, stdin, &g));
    let (done, ended) = mpsc::channel::<()>();
    let pipes: [(Box<dyn Read + Send>, bool); 2] =
        [(Box::new(stdout), false), (Box::new(stderr), true)];
    for (pipe, is_err) in pipes {
        let (o, g, done) = (out.clone(), group.clone(), done.clone());
        std::thread::spawn(move || {
            pump(pipe, &o, &g, is_err);
            drop(done);
        });
    }
    drop(done);
    let (tx, exited) = mpsc::channel();
    let (g, pid) = (group.clone(), child.id());
    std::thread::spawn(move || {
        sys::wait_exit_unreaped(pid);
        let mut leader = lock(&g.0);
        *leader = None;
        let _ = tx.send(child.wait());
    });

    let gone = |_| Refused(ErrorKind::Io, "the command was lost".into());
    let (status, timed_out) = if e.timeout_ms == 0 {
        (exited.recv().map_err(gone)?, false)
    } else {
        match exited.recv_timeout(Duration::from_millis(e.timeout_ms.into())) {
            Ok(st) => (st, false),
            Err(_) => {
                group.kill();
                (exited.recv().map_err(gone)?, true)
            }
        }
    };
    let status = status?;
    // the pipes normally end with the command
    while let Err(RecvTimeoutError::Timeout) = ended.recv_timeout(QUIET) {
        // a pump that is sending holds the lock: then this waits for it
        if lock(&out).last.elapsed() >= QUIET {
            break;
        }
    }
    let status = match (status.code(), status.signal()) {
        (Some(c), _) => Status::Code(c),
        (None, sig) => Status::Signal(sig.unwrap_or(0)),
    };
    let to = lock(&out).to.take();
    match to {
        Some(mut s) => Ok(write_message(&mut s, &Message::Exit { status, timed_out })?),
        None => Err(io::Error::from(io::ErrorKind::BrokenPipe).into()),
    }
}
