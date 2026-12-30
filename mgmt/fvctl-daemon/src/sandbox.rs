//! Commands and files in a sandbox (ADR-061): the daemon's side of the protocol with the agent in the guest.
//!
//! **What the agent sends is hostile**: the code under test is root in its VM. Sizes and times are bounded here, the text
//! of the guest goes to the client as data (JSON strings, base64) and nowhere else, and the log has VM id, result and
//! duration only (a command line or a path may be a secret).
//!
//! No step waits with the API lock held.

use crate::api::{err_json, reply, Net};
use crate::http::{self, Head};
use crate::hv::Hv;
use crate::serve::{lock, Limited, Server};
use ferrovisor::api as wire;
use fv_exec::{read_message, write_message, ErrorKind, Message, Status, MAX_PAYLOAD};
use std::io::{self, BufReader, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// The agent must accept a connection and greet within this.
const CONNECT: Duration = Duration::from_secs(5);
/// What the agent gets on top of a command's own time limit to report the end.
const GRACE: Duration = Duration::from_secs(10);
/// A file transfer may take this long.
const TRANSFER: Duration = Duration::from_secs(300);

/// What a request asks for.
#[derive(Debug, PartialEq, Eq)]
pub enum Op {
    /// `destroy`: the VM is only for this command
    Exec {
        stream: bool,
        destroy: bool,
    },
    Put {
        path: Vec<u8>,
        mode: u32,
    },
    Get {
        path: Vec<u8>,
    },
}

/// How a request ended.
pub enum Outcome {
    /// not answered yet
    Reply((u16, String)),
    /// the answer went out in pieces, with this status
    Sent(u16),
}

type Refusal = (u16, String);

fn percent_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut b = s.bytes();
    while let Some(c) = b.next() {
        out.push(if c == b'%' {
            let hex = [b.next()?, b.next()?];
            let t = std::str::from_utf8(&hex).ok()?;
            u8::from_str_radix(t.strip_prefix('+').map_or(t, |_| "x"), 16).ok()?
        } else {
            c
        });
    }
    Some(out)
}

/// The sandbox operation of a request, with its VM; `None` if the route is another one.
pub fn route(method: &str, target: &str) -> Option<Result<(u32, Op), Refusal>> {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    let ["vms", id, what @ ("exec" | "files")] = parts[..] else {
        return None;
    };
    let q = |k: &str| {
        query
            .split('&')
            .find_map(|kv| kv.split_once('=').filter(|(n, _)| *n == k))
            .map(|(_, v)| v)
    };
    let file = || match q("path").and_then(percent_decode) {
        Some(p) if p.first() == Some(&b'/') && !p.contains(&0) && p.len() <= 4096 => Ok(p),
        _ => Err(err_json(400, "path: an absolute path, percent-encoded")),
    };
    let op = match (method, what) {
        ("POST", "exec") => Ok(Op::Exec {
            stream: q("stream") == Some("1"),
            destroy: q("destroy") == Some("1"),
        }),
        ("GET", "files") => file().map(|path| Op::Get { path }),
        ("PUT", "files") => match q("mode").map(|m| u32::from_str_radix(m, 8)) {
            None => file().map(|path| Op::Put { path, mode: 0o644 }),
            Some(Ok(mode)) if mode <= 0o7777 => file().map(|path| Op::Put { path, mode }),
            Some(_) => Err(err_json(400, "mode: octal, at most 7777")),
        },
        _ => Err(err_json(405, "method not allowed")),
    };
    let id = id.parse().map_err(|_| err_json(404, "no such vm"));
    Some(op.and_then(|op| Ok((id?, op))))
}

/// The message for a command the client asked for, checked.
fn exec_message(e: &wire::Exec, env: &[String]) -> Result<Vec<u8>, Refusal> {
    let t = e.timeout_s.unwrap_or(wire::EXEC_TIMEOUT_S);
    if !(1..=wire::EXEC_TIMEOUT_MAX_S).contains(&t) {
        let max = wire::EXEC_TIMEOUT_MAX_S;
        return Err(err_json(400, format!("timeout_s: 1 to {max} seconds")));
    }
    if e.argv.first().is_none_or(String::is_empty) {
        return Err(err_json(400, "argv: the program and its arguments"));
    }
    if e.env.keys().any(|k| k.is_empty() || k.contains('=')) {
        return Err(err_json(400, "env: a name is empty or has a `=`"));
    }
    let mut out = Vec::new();
    Message::Exec(fv_exec::Exec {
        timeout_ms: (t * 1000) as u32,
        cwd: e.cwd.as_bytes(),
        argv: e.argv.iter().map(String::as_bytes).collect(),
        env: env.iter().map(String::as_bytes).collect(),
    })
    .encode(&mut out)
    .map_err(|_| {
        err_json(
            400,
            "argv, env and cwd: at most 64 KiB together, 1024 entries each, no NUL characters",
        )
    })?;
    Ok(out)
}

/// The agent's refusal as a reply. Its text is the guest's: bounded, and only ever data in a JSON string.
fn refused(kind: ErrorKind, text: &[u8], file: bool) -> Refusal {
    let text = String::from_utf8_lossy(&text[..text.len().min(1024)]);
    let status = match kind {
        ErrorKind::NotFound if file => 404,
        ErrorKind::NotFound | ErrorKind::Denied | ErrorKind::Invalid => 422,
        ErrorKind::Busy => 503,
        ErrorKind::TooBig => 413,
        ErrorKind::Io => 502,
    };
    err_json(status, format!("sandbox: {text}"))
}

fn lost(e: io::Error) -> Refusal {
    match e.kind() {
        io::ErrorKind::InvalidData => err_json(502, "the sandbox's agent broke the protocol"),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
            err_json(504, "the sandbox's agent did not finish in time")
        }
        _ => err_json(502, "the connection to the sandbox was lost"),
    }
}

fn unexpected() -> Refusal {
    lost(io::ErrorKind::InvalidData.into())
}

/// Reads with a deadline for everything, however slowly the bytes come.
struct Until<'a>(&'a TcpStream, Instant);
impl Read for Until<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.1.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.0.set_read_timeout(Some(left))?;
        (&mut self.0).read(buf)
    }
}

/// Append at most up to `max` bytes; true if something was left out.
fn capped(to: &mut Vec<u8>, d: &[u8], max: usize) -> bool {
    let n = d.len().min(max - to.len());
    to.extend_from_slice(&d[..n]);
    n < d.len()
}

fn end_of(status: Status, timed_out: bool) -> wire::ExecEnd {
    let (exit_code, signal) = match status {
        Status::Code(c) => (Some(c), None),
        Status::Signal(s) => (None, Some(s)),
    };
    wire::ExecEnd {
        exit_code,
        signal,
        timed_out,
    }
}

/// Collect the whole output.
fn exec_whole(agent: &mut impl Read) -> Result<wire::ExecResult, Refusal> {
    let (mut r, mut buf) = (wire::ExecResult::default(), Vec::new());
    let max = wire::EXEC_OUTPUT_MAX;
    loop {
        match read_message(agent, &mut buf).map_err(lost)? {
            Message::Stdout(d) => r.stdout_truncated |= capped(&mut r.stdout_b64.0, d, max),
            Message::Stderr(d) => r.stderr_truncated |= capped(&mut r.stderr_b64.0, d, max),
            Message::Exit { status, timed_out } => {
                r.end = end_of(status, timed_out);
                return Ok(r);
            }
            Message::Error { kind, text } => return Err(refused(kind, text, false)),
            _ => return Err(unexpected()),
        }
    }
}

/// Pass the output on as it comes, a JSON object per line. `Err` before the first line only.
fn exec_stream(agent: &mut impl Read, client: &TcpStream) -> Result<(), Refusal> {
    let mut out = None;
    let mut buf = Vec::new();
    loop {
        let (event, last) = match read_message(agent, &mut buf) {
            Ok(Message::Stdout(d)) => (wire::ExecEvent::Stdout(wire::Base64(d.to_vec())), false),
            Ok(Message::Stderr(d)) => (wire::ExecEvent::Stderr(wire::Base64(d.to_vec())), false),
            Ok(Message::Exit { status, timed_out }) => {
                (wire::ExecEvent::Exit(end_of(status, timed_out)), true)
            }
            other => {
                let (status, body) = match other {
                    Ok(Message::Error { kind, text }) => refused(kind, text, false),
                    Ok(_) => unexpected(),
                    Err(e) => lost(e),
                };
                if out.is_none() {
                    return Err((status, body));
                }
                let text = serde_json::from_str::<wire::ErrorReply>(&body)
                    .map_or_else(|_| "lost".into(), |e| e.error);
                (wire::ExecEvent::Error(text), true)
            }
        };
        let mut line = serde_json::to_vec(&event).unwrap_or_default();
        line.push(b'\n');
        if out.is_none() {
            out = http::Chunked::start(client, 200, "application/x-ndjson").ok();
        }
        // a client that is gone: the caller closes the connection to the agent, which kills the command
        let Some(o) = out
            .as_mut()
            .and_then(|o| o.write(&line).is_ok().then_some(o))
        else {
            return Ok(());
        };
        if last {
            let _ = o.end();
            return Ok(());
        }
    }
}

/// Send the file in the request's body, then read the result.
fn put(
    agent: &mut impl Read,
    mut to: &TcpStream,
    body: &mut impl Read,
    path: &[u8],
    mode: u32,
    size: u64,
) -> Result<wire::FileStored, Refusal> {
    write_message(&mut to, &Message::Put { path, mode, size }).map_err(lost)?;
    let mut buf = vec![0; MAX_PAYLOAD];
    let mut left = size;
    while left > 0 {
        let n = buf.len().min(left as usize);
        if let Err(e) = body.read_exact(&mut buf[..n]) {
            return Err(err_json(400, format!("body: {e}")));
        }
        // an agent that refuses the file says why and stops reading: the answer below tells
        if write_message(&mut to, &Message::Data(&buf[..n])).is_err() {
            break;
        }
        left -= n as u64;
    }
    match read_message(agent, &mut Vec::new()).map_err(lost)? {
        Message::Done { size: n } if n == size && left == 0 => Ok(wire::FileStored {
            path: String::from_utf8_lossy(path).into_owned(),
            size,
        }),
        Message::Error { kind, text } => Err(refused(kind, text, true)),
        _ => Err(unexpected()),
    }
}

/// Pass a file on. `Err` before the first byte only; a transfer that breaks later lacks its end mark.
fn get(
    agent: &mut impl Read,
    mut to: &TcpStream,
    client: &TcpStream,
    path: &[u8],
) -> Result<(), Refusal> {
    let max = wire::FILE_MAX;
    write_message(&mut to, &Message::Get { path, max }).map_err(lost)?;
    let mut out: Option<http::Chunked<&TcpStream>> = None;
    let (mut buf, mut sent) = (Vec::new(), 0u64);
    loop {
        let m = read_message(agent, &mut buf);
        let (data, last) = match &m {
            Ok(Message::Data(d)) if sent + d.len() as u64 <= max => (*d, false),
            Ok(Message::Done { size }) if *size == sent => (&[][..], true),
            _ if out.is_some() => return Ok(()),
            Ok(Message::Error { kind, text }) => return Err(refused(*kind, text, true)),
            Ok(_) => return Err(unexpected()),
            Err(_) => return Err(m.map_err(lost).err().unwrap_or_else(unexpected)),
        };
        if out.is_none() {
            out = http::Chunked::start(client, 200, "application/octet-stream").ok();
        }
        sent += data.len() as u64;
        let Some(o) = out
            .as_mut()
            .and_then(|o| o.write(data).is_ok().then_some(o))
        else {
            return Ok(());
        };
        if last {
            let _ = o.end();
            return Ok(());
        }
    }
}

impl<H: Hv + Send + 'static, N: Net + Send + 'static> Server<H, N> {
    /// Serve one sandbox request. The body is still in `rd`.
    pub(crate) fn sandbox(
        &self,
        client: &TcpStream,
        rd: &mut BufReader<Limited<'_>>,
        h: &Head,
        id: u32,
        op: &Op,
    ) -> Outcome {
        let t = Instant::now();
        let r = self.operation(client, rd, h, id, op);
        let status = match &r {
            Ok(o) => match o {
                Outcome::Reply((s, _)) | Outcome::Sent(s) => *s,
            },
            Err((s, _)) => *s,
        };
        let what = match op {
            Op::Exec { .. } => "exec",
            Op::Put { .. } => "file in",
            Op::Get { .. } => "file out",
        };
        let mut api = lock(&self.api);
        api.log(format!(
            "vm{id} {what}: {status} after {} ms",
            t.elapsed().as_millis()
        ));
        // whatever became of the command, and of the client
        if matches!(op, Op::Exec { destroy: true, .. }) {
            let _ = api.handle("DELETE", &format!("/vms/{id}"), b"");
        }
        drop(api);
        r.unwrap_or_else(Outcome::Reply)
    }

    fn operation(
        &self,
        client: &TcpStream,
        rd: &mut BufReader<Limited<'_>>,
        h: &Head,
        id: u32,
        op: &Op,
    ) -> Result<Outcome, Refusal> {
        // the request first: a bad one costs the sandbox nothing
        let mut stdin = Vec::new();
        let mut request = Vec::new();
        let mut time = TRANSFER;
        match op {
            Op::Exec { .. } => {
                let b = http::read_body(rd, h.content_length).map_err(|e| err_json(400, e))?;
                let e: wire::Exec = serde_json::from_slice(&b)
                    .map_err(|e| err_json(400, format!("bad request: {e}")))?;
                let env: Vec<String> = e.env.iter().map(|(k, v)| format!("{k}={v}")).collect();
                request = exec_message(&e, &env)?;
                time = Duration::from_secs(e.timeout_s.unwrap_or(wire::EXEC_TIMEOUT_S)) + GRACE;
                stdin = e.stdin_b64.0;
            }
            Op::Put { .. } if h.content_length as u64 > wire::FILE_MAX => {
                let mib = wire::FILE_MAX >> 20;
                return Err(err_json(413, format!("a file has at most {mib} MiB")));
            }
            Op::Put { .. } => rd.get_mut().extend(TRANSFER),
            Op::Get { .. } => {}
        }

        let ip = lock(&self.api).sandbox_addr(id)?;
        let no_agent = |e: std::io::Error| {
            err_json(
                502,
                format!("no agent answers in this VM (is it a sandbox image, and ready?): {e}"),
            )
        };
        let s = TcpStream::connect_timeout(&(self.agent)(ip), CONNECT).map_err(no_agent)?;
        // Only now it is sure whose address that was: a VM that is still in the table was there all the time. From here on
        // destroying it ends this connection.
        let session = lock(&self.api).attach(id, &s)?;
        let r = self.talk(client, rd, h, id, op, &s, &request, stdin, time);
        // whatever happened, the agent sees the end now and kills a command that still runs
        let _ = s.shutdown(Shutdown::Both);
        if lock(&self.api).detach(id, session) {
            return r;
        }
        // destroyed meanwhile: say that instead of "connection lost"
        r.map_err(|_| err_json(409, "the VM was destroyed"))
    }

    #[allow(clippy::too_many_arguments)]
    fn talk(
        &self,
        client: &TcpStream,
        rd: &mut BufReader<Limited<'_>>,
        h: &Head,
        id: u32,
        op: &Op,
        s: &TcpStream,
        request: &[u8],
        stdin: Vec<u8>,
        time: Duration,
    ) -> Result<Outcome, Refusal> {
        let _ = s.set_nodelay(true);
        s.set_write_timeout(Some(time)).map_err(lost)?;
        let mut agent = BufReader::new(Until(s, Instant::now() + CONNECT));
        match read_message(&mut agent, &mut Vec::new()).map_err(lost)? {
            Message::Hello { version, .. } if version != fv_exec::VERSION => {
                return Err(err_json(
                    502,
                    "the sandbox image has another version of the agent: build it again",
                ))
            }
            Message::Hello { vm_id, .. } if vm_id == id => {}
            _ => return Err(unexpected()),
        }
        agent.get_mut().1 = Instant::now() + time;
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            // the bytes of an upload come from the client: nothing to watch for there
            if !matches!(op, Op::Put { .. }) {
                scope.spawn(|| self.watch(client, s, id, &done));
            }
            let r = match op {
                Op::Exec { stream, .. } => (|| {
                    let mut w = s;
                    w.write_all(request).map_err(lost)?;
                    // on its own: the command may write before it reads, and never read at all
                    scope.spawn(move || {
                        let mut w = s;
                        let all = stdin
                            .chunks(MAX_PAYLOAD)
                            .all(|d| write_message(&mut w, &Message::Data(d)).is_ok());
                        if all {
                            let _ = write_message(&mut w, &Message::DataEnd);
                        }
                    });
                    if *stream {
                        exec_stream(&mut agent, client).map(|_| Outcome::Sent(200))
                    } else {
                        exec_whole(&mut agent).map(|r| Outcome::Reply(reply(200, &r)))
                    }
                })(),
                Op::Put { path, mode } => {
                    put(&mut agent, s, rd, path, *mode, h.content_length as u64)
                        .map(|r| Outcome::Reply(reply(201, &r)))
                }
                Op::Get { path } => get(&mut agent, s, client, path).map(|_| Outcome::Sent(200)),
            };
            done.store(true, Ordering::Release);
            // ends the writer and the watcher
            let _ = s.shutdown(Shutdown::Both);
            if !matches!(op, Op::Put { .. }) {
                let _ = client.shutdown(Shutdown::Read);
            }
            r
        })
    }

    /// End the operation when the client goes away or the VM stops: neither shows on the connection to the agent.
    fn watch(&self, client: &TcpStream, agent: &TcpStream, id: u32, done: &AtomicBool) {
        let _ = client.set_read_timeout(Some(Duration::from_secs(1)));
        while !done.load(Ordering::Acquire) {
            let gone = match client.peek(&mut [0]) {
                Ok(0) => true,
                // more than one request on a connection is not served; do not spin on it
                Ok(_) => {
                    std::thread::sleep(Duration::from_millis(200));
                    false
                }
                Err(e) => !matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ),
            };
            if gone || !lock(&self.api).is_running(id) {
                let _ = agent.shutdown(Shutdown::Both);
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::AdminPolicy;
    use crate::api::Api;
    use crate::serve::tests::{Hvf, Nn};
    use serde_json::{json, Value};
    use std::net::{Ipv4Addr, SocketAddr, TcpListener};
    use std::sync::Arc;

    type Srv = Arc<Server<Hvf, Nn>>;

    /// A daemon with one networked VM (vm1, 10.200.0.2) whose agent is `agent`, called for each connection.
    fn start(agent: impl Fn(TcpStream) + Send + Sync + 'static) -> (SocketAddr, Srv) {
        start_with(agent, |_| {})
    }

    fn start_with(
        agent: impl Fn(TcpStream) + Send + Sync + 'static,
        set: impl Fn(&mut Server<Hvf, Nn>),
    ) -> (SocketAddr, Srv) {
        let al = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = al.local_addr().unwrap();
        let agent = Arc::new(agent);
        std::thread::spawn(move || {
            for c in al.incoming().flatten() {
                let a = agent.clone();
                std::thread::spawn(move || a(c));
            }
        });
        let mut srv = Server::new(
            Api::new(Hvf::default(), Nn),
            AdminPolicy::Open,
            None,
            Box::new(|_, _| {}),
        );
        let s = Arc::get_mut(&mut srv).unwrap();
        s.agent = Box::new(move |ip| {
            assert_eq!(ip, Ipv4Addr::new(10, 200, 0, 2));
            at
        });
        set(s);
        {
            let mut api = lock(&srv.api);
            for n in ["k", "i"] {
                let id = api.begin_upload(n, 1).unwrap();
                api.upload_chunk(id, 0, b"x").unwrap();
                api.finish_upload(id, n, 1);
            }
            let r = api.handle(
                "POST",
                "/vms",
                br#"{"kernel":"k","initramfs":"i","net":true}"#,
            );
            assert!(r.0 == 201 && r.1.contains("10.200.0.2"), "{r:?}");
        }
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let me = srv.clone();
        std::thread::spawn(move || l.incoming().flatten().for_each(|c| me.accept(c)));
        (addr, srv)
    }

    /// The agent of the guest itself.
    fn real(c: TcpStream) {
        let _ = fv_guest_agent::handle(&c, 1, &fv_guest_agent::Defaults::default(), false);
    }

    fn open(at: SocketAddr, method: &str, target: &str, body: &[u8]) -> TcpStream {
        let mut s = TcpStream::connect(at).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        write!(
            s,
            "{method} {target} HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .unwrap();
        let _ = s.write_all(body);
        s
    }

    /// Status, body, and whether a chunked body had its end mark.
    fn answer(mut s: TcpStream) -> (u16, Vec<u8>, bool) {
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let cut = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("a head");
        let head = String::from_utf8(raw[..cut].to_vec()).unwrap();
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        let mut b = &raw[cut + 4..];
        if !head.contains("chunked") {
            return (status, b.to_vec(), true);
        }
        let mut out = Vec::new();
        while let Some(i) = b.windows(2).position(|w| w == b"\r\n") {
            let n = usize::from_str_radix(std::str::from_utf8(&b[..i]).unwrap(), 16).unwrap();
            if n == 0 {
                return (status, out, true);
            }
            out.extend_from_slice(&b[i + 2..i + 2 + n]);
            b = &b[i + 4 + n..];
        }
        (status, out, false)
    }

    fn call(at: SocketAddr, method: &str, target: &str, body: &[u8]) -> (u16, Vec<u8>, bool) {
        answer(open(at, method, target, body))
    }

    fn exec(at: SocketAddr, body: Value) -> (u16, Value) {
        let (st, b, _) = call(at, "POST", "/vms/1/exec", body.to_string().as_bytes());
        (st, serde_json::from_slice(&b).unwrap())
    }

    fn sh(script: &str) -> Value {
        json!({"argv": ["sh", "-c", script]})
    }

    fn text(v: &Value) -> String {
        String::from_utf8(wire::Base64::decode(v.as_str().unwrap()).unwrap().0).unwrap()
    }

    fn eventually(f: impl Fn() -> bool) -> bool {
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(8) {
            if f() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    /// An agent that greets, reads the request and then does something else.
    fn hostile(f: impl Fn(TcpStream) + Send + Sync + 'static) -> (SocketAddr, Srv) {
        start(move |c| {
            let hello = Message::Hello {
                version: fv_exec::VERSION,
                vm_id: 1,
            };
            let _ = write_message(&mut &c, &hello);
            let _ = read_message(&mut &c, &mut Vec::new());
            f(c)
        })
    }

    #[test]
    fn routes() {
        assert_eq!(route("GET", "/vms/1"), None);
        assert_eq!(route("GET", "/vms/1/console"), None);
        let exec = |stream, destroy| Some(Ok((3, Op::Exec { stream, destroy })));
        assert_eq!(route("POST", "/vms/3/exec"), exec(false, false));
        assert_eq!(route("POST", "/vms/3/exec?stream=1"), exec(true, false));
        assert_eq!(
            route("POST", "/vms/3/exec?stream=1&destroy=1"),
            exec(true, true)
        );
        let put = |t: &str| route("PUT", &format!("/vms/3/files?{t}"));
        let ok = |path: &[u8], mode| {
            let path = path.to_vec();
            Some(Ok((3, Op::Put { path, mode })))
        };
        assert_eq!(put("path=/a%20b%2Fc%ff&mode=755"), ok(b"/a b/c\xff", 0o755));
        assert_eq!(put("mode=0600&path=/x+y"), ok(b"/x+y", 0o600));
        for bad in [
            "",
            "path=x",
            "path=",
            "path=/a%0",
            "path=/a%zz",
            "path=/a%+f",
            "path=/a%00",
            "path=/a&mode=8",
            "path=/a&mode=10000",
            "xpath=/a",
        ] {
            assert!(matches!(put(bad), Some(Err((400, _)))), "{bad}");
        }
        assert!(matches!(route("GET", "/vms/1/exec"), Some(Err((405, _)))));
        assert!(matches!(route("POST", "/vms/x/exec"), Some(Err((404, _)))));
    }

    #[test]
    fn a_command_runs_in_the_sandbox() {
        let (at, srv) = start(real);
        let (st, r) = exec(
            at,
            json!({"argv": ["sh", "-c", "cat; echo $A >&2; pwd; exit 3"], "env": {"A": "b c"},
                   "cwd": "/etc", "stdin_b64": wire::Base64(b"in\n".to_vec())}),
        );
        assert_eq!((st, &r["exit_code"]), (200, &json!(3)), "{r}");
        assert_eq!(
            (text(&r["stdout_b64"]), text(&r["stderr_b64"])),
            ("in\n/etc\n".into(), "b c\n".into())
        );
        assert_eq!(
            (&r["signal"], &r["timed_out"]),
            (&Value::Null, &json!(false))
        );
        let (_, r) = exec(at, json!({"argv": ["sleep", "50"], "timeout_s": 1}));
        assert_eq!((&r["signal"], &r["timed_out"]), (&json!(9), &json!(true)));
        // more output than a reply holds: cut, and the command still ends by itself
        let (_, r) = exec(at, sh("head -c 3000000 /dev/zero; echo x >&2"));
        assert_eq!(
            (
                &r["exit_code"],
                &r["stdout_truncated"],
                &r["stderr_truncated"]
            ),
            (&json!(0), &json!(true), &json!(false))
        );
        // the log has no command and no output
        let log = lock(&srv.api).handle("GET", "/logs", b"").1;
        assert!(
            log.contains("vm1 exec: 200") && !log.contains("sleep"),
            "{log}"
        );
    }

    #[test]
    fn bad_requests_do_not_reach_the_sandbox() {
        let (at, _) = start(|_| panic!("connected"));
        let long = "x".repeat(70_000);
        for bad in [
            json!({}),
            json!({"argv": [""]}),
            json!({"argv": "sh"}),
            json!({"argv": ["a\0b"]}),
            json!({"argv": ["x"], "timeout_s": 0}),
            json!({"argv": ["x"], "timeout_s": 3601}),
            json!({"argv": ["x"], "env": {"A=B": "c"}}),
            json!({"argv": ["x"], "stdin_b64": "?"}),
            json!({"argv": [long]}),
        ] {
            assert_eq!(
                exec(at, bad.clone()).0,
                400,
                "{}",
                &bad.to_string()[..40.min(bad.to_string().len())]
            );
        }
        assert_eq!(
            call(at, "POST", "/vms/9/exec", sh("x").to_string().as_bytes()).0,
            404
        );
        let mut s = TcpStream::connect(at).unwrap();
        write!(
            s,
            "PUT /vms/1/files?path=/x HTTP/1.1\r\nContent-Length: 99999999\r\n\r\n"
        )
        .unwrap();
        assert_eq!(answer(s).0, 413);
    }

    #[test]
    fn output_is_streamed_as_it_comes() {
        let (at, _) = start(real);
        let body = sh("echo one; sleep 1; echo two >&2; exit 4").to_string();
        let mut s = open(at, "POST", "/vms/1/exec?stream=1", body.as_bytes());
        let t = Instant::now();
        let mut first = vec![0; 1024];
        let n = s.read(&mut first).unwrap();
        assert!(n > 0 && t.elapsed() < Duration::from_millis(900));
        drop(s);
        let (st, b, whole) = call(at, "POST", "/vms/1/exec?stream=1", body.as_bytes());
        assert!(st == 200 && whole);
        let events: Vec<wire::ExecEvent> = b
            .split(|&b| b == b'\n')
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_slice(l).unwrap())
            .collect();
        let end = wire::ExecEnd {
            exit_code: Some(4),
            ..Default::default()
        };
        assert_eq!(
            events,
            [
                wire::ExecEvent::Stdout(wire::Base64(b"one\n".to_vec())),
                wire::ExecEvent::Stderr(wire::Base64(b"two\n".to_vec())),
                wire::ExecEvent::Exit(end)
            ]
        );
        // what fails before the first output has a status of its own
        let r = call(
            at,
            "POST",
            "/vms/1/exec?stream=1",
            br#"{"argv":["/no/such"]}"#,
        );
        assert_eq!(r.0, 422, "{r:?}");
    }

    #[test]
    fn files_go_in_and_out() {
        let (at, _) = start(real);
        let d = std::env::temp_dir().join(format!("fv-daemon-files-{}", std::process::id()));
        let t = format!("/vms/1/files?path={}/a%20b", d.display());
        let data: Vec<u8> = (0..300_000u32).map(|i| (i * 7) as u8).collect();
        let (st, b, _) = call(at, "PUT", &format!("{t}&mode=700"), &data);
        assert_eq!(st, 201, "{}", String::from_utf8_lossy(&b));
        assert!(std::fs::read(d.join("a b")).unwrap() == data);
        assert!(call(at, "GET", &t, b"") == (200, data, true));
        assert_eq!(call(at, "PUT", &t, b"").0, 201);
        assert_eq!(call(at, "GET", &t, b""), (200, vec![], true));
        assert_eq!(call(at, "GET", &format!("{t}x"), b"").0, 404);
        // refused by the agent while the body is still coming
        let dir = format!("/vms/1/files?path={}", d.display());
        assert_eq!(call(at, "PUT", &dir, &vec![1; 5_000_000]).0, 422);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn a_hostile_agent_only_spoils_its_own_answers() {
        let run = |(at, srv): (SocketAddr, Srv)| {
            let r = exec(at, json!({"argv": ["x"], "timeout_s": 1}));
            // and the API goes on
            assert_eq!(call(at, "GET", "/version", b"").0, 200);
            assert!(!lock(&srv.api).detach(1, 0), "no session is left");
            r.0
        };
        // no greeting that fits: nothing at all, garbage, another VM, another version
        assert_eq!(run(start(drop)), 502);
        assert_eq!(
            run(start(|c| (&c)
                .write_all(b"HTTP/1.0 200 OK\r\n\r\n")
                .unwrap())),
            502
        );
        let hello = |version, vm_id| {
            start(move |c| {
                write_message(&mut &c, &Message::Hello { version, vm_id }).unwrap();
                std::thread::sleep(Duration::from_secs(2));
            })
        };
        assert_eq!(run(hello(fv_exec::VERSION, 2)), 502);
        assert_eq!(run(hello(fv_exec::VERSION + 1, 1)), 502);
        // a good start, then a frame that is too long, one that does not belong here, or the end
        for frame in [
            &[7, 1, 0, 1, 0][..],
            &[1, 8, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0],
            &[99; 9],
            &[],
        ] {
            assert_eq!(run(hostile(move |c| (&c).write_all(frame).unwrap())), 502);
        }
        // more file than was asked for
        let (at, _) = hostile(|c| {
            let d = [0; MAX_PAYLOAD];
            while write_message(&mut &c, &Message::Data(&d)).is_ok() {}
        });
        let (st, b, whole) = call(at, "GET", "/vms/1/files?path=/x", b"");
        assert!(st == 200 && !whole && b.len() as u64 <= wire::FILE_MAX);
        // text of the guest stays text
        let (at, _) = hostile(|c| {
            let text = b"\"}\r\n\xff";
            let kind = ErrorKind::Invalid;
            write_message(&mut &c, &Message::Error { kind, text }).unwrap();
        });
        let (st, r) = exec(at, sh("x"));
        assert_eq!(
            (st, r["error"].as_str().unwrap()),
            (422, "sandbox: \"}\r\n\u{fffd}")
        );
    }

    #[test]
    fn an_agent_that_never_ends_is_cut_off() {
        let (at, _) = hostile(|c| {
            while write_message(&mut &c, &Message::Stdout(b"x")).is_ok() {
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let t = Instant::now();
        assert_eq!(exec(at, json!({"argv": ["x"], "timeout_s": 1})).0, 504);
        let took = t.elapsed();
        assert!(
            took >= GRACE && took < GRACE + Duration::from_secs(4),
            "{took:?}"
        );
    }

    #[test]
    fn a_client_that_goes_away_ends_the_operation() {
        let (at, srv) = start(real);
        let c = open(
            at,
            "POST",
            "/vms/1/exec",
            sh("sleep 60").to_string().as_bytes(),
        );
        assert!(eventually(|| lock(&srv.api).session_count(1) == 1));
        drop(c);
        assert!(eventually(|| lock(&srv.api).session_count(1) == 0));
    }

    #[test]
    fn destroying_or_stopping_the_vm_ends_the_operation() {
        let run = |end: fn(&mut Api<Hvf, Nn>)| {
            let (at, srv) = start(real);
            let c = open(
                at,
                "POST",
                "/vms/1/exec",
                sh("sleep 60").to_string().as_bytes(),
            );
            assert!(eventually(|| lock(&srv.api).session_count(1) == 1));
            let t = Instant::now();
            end(&mut lock(&srv.api));
            let r = answer(c);
            assert!(t.elapsed() < Duration::from_secs(5));
            assert_eq!(lock(&srv.api).session_count(1), 0);
            r.0
        };
        assert_eq!(
            run(|a| assert_eq!(a.handle("DELETE", "/vms/1", b"").0, 200)),
            409
        );
        assert_eq!(run(|a| a.hv.stopped = true), 502);
    }

    #[test]
    fn a_vm_for_one_command_goes_with_it() {
        let gone = |srv: &Srv| eventually(|| lock(&srv.api).handle("GET", "/vms/1", b"").0 == 404);
        let (at, srv) = start(real);
        let r = call(at, "POST", "/vms/1/exec?destroy=1", br#"{"argv":["true"]}"#);
        assert!(r.0 == 200 && gone(&srv));
        // also when the client goes away
        let (at, srv) = start(real);
        let c = open(
            at,
            "POST",
            "/vms/1/exec?stream=1&destroy=1",
            br#"{"argv":["sleep","60"]}"#,
        );
        assert!(eventually(|| lock(&srv.api).session_count(1) == 1));
        drop(c);
        assert!(gone(&srv));
    }

    #[test]
    fn commands_have_limits_of_their_own() {
        let (at, srv) = start_with(real, |s| {
            s.max_conns = 2;
            s.max_long = 9;
        });
        let body = sh("sleep 60").to_string();
        let go = || open(at, "POST", "/vms/1/exec", body.as_bytes());
        let mut held = Vec::new();
        for n in 1..=crate::api::SESSIONS_PER_VM {
            held.push(go());
            assert!(eventually(|| lock(&srv.api).session_count(1) == n), "{n}");
        }
        // one more for this VM is refused, and all of them leave the API's own two places free
        let (st, b, _) = answer(go());
        assert!(st == 503 && String::from_utf8_lossy(&b).contains("in one VM"));
        assert_eq!(call(at, "GET", "/version", b"").0, 200);
        // the pool of long requests itself
        let (at, _srv) = start_with(real, |s| s.max_long = 0);
        let r = call(at, "POST", "/vms/1/exec", body.as_bytes());
        assert!(r.0 == 503 && String::from_utf8_lossy(&r.1).contains("too many"));
        drop(held);
    }
}
