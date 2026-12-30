//! The daemon's connection layer (ADR-049): one thread per connection around a lock on the API state, a deadline for every
//! request, the bearer token checked before any body byte is read, image uploads streamed with the lock held only per piece.
//! A slow or stalled client therefore holds its own thread (at most [`MAX_CONNS`] of them) and nothing else.
//! Requests that wait by design (a command in a sandbox, a file transfer, `wait=ready`) move to a pool of their own
//! ([`MAX_LONG`]) once they are authenticated, so they do not keep others from the API (ADR-061).

use crate::access::{self, AdminPolicy};
use crate::api::{reply, AfterReply, Api, Net};
use crate::auth;
use crate::http;
use crate::hv::{Hv, IMG_CHUNK};
use crate::sandbox::{self, Outcome};
use ferrovisor::api as wire;
use fv_hypercall::{Errno, HEARTBEAT_INTERVAL_S};
use std::io::{BufReader, Read};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Connections served at once; the next one gets 503.
pub const MAX_CONNS: usize = 16;
/// Long requests at once, not counted in [`MAX_CONNS`]; the next one gets 503.
pub const MAX_LONG: usize = 64;
/// A request (head and a small body) must be complete within this.
const REQUEST_SECS: u64 = 30;
/// An image upload may take this long in total; each read still has [`IDLE_SECS`].
const UPLOAD_SECS: u64 = 600;
/// No byte for this long: the client is gone or stalled.
const IDLE_SECS: u64 = 10;

/// Reads from a socket with a deadline for the whole request, not only per read.
pub(crate) struct Limited<'a> {
    s: &'a TcpStream,
    until: Instant,
}

impl Limited<'_> {
    /// The rest of the request may take this long from now on.
    pub(crate) fn extend(&mut self, d: Duration) {
        self.until = Instant::now() + d;
    }
}

impl Read for Limited<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self
            .until
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::TimedOut))?;
        self.s
            .set_read_timeout(Some(left.min(Duration::from_secs(IDLE_SECS))))?;
        (&*self.s).read(buf)
    }
}

pub struct Server<H: Hv, N: Net> {
    pub api: Arc<Mutex<Api<H, N>>>,
    pub policy: AdminPolicy,
    /// SHA-256 of the bearer token, if one is configured
    pub token: Option<[u8; 32]>,
    /// callers on the loopback interface need no token (the daemon's own CLI); tests switch this off
    pub trust_loopback: bool,
    pub max_conns: usize,
    pub max_long: usize,
    /// where the agent of the sandbox with this address listens (tests: on loopback)
    pub agent: AgentAddr,
    live: AtomicUsize,
    long: AtomicUsize,
    denied: AtomicU64,
    /// runs the action a request asked for after its reply went out (restart, reboot)
    after: AfterFn<H, N>,
}

/// See [`Server::agent`].
pub type AgentAddr = Box<dyn Fn(Ipv4Addr) -> SocketAddr + Send + Sync>;

/// What runs after a reply went out (restart, reboot).
pub type AfterFn<H, N> = Box<dyn Fn(AfterReply, &Mutex<Api<H, N>>) + Send + Sync>;

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The console line of a request, `None` for a successful `GET /version`: `fvctl` asks it before every command and
/// `mgmt-run.sh` polls it, and the console's tail (which the hypervisor logs when the VM fails, 30 lines) must keep the
/// lines that explain a failure (ADR-057).
fn marker(method: &str, path: &str, status: u16) -> Option<String> {
    if method == "GET" && path == "/version" && status == 200 {
        return None;
    }
    // a path in a sandbox is the client's business
    let shown = match path.split_once('?') {
        Some((p, _)) if p.ends_with("/files") => p,
        _ => path,
    };
    Some(format!("FV-FVCTL-API: {method} {shown} -> {status}"))
}

fn json_err(msg: &str) -> String {
    crate::api::err_json(0, msg).1
}

/// The place of a connection in one of the two pools, given back when it ends.
struct Slot<'a, H: Hv, N: Net> {
    srv: &'a Server<H, N>,
    long: bool,
}

impl<H: Hv, N: Net> Slot<'_, H, N> {
    /// Move to the pool of long requests; false if that is full.
    fn make_long(&mut self) -> bool {
        if !self.long {
            if self.srv.long.fetch_add(1, Ordering::AcqRel) >= self.srv.max_long {
                self.srv.long.fetch_sub(1, Ordering::AcqRel);
                return false;
            }
            self.long = true;
            self.srv.live.fetch_sub(1, Ordering::AcqRel);
        }
        true
    }
}

impl<H: Hv, N: Net> Drop for Slot<'_, H, N> {
    fn drop(&mut self) {
        let pool = if self.long {
            &self.srv.long
        } else {
            &self.srv.live
        };
        pool.fetch_sub(1, Ordering::AcqRel);
    }
}

impl<H: Hv + Send + 'static, N: Net + Send + 'static> Server<H, N> {
    pub fn new(
        api: Api<H, N>,
        policy: AdminPolicy,
        token: Option<[u8; 32]>,
        after: AfterFn<H, N>,
    ) -> Arc<Self> {
        Arc::new(Server {
            api: Arc::new(Mutex::new(api)),
            policy,
            token,
            trust_loopback: true,
            max_conns: MAX_CONNS,
            max_long: MAX_LONG,
            agent: Box::new(|ip| (ip, fv_exec::PORT).into()),
            live: AtomicUsize::new(0),
            long: AtomicUsize::new(0),
            denied: AtomicU64::new(0),
            after,
        })
    }

    /// Accept forever: one thread per connection, one that destroys forks whose time is over, and one that
    /// sends the heartbeat.
    pub fn run(self: &Arc<Self>, l: TcpListener) {
        let me = self.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(5));
            lock(&me.api).reap_at(Instant::now());
        });
        let me = self.clone();
        std::thread::spawn(move || me.heartbeats());
        for conn in l.incoming() {
            let Ok(s) = conn else { continue };
            self.accept(s);
        }
    }

    /// `HV_HEARTBEAT` every [`HEARTBEAT_INTERVAL_S`] s, forever. It goes through the API lock on purpose: a
    /// daemon whose API is stuck stops sending it, like a hung kernel, and the supervisor relaunches the VM.
    fn heartbeats(&self) {
        let mut sent = false;
        loop {
            let r = lock(&self.api).hv.heartbeat();
            match r {
                Ok(()) if !sent => {
                    sent = true;
                    eprintln!("FV-FVCTL: heartbeat every {HEARTBEAT_INTERVAL_S} s");
                }
                Ok(()) => {}
                Err(Errno::NoSys) => {
                    eprintln!("FV-FVCTL: the hypervisor has no HV_HEARTBEAT (older ABI): no hang detection");
                    return;
                }
                Err(e) if !sent => eprintln!("FV-FVCTL: heartbeat failed: {e:?}"),
                Err(_) => {}
            }
            std::thread::sleep(Duration::from_secs(HEARTBEAT_INTERVAL_S));
        }
    }

    /// Admission of one connection: the allow-list, then the connection limit, then a thread.
    pub fn accept(self: &Arc<Self>, mut s: TcpStream) {
        // second layer behind nftables: workers and unlisted uplink hosts get 403
        let peer = s.peer_addr().map(|a| a.ip());
        if !peer
            .as_ref()
            .is_ok_and(|p| access::peer_allowed(*p, &self.policy))
        {
            let n = self.denied.fetch_add(1, Ordering::Relaxed) + 1;
            if n <= 10 || n.is_multiple_of(100) {
                eprintln!("FV-FVCTL-API-DENIED {peer:?} ({n} so far)");
            }
            let _ = http::write_response(&mut s, 403, &json_err("forbidden"));
            return;
        }
        if self.live.fetch_add(1, Ordering::AcqRel) >= self.max_conns {
            self.live.fetch_sub(1, Ordering::AcqRel);
            let _ = http::write_response(&mut s, 503, &json_err("too many connections"));
            return;
        }
        let me = self.clone();
        std::thread::spawn(move || {
            let mut slot = Slot {
                srv: &me,
                long: false,
            };
            me.connection(s, &mut slot);
        });
    }

    fn connection(&self, s: TcpStream, slot: &mut Slot<'_, H, N>) {
        let peer = s.peer_addr().ok().map(|a| a.ip());
        let _ = s.set_write_timeout(Some(Duration::from_secs(IDLE_SECS)));
        let mut rd = BufReader::new(Limited {
            s: &s,
            until: Instant::now() + Duration::from_secs(REQUEST_SECS),
        });
        let mut after = None;
        let answer = 'reply: {
            Some(match http::read_head(&mut rd) {
                Err(e) => (400, json_err(&e)),
                Ok(h) => {
                    let local = self.trust_loopback && peer.is_some_and(|p| p.is_loopback());
                    let ok = local
                        || auth::authorized(
                            None, // loopback is decided above (tests switch it off)
                            h.authorization.as_deref(),
                            self.token.as_ref(),
                        );
                    let out = if !ok {
                        let n = self.denied.fetch_add(1, Ordering::Relaxed) + 1;
                        if n <= 10 || n.is_multiple_of(100) {
                            eprintln!("FV-FVCTL-API-UNAUTHORIZED {peer:?} ({n} so far)");
                        }
                        (401, json_err("unauthorized: Authorization: Bearer <token>"))
                    } else if h.method == "PUT" && h.path.starts_with("/images/") {
                        self.upload(&mut rd, &h)
                    } else if let Some(r) = sandbox::route(&h.method, &h.path) {
                        let out = match r {
                            Err(e) => Outcome::Reply(e),
                            Ok(_) if !slot.make_long() => Outcome::Reply((
                                503,
                                json_err("too many commands and waiting requests"),
                            )),
                            Ok((id, op)) => self.sandbox(&s, &mut rd, &h, id, &op),
                        };
                        match out {
                            Outcome::Reply(r) => r,
                            Outcome::Sent(status) => {
                                if let Some(m) = marker(&h.method, &h.path, status) {
                                    eprintln!("{m}");
                                }
                                break 'reply None;
                            }
                        }
                    } else {
                        match http::read_body(&mut rd, h.content_length) {
                            Err(e) => (400, json_err(&e)),
                            Ok(b) => {
                                let out = {
                                    let mut api = lock(&self.api);
                                    let out = api.handle(&h.method, &h.path, &b);
                                    after = api.take_after_reply();
                                    out
                                };
                                self.long_poll(&h, out, slot)
                            }
                        }
                    };
                    // one marker line per request (the test harness and the hypervisor scenario watch the console)
                    if let Some(m) = marker(&h.method, &h.path, out.0) {
                        eprintln!("{m}");
                    }
                    out
                }
            })
        };
        if let Some((status, body)) = answer {
            let _ = http::write_response(&s, status, &body);
        }
        // a refusal leaves body bytes unread: closing on them would reset the connection and lose the answer
        let _ = s.shutdown(Shutdown::Write);
        let mut drain = Limited {
            s: &s,
            until: Instant::now() + Duration::from_secs(2),
        };
        let _ = std::io::copy(&mut (&mut drain).take(1 << 20), &mut std::io::sink());
        drop(s);
        if let Some(a) = after {
            (self.after)(a, &self.api);
        }
    }

    /// `POST /templates` and `POST .../fork?wait=ready[&timeout_s=N]`: after the VM was made, wait (without the API lock) for
    /// its snapshot or its ready flag. The reply says whether it got there: 201, or 202 if the time ran out (the VM stays).
    fn long_poll(
        &self,
        h: &http::Head,
        out: (u16, String),
        slot: &mut Slot<'_, H, N>,
    ) -> (u16, String) {
        let (path, query) = h.path.split_once('?').unwrap_or((h.path.as_str(), ""));
        let q = |k: &str| {
            query
                .split('&')
                .find_map(|kv| kv.strip_prefix(&format!("{k}=")))
        };
        let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
        let (flag, key, default_s) = match (h.method.as_str(), parts.as_slice()) {
            ("POST", ["templates"]) => (fv_hypercall::VmStatus::FLAG_SNAPSHOT, "snapshot", 120),
            ("POST", ["vms", _, "fork"] | ["templates", _, "fork"])
                if q("wait") == Some("ready") =>
            {
                (fv_hypercall::VmStatus::FLAG_READY, "ready", 30)
            }
            _ => return out,
        };
        if out.0 != 201 {
            return out;
        }
        // the reply of the create or fork just made: its id, and the field that says whether the wait succeeded
        let id = if key == "snapshot" {
            serde_json::from_str::<wire::Created>(&out.1)
                .ok()
                .map(|c| c.id)
        } else {
            serde_json::from_str::<wire::Forked>(&out.1)
                .ok()
                .map(|f| f.id)
        };
        let Some(id) = id else {
            return out;
        };
        // the VM is made already: with that pool full the wait stays where it is
        slot.make_long();
        let secs = q("timeout_s")
            .and_then(|t| t.parse::<u64>().ok())
            .unwrap_or(default_s)
            .clamp(1, 600);
        let start = Instant::now();
        let mut reached = false;
        while start.elapsed() < Duration::from_secs(secs) {
            if lock(&self.api).vm_flags(id).is_some_and(|f| f & flag != 0) {
                reached = true;
                break;
            }
            // a fork is ready within a few milliseconds, a template takes seconds: wait a tenth of the time gone by
            let pause = start.elapsed() / 10;
            std::thread::sleep(pause.clamp(Duration::from_millis(1), Duration::from_millis(50)));
        }
        let status = if reached { 201 } else { 202 };
        if key == "snapshot" {
            match serde_json::from_str::<wire::Created>(&out.1) {
                Ok(mut c) => {
                    c.snapshot = Some(reached);
                    reply(status, &c)
                }
                Err(_) => out,
            }
        } else {
            match serde_json::from_str::<wire::Forked>(&out.1) {
                Ok(mut f) => {
                    f.ready = Some(reached);
                    reply(status, &f)
                }
                Err(_) => out,
            }
        }
    }

    /// `PUT /images/<name>`: the body goes to the hypervisor piece by piece; the API is locked only for each piece.
    fn upload(&self, rd: &mut BufReader<Limited<'_>>, h: &http::Head) -> (u16, String) {
        let name = h.path.trim_start_matches("/images/").to_string();
        let len = h.content_length as u64;
        let id = match lock(&self.api).begin_upload(&name, len) {
            Ok(id) => id,
            Err(e) => return e,
        };
        rd.get_mut().until = Instant::now() + Duration::from_secs(UPLOAD_SECS);
        let mut buf = vec![0u8; IMG_CHUNK];
        let mut off = 0u64;
        while off < len {
            let n = ((len - off) as usize).min(buf.len());
            if let Err(e) = rd.read_exact(&mut buf[..n]) {
                lock(&self.api).abort_upload(id);
                let code = if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock
                {
                    408
                } else {
                    400
                };
                return (code, json_err(&format!("upload: {e}")));
            }
            if let Err(e) = lock(&self.api).upload_chunk(id, off, &buf[..n]) {
                lock(&self.api).abort_upload(id);
                return e;
            }
            off += n as u64;
        }
        lock(&self.api).finish_upload(id, &name, len)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::hv::HvLogChunk;
    use fv_hypercall::*;
    use std::io::{Read, Write};
    use std::net::Ipv4Addr;

    /// A hypervisor that is `Send`: only images and the version are real.
    #[derive(Default)]
    pub(crate) struct Hvf {
        /// every VM has stopped
        pub(crate) stopped: bool,
        vms: u32,
        imgs: Vec<(u32, String, u64, u64, bool)>,
    }
    impl Hv for Hvf {
        fn version(&mut self) -> Result<u64, Errno> {
            Ok(ABI_VERSION)
        }
        fn create(&mut self, _: &VmSpec) -> Result<u32, Errno> {
            self.vms += 1;
            Ok(self.vms)
        }
        fn img_create(&mut self, name: &str, size: u64) -> Result<u32, Errno> {
            let id = self.imgs.len() as u32 + 1;
            self.imgs.push((id, name.into(), size, 0, false));
            Ok(id)
        }
        fn img_write(&mut self, img: u32, _off: u64, d: &[u8]) -> Result<(), Errno> {
            self.imgs
                .iter_mut()
                .find(|i| i.0 == img)
                .ok_or(Errno::NoEnt)?
                .3 += d.len() as u64;
            Ok(())
        }
        fn img_seal(&mut self, img: u32) -> Result<(), Errno> {
            self.imgs
                .iter_mut()
                .find(|i| i.0 == img)
                .ok_or(Errno::NoEnt)?
                .4 = true;
            Ok(())
        }
        fn img_delete(&mut self, img: u32) -> Result<(), Errno> {
            self.imgs.retain(|i| i.0 != img);
            Ok(())
        }
        fn img_list(&mut self) -> Result<Vec<ImgStatus>, Errno> {
            Ok(self
                .imgs
                .iter()
                .map(|(id, n, size, w, sealed)| {
                    let mut name = [0u8; IMG_NAME_MAX];
                    name[..n.len()].copy_from_slice(n.as_bytes());
                    ImgStatus {
                        id: *id,
                        state: if *sealed {
                            ImgStatus::SEALED
                        } else {
                            ImgStatus::WRITING
                        },
                        size: *size,
                        written: *w,
                        name_len: n.len() as u32,
                        name,
                    }
                })
                .collect())
        }
        fn start(&mut self, _: u32) -> Result<(), Errno> {
            Ok(())
        }
        fn stop(&mut self, _: u32) -> Result<(), Errno> {
            Ok(())
        }
        fn destroy(&mut self, _: u32) -> Result<(), Errno> {
            Ok(())
        }
        fn snapshot(&mut self, _: u32) -> Result<(), Errno> {
            Err(Errno::NoSys)
        }
        fn fork(&mut self, _: u32, _: &ForkSpec) -> Result<u32, Errno> {
            Err(Errno::NoSys)
        }
        fn list(&mut self) -> Result<Vec<VmStatus>, Errno> {
            Ok(vec![])
        }
        fn restart_mgmt(&mut self) -> Result<(), Errno> {
            Ok(())
        }
        fn status(&mut self, id: u32) -> Result<VmStatus, Errno> {
            Ok(VmStatus {
                vm_id: id,
                state: if self.stopped {
                    STATE_STOPPED
                } else {
                    STATE_RUNNING
                },
                ..VmStatus::default()
            })
        }
        fn console(&mut self, _: u32, _: u64) -> Result<HvLogChunk, Errno> {
            Err(Errno::NoEnt)
        }
        fn stats(&mut self) -> Result<HvStats, Errno> {
            Ok(HvStats::default())
        }
        fn reset(&mut self) -> Result<(), Errno> {
            Ok(())
        }
        fn hvlog(&mut self, _: u64, _: u64) -> Result<HvLogChunk, Errno> {
            Err(Errno::NoEnt)
        }
    }
    pub(crate) struct Nn;
    impl Net for Nn {
        fn apply_egress(
            &mut self,
            _: u32,
            _: Ipv4Addr,
            _: &crate::api::Egress,
        ) -> Result<(), String> {
            Ok(())
        }
        fn remove_egress(&mut self, _: u32) {}
    }

    /// A server on a loopback port; loopback is not trusted here, so the token is always checked.
    fn start(
        token: Option<&str>,
        max_conns: usize,
    ) -> (std::net::SocketAddr, Arc<Server<Hvf, Nn>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let mut srv = Server::new(
            Api::new(Hvf::default(), Nn),
            AdminPolicy::Open,
            token.map(|t| auth::sha256(t.as_bytes())),
            Box::new(|_, _| {}),
        );
        {
            let s = Arc::get_mut(&mut srv).unwrap();
            s.trust_loopback = false;
            s.max_conns = max_conns;
        }
        let me = srv.clone();
        std::thread::spawn(move || {
            for c in l.incoming().flatten() {
                me.accept(c);
            }
        });
        (addr, srv)
    }

    fn get(addr: std::net::SocketAddr, path: &str, tok: Option<&str>) -> (u16, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let auth = tok
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        // the server may have answered (503, 401) and closed already: a failed write is not a failed test
        let _ = write!(
            s,
            "GET {path} HTTP/1.1\r\nHost: x\r\n{auth}Connection: close\r\n\r\n"
        );
        let mut r = String::new();
        let _ = s.read_to_string(&mut r);
        let status = r
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        (status, r)
    }

    #[test]
    fn version_probes_leave_no_console_line() {
        assert_eq!(marker("GET", "/version", 200), None);
        assert_eq!(
            marker("GET", "/version", 401).as_deref(),
            Some("FV-FVCTL-API: GET /version -> 401")
        );
        assert_eq!(
            marker("GET", "/vms", 200).as_deref(),
            Some("FV-FVCTL-API: GET /vms -> 200")
        );
        assert_eq!(
            marker("GET", "/vms/3/files?path=/secret", 200).as_deref(),
            Some("FV-FVCTL-API: GET /vms/3/files -> 200")
        );
    }

    #[test]
    fn the_token_is_checked_before_the_body_is_read() {
        let (addr, _) = start(Some("s3cret"), 16);
        assert_eq!(get(addr, "/version", None).0, 401);
        assert_eq!(get(addr, "/version", Some("wrong")).0, 401);
        assert_eq!(get(addr, "/version", Some("s3cret")).0, 200);
        // a huge upload with a bad token is refused at once: the client never has to send the body
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write!(
            s,
            "PUT /images/x HTTP/1.1\r\nHost: x\r\nContent-Length: 999999999\r\n\r\n"
        )
        .unwrap();
        let mut r = String::new();
        let _ = s.read_to_string(&mut r);
        assert!(r.starts_with("HTTP/1.1 401"), "{r}");
        // without a configured token the allow-list is all there is
        let (addr, _) = start(None, 16);
        assert_eq!(get(addr, "/version", None).0, 200);
    }

    #[test]
    fn slow_and_stalled_clients_do_not_block_others() {
        let (addr, srv) = start(None, 16);
        // a client that sends half a request line and then nothing
        let mut slow = TcpStream::connect(addr).unwrap();
        slow.write_all(b"GET /vers").unwrap();
        // a stalled upload: 1 MiB announced, 10 bytes sent
        let mut up = TcpStream::connect(addr).unwrap();
        up.write_all(b"PUT /images/stalled HTTP/1.1\r\nContent-Length: 1048576\r\n\r\n0123456789")
            .unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let t0 = Instant::now();
        assert_eq!(get(addr, "/version", None).0, 200);
        assert_eq!(
            get(addr, "/images", None).0,
            200,
            "the API is not locked by the stalled upload"
        );
        assert!(t0.elapsed() < Duration::from_secs(2));
        // the stalled upload's image exists but is not sealed; closing the connection removes it
        let imgs = get(addr, "/images", None).1;
        assert!(
            imgs.contains("\"stalled\"") && imgs.contains("\"sealed\":false"),
            "{imgs}"
        );
        drop(up);
        let end = Instant::now() + Duration::from_secs(5);
        while Instant::now() < end && get(addr, "/images", None).1.contains("stalled") {
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(
            !get(addr, "/images", None).1.contains("stalled"),
            "a cut upload left an image"
        );
        drop(slow);
        let _ = srv;
    }

    #[test]
    fn too_many_connections_get_503() {
        let (addr, _) = start(None, 2);
        let held: Vec<TcpStream> = (0..2)
            .map(|_| {
                let mut s = TcpStream::connect(addr).unwrap();
                s.write_all(b"GET /ver").unwrap();
                s
            })
            .collect();
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(get(addr, "/version", None).0, 503);
        drop(held);
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(get(addr, "/version", None).0, 200);
    }

    #[test]
    fn a_good_upload_is_stored_in_pieces() {
        let (addr, srv) = start(None, 16);
        let data = vec![9u8; IMG_CHUNK * 2 + 5];
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write!(
            s,
            "PUT /images/good HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n",
            data.len()
        )
        .unwrap();
        s.write_all(&data).unwrap();
        let mut r = String::new();
        let _ = s.read_to_string(&mut r);
        assert!(r.starts_with("HTTP/1.1 201"), "{r}");
        let api = lock(&srv.api);
        assert_eq!(api.hv.imgs.len(), 1);
        assert_eq!(
            (api.hv.imgs[0].3, api.hv.imgs[0].4),
            (data.len() as u64, true)
        );
    }
}
