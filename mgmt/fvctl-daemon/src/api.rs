//! The JSON API (`/vms`, `/vms/{id}`, `/vms/{id}/console`, `/volumes`, `/stats`, `/logs`).
//! Transport-independent: `Api::handle(method, path, body) -> (status, json)`.

use crate::access::Cidr;
use crate::hv::Hv;
use crate::owner;
use ferrovisor::api as wire;
use fv_hypercall::*;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Shutdown, TcpStream};
use std::time::{Duration, Instant};

/// Egress policy of a worker, enforced by nftables in the management VM. `Allow` holds validated
/// networks only (ADR-033): nothing a client sends reaches the rule text unchecked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Egress {
    /// the internet: everything but [`crate::access::NOT_INTERNET`]
    AllowAll,
    DenyAll,
    Allow(Vec<Cidr>),
}

impl Egress {
    /// The policy of a request: absent is deny (ADR-050). The record's decoder checked the shape and the entries.
    pub fn from_wire(e: Option<&wire::Egress>) -> Result<Egress, String> {
        match e {
            None | Some(wire::Egress::Deny) => Ok(Egress::DenyAll),
            Some(wire::Egress::Allow) => Ok(Egress::AllowAll),
            Some(wire::Egress::Only(l)) => l
                .iter()
                .map(|s| {
                    cidr_or_addr(s)
                        .ok_or_else(|| format!("egress entry {s:?} is not an IPv4 address or CIDR"))
                })
                .collect::<Result<Vec<_>, _>>()
                .map(Egress::Allow),
        }
    }
}

/// A CIDR, or an address as a /32.
fn cidr_or_addr(s: &str) -> Option<Cidr> {
    Cidr::parse(s).or_else(|| {
        s.parse::<Ipv4Addr>()
            .ok()
            .map(|addr| Cidr { addr, len: 32 })
    })
}

/// A worker's address pair from the pool (ADR-033).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Addr {
    pub ip: Ipv4Addr,
    pub mac: [u8; 6],
}

/// Worker addresses in 10.200.0.0/16, owned by the management VM (not derived from VM ids, which
/// grow without bound): 10.200.0.2 .. 10.200.255.254, the lowest free one first.
#[derive(Default)]
pub struct AddrPool {
    used: BTreeSet<u32>,
}

impl AddrPool {
    const FIRST: u32 = u32::from_be_bytes([10, 200, 0, 2]);
    const LAST: u32 = u32::from_be_bytes([10, 200, 255, 254]);

    pub fn alloc(&mut self) -> Option<Addr> {
        let v = (Self::FIRST..=Self::LAST).find(|v| !self.used.contains(v))?;
        self.used.insert(v);
        let ip = Ipv4Addr::from(v);
        let o = ip.octets();
        Some(Addr {
            ip,
            mac: [0x02, 0x46, 0x56, 0x01, o[2], o[3]],
        })
    }

    /// Mark an address as taken (rebuilding the table after a restart). `None` if it is outside
    /// the pool or already used.
    pub fn reserve(&mut self, ip: Ipv4Addr) -> Option<Addr> {
        let v = u32::from(ip);
        if !(Self::FIRST..=Self::LAST).contains(&v) || !self.used.insert(v) {
            return None;
        }
        let o = ip.octets();
        Some(Addr {
            ip,
            mac: [0x02, 0x46, 0x56, 0x01, o[2], o[3]],
        })
    }

    pub fn free(&mut self, a: Addr) {
        self.used.remove(&u32::from(a.ip));
    }
}

pub struct VmInfo {
    pub name: String,
    pub egress: Egress,
    pub addr: Option<Addr>,
    /// the VM is destroyed with its address and rule once this time has passed (`ttl_s` of a fork)
    pub expires: Option<Instant>,
    /// a template with a NIC: its address goes back to the pool once its snapshot exists, because the
    /// snapshot closes the template's port (the forks bring their own)
    pub template_net: bool,
    /// the same deadline as Unix seconds: what the owner record carries across a restart of the daemon
    pub expires_unix: Option<u64>,
    /// published ports `(public, in the VM)` and who may connect to them (ADR-050)
    pub pubs: Vec<(u16, u16)>,
    pub allow: Vec<Cidr>,
}

impl VmInfo {
    pub fn new(name: String, egress: Egress, addr: Option<Addr>) -> VmInfo {
        VmInfo {
            name,
            egress,
            addr,
            expires: None,
            template_net: false,
            expires_unix: None,
            pubs: Vec::new(),
            allow: Vec::new(),
        }
    }
}

/// Public ports of published services on the management VM's uplink address (never the API's 8080).
pub const PUB_FIRST: u16 = 20000;
pub const PUB_LAST: u16 = 29999;
/// Most ports one VM can publish (the owner record is 256 bytes).
pub const PUB_MAX: usize = wire::PUBLISH_MAX;

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Side effects outside the hypervisor (nft rules); a trait so tests can record them.
pub trait Net {
    /// Is the packet filter in place? Networked workers are refused otherwise (fail closed, N2).
    fn ready(&self) -> bool {
        true
    }
    /// Let the worker's connections pass and install its egress rule; an error destroys the worker (N2).
    fn apply_egress(&mut self, vm: u32, ip: Ipv4Addr, policy: &Egress) -> Result<(), String>;
    /// End every connection of the worker and drop its rules, egress and publications.
    fn remove_egress(&mut self, vm: u32);
    /// Forward `public -> guest` TCP ports of the uplink address to the worker for the clients in `allow`.
    fn publish(
        &mut self,
        _vm: u32,
        _ip: Ipv4Addr,
        _pubs: &[(u16, u16)],
        _allow: &[Cidr],
    ) -> Result<(), String> {
        Ok(())
    }
    /// The management VM's address on the uplink (what clients connect to), if it has one.
    fn uplink_addr(&self) -> Option<String> {
        None
    }
}

/// What the daemon does after the HTTP reply of `POST /restart` went out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AfterReply {
    /// `HV_RESTART_MGMT`: planned restart of the management VM
    Restart,
    /// reboot the guest kernel (the hypervisor sees an unexpected reset): test aid for the
    /// unplanned path of the supervisor. The drivers shut their devices down first.
    Reboot,
    /// crash the guest kernel on purpose (sysrq `c`, then `panic=-1` resets the machine): like a real
    /// kernel bug, the drivers do not get to shut their devices down
    Panic,
    /// make the management VM hang on purpose: the daemon holds its API lock forever, so the API and the
    /// heartbeat stop while the kernel keeps running; test aid for the supervisor's heartbeat check
    Hang,
}

pub struct Api<H: Hv, N: Net> {
    pub hv: H,
    pub net: N,
    vms: BTreeMap<u32, VmInfo>,
    pool: AddrPool,
    /// public ports in use
    ports: BTreeSet<u16>,
    /// connections to the agents in sandboxes, per VM: closed before the VM's address is free again
    sessions: BTreeMap<u32, Vec<(u64, TcpStream)>>,
    next_session: u64,
    log: Vec<String>,
    after_reply: Option<AfterReply>,
}

fn errno_status(e: Errno) -> u16 {
    match e {
        Errno::NoEnt => 404,
        Errno::Busy => 409,
        Errno::NoMem => 507,
        Errno::Inval | Errno::TooBig => 400,
        _ => 500,
    }
}

/// `hostname` and `user_data` of a create/fork request (the guest's configuration blob).
fn config_in(hostname: Option<&str>, user_data: Option<&str>) -> Result<ConfigIn, String> {
    let h = hostname.unwrap_or("");
    let d = user_data.unwrap_or("");
    ConfigIn::new(h, d.as_bytes()).ok_or_else(|| {
        format!(
            "hostname: at most {HOSTNAME_MAX} characters of [A-Za-z0-9.-]; user_data: at most {USERDATA_MAX} bytes"
        )
    })
}

/// A reply from its record. Through `Value`, so the keys come out in sorted order, as they always did on the wire.
pub fn reply<T: Serialize>(status: u16, r: &T) -> (u16, String) {
    match serde_json::to_value(r) {
        Ok(v) => (status, v.to_string()),
        Err(_) => (500, r#"{"error":"reply could not be encoded"}"#.to_string()),
    }
}

/// An error reply.
pub fn err_json(status: u16, msg: impl Into<String>) -> (u16, String) {
    reply(status, &wire::ErrorReply::new(msg))
}

/// A request body (already valid JSON) as its record: an object is decoded with the record's rules (unknown fields
/// ignored, a field of the wrong type absent, the strict fields' errors as 400); anything else counts as `{}`.
fn request<T: DeserializeOwned + Default>(v: Value) -> Result<T, (u16, String)> {
    if v.is_object() {
        serde_json::from_value(v).map_err(|e| err_json(400, e.to_string()))
    } else {
        Ok(T::default())
    }
}

/// Commands and file transfers at once in one VM.
pub const SESSIONS_PER_VM: usize = 8;

/// Longest `VM_CREATE` keeps answering -EAGAIN (zeroing the new VM's RAM) before the request fails.
const CREATE_ZERO_MAX: Duration = Duration::from_secs(600);

fn hv_err(what: &str, e: Errno) -> (u16, String) {
    err_json(errno_status(e), format!("{what}: {e:?}"))
}

fn state_name(s: u32) -> &'static str {
    match s {
        STATE_CREATED => "created",
        STATE_RUNNING => "running",
        _ => "stopped",
    }
}

fn stop_name(s: u32) -> &'static str {
    ["none", "halted", "reset", "fault", "stopped", "restart"]
        .get(s as usize)
        .copied()
        .unwrap_or("?")
}

impl<H: Hv, N: Net> Api<H, N> {
    pub fn new(hv: H, net: N) -> Self {
        Api {
            hv,
            net,
            vms: BTreeMap::new(),
            pool: AddrPool::default(),
            ports: BTreeSet::new(),
            sessions: BTreeMap::new(),
            next_session: 0,
            log: Vec::new(),
            after_reply: None,
        }
    }

    /// The action to run once the reply of the request just handled was written.
    pub fn take_after_reply(&mut self) -> Option<AfterReply> {
        self.after_reply.take()
    }

    /// After a restart of the management VM: rebuild the table, the address pool and the egress
    /// rules from the owner blobs the hypervisor kept (`VM_LIST`). A worker without a readable
    /// blob is adopted as `orphan-<id>` with egress denied (fail closed, N2). Returns
    /// `(adopted, orphans)`.
    pub fn rebuild(&mut self) -> Result<(usize, usize), Errno> {
        // an upload that the previous daemon did not finish: nobody writes to it any more, and it holds memory and its name
        for i in self.hv.img_list().unwrap_or_default() {
            if i.state != ImgStatus::SEALED {
                let r = self.hv.img_delete(i.id);
                self.log(format!("image {} was not complete: deleted ({r:?})", i.id));
            }
        }
        let list = self.hv.list()?;
        let (mut ok, mut orphans) = (0, 0);
        for st in list {
            if st.flags & VmStatus::FLAG_PRIVILEGED != 0 {
                continue;
            }
            let id = st.vm_id;
            let rec = owner::decode(&st.owner);
            let (name, egress, ip, extra, orphan) = match rec {
                Some(r) => (r.name, r.egress, r.ip, r.extra, false),
                None => (
                    format!("orphan-{id}"),
                    Egress::DenyAll,
                    None,
                    owner::Extra::default(),
                    true,
                ),
            };
            // a template that was snapshotted gave its port, and so its address, back at the freeze
            let ip = ip.filter(|_| st.flags & VmStatus::FLAG_SNAPSHOT == 0);
            let addr = ip.and_then(|ip| self.pool.reserve(ip));
            if let Some(a) = addr {
                if let Err(e) = self.net.apply_egress(id, a.ip, &egress) {
                    self.log(format!("vm{id}: egress rule not restored: {e}"));
                }
            }
            let mut info = VmInfo::new(name, egress, addr);
            // a time to live survives the restart as a wall-clock deadline
            if let Some(t) = extra.expiry {
                info.expires_unix = Some(t);
                info.expires =
                    Some(Instant::now() + Duration::from_secs(t.saturating_sub(unix_now())));
            }
            if let (Some(a), false) = (addr, extra.pubs.is_empty()) {
                for (p, _) in &extra.pubs {
                    self.ports.insert(*p);
                }
                match self.net.publish(id, a.ip, &extra.pubs, &extra.allow) {
                    Ok(()) => {
                        info.pubs = extra.pubs;
                        info.allow = extra.allow;
                    }
                    Err(e) => {
                        for (p, _) in &extra.pubs {
                            self.ports.remove(p);
                        }
                        self.log(format!("vm{id}: publications not restored: {e}"));
                    }
                }
            }
            self.vms.insert(id, info);
            if orphan {
                orphans += 1;
            } else {
                ok += 1;
            }
        }
        self.log(format!(
            "rebuilt {ok} vm(s) from the hypervisor, {orphans} orphan(s)"
        ));
        // forks whose time ran out while the daemon was away
        self.reap_at(Instant::now());
        Ok((ok, orphans))
    }

    /// `PUT /images/<name>`, in steps so a daemon with several connections can read the socket between
    /// them without holding the API: check the request and make the image.
    pub fn begin_upload(&mut self, name: &str, len: u64) -> Result<u32, (u16, String)> {
        if !img_name_ok(name.as_bytes()) {
            return Err(err_json(
                400,
                format!(
                    "image name: 1 to {IMG_NAME_MAX} printable characters, none of ` | / \\ % ? #`"
                ),
            ));
        }
        if len == 0 {
            return Err(err_json(400, "empty image"));
        }
        match self.hv.img_list() {
            Ok(l) if l.iter().any(|i| i.name_bytes() == name.as_bytes()) => {
                return Err(err_json(
                    409,
                    format!("image {name:?} exists (DELETE it first)"),
                ))
            }
            Ok(_) => {}
            Err(e) => return Err(hv_err("images", e)),
        }
        self.hv
            .img_create(name, len)
            .map_err(|e| hv_err("image create", e))
    }

    /// One piece (at most [`crate::hv::IMG_CHUNK`]) at `offset`.
    pub fn upload_chunk(&mut self, id: u32, offset: u64, data: &[u8]) -> Result<(), (u16, String)> {
        self.hv
            .img_write(id, offset, data)
            .map_err(|e| hv_err("image write", e))
    }

    /// Seal the image: the upload is done.
    pub fn finish_upload(&mut self, id: u32, name: &str, len: u64) -> (u16, String) {
        if let Err(e) = self.hv.img_seal(id) {
            let _ = self.hv.img_delete(id);
            return hv_err("image seal", e);
        }
        self.log(format!("image {name} stored ({len} bytes, id {id})"));
        reply(
            201,
            &wire::ImageStored {
                id,
                name: name.to_string(),
                size: len,
            },
        )
    }

    /// A failed upload leaves no image behind.
    pub fn abort_upload(&mut self, id: u32) {
        let _ = self.hv.img_delete(id);
    }

    /// The whole upload in one call (host tests, small callers): store `len` bytes from `body` as a sealed image.
    pub fn upload_image(
        &mut self,
        name: &str,
        len: u64,
        body: &mut dyn std::io::Read,
    ) -> (u16, String) {
        let id = match self.begin_upload(name, len) {
            Ok(id) => id,
            Err(e) => return e,
        };
        let mut buf = vec![0u8; crate::hv::IMG_CHUNK];
        let mut off = 0u64;
        while off < len {
            let n = ((len - off) as usize).min(buf.len());
            if let Err(e) = body.read_exact(&mut buf[..n]) {
                self.abort_upload(id);
                return err_json(400, format!("upload: {e}"));
            }
            if let Err(e) = self.upload_chunk(id, off, &buf[..n]) {
                self.abort_upload(id);
                return e;
            }
            off += n as u64;
        }
        self.finish_upload(id, name, len)
    }

    fn delete_image(&mut self, name: &str) -> (u16, String) {
        let id = match self.hv.img_list() {
            Ok(l) => l
                .iter()
                .find(|i| i.name_bytes() == name.as_bytes())
                .map(|i| i.id),
            Err(e) => return hv_err("images", e),
        };
        match id {
            None => err_json(404, "no such image"),
            Some(id) => match self.hv.img_delete(id) {
                Ok(()) => {
                    self.log(format!("image {name} deleted"));
                    reply(
                        200,
                        &wire::ImageDeleted {
                            deleted: name.to_string(),
                        },
                    )
                }
                Err(e) => hv_err("image delete", e),
            },
        }
    }

    /// The hypervisor's flags of a VM (`VmStatus::FLAG_*`); `None` if it is not there.
    pub fn vm_flags(&mut self, id: u32) -> Option<u32> {
        self.hv.status(id).ok().map(|st| st.flags)
    }

    /// Forget a VM that is gone: its address, public ports and rules.
    fn forget(&mut self, id: u32) {
        self.close_sessions(id);
        if let Some(i) = self.vms.remove(&id) {
            if let Some(a) = i.addr {
                self.pool.free(a);
            }
            for (p, _) in i.pubs {
                self.ports.remove(&p);
            }
        }
        self.net.remove_egress(id);
    }

    fn close_sessions(&mut self, id: u32) {
        for (_, s) in self.sessions.remove(&id).unwrap_or_default() {
            let _ = s.shutdown(Shutdown::Both);
        }
    }

    /// Where the agent of a VM listens.
    pub fn sandbox_addr(&mut self, id: u32) -> Result<Ipv4Addr, (u16, String)> {
        let Some(i) = self.vms.get(&id) else {
            return Err(err_json(404, "no such vm"));
        };
        let addr = i.addr;
        if !self.is_running(id) {
            return Err(err_json(409, "the VM does not run"));
        }
        // a frozen template has lost its address, or is about to
        match addr.filter(|_| {
            self.vm_flags(id)
                .is_some_and(|f| f & VmStatus::FLAG_SNAPSHOT == 0)
        }) {
            Some(a) => Ok(a.ip),
            None => Err(err_json(
                409,
                "a sandbox needs `net`, and a template has to be forked first",
            )),
        }
    }

    pub fn is_running(&mut self, id: u32) -> bool {
        self.hv.status(id).is_ok_and(|st| st.state == STATE_RUNNING)
    }

    /// Bind a connection to a VM that is there now; returns its number for [`Api::detach`].
    pub fn attach(&mut self, id: u32, s: &TcpStream) -> Result<u64, (u16, String)> {
        if self.vms.get(&id).is_none_or(|i| i.addr.is_none()) {
            return Err(err_json(409, "the VM was destroyed"));
        }
        let l = self.sessions.entry(id).or_default();
        if l.len() >= SESSIONS_PER_VM {
            return Err(err_json(
                503,
                format!("at most {SESSIONS_PER_VM} operations at once in one VM"),
            ));
        }
        let s = s.try_clone().map_err(|e| err_json(500, e.to_string()))?;
        self.next_session += 1;
        l.push((self.next_session, s));
        Ok(self.next_session)
    }

    #[cfg(test)]
    pub fn session_count(&self, id: u32) -> usize {
        self.sessions.get(&id).map_or(0, Vec::len)
    }

    /// The operation is over. False if the VM was destroyed before.
    pub fn detach(&mut self, id: u32, session: u64) -> bool {
        let Some(l) = self.sessions.get_mut(&id) else {
            return false;
        };
        l.retain(|(n, _)| *n != session);
        if l.is_empty() {
            self.sessions.remove(&id);
        }
        true
    }

    /// Destroy forks whose time to live is over.
    pub fn reap_at(&mut self, now: Instant) {
        let due: Vec<u32> = self
            .vms
            .iter()
            .filter(|(_, i)| i.expires.is_some_and(|t| t <= now))
            .map(|(&id, _)| id)
            .collect();
        for id in due {
            let _ = self.hv.stop(id);
            if self.hv.destroy(id).is_ok() {
                self.forget(id);
                self.log(format!("vm{id} destroyed (time to live over)"));
            }
        }
    }

    /// Give the address of a template back once its snapshot exists (the freeze closed its port).
    fn release_template_addrs(&mut self) {
        let ids: Vec<u32> = self
            .vms
            .iter()
            .filter(|(_, i)| i.template_net && i.addr.is_some())
            .map(|(&id, _)| id)
            .collect();
        for id in ids {
            let done = self
                .hv
                .status(id)
                .is_ok_and(|st| st.flags & VmStatus::FLAG_SNAPSHOT != 0);
            if done {
                if let Some(a) = self.vms.get_mut(&id).and_then(|i| i.addr.take()) {
                    self.close_sessions(id);
                    self.pool.free(a);
                    self.net.remove_egress(id);
                    self.log(format!(
                        "vm{id} is a template now: address {} released",
                        a.ip
                    ));
                }
            }
        }
    }

    /// `POST /vms/{id}/fork`: body (all optional) `hostname`, `user_data`, `name`, `net`, `egress`
    /// (default deny for a fork with a NIC), `ttl_s`.
    fn fork(&mut self, template: u32, body: &[u8]) -> (u16, String) {
        let req: wire::Fork = if body.iter().all(u8::is_ascii_whitespace) {
            wire::Fork::default()
        } else {
            match serde_json::from_slice::<Value>(body) {
                Ok(v) => match request(v) {
                    Ok(r) => r,
                    Err(e) => return e,
                },
                Err(e) => return err_json(400, format!("bad json: {e}")),
            }
        };
        let config = match config_in(req.hostname.as_deref(), req.user_data.as_deref()) {
            Ok(c) => c,
            Err(e) => return err_json(400, e),
        };
        let name = match req.name {
            Some(n) if !owner::name_ok(&n) => {
                return err_json(
                    400,
                    format!(
                        "name: at most {} printable ASCII characters, no `|`",
                        owner::NAME_MAX
                    ),
                )
            }
            Some(n) => n,
            None => format!("fork-of-{template}"),
        };
        let want_net = req.net;
        let egress = match (req.egress.as_ref(), want_net) {
            (None, true) => Egress::DenyAll,
            (e, _) => match Egress::from_wire(e) {
                Ok(e) => e,
                Err(e) => return err_json(400, e),
            },
        };
        let ttl = match req.ttl_s {
            None => None,
            Some(t) if (1..=30 * 86_400).contains(&t) => Some(Duration::from_secs(t)),
            Some(_) => return err_json(400, "ttl_s: 1 to 2592000 seconds"),
        };
        let (guest_ports, allow) = match publish_args(&req.publish, &req.allow, want_net) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let mut spec = ForkSpec {
            config,
            ..ForkSpec::default()
        };
        let addr = if want_net {
            if !self.net.ready() {
                return err_json(
                    503,
                    "packet filter not loaded: networked workers are refused",
                );
            }
            match self.pool.alloc() {
                Some(a) => {
                    spec.flags = ForkSpec::F_NET;
                    spec.ipv4 = a.ip.octets();
                    spec.mac = a.mac;
                    Some(a)
                }
                None => return err_json(503, "no free worker address"),
            }
        } else {
            None
        };
        let pubs = match self.alloc_public_ports(&guest_ports) {
            Ok(p) => p,
            Err(e) => {
                if let Some(a) = addr {
                    self.pool.free(a);
                }
                return e;
            }
        };
        let expires_unix = ttl.map(|t| unix_now() + t.as_secs());
        let release = |this: &mut Self| {
            if let Some(a) = addr {
                this.pool.free(a);
            }
            for (p, _) in &pubs {
                this.ports.remove(p);
            }
        };
        let extra = owner::Extra {
            expiry: expires_unix,
            pubs: pubs.clone(),
            allow: allow.clone(),
        };
        match owner::encode_ext(&name, &egress, addr.map(|a| a.ip), &extra) {
            Ok(o) => spec.owner = o,
            Err(e) => {
                release(self);
                return err_json(400, e);
            }
        }
        let new = match self.hv.fork(template, &spec) {
            Ok(n) => n,
            Err(e) => {
                release(self);
                return hv_err("fork", e);
            }
        };
        // The rules need the id the fork got. Until they are in place the packet filter's default drop
        // keeps the fork off the uplink, and the switch drops what it sends with the template's address.
        if let Some(a) = addr {
            let rules = self.net.apply_egress(new, a.ip, &egress).and_then(|_| {
                if pubs.is_empty() {
                    Ok(())
                } else {
                    self.net.publish(new, a.ip, &pubs, &allow)
                }
            });
            if let Err(e) = rules {
                let _ = self.hv.stop(new);
                let _ = self.hv.destroy(new);
                self.net.remove_egress(new);
                release(self);
                return err_json(500, format!("rules: {e}"));
            }
        }
        let host = self.net.uplink_addr();
        self.vms.insert(
            new,
            VmInfo {
                expires: ttl.map(|t| Instant::now() + t),
                expires_unix,
                pubs: pubs.clone(),
                allow,
                ..VmInfo::new(name, egress, addr)
            },
        );
        let ip = addr.map(|a| a.ip.to_string());
        self.log(format!(
            "vm{new} forked from vm{template} ({ip:?}, {} published)",
            pubs.len()
        ));
        reply(
            201,
            &wire::Forked {
                id: new,
                forked_from: template,
                ip: addr.map(|a| a.ip),
                published: pubs
                    .iter()
                    .map(|&(port, guest_port)| wire::Endpoint {
                        host: host.clone(),
                        port,
                        guest_port,
                    })
                    .collect(),
                ready: None,
            },
        )
    }

    /// Public ports for the guest ports of a VM: the lowest free ones, as `(public, guest)` pairs (ADR-050).
    fn alloc_public_ports(
        &mut self,
        guest_ports: &[u16],
    ) -> Result<Vec<(u16, u16)>, (u16, String)> {
        let mut pubs: Vec<(u16, u16)> = Vec::new();
        for g in guest_ports {
            match (PUB_FIRST..=PUB_LAST).find(|p| !self.ports.contains(p)) {
                Some(p) => {
                    self.ports.insert(p);
                    pubs.push((p, *g));
                }
                None => {
                    for (p, _) in &pubs {
                        self.ports.remove(p);
                    }
                    return Err(err_json(503, "no free public port"));
                }
            }
        }
        Ok(pubs)
    }

    pub(crate) fn log(&mut self, s: String) {
        if self.log.len() >= 1000 {
            self.log.remove(0);
        }
        self.log.push(s);
    }

    fn vm_json(&mut self, id: u32) -> Result<wire::Vm, Errno> {
        let st = self.hv.status(id)?;
        let info = self.vms.get(&id);
        Ok(wire::Vm {
            id,
            name: info.map(|i| i.name.clone()).unwrap_or_default(),
            state: state_name(st.state).into(),
            stop_reason: stop_name(st.stop_reason).into(),
            vcpus: st.vcpus,
            exits: st.exits,
            console_bytes: st.console_bytes,
            net_tx_frames: st.net_tx,
            net_rx_frames: st.net_rx,
            mem: wire::VmMemory {
                ram_bytes: st.mem.ram,
                cow_bytes: st.mem.cow,
                cow_cap_bytes: st.mem.cow_cap,
                ept_bytes: st.mem.ept,
                staged_bytes: st.mem.staged,
                vcpu_bytes: st.mem.vcpu,
                heap_bytes: st.mem.heap,
                heap_peak_bytes: st.mem.heap_peak,
                heap_limit_bytes: st.mem.heap_limit,
                heap_allocs: st.mem.heap_allocs,
            },
            ip: info.and_then(|i| i.addr).map(|a| a.ip),
            published: info
                .map(|i| {
                    i.pubs
                        .iter()
                        .map(|&(port, guest_port)| wire::PublishedPort { port, guest_port })
                        .collect()
                })
                .unwrap_or_default(),
            expires_in_s: info
                .and_then(|i| i.expires_unix)
                .map(|t| t.saturating_sub(unix_now())),
            snapshot: st.flags & VmStatus::FLAG_SNAPSHOT != 0,
            ready: st.flags & VmStatus::FLAG_READY != 0,
        })
    }

    pub fn handle(&mut self, method: &str, path: &str, body: &[u8]) -> (u16, String) {
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
        self.reap_at(Instant::now());
        self.release_template_addrs();
        match (method, parts.as_slice()) {
            ("GET", ["version"]) => match self.hv.version() {
                Ok(v) => reply(
                    200,
                    &wire::Version {
                        api: Some(wire::API_VERSION),
                        abi: format!("{v:#x}"),
                    },
                ),
                Err(e) => hv_err("version", e),
            },
            ("GET", ["stats"]) => match self.hv.stats() {
                Ok(s) => reply(
                    200,
                    &wire::Stats {
                        vms: s.vms,
                        cpus: s.cpus,
                        uptime_ms: s.uptime_ms,
                        pool_total_bytes: s.pool_total,
                        pool_free_bytes: s.pool_free,
                        pool_committed_bytes: s.pool_committed,
                        pool_extents: s.pool_extents,
                        cow_pool_bytes: s.cow_pool,
                        cow_used_bytes: s.cow_used,
                        heap_total_bytes: s.heap_total,
                        heap_used_bytes: s.heap_used,
                        heap_allocs: s.heap_allocs,
                        heap_hv_bytes: s.heap_hv,
                        accounts_live: s.accounts_live,
                        accounts_draining: s.accounts_draining,
                        net_forwarded: s.net_forwarded,
                        net_spoofed: s.net_spoofed,
                        net_dropped: s.net_dropped,
                        hypercalls: s.hypercalls,
                    },
                ),
                Err(e) => hv_err("stats", e),
            },
            ("POST", ["reset"]) => {
                self.log("machine reset requested".to_string());
                match self.hv.reset() {
                    Ok(()) => reply(
                        202,
                        &wire::ResetRequested {
                            reset: wire::REQUESTED.into(),
                        },
                    ),
                    Err(e) => hv_err("reset", e),
                }
            }
            ("GET", ["hvlog"]) | ("GET", ["hvlog", "prev"]) => {
                let which = if parts.len() == 2 { LOG_PREV } else { LOG_CUR };
                let off = query
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("offset="))
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                match self.hv.hvlog(which, off) {
                    Ok(c) => reply(
                        200,
                        &wire::LogChunk {
                            start: c.start,
                            total: c.total,
                            next: c.start + c.data.len() as u64,
                            text: String::from_utf8_lossy(&c.data).into_owned(),
                        },
                    ),
                    Err(Errno::NoEnt) => err_json(404, "no such log (no previous boot log found)"),
                    Err(e) => hv_err("hvlog", e),
                }
            }
            ("GET", ["logs"]) => reply(
                200,
                &wire::Logs {
                    lines: self.log.clone(),
                },
            ),
            // volumes arrive with the VOL_* hypercalls (not implemented yet)
            ("GET", ["volumes"]) => reply(200, &wire::Volumes::default()),
            ("GET", ["vms"]) => {
                let ids: Vec<u32> = self.vms.keys().copied().collect();
                let list: Vec<wire::Vm> = ids
                    .into_iter()
                    .filter_map(|i| self.vm_json(i).ok())
                    .collect();
                reply(200, &list)
            }
            ("POST", ["vms"]) => match serde_json::from_slice::<Value>(body) {
                Ok(v) => match request(v) {
                    Ok(r) => self.create(r),
                    Err(e) => e,
                },
                Err(e) => err_json(400, format!("bad json: {e}")),
            },
            ("GET", ["vms", id]) => match id.parse::<u32>() {
                Ok(id) if self.vms.contains_key(&id) => match self.vm_json(id) {
                    Ok(v) => reply(200, &v),
                    Err(e) => hv_err("status", e),
                },
                _ => err_json(404, "no such vm"),
            },
            ("POST", ["vms", id, "fork"]) => match id.parse::<u32>() {
                Ok(id) if self.vms.contains_key(&id) => self.fork(id, body),
                _ => err_json(404, "no such vm"),
            },
            ("GET", ["images"]) => match self.hv.img_list() {
                Ok(l) => reply(
                    200,
                    &l.iter()
                        .map(|i| wire::Image {
                            id: i.id,
                            name: String::from_utf8_lossy(i.name_bytes()).into_owned(),
                            size: i.size,
                            written: i.written,
                            sealed: i.state == ImgStatus::SEALED,
                        })
                        .collect::<Vec<_>>(),
                ),
                Err(e) => hv_err("images", e),
            },
            ("DELETE", ["images", name]) => self.delete_image(name),
            // templates: VMs with a snapshot, a thin view over the VM API (ADR-050)
            ("POST", ["templates"]) => {
                let v: Value = match serde_json::from_slice(body) {
                    Ok(v) => v,
                    Err(e) => return err_json(400, format!("bad json: {e}")),
                };
                if !v.is_object() {
                    return err_json(400, "a JSON object is expected");
                }
                let mut req: wire::CreateVm = match request(v) {
                    Ok(r) => r,
                    Err(e) => return e,
                };
                req.snapshot = true;
                self.create(req)
            }
            ("GET", ["templates"]) => match self.hv.list() {
                Ok(l) => {
                    let ids: Vec<u32> = l
                        .iter()
                        .filter(|st| st.flags & VmStatus::FLAG_SNAPSHOT != 0)
                        .map(|st| st.vm_id)
                        .collect();
                    let out: Vec<wire::Vm> = ids
                        .into_iter()
                        .filter_map(|id| self.vm_json(id).ok())
                        .collect();
                    reply(200, &out)
                }
                Err(e) => hv_err("templates", e),
            },
            ("DELETE", ["templates", id]) => match id.parse::<u32>() {
                Ok(n)
                    if self
                        .vm_flags(n)
                        .is_some_and(|f| f & VmStatus::FLAG_SNAPSHOT != 0) =>
                {
                    self.handle("DELETE", &format!("/vms/{n}"), b"")
                }
                _ => err_json(404, "no such template"),
            },
            ("POST", ["templates", id, "fork"]) => match id.parse::<u32>() {
                Ok(n)
                    if self
                        .vm_flags(n)
                        .is_some_and(|f| f & VmStatus::FLAG_SNAPSHOT != 0) =>
                {
                    self.fork(n, body)
                }
                _ => err_json(404, "no such template (no snapshot yet?)"),
            },
            ("GET", ["vms", id, "console"]) => {
                let Ok(id) = id.parse::<u32>() else {
                    return err_json(404, "no such vm");
                };
                if !self.vms.contains_key(&id) {
                    return err_json(404, "no such vm");
                }
                let off = query
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("offset="))
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                match self.hv.console(id, off) {
                    // `offset` is where the text really starts; `lost` bytes before it were
                    // overwritten in the hypervisor's console ring
                    Ok(c) => reply(
                        200,
                        &wire::Console {
                            offset: c.start,
                            next: c.start + c.data.len() as u64,
                            total: c.total,
                            lost: c.start.saturating_sub(off),
                            text: String::from_utf8_lossy(&c.data).into_owned(),
                        },
                    ),
                    Err(e) => hv_err("console", e),
                }
            }
            ("DELETE", ["vms", id]) => {
                let Ok(id) = id.parse::<u32>() else {
                    return err_json(404, "no such vm");
                };
                if !self.vms.contains_key(&id) {
                    return err_json(404, "no such vm");
                }
                let _ = self.hv.stop(id);
                match self.hv.destroy(id) {
                    Ok(()) => {
                        self.forget(id);
                        self.log(format!("vm{id} destroyed"));
                        reply(200, &wire::Destroyed { destroyed: id })
                    }
                    Err(e) => hv_err("destroy", e),
                }
            }
            ("POST", ["restart"]) => {
                // the reply goes out first; the daemon then calls HV_RESTART_MGMT (or, as a test
                // aid for the unplanned path, reboots the guest kernel)
                // a body that is not JSON is no body
                let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
                let req: wire::Restart = match request(v) {
                    Ok(r) => r,
                    Err(e) => return e,
                };
                self.after_reply = Some(match req.mode {
                    None | Some(wire::RestartMode::Restart) => AfterReply::Restart,
                    Some(wire::RestartMode::Reboot) => AfterReply::Reboot,
                    Some(wire::RestartMode::Panic) => AfterReply::Panic,
                    Some(wire::RestartMode::Hang) => AfterReply::Hang,
                });
                self.log("management VM restart requested".to_string());
                reply(
                    202,
                    &wire::RestartRequested {
                        restart: wire::REQUESTED.into(),
                    },
                )
            }
            (_, ["restart"]) => err_json(405, "method not allowed"),
            (_, ["vms"])
            | (_, ["vms", _])
            | (_, ["vms", _, "console"])
            | (_, ["vms", _, "fork"]) => err_json(405, "method not allowed"),
            _ => err_json(404, "not found"),
        }
    }

    fn create(&mut self, req: wire::CreateVm) -> (u16, String) {
        let (Some(kname), Some(iname)) = (req.kernel.as_deref(), req.initramfs.as_deref()) else {
            return err_json(
                400,
                "`kernel` and `initramfs` (names of uploaded images) required",
            );
        };
        let images = match self.hv.img_list() {
            Ok(l) => l,
            Err(e) => return hv_err("images", e),
        };
        let find = |n: &str| {
            images
                .iter()
                .find(|i| i.name_bytes() == n.as_bytes() && i.state == ImgStatus::SEALED)
                .map(|i| i.id)
        };
        let (Some(kernel_img), Some(initramfs_img)) = (find(kname), find(iname)) else {
            return err_json(
                400,
                format!("no sealed image named {kname:?} / {iname:?} (PUT /images/<name> first)"),
            );
        };
        let mut flags = 0;
        if req.net {
            flags |= VmSpec::F_NET;
        }
        if req.uart {
            flags |= VmSpec::F_UART;
        }
        let egress = match Egress::from_wire(req.egress.as_ref()) {
            Ok(e) => e,
            Err(e) => return err_json(400, e),
        };
        let (guest_ports, allow) = match publish_args(&req.publish, &req.allow, req.net) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if !guest_ports.is_empty() && req.snapshot {
            // a template loses its address when it is frozen: nothing to publish
            return err_json(400, "publish cannot be combined with snapshot");
        }
        let name = req.name.clone().unwrap_or_default();
        if !owner::name_ok(&name) {
            return err_json(
                400,
                format!(
                    "name: at most {} printable ASCII characters, no `|`",
                    owner::NAME_MAX
                ),
            );
        }
        let mut spec = VmSpec::new(
            req.mem_mib.unwrap_or(128),
            req.vcpus.unwrap_or(1),
            flags,
            req.cmdline.as_deref().unwrap_or(""),
        );
        spec.watchdog_ms = req.watchdog_ms.unwrap_or(0);
        spec.kernel_img = kernel_img;
        spec.initramfs_img = initramfs_img;
        match config_in(req.hostname.as_deref(), req.user_data.as_deref()) {
            Ok(c) => spec.config = c,
            Err(e) => return err_json(400, e),
        }
        // networked workers: only with the packet filter in place, address from the pool
        let addr = if flags & VmSpec::F_NET != 0 {
            if !self.net.ready() {
                return err_json(
                    503,
                    "packet filter not loaded: networked workers are refused",
                );
            }
            match self.pool.alloc() {
                Some(a) => {
                    spec.ipv4 = a.ip.octets();
                    spec.mac = a.mac;
                    Some(a)
                }
                None => return err_json(503, "no free worker address"),
            }
        } else {
            None
        };
        let pubs = match self.alloc_public_ports(&guest_ports) {
            Ok(p) => p,
            Err(e) => {
                if let Some(a) = addr {
                    self.pool.free(a);
                }
                return e;
            }
        };
        let release = |this: &mut Self| {
            if let Some(a) = addr {
                this.pool.free(a);
            }
            for (p, _) in &pubs {
                this.ports.remove(p);
            }
        };
        // name, egress policy, address and published ports go into the hypervisor with the VM (ADR-042)
        let extra = owner::Extra {
            expiry: None,
            pubs: pubs.clone(),
            allow: allow.clone(),
        };
        match owner::encode_ext(&name, &egress, addr.map(|a| a.ip), &extra) {
            Ok(o) => spec.owner = o,
            Err(e) => {
                release(self);
                return err_json(400, e);
            }
        }
        // the hypervisor zeroes the new VM's RAM in slices of at most ~50 ms (ABI 5.2) and answers -EAGAIN until it
        // is done: this kernel runs in between (one call zeroing it all froze it for 22 s on a loaded CI runner)
        let t0 = Instant::now();
        let created = loop {
            match self.hv.create(&spec) {
                Err(Errno::Again) if t0.elapsed() < CREATE_ZERO_MAX => {
                    std::thread::sleep(Duration::from_millis(1))
                }
                r => break r,
            }
        };
        let id = match created {
            Ok(id) => id,
            Err(e) => {
                release(self);
                return hv_err("create", e);
            }
        };
        let snapshot = req.snapshot;
        let step = |this: &mut Self| -> Result<(), (u16, String)> {
            if let Some(a) = addr {
                // a rule that cannot be installed must not leave an unfiltered worker (N2)
                this.net
                    .apply_egress(id, a.ip, &egress)
                    .map_err(|e| err_json(500, format!("egress rule: {e}")))?;
                if !pubs.is_empty() {
                    this.net
                        .publish(id, a.ip, &pubs, &allow)
                        .map_err(|e| err_json(500, format!("publish rule: {e}")))?;
                }
            }
            if snapshot {
                this.hv.snapshot(id).map_err(|e| hv_err("snapshot", e))?;
            }
            this.hv.start(id).map_err(|e| hv_err("start", e))
        };
        if let Err(r) = step(self) {
            let _ = self.hv.destroy(id);
            self.net.remove_egress(id);
            release(self);
            return r;
        }
        self.vms.insert(
            id,
            VmInfo {
                template_net: snapshot && addr.is_some(),
                pubs: pubs.clone(),
                allow,
                ..VmInfo::new(name, egress, addr)
            },
        );
        let ip = addr.map(|a| a.ip.to_string());
        let host = self.net.uplink_addr();
        if pubs.is_empty() {
            self.log(format!("vm{id} created and started ({ip:?})"));
        } else {
            self.log(format!(
                "vm{id} created and started ({ip:?}, {} published)",
                pubs.len()
            ));
        }
        reply(
            201,
            &wire::Created {
                id,
                ip: addr.map(|a| a.ip),
                snapshot: None,
                published: pubs
                    .iter()
                    .map(|&(port, guest_port)| wire::Endpoint {
                        host: host.clone(),
                        port,
                        guest_port,
                    })
                    .collect(),
            },
        )
    }
}

/// Check the `publish` and `allow` lists of a create or fork request: guest ports of the VM and the clients allowed
/// to connect (ADR-050). Publishing needs a network and at least one allowed client.
fn publish_args(
    publish: &[u16],
    allow: &[String],
    want_net: bool,
) -> Result<(Vec<u16>, Vec<Cidr>), (u16, String)> {
    if publish.len() > PUB_MAX || publish.contains(&0) {
        return Err(err_json(400, wire::publish_error()));
    }
    if publish.contains(&fv_exec::PORT) {
        // it runs any command for whoever reaches it
        return Err(err_json(
            400,
            format!("publish: port {} is the sandbox agent's", fv_exec::PORT),
        ));
    }
    let allow: Vec<Cidr> = match allow.iter().map(|s| cidr_or_addr(s)).collect() {
        Some(l) => l,
        None => return Err(err_json(400, "allow: a list of IPv4 addresses or CIDRs")),
    };
    if !publish.is_empty() && (!want_net || allow.is_empty()) {
        return Err(err_json(
            400,
            "publish needs `net` and a non-empty `allow` list (who may connect)",
        ));
    }
    if publish.is_empty() && !allow.is_empty() {
        return Err(err_json(400, "allow without publish"));
    }
    Ok((publish.to_vec(), allow))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hv::HvLogChunk;
    use serde_json::json;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[derive(Default)]
    struct Fake {
        next: u32,
        calls: Rc<RefCell<Vec<String>>>,
        fail_start: bool,
        /// what `list` returns (a restarted daemon sees the VMs the hypervisor kept)
        listed: Vec<VmStatus>,
        /// owner blob of every created / forked VM, in order
        owners: Rc<RefCell<Vec<(u32, Owner)>>>,
        /// configuration of every fork, in order
        forks: Rc<RefCell<Vec<ConfigIn>>>,
        /// the whole fork spec of every fork
        fork_specs: Rc<RefCell<Vec<ForkSpec>>>,
        fail_fork: bool,
        /// 1: IMG_WRITE fails, 99: IMG_CREATE is refused for lack of memory
        fail_img_write: u32,
        /// images uploaded through the API: (id, name, size, written, sealed)
        uploaded: Vec<(u32, String, u64, u64, bool)>,
        /// `status` reports a snapshot (the template has been frozen)
        snap_done: bool,
        /// `create` answers -EAGAIN this many more times (the hypervisor zeroes the RAM in slices)
        create_again: u32,
    }
    impl Hv for Fake {
        fn version(&mut self) -> Result<u64, Errno> {
            Ok(ABI_VERSION)
        }
        fn create(&mut self, s: &VmSpec) -> Result<u32, Errno> {
            if s.mem_mib > 1024 {
                return Err(Errno::TooBig);
            }
            if self.create_again > 0 {
                self.create_again -= 1;
                self.calls.borrow_mut().push("create again".into());
                return Err(Errno::Again);
            }
            self.next += 1;
            self.calls
                .borrow_mut()
                .push(format!("create {}", self.next + 1));
            self.owners.borrow_mut().push((self.next + 1, s.owner));
            Ok(self.next + 1)
        }
        fn img_create(&mut self, name: &str, size: u64) -> Result<u32, Errno> {
            self.calls
                .borrow_mut()
                .push(format!("img_create {name} {size}"));
            if self.fail_img_write == 99 {
                return Err(Errno::NoMem);
            }
            let id = 100 + self.uploaded.len() as u32;
            self.uploaded.push((id, name.to_string(), size, 0, false));
            Ok(id)
        }
        fn img_write(&mut self, img: u32, offset: u64, d: &[u8]) -> Result<(), Errno> {
            self.calls
                .borrow_mut()
                .push(format!("img_write {img} {offset} {}", d.len()));
            if self.fail_img_write == 1 {
                return Err(Errno::Inval);
            }
            let u = self
                .uploaded
                .iter_mut()
                .find(|u| u.0 == img)
                .ok_or(Errno::NoEnt)?;
            u.3 += d.len() as u64;
            Ok(())
        }
        fn img_seal(&mut self, img: u32) -> Result<(), Errno> {
            self.calls.borrow_mut().push(format!("img_seal {img}"));
            let u = self
                .uploaded
                .iter_mut()
                .find(|u| u.0 == img)
                .ok_or(Errno::NoEnt)?;
            u.4 = true;
            Ok(())
        }
        fn img_delete(&mut self, img: u32) -> Result<(), Errno> {
            self.calls.borrow_mut().push(format!("img_delete {img}"));
            self.uploaded.retain(|u| u.0 != img);
            Ok(())
        }
        fn img_list(&mut self) -> Result<Vec<ImgStatus>, Errno> {
            let mk = |id: u32, n: &str, size: u64, written: u64, sealed: bool| {
                let mut name = [0u8; IMG_NAME_MAX];
                name[..n.len()].copy_from_slice(n.as_bytes());
                ImgStatus {
                    id,
                    state: if sealed {
                        ImgStatus::SEALED
                    } else {
                        ImgStatus::WRITING
                    },
                    size,
                    written,
                    name_len: n.len() as u32,
                    name,
                }
            };
            // images the tests name when they create VMs
            let mut v: Vec<ImgStatus> = [
                "k", "i", "kh", "kn", "k3", "k2", "wk", "wi", "nk", "ni", "ko", "kf", "kg", "kr",
            ]
            .iter()
            .enumerate()
            .map(|(n, name)| mk(n as u32 + 1, name, 10, 10, true))
            .collect();
            v.extend(self.uploaded.iter().map(|u| mk(u.0, &u.1, u.2, u.3, u.4)));
            Ok(v)
        }
        fn start(&mut self, vm: u32) -> Result<(), Errno> {
            self.calls.borrow_mut().push(format!("start {vm}"));
            if self.fail_start {
                Err(Errno::Inval)
            } else {
                Ok(())
            }
        }
        fn stop(&mut self, vm: u32) -> Result<(), Errno> {
            self.calls.borrow_mut().push(format!("stop {vm}"));
            Ok(())
        }
        fn destroy(&mut self, vm: u32) -> Result<(), Errno> {
            self.calls.borrow_mut().push(format!("destroy {vm}"));
            Ok(())
        }
        fn snapshot(&mut self, vm: u32) -> Result<(), Errno> {
            self.calls.borrow_mut().push(format!("snapshot {vm}"));
            Ok(())
        }
        fn list(&mut self) -> Result<Vec<VmStatus>, Errno> {
            Ok(self.listed.clone())
        }
        fn restart_mgmt(&mut self) -> Result<(), Errno> {
            self.calls.borrow_mut().push("restart_mgmt".into());
            Ok(())
        }
        fn fork(&mut self, vm: u32, spec: &ForkSpec) -> Result<u32, Errno> {
            if self.fail_fork {
                return Err(Errno::Busy);
            }
            self.owners.borrow_mut().push((self.next + 2, spec.owner));
            self.forks.borrow_mut().push(spec.config);
            self.fork_specs.borrow_mut().push(spec.clone());
            self.next += 1;
            self.calls
                .borrow_mut()
                .push(format!("fork {vm} -> {}", self.next + 1));
            Ok(self.next + 1)
        }
        fn status(&mut self, vm: u32) -> Result<VmStatus, Errno> {
            Ok(VmStatus {
                state: STATE_RUNNING,
                vm_id: vm,
                flags: if self.snap_done {
                    VmStatus::FLAG_SNAPSHOT
                } else {
                    0
                },
                vcpus: 1,
                mem: VmMem {
                    ram: 64 << 20,
                    ..Default::default()
                },
                ..Default::default()
            })
        }
        fn console(&mut self, _vm: u32, offset: u64) -> Result<HvLogChunk, Errno> {
            // "he" was overwritten: the ring holds "llo" (stream offsets 2..5)
            let start = offset.clamp(2, 5);
            Ok(HvLogChunk {
                start,
                total: 5,
                data: b"hello"[start as usize..].to_vec(),
            })
        }
        fn reset(&mut self) -> Result<(), Errno> {
            self.calls.borrow_mut().push("reset".into());
            Ok(())
        }
        fn hvlog(&mut self, which: u64, offset: u64) -> Result<HvLogChunk, Errno> {
            if which == LOG_PREV {
                return Err(Errno::NoEnt);
            }
            let all = b"boot line 1\nboot line 2\n";
            let start = (offset as usize).min(all.len());
            Ok(HvLogChunk {
                start: start as u64,
                total: all.len() as u64,
                data: all[start..].to_vec(),
            })
        }
        fn stats(&mut self) -> Result<HvStats, Errno> {
            Ok(HvStats {
                vms: 2,
                cpus: 4,
                heap_used: 1000,
                ..Default::default()
            })
        }
    }

    #[derive(Default)]
    struct Rec(Rc<RefCell<Vec<String>>>, bool, bool);
    impl Net for Rec {
        fn ready(&self) -> bool {
            !self.2
        }
        fn apply_egress(&mut self, vm: u32, ip: Ipv4Addr, p: &Egress) -> Result<(), String> {
            self.0.borrow_mut().push(format!("egress {vm} {ip} {p:?}"));
            if self.1 {
                Err("nft said no".into())
            } else {
                Ok(())
            }
        }
        fn remove_egress(&mut self, vm: u32) {
            self.0.borrow_mut().push(format!("unegress {vm}"));
        }
        fn publish(
            &mut self,
            vm: u32,
            ip: Ipv4Addr,
            pubs: &[(u16, u16)],
            allow: &[Cidr],
        ) -> Result<(), String> {
            let a: Vec<String> = allow.iter().map(|c| c.to_string()).collect();
            self.0
                .borrow_mut()
                .push(format!("publish {vm} {ip} {pubs:?} {}", a.join(",")));
            Ok(())
        }
        fn uplink_addr(&self) -> Option<String> {
            Some("192.0.2.9".into())
        }
    }

    type Log = Rc<RefCell<Vec<String>>>;

    fn api() -> (Api<Fake, Rec>, Log, Log) {
        let hv = Fake::default();
        let net = Rec::default();
        let (a, b) = (hv.calls.clone(), net.0.clone());
        (Api::new(hv, net), a, b)
    }

    /// The name of a sealed image the fake hypervisor knows (the tests used to write files).
    fn tmpfile(name: &str, _data: &[u8]) -> String {
        name.to_string()
    }

    #[test]
    fn images_are_uploaded_in_pieces_listed_and_deleted() {
        let (mut a, hv, _) = api();
        let data = vec![7u8; crate::hv::IMG_CHUNK * 2 + 10];
        let (st, out) = a.upload_image("base", data.len() as u64, &mut &data[..]);
        assert_eq!(st, 201, "{out}");
        assert_eq!(
            hv.borrow()
                .iter()
                .filter(|c| c.starts_with("img_write"))
                .count(),
            3
        );
        assert!(hv
            .borrow()
            .contains(&format!("img_write 100 {} 10", crate::hv::IMG_CHUNK * 2)));
        assert_eq!(hv.borrow().last().unwrap(), "img_seal 100");
        let (_, l) = a.handle("GET", "/images", b"");
        assert!(l.contains("\"name\":\"base\"") && l.contains("\"sealed\":true"));
        // the name is taken
        assert_eq!(a.upload_image("base", 1, &mut &[1u8][..]).0, 409);
        // bad names, empty, short body (no image left), refused write, no memory
        assert_eq!(a.upload_image("a b", 1, &mut &[1u8][..]).0, 400);
        assert_eq!(a.upload_image("../x", 1, &mut &[1u8][..]).0, 400);
        assert_eq!(a.upload_image("zero", 0, &mut &[][..]).0, 400);
        let short = [1u8; 5];
        assert_eq!(a.upload_image("short", 10, &mut &short[..]).0, 400);
        assert!(hv.borrow().iter().any(|c| c.starts_with("img_delete")));
        assert!(!a.hv.uploaded.iter().any(|u| u.1 == "short"));
        a.hv.fail_img_write = 1;
        assert_eq!(a.upload_image("bad", 4, &mut &[1u8; 4][..]).0, 400);
        a.hv.fail_img_write = 99;
        assert_eq!(a.upload_image("big", 4, &mut &[1u8; 4][..]).0, 507);
        a.hv.fail_img_write = 0;
        // create names images; an unknown or unsealed one is refused before any VM is made
        let body = json!({"kernel": "base", "initramfs": "base"}).to_string();
        let (st, out) = a.handle("POST", "/vms", body.as_bytes());
        assert_eq!(st, 201, "{out}");
        let bad = json!({"kernel": "base", "initramfs": "nope"}).to_string();
        assert_eq!(a.handle("POST", "/vms", bad.as_bytes()).0, 400);
        assert_eq!(a.handle("DELETE", "/images/base", b"").0, 200);
        assert_eq!(a.handle("DELETE", "/images/base", b"").0, 404);
        assert_eq!(a.handle("GET", "/images", b"").0, 200);
    }

    #[test]
    fn create_repeats_vm_create_while_the_hypervisor_zeroes_the_ram() {
        let (mut a, hv, _) = api();
        a.hv.create_again = 3;
        let body = json!({"kernel": "k", "initramfs": "i", "mem_mib": 512}).to_string();
        let (st, out) = a.handle("POST", "/vms", body.as_bytes());
        assert_eq!(st, 201, "{out}");
        assert_eq!(
            *hv.borrow(),
            vec![
                "create again",
                "create again",
                "create again",
                "create 2",
                "start 2"
            ]
        );
    }

    #[test]
    fn create_list_console_destroy() {
        let (mut a, hv, net) = api();
        let k = tmpfile("k", &[1; 100]);
        let i = tmpfile("i", &[2; 50]);
        let body = json!({"kernel": k, "initramfs": i, "mem_mib": 64, "net": true,
                          "egress": ["1.1.1.1"], "name": "w"})
        .to_string();
        let (st, out) = a.handle("POST", "/vms", body.as_bytes());
        assert_eq!(st, 201, "{out}");
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["id"], 2);
        assert_eq!(v["ip"], "10.200.0.2");
        assert_eq!(*hv.borrow(), vec!["create 2", "start 2"]);
        assert_eq!(
            net.borrow()[0],
            "egress 2 10.200.0.2 Allow([Cidr { addr: 1.1.1.1, len: 32 }])"
        );
        let (st, out) = a.handle("GET", "/vms", b"");
        assert_eq!(st, 200);
        let l: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(l[0]["state"], "running");
        assert_eq!(l[0]["name"], "w");
        assert_eq!(l[0]["mem"]["ram_bytes"], 64 << 20);
        let (st, out) = a.handle("GET", "/vms/2", b"");
        assert_eq!(
            (
                st,
                serde_json::from_str::<Value>(&out).unwrap()["id"].clone()
            ),
            (200, json!(2))
        );
        let (st, out) = a.handle("GET", "/vms/2/console?offset=3", b"");
        assert_eq!(st, 200);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            (v["text"].clone(), v["next"].clone(), v["lost"].clone()),
            (json!("lo"), json!(5), json!(0))
        );
        // from 0: two bytes were overwritten, the text starts at offset 2
        let (st, out) = a.handle("GET", "/vms/2/console", b"");
        assert_eq!(st, 200);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            (v["text"].clone(), v["offset"].clone(), v["lost"].clone()),
            (json!("llo"), json!(2), json!(2))
        );
        let (st, _) = a.handle("DELETE", "/vms/2", b"");
        assert_eq!(st, 200);
        assert_eq!(a.handle("GET", "/vms/2", b"").0, 404);
        assert!(net.borrow().contains(&"unegress 2".to_string()));
    }

    #[test]
    fn fork_and_create_carry_hostname_and_user_data() {
        let (mut a, _, _) = api();
        let k = tmpfile("kh", &[1; 10]);
        let body = json!({"kernel": k.clone(), "initramfs": k, "snapshot": true, "hostname": "tpl",
                          "user_data": "cmd=true"})
        .to_string();
        assert_eq!(a.handle("POST", "/vms", body.as_bytes()).0, 201);
        let fb = json!({"hostname": "job-1", "user_data": "TOKEN=abc"}).to_string();
        assert_eq!(a.handle("POST", "/vms/2/fork", fb.as_bytes()).0, 201);
        let c = a.hv.forks.borrow()[0];
        assert_eq!(c.hostname_bytes(), b"job-1");
        assert_eq!(c.data_bytes(), b"TOKEN=abc");
        // no body: empty configuration; bad input: 400 and no fork
        assert_eq!(a.handle("POST", "/vms/2/fork", b"").0, 201);
        assert_eq!(a.hv.forks.borrow()[1], ConfigIn::default());
        let bad = json!({"hostname": "bad name"}).to_string();
        assert_eq!(a.handle("POST", "/vms/2/fork", bad.as_bytes()).0, 400);
        let long = json!({"user_data": "x".repeat(USERDATA_MAX + 1)}).to_string();
        assert_eq!(a.handle("POST", "/vms/2/fork", long.as_bytes()).0, 400);
        assert_eq!(a.hv.forks.borrow().len(), 2);
    }

    fn net_template(a: &mut Api<Fake, Rec>) {
        let k = tmpfile("kn", &[1; 10]);
        let body = json!({"kernel": k.clone(), "initramfs": k, "snapshot": true, "net": true,
                          "egress": "deny"})
        .to_string();
        let (st, out) = a.handle("POST", "/vms", body.as_bytes());
        assert_eq!(st, 201, "{out}");
    }

    #[test]
    fn create_publishes_ports_like_a_fork_does() {
        let (mut a, _, net) = api();
        let k = tmpfile("kn", &[1; 10]);
        let with = |extra: Value| {
            let mut b = json!({"kernel": k.clone(), "initramfs": k.clone(), "net": true});
            b.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            b.to_string()
        };
        // the same input checks as for a fork, and no publishing from a template
        for bad in [
            json!({"net": false, "publish": [22], "allow": ["10.0.2.2"]}),
            json!({"publish": [22]}),
            json!({"allow": ["10.0.2.2"]}),
            json!({"publish": [0], "allow": ["10.0.2.2"]}),
            json!({"publish": [1, 2, 3, 4, 5], "allow": ["10.0.2.2"]}),
            json!({"publish": [22], "allow": ["nope"]}),
            json!({"publish": [22], "allow": ["10.0.2.2"], "snapshot": true}),
        ] {
            let (st, out) = a.handle("POST", "/vms", with(bad.clone()).as_bytes());
            assert_eq!(st, 400, "{bad}: {out}");
        }
        let body = with(
            json!({"publish": [22, 80], "allow": ["10.0.2.2", "192.0.2.0/24"], "name": "ssh"}),
        );
        let (st, out) = a.handle("POST", "/vms", body.as_bytes());
        assert_eq!(st, 201, "{out}");
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            v["published"][0],
            json!({"port": 20000, "guest_port": 22, "host": "192.0.2.9"})
        );
        assert_eq!(v["published"][1]["port"], 20001);
        let id = v["id"].as_u64().unwrap() as u32;
        assert!(net.borrow().iter().any(|l| *l
            == format!(
                "publish {id} 10.200.0.2 [(20000, 22), (20001, 80)] 10.0.2.2/32,192.0.2.0/24"
            )));
        // the owner record keeps it for a restarted daemon; the listing shows it
        let rec = owner::decode(&a.hv.owners.borrow()[0].1.clone()).unwrap();
        assert_eq!(rec.extra.pubs, vec![(20000, 22), (20001, 80)]);
        let (_, st) = a.handle("GET", &format!("/vms/{id}"), b"");
        assert!(st.contains("\"published\"") && st.contains("20000"));
        // DELETE gives the ports back
        assert_eq!(a.handle("DELETE", &format!("/vms/{id}"), b"").0, 200);
        let (_, o2) = a.handle(
            "POST",
            "/vms",
            with(json!({"publish": [7], "allow": ["1.1.1.1"]})).as_bytes(),
        );
        assert_eq!(
            serde_json::from_str::<Value>(&o2).unwrap()["published"][0]["port"],
            20000
        );
        // a rule that cannot be installed gives the ports back too
        a.net.1 = true;
        let (st, _) = a.handle(
            "POST",
            "/vms",
            with(json!({"publish": [7], "allow": ["1.1.1.1"]})).as_bytes(),
        );
        assert_eq!(st, 500);
        a.net.1 = false;
        let (_, o3) = a.handle(
            "POST",
            "/vms",
            with(json!({"publish": [8], "allow": ["1.1.1.1"]})).as_bytes(),
        );
        assert_eq!(
            serde_json::from_str::<Value>(&o3).unwrap()["published"][0]["port"],
            20001
        );
    }

    #[test]
    fn fork_with_a_nic_gets_its_own_address_and_rule() {
        let (mut a, _, net) = api();
        net_template(&mut a); // vm2 at 10.200.0.2
        let fb = json!({"net": true, "egress": ["192.0.2.0/24"], "name": "job"}).to_string();
        let (st, out) = a.handle("POST", "/vms/2/fork", fb.as_bytes());
        assert_eq!(st, 201, "{out}");
        let v: Value = serde_json::from_str(&out).unwrap();
        // the template still holds .2 (no snapshot yet): the fork gets .3
        assert_eq!(v["ip"], "10.200.0.3");
        let spec = a.hv.fork_specs.borrow()[0].clone();
        assert_eq!(spec.flags, ForkSpec::F_NET);
        assert_eq!(spec.ipv4, [10, 200, 0, 3]);
        assert_eq!(spec.mac, [2, 0x46, 0x56, 1, 0, 3]);
        let rec = owner::decode(&spec.owner).unwrap();
        assert_eq!(
            (rec.name.as_str(), rec.ip),
            ("job", Some("10.200.0.3".parse().unwrap()))
        );
        assert!(net
            .borrow()
            .iter()
            .any(|l| l.starts_with("egress 3 10.200.0.3") && l.contains("192.0.2.0")));
        // the default is deny
        let (_, out) = a.handle("POST", "/vms/2/fork", br#"{"net":true}"#);
        let id: u32 = serde_json::from_str::<Value>(&out).unwrap()["id"]
            .as_u64()
            .unwrap() as u32;
        assert!(net
            .borrow()
            .iter()
            .any(|l| l.starts_with(&format!("egress {id} ")) && l.ends_with("DenyAll")));
        // a fork without "net" has no address and no rule
        let before = net.borrow().len();
        let (st, out) = a.handle("POST", "/vms/2/fork", b"{}");
        assert_eq!(st, 201);
        assert!(serde_json::from_str::<Value>(&out).unwrap()["ip"].is_null());
        assert_eq!(net.borrow().len(), before);
        assert_eq!(a.hv.fork_specs.borrow()[2].flags, 0);
        // DELETE gives address and rule back
        assert_eq!(a.handle("DELETE", "/vms/3", b"").0, 200);
        assert!(net.borrow().iter().any(|l| l == "unegress 3"));
        let (_, out) = a.handle("POST", "/vms/2/fork", br#"{"net":true}"#);
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap()["ip"],
            "10.200.0.3"
        );
    }

    #[test]
    fn failed_fork_with_a_nic_gives_everything_back() {
        let (mut a, _, net) = api();
        net_template(&mut a);
        // the hypervisor refuses: the address is free again, no rule was installed
        a.hv.fail_fork = true;
        assert_eq!(a.handle("POST", "/vms/2/fork", br#"{"net":true}"#).0, 409);
        a.hv.fail_fork = false;
        let n = net.borrow().len();
        // the filter refuses the rule: the fork is destroyed and the address freed
        let (_, out) = a.handle("POST", "/vms/2/fork", br#"{"net":true}"#);
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap()["ip"],
            "10.200.0.3"
        );
        assert_eq!(a.handle("DELETE", "/vms/3", b"").0, 200);
        a.net.1 = true; // apply_egress fails
        let (st, _) = a.handle("POST", "/vms/2/fork", br#"{"net":true}"#);
        assert_eq!(st, 500);
        assert!(net.borrow().len() > n);
        assert!(a.hv.calls.borrow().iter().any(|c| c == "destroy 4"));
        a.net.1 = false;
        let (_, out) = a.handle("POST", "/vms/2/fork", br#"{"net":true}"#);
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap()["ip"],
            "10.200.0.3"
        );
        // no packet filter: refused before anything happens (fail closed)
        a.net.2 = true;
        assert_eq!(a.handle("POST", "/vms/2/fork", br#"{"net":true}"#).0, 503);
        // bad input
        a.net.2 = false;
        for bad in [
            r#"{"ttl_s":0}"#,
            r#"{"ttl_s":"x"}"#,
            r#"{"egress":"maybe","net":true}"#,
            r#"{"name":"a|b"}"#,
        ] {
            assert_eq!(
                a.handle("POST", "/vms/2/fork", bad.as_bytes()).0,
                400,
                "{bad}"
            );
        }
    }

    #[test]
    fn template_address_is_free_again_after_the_snapshot() {
        let (mut a, _, net) = api();
        net_template(&mut a); // vm2, 10.200.0.2, rule installed
        assert!(net
            .borrow()
            .iter()
            .any(|l| l.starts_with("egress 2 10.200.0.2")));
        // before the freeze the address stays taken
        let (_, out) = a.handle("POST", "/vms/2/fork", br#"{"net":true}"#);
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap()["ip"],
            "10.200.0.3"
        );
        // after the freeze the next request releases it and removes the rule
        a.hv.snap_done = true;
        let (_, out) = a.handle("POST", "/vms/2/fork", br#"{"net":true}"#);
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap()["ip"],
            "10.200.0.2"
        );
        assert!(net.borrow().iter().any(|l| l == "unegress 2"));
        // a restarted daemon does not reserve the address of a template either
        let mut b = Api::new(Fake::default(), Rec::default());
        b.hv.listed = vec![VmStatus {
            vm_id: 9,
            flags: VmStatus::FLAG_SNAPSHOT,
            owner: owner::encode("t", &Egress::DenyAll, Some("10.200.0.2".parse().unwrap()))
                .unwrap(),
            ..Default::default()
        }];
        b.rebuild().unwrap();
        assert!(b.pool.alloc().unwrap().ip == "10.200.0.2".parse::<Ipv4Addr>().unwrap());
    }

    #[test]
    fn a_fork_is_destroyed_when_its_time_to_live_is_over() {
        let (mut a, calls, net) = api();
        net_template(&mut a);
        let (_, out) = a.handle("POST", "/vms/2/fork", br#"{"net":true,"ttl_s":60}"#);
        let id = serde_json::from_str::<Value>(&out).unwrap()["id"]
            .as_u64()
            .unwrap();
        a.reap_at(Instant::now() + Duration::from_secs(30));
        assert!(!calls.borrow().iter().any(|c| *c == format!("destroy {id}")));
        a.reap_at(Instant::now() + Duration::from_secs(61));
        assert!(calls.borrow().iter().any(|c| *c == format!("destroy {id}")));
        assert!(net.borrow().iter().any(|l| *l == format!("unegress {id}")));
        assert_eq!(a.handle("GET", &format!("/vms/{id}"), b"").0, 404);
        // the template has no time to live
        assert_eq!(a.handle("GET", "/vms/2", b"").0, 200);
    }

    #[test]
    fn publishing_ports_default_deny_and_a_persistent_time_to_live() {
        let (mut a, _, net) = api();
        net_template(&mut a); // vm2
                              // publish needs net and a client list
        for bad in [
            r#"{"publish":[80],"allow":["10.0.2.2"]}"#,
            r#"{"net":true,"publish":[80]}"#,
            r#"{"net":true,"allow":["10.0.2.2"]}"#,
            r#"{"net":true,"publish":[0],"allow":["10.0.2.2"]}"#,
            r#"{"net":true,"publish":[1023],"allow":["10.0.2.2"]}"#,
            r#"{"net":true,"publish":[1,2,3,4,5],"allow":["10.0.2.2"]}"#,
            r#"{"net":true,"publish":[80],"allow":["nope"]}"#,
        ] {
            assert_eq!(
                a.handle("POST", "/vms/2/fork", bad.as_bytes()).0,
                400,
                "{bad}"
            );
        }
        let body = r#"{"net":true,"publish":[5432,80],"allow":["10.0.2.2","192.0.2.0/24"],"ttl_s":600,"name":"db"}"#;
        let (st, out) = a.handle("POST", "/vms/2/fork", body.as_bytes());
        assert_eq!(st, 201, "{out}");
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            v["published"][0],
            json!({"port": 20000, "guest_port": 5432, "host": "192.0.2.9"})
        );
        assert_eq!(v["published"][1]["port"], 20001);
        let id = v["id"].as_u64().unwrap() as u32;
        assert!(net.borrow().iter().any(|l| *l
            == format!(
                "publish {id} 10.200.0.3 [(20000, 5432), (20001, 80)] 10.0.2.2/32,192.0.2.0/24"
            )));
        // the owner record carries all of it
        let rec = owner::decode(&a.hv.fork_specs.borrow()[0].owner).unwrap();
        assert_eq!(rec.extra.pubs, vec![(20000, 5432), (20001, 80)]);
        assert_eq!(rec.extra.allow.len(), 2);
        assert!(rec.extra.expiry.is_some_and(|t| t > unix_now() + 500));
        let (_, st) = a.handle("GET", &format!("/vms/{id}"), b"");
        assert!(
            st.contains("\"published\"") && st.contains("20000") && st.contains("expires_in_s")
        );
        // another fork gets the next ports; DELETE gives ports, address and rules back
        let (_, o2) = a.handle(
            "POST",
            "/vms/2/fork",
            br#"{"net":true,"publish":[1],"allow":["1.1.1.1"]}"#,
        );
        assert_eq!(
            serde_json::from_str::<Value>(&o2).unwrap()["published"][0]["port"],
            20002
        );
        assert_eq!(a.handle("DELETE", &format!("/vms/{id}"), b"").0, 200);
        assert!(net.borrow().iter().any(|l| *l == format!("unegress {id}")));
        let (_, o3) = a.handle(
            "POST",
            "/vms/2/fork",
            br#"{"net":true,"publish":[7],"allow":["1.1.1.1"]}"#,
        );
        assert_eq!(
            serde_json::from_str::<Value>(&o3).unwrap()["published"][0]["port"],
            20000
        );
        // a restarted daemon restores the publications and the deadline from the owner record
        let mut b = Api::new(Fake::default(), Rec::default());
        let mut st = VmStatus {
            vm_id: 7,
            ..Default::default()
        };
        st.owner = owner::encode_ext(
            "db",
            &Egress::DenyAll,
            Some("10.200.0.9".parse().unwrap()),
            &owner::Extra {
                expiry: Some(unix_now() + 300),
                pubs: vec![(20005, 80)],
                allow: vec![Cidr::parse("10.0.2.2/32").unwrap()],
            },
        )
        .unwrap();
        b.hv.listed = vec![st];
        b.rebuild().unwrap();
        assert!(b
            .net
            .0
            .borrow()
            .iter()
            .any(|l| l.starts_with("publish 7 10.200.0.9 [(20005, 80)]")));
        assert!(b.ports.contains(&20005));
        let (_, j) = b.handle("GET", "/vms/7", b"");
        let j: Value = serde_json::from_str(&j).unwrap();
        assert!(
            j["expires_in_s"].as_u64().unwrap() <= 300 && j["expires_in_s"].as_u64().unwrap() > 290
        );
        // one whose time ran out while the daemon was away is destroyed at once
        let mut c = Api::new(Fake::default(), Rec::default());
        let mut st = VmStatus {
            vm_id: 8,
            ..Default::default()
        };
        st.owner = owner::encode_ext(
            "old",
            &Egress::DenyAll,
            Some("10.200.0.10".parse().unwrap()),
            &owner::Extra {
                expiry: Some(unix_now() - 5),
                ..Default::default()
            },
        )
        .unwrap();
        c.hv.listed = vec![st];
        c.rebuild().unwrap();
        assert!(c.hv.calls.borrow().iter().any(|l| l == "destroy 8"));
        assert_eq!(c.handle("GET", "/vms/8", b"").0, 404);
        assert!(c.pool.alloc().unwrap().ip == "10.200.0.2".parse::<Ipv4Addr>().unwrap());
    }

    #[test]
    fn egress_is_denied_unless_configured() {
        let (mut a, _, net) = api();
        let body = json!({"kernel": "k", "initramfs": "i", "net": true}).to_string();
        let (st, out) = a.handle("POST", "/vms", body.as_bytes());
        assert_eq!(st, 201, "{out}");
        assert!(net
            .borrow()
            .iter()
            .any(|l| l.starts_with("egress 2 ") && l.ends_with("DenyAll")));
        let body =
            json!({"kernel": "k", "initramfs": "i", "net": true, "egress": "allow"}).to_string();
        a.handle("POST", "/vms", body.as_bytes());
        assert!(net
            .borrow()
            .iter()
            .any(|l| l.starts_with("egress 3 ") && l.ends_with("AllowAll")));
    }

    #[test]
    fn templates_are_a_view_over_snapshot_vms() {
        let (mut a, _, _) = api();
        let body =
            json!({"kernel": "k", "initramfs": "i", "cmdline": "fvtest=template"}).to_string();
        let (st, out) = a.handle("POST", "/templates", body.as_bytes());
        assert_eq!(st, 201, "{out}");
        assert!(
            a.hv.calls.borrow().iter().any(|l| l == "snapshot 2"),
            "a template is created with a snapshot"
        );
        assert_eq!(a.handle("POST", "/templates", b"[]").0, 400);
        // not frozen yet (the fake reports no snapshot): not a template, no fork through that route
        assert_eq!(a.handle("POST", "/templates/2/fork", b"").0, 404);
        assert_eq!(a.handle("DELETE", "/templates/2", b"").0, 404);
        a.hv.snap_done = true;
        let (st, l) = a.handle("GET", "/templates", b"");
        assert_eq!(st, 200);
        let _ = l;
        assert_eq!(a.handle("POST", "/templates/2/fork", b"").0, 201);
        assert_eq!(a.handle("DELETE", "/templates/2", b"").0, 200);
        assert_eq!(a.handle("GET", "/vms/2", b"").0, 404);
    }

    #[test]
    fn snapshot_and_fork() {
        let (mut a, hv, _) = api();
        let k = tmpfile("k3", &[1; 10]);
        let body = json!({"kernel": k.clone(), "initramfs": k, "snapshot": true}).to_string();
        let (st, out) = a.handle("POST", "/vms", body.as_bytes());
        assert_eq!(st, 201, "{out}");
        assert!(hv.borrow().contains(&"snapshot 2".to_string()));
        let (st, out) = a.handle("POST", "/vms/2/fork", b"");
        assert_eq!(st, 201, "{out}");
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            (v["id"].clone(), v["forked_from"].clone()),
            (json!(3), json!(2))
        );
        assert_eq!(a.handle("GET", "/vms/3", b"").0, 200);
        assert_eq!(a.handle("POST", "/vms/99/fork", b"").0, 404);
        assert_eq!(a.handle("GET", "/vms/2/fork", b"").0, 405);
    }

    #[test]
    fn errors_are_reported_not_panics() {
        let (mut a, hv, _) = api();
        assert_eq!(a.handle("POST", "/vms", b"not json").0, 400);
        assert_eq!(a.handle("POST", "/vms", b"{}").0, 400);
        assert_eq!(
            a.handle(
                "POST",
                "/vms",
                br#"{"kernel":"/nonexistent","initramfs":"/x"}"#
            )
            .0,
            400
        );
        assert_eq!(a.handle("GET", "/vms/abc", b"").0, 404);
        assert_eq!(a.handle("GET", "/vms/99", b"").0, 404);
        assert_eq!(a.handle("DELETE", "/vms/99", b"").0, 404);
        assert_eq!(a.handle("PUT", "/vms", b"").0, 405);
        assert_eq!(a.handle("GET", "/nothing", b"").0, 404);
        assert_eq!(a.handle("GET", "/", b"").0, 404);
        assert!(hv.borrow().is_empty());
        // failing start cleans up the half-created VM
        let k = tmpfile("k2", &[1; 10]);
        let body = json!({"kernel": k.clone(), "initramfs": k}).to_string();
        a.hv.fail_start = true;
        let (st, _) = a.handle("POST", "/vms", body.as_bytes());
        assert_eq!(st, 400);
        assert_eq!(hv.borrow().last().unwrap(), "destroy 2");
        assert_eq!(a.handle("GET", "/vms", b"").1, "[]");
    }

    #[test]
    fn hvlog_routes() {
        let (mut a, _, _) = api();
        let (st, out) = a.handle("GET", "/hvlog", b"");
        assert_eq!(st, 200);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            (v["start"].as_u64(), v["total"].as_u64()),
            (Some(0), Some(24))
        );
        assert_eq!(v["next"].as_u64(), Some(24));
        let (_, out) = a.handle("GET", "/hvlog?offset=12", b"");
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["text"].as_str(), Some("boot line 2\n"));
        assert_eq!(a.handle("GET", "/hvlog/prev", b"").0, 404);
        assert_eq!(a.handle("POST", "/reset", b"").0, 202);
    }

    #[test]
    fn stats_version_volumes_logs() {
        let (mut a, _, _) = api();
        let v: Value = serde_json::from_str(&a.handle("GET", "/stats", b"").1).unwrap();
        assert_eq!(v["cpus"], 4);
        assert_eq!(v["heap_used_bytes"], 1000);
        assert_eq!(a.handle("GET", "/version", b"").0, 200);
        assert_eq!(a.handle("GET", "/volumes", b"").0, 200);
        assert_eq!(a.handle("GET", "/logs", b"").0, 200);
    }

    fn worker(egress: Value) -> String {
        let k = tmpfile("wk", &[1; 10]);
        let i = tmpfile("wi", &[2; 10]);
        json!({"kernel": k, "initramfs": i, "net": true, "egress": egress}).to_string()
    }

    #[test]
    fn egress_entries_are_validated() {
        let (mut a, hv, _) = api();
        for bad in [
            json!(["1.1.1.1 } accept; #"]),
            json!(["example.com"]),
            json!(["1.2.3.4/33"]),
            json!([7]),
            json!("maybe"),
        ] {
            let (st, out) = a.handle("POST", "/vms", worker(bad.clone()).as_bytes());
            assert_eq!(st, 400, "{bad} -> {out}");
        }
        assert!(hv.borrow().is_empty(), "nothing reached the hypervisor");
        let (st, _) = a.handle(
            "POST",
            "/vms",
            worker(json!(["8.8.8.8", "192.0.2.0/24"])).as_bytes(),
        );
        assert_eq!(st, 201);
    }

    #[test]
    fn egress_failure_destroys_the_worker_and_frees_its_address() {
        let (mut a, hv, net) = api();
        a.net.1 = true;
        let (st, out) = a.handle("POST", "/vms", worker(json!("allow")).as_bytes());
        assert_eq!(st, 500, "{out}");
        assert!(
            hv.borrow().iter().any(|c| c == "destroy 2"),
            "{:?}",
            hv.borrow()
        );
        assert!(!hv.borrow().iter().any(|c| c.starts_with("start")));
        assert!(net.borrow().iter().any(|c| c == "unegress 2"));
        // the address went back to the pool
        a.net.1 = false;
        let (st, out) = a.handle("POST", "/vms", worker(json!("allow")).as_bytes());
        assert_eq!(st, 201);
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap()["ip"],
            "10.200.0.2"
        );
    }

    #[test]
    fn no_packet_filter_no_networked_worker() {
        let (mut a, hv, _) = api();
        a.net.2 = true;
        let (st, _) = a.handle("POST", "/vms", worker(json!("allow")).as_bytes());
        assert_eq!(st, 503);
        assert!(hv.borrow().is_empty());
    }

    #[test]
    fn addresses_come_from_the_pool_and_are_reused() {
        let (mut a, _, _) = api();
        let ip = |out: &str| serde_json::from_str::<Value>(out).unwrap()["ip"].clone();
        let (_, o1) = a.handle("POST", "/vms", worker(json!("allow")).as_bytes());
        let (_, o2) = a.handle("POST", "/vms", worker(json!("allow")).as_bytes());
        assert_eq!(
            (ip(&o1), ip(&o2)),
            (json!("10.200.0.2"), json!("10.200.0.3"))
        );
        let id1 = serde_json::from_str::<Value>(&o1).unwrap()["id"]
            .as_u64()
            .unwrap();
        assert_eq!(a.handle("DELETE", &format!("/vms/{id1}"), b"").0, 200);
        let (_, o3) = a.handle("POST", "/vms", worker(json!("allow")).as_bytes());
        assert_eq!(ip(&o3), json!("10.200.0.2"));
        // a worker without a NIC has no address
        let k = tmpfile("nk", &[1; 10]);
        let i = tmpfile("ni", &[2; 10]);
        let (_, o4) = a.handle(
            "POST",
            "/vms",
            json!({"kernel": k, "initramfs": i}).to_string().as_bytes(),
        );
        assert_eq!(ip(&o4), Value::Null);
        let mut p = AddrPool::default();
        let first = p.alloc().unwrap();
        assert_eq!(first.mac, [0x02, 0x46, 0x56, 0x01, 0, 2]);
    }

    fn listed(id: u32, owner: Option<Owner>, privileged: bool) -> VmStatus {
        VmStatus {
            state: STATE_RUNNING,
            vm_id: id,
            vcpus: 1,
            flags: if privileged {
                VmStatus::FLAG_PRIVILEGED
            } else {
                0
            },
            owner: owner.unwrap_or_default(),
            ..Default::default()
        }
    }

    #[test]
    fn create_stores_name_egress_and_address_in_the_owner_blob() {
        let (mut a, _, _) = api();
        let k = tmpfile("ko", &[1; 10]);
        let body = json!({"kernel": k.clone(), "initramfs": k, "net": true, "name": "w1",
                          "egress": ["10.0.2.100"]})
        .to_string();
        assert_eq!(a.handle("POST", "/vms", body.as_bytes()).0, 201);
        let (id, o) = a.hv.owners.borrow()[0];
        assert_eq!(id, 2);
        let r = owner::decode(&o).unwrap();
        assert_eq!(r.name, "w1");
        assert_eq!(r.ip, Some("10.200.0.2".parse().unwrap()));
        assert_eq!(
            r.egress,
            Egress::Allow(vec![Cidr::parse("10.0.2.100/32").unwrap()])
        );
        // forks carry theirs too
        let body = json!({"kernel": tmpfile("kf", &[1; 4]), "initramfs": tmpfile("kg", &[1; 4]),
                          "snapshot": true})
        .to_string();
        assert_eq!(a.handle("POST", "/vms", body.as_bytes()).0, 201);
        assert_eq!(a.handle("POST", "/vms/3/fork", b"").0, 201);
        let (_, fo) = *a.hv.owners.borrow().last().unwrap();
        assert_eq!(owner::decode(&fo).unwrap().name, "fork-of-3");
    }

    #[test]
    fn bad_names_and_oversize_egress_are_refused_before_the_hypervisor() {
        let (mut a, hv, _) = api();
        let k = tmpfile("kn", &[1; 4]);
        for body in [
            json!({"kernel": k.clone(), "initramfs": k.clone(), "name": "a|b"}),
            json!({"kernel": k.clone(), "initramfs": k.clone(), "name": "x".repeat(65)}),
            json!({"kernel": k.clone(), "initramfs": k.clone(), "net": true,
                   "egress": (0..40).map(|i| format!("10.{i}.0.0/16")).collect::<Vec<_>>()}),
        ] {
            let (st, out) = a.handle("POST", "/vms", body.to_string().as_bytes());
            assert_eq!(st, 400, "{out}");
        }
        assert!(hv.borrow().is_empty());
        // the address of the refused networked create went back to the pool
        let body = json!({"kernel": k.clone(), "initramfs": k, "net": true}).to_string();
        let (_, out) = a.handle("POST", "/vms", body.as_bytes());
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap()["ip"],
            "10.200.0.2"
        );
    }

    #[test]
    fn rebuild_restores_table_pool_and_rules_and_fails_closed() {
        let (mut a, _, net) = api();
        let o1 = owner::encode(
            "w1",
            &Egress::Allow(vec![Cidr::parse("10.0.2.100/32").unwrap()]),
            Some("10.200.0.2".parse().unwrap()),
        )
        .unwrap();
        let o2 = owner::encode("fork-of-3", &Egress::AllowAll, None).unwrap();
        a.hv.listed = vec![
            listed(1, None, true), // the old management VM: skipped
            listed(2, Some(o1), false),
            listed(4, Some(o2), false),
            listed(5, None, false), // no blob: orphan
            listed(6, Some(Owner::new(b"junk").unwrap()), false),
        ];
        assert_eq!(a.rebuild(), Ok((2, 2)));
        let (st, out) = a.handle("GET", "/vms", b"");
        assert_eq!(st, 200);
        let l: Value = serde_json::from_str(&out).unwrap();
        let names: Vec<_> = l
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["name"].clone())
            .collect();
        assert_eq!(
            names,
            [
                json!("w1"),
                json!("fork-of-3"),
                json!("orphan-5"),
                json!("orphan-6")
            ]
        );
        // the egress rule of w1 is installed again under its (unchanged) VM id
        assert_eq!(
            *net.borrow(),
            vec!["egress 2 10.200.0.2 Allow([Cidr { addr: 10.0.2.100, len: 32 }])"]
        );
        // the restored address is not handed out twice
        let k = tmpfile("kr", &[1; 4]);
        let body = json!({"kernel": k.clone(), "initramfs": k, "net": true}).to_string();
        let (_, out) = a.handle("POST", "/vms", body.as_bytes());
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap()["ip"],
            "10.200.0.3"
        );
    }

    #[test]
    fn rebuild_deletes_uploads_that_nobody_finishes() {
        let (mut a, _, _) = api();
        let before = a.hv.img_list().unwrap().len();
        let done = a.begin_upload("done", 1).unwrap();
        a.upload_chunk(done, 0, b"x").unwrap();
        assert_eq!(a.finish_upload(done, "done", 1).0, 201);
        a.begin_upload("cut", 10).unwrap();
        a.rebuild().unwrap();
        let l = a.hv.img_list().unwrap();
        assert!(l.len() == before + 1 && l.iter().all(|i| i.state == ImgStatus::SEALED));
        assert!(a.begin_upload("cut", 10).is_ok(), "the name is free again");
    }

    #[test]
    fn restart_endpoint_replies_first_then_asks_for_the_action() {
        let (mut a, _, _) = api();
        assert_eq!(a.take_after_reply(), None);
        let (st, _) = a.handle("POST", "/restart", b"");
        assert_eq!((st, a.take_after_reply()), (202, Some(AfterReply::Restart)));
        let (st, _) = a.handle("POST", "/restart", br#"{"mode":"reboot"}"#);
        assert_eq!((st, a.take_after_reply()), (202, Some(AfterReply::Reboot)));
        let (st, _) = a.handle("POST", "/restart", br#"{"mode":"panic"}"#);
        assert_eq!((st, a.take_after_reply()), (202, Some(AfterReply::Panic)));
        let (st, _) = a.handle("POST", "/restart", br#"{"mode":"hang"}"#);
        assert_eq!((st, a.take_after_reply()), (202, Some(AfterReply::Hang)));
        assert_eq!(a.handle("POST", "/restart", br#"{"mode":"x"}"#).0, 400);
        assert_eq!(a.take_after_reply(), None);
        assert_eq!(a.handle("GET", "/restart", b"").0, 405);
    }

    /// Every route and error path of the API against the fake hypervisor: `(method, path, status, body)`. Time-dependent
    /// values (`expires_in_s`) are replaced by `T`.
    fn transcript() -> Vec<(String, String, u16, String)> {
        let (mut a, _, _) = api();
        let mut out = Vec::new();
        type Out = Vec<(String, String, u16, String)>;
        fn go(out: &mut Out, a: &mut Api<Fake, Rec>, m: &str, p: &str, b: &[u8]) {
            let (st, body) = a.handle(m, p, b);
            out.push((m.to_string(), p.to_string(), st, normalize(&body)));
        }
        go(&mut out, &mut a, "GET", "/version", b"");
        go(&mut out, &mut a, "GET", "/stats", b"");
        go(&mut out, &mut a, "GET", "/logs", b"");
        go(&mut out, &mut a, "GET", "/volumes", b"");
        go(&mut out, &mut a, "GET", "/vms", b"");
        go(&mut out, &mut a, "GET", "/templates", b"");
        go(&mut out, &mut a, "GET", "/images", b"");
        go(&mut out, &mut a, "GET", "/hvlog", b"");
        go(&mut out, &mut a, "GET", "/hvlog?offset=12", b"");
        go(&mut out, &mut a, "GET", "/hvlog/prev", b"");
        // create: plain, networked with an egress list, a template; errors
        go(
            &mut out,
            &mut a,
            "POST",
            "/vms",
            br#"{"kernel":"k","initramfs":"i","name":"w","mem_mib":64,"vcpus":2,"cmdline":"x","uart":true}"#,
        );
        go(
            &mut out,
            &mut a,
            "POST",
            "/vms",
            br#"{"kernel":"k","initramfs":"i","net":true,"egress":["1.1.1.1","192.0.2.0/24"],"hostname":"h","user_data":"d"}"#,
        );
        go(
            &mut out,
            &mut a,
            "POST",
            "/templates",
            br#"{"kernel":"kn","initramfs":"kn","net":true,"egress":"deny","name":"tpl"}"#,
        );
        for bad in [
            &b"not json"[..],
            b"{}",
            b"[]",
            br#"{"kernel":5,"initramfs":"i"}"#,
            br#"{"kernel":"k","initramfs":"nope"}"#,
            br#"{"kernel":"k","initramfs":"i","egress":null}"#,
            br#"{"kernel":"k","initramfs":"i","egress":"maybe"}"#,
            br#"{"kernel":"k","initramfs":"i","egress":[7]}"#,
            br#"{"kernel":"k","initramfs":"i","egress":["example.com"]}"#,
            br#"{"kernel":"k","initramfs":"i","name":"a|b"}"#,
            br#"{"kernel":"k","initramfs":"i","hostname":"bad name"}"#,
            br#"{"kernel":"k","initramfs":"i","mem_mib":4096}"#,
        ] {
            go(&mut out, &mut a, "POST", "/vms", bad);
        }
        go(&mut out, &mut a, "POST", "/templates", b"[]");
        go(&mut out, &mut a, "POST", "/templates", b"nope");
        go(&mut out, &mut a, "GET", "/vms", b"");
        go(&mut out, &mut a, "GET", "/vms/2", b"");
        go(&mut out, &mut a, "GET", "/vms/3", b"");
        go(&mut out, &mut a, "GET", "/vms/2/console", b"");
        go(&mut out, &mut a, "GET", "/vms/2/console?offset=3", b"");
        go(&mut out, &mut a, "GET", "/vms/x/console", b"");
        go(&mut out, &mut a, "GET", "/vms/99/console", b"");
        // forks of vm 4 (the template): not frozen yet, then frozen
        go(&mut out, &mut a, "POST", "/templates/4/fork", b"");
        go(&mut out, &mut a, "DELETE", "/templates/4", b"");
        go(&mut out, &mut a, "POST", "/vms/4/fork", b"");
        go(&mut out, &mut a, "POST", "/vms/4/fork", b"  ");
        go(&mut out, &mut a, "POST", "/vms/4/fork", b"[1]");
        go(
            &mut out,
            &mut a,
            "POST",
            "/vms/4/fork",
            br#"{"net":true,"publish":[5432,80],"allow":["10.0.2.2","192.0.2.0/24"],"ttl_s":600,"name":"db","hostname":"job-1","user_data":"T=1"}"#,
        );
        go(
            &mut out,
            &mut a,
            "POST",
            "/vms/4/fork",
            br#"{"net":true,"egress":["192.0.2.0/24"],"name":"job"}"#,
        );
        for bad in [
            &b"{"[..],
            br#"{"ttl_s":0}"#,
            br#"{"ttl_s":"x"}"#,
            br#"{"egress":"maybe","net":true}"#,
            br#"{"name":"a|b"}"#,
            br#"{"hostname":"bad name"}"#,
            br#"{"publish":[80],"allow":["10.0.2.2"]}"#,
            br#"{"net":true,"publish":[80]}"#,
            br#"{"net":true,"allow":["10.0.2.2"]}"#,
            br#"{"net":true,"publish":[0],"allow":["10.0.2.2"]}"#,
            br#"{"net":true,"publish":[1,2,3,4,5],"allow":["10.0.2.2"]}"#,
            br#"{"net":true,"publish":80,"allow":["10.0.2.2"]}"#,
            br#"{"net":true,"publish":[80],"allow":["nope"]}"#,
            br#"{"net":true,"publish":[80],"allow":"10.0.2.2"}"#,
        ] {
            go(&mut out, &mut a, "POST", "/vms/4/fork", bad);
        }
        go(&mut out, &mut a, "POST", "/vms/99/fork", b"");
        go(&mut out, &mut a, "GET", "/vms/4/fork", b"");
        a.hv.snap_done = true;
        go(&mut out, &mut a, "GET", "/templates", b"");
        go(
            &mut out,
            &mut a,
            "POST",
            "/templates/4/fork",
            br#"{"net":true}"#,
        );
        go(&mut out, &mut a, "POST", "/templates/99/fork", b"");
        go(&mut out, &mut a, "GET", "/vms", b"");
        go(&mut out, &mut a, "GET", "/vms/5", b"");
        go(&mut out, &mut a, "DELETE", "/vms/5", b"");
        go(&mut out, &mut a, "DELETE", "/vms/5", b"");
        go(&mut out, &mut a, "DELETE", "/vms/abc", b"");
        go(&mut out, &mut a, "DELETE", "/templates/4", b"");
        go(&mut out, &mut a, "DELETE", "/templates/x", b"");
        go(&mut out, &mut a, "DELETE", "/images/nope", b"");
        go(&mut out, &mut a, "DELETE", "/images/k", b"");
        go(&mut out, &mut a, "POST", "/reset", b"");
        go(&mut out, &mut a, "POST", "/restart", b"");
        go(
            &mut out,
            &mut a,
            "POST",
            "/restart",
            br#"{"mode":"reboot"}"#,
        );
        go(&mut out, &mut a, "POST", "/restart", br#"{"mode":"x"}"#);
        go(&mut out, &mut a, "GET", "/restart", b"");
        go(&mut out, &mut a, "PUT", "/vms", b"");
        go(&mut out, &mut a, "PUT", "/vms/2/console", b"");
        go(&mut out, &mut a, "GET", "/nothing", b"");
        go(&mut out, &mut a, "GET", "/", b"");
        go(&mut out, &mut a, "GET", "/logs", b"");
        // uploads (the daemon's PUT /images/<name> goes through these)
        fn up(out: &mut Out, a: &mut Api<Fake, Rec>, name: &str, data: &[u8]) {
            let (st, body) = a.upload_image(name, data.len() as u64, &mut &data[..]);
            out.push(("PUT".into(), format!("/images/{name}"), st, body));
        }
        up(&mut out, &mut a, "base", &[7u8; 100]);
        up(&mut out, &mut a, "base", &[7u8; 1]);
        up(&mut out, &mut a, "a b", &[7u8; 1]);
        up(&mut out, &mut a, "zero", &[]);
        a.hv.fail_img_write = 99;
        up(&mut out, &mut a, "big", &[1u8; 4]);
        a.hv.fail_img_write = 0;
        go(&mut out, &mut a, "GET", "/images", b"");
        go(&mut out, &mut a, "DELETE", "/images/base", b"");
        out
    }

    /// `"expires_in_s":<n>` -> `"expires_in_s":T` (the value counts down with the clock).
    fn normalize(s: &str) -> String {
        let key = "\"expires_in_s\":";
        let mut out = String::new();
        let mut rest = s;
        while let Some(i) = rest.find(key) {
            out.push_str(&rest[..i + key.len()]);
            rest = &rest[i + key.len()..];
            if rest.starts_with(|c: char| c.is_ascii_digit()) {
                out.push('T');
                rest = rest.trim_start_matches(|c: char| c.is_ascii_digit());
            }
        }
        out.push_str(rest);
        out
    }

    /// The replies on the wire are an interface: they must not change unnoticed. `FVCTL_BLESS=1` writes the file anew.
    #[test]
    fn replies_match_the_recorded_wire_format() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/wire.txt");
        let got: String = transcript()
            .iter()
            .map(|(m, p, st, b)| format!("{m} {p} -> {st} {b}\n"))
            .collect();
        if std::env::var_os("FVCTL_BLESS").is_some() {
            std::fs::write(path, &got).unwrap();
        }
        let want = std::fs::read_to_string(path).unwrap();
        for (g, w) in got.lines().zip(want.lines()) {
            assert_eq!(g, w);
        }
        assert_eq!(got.lines().count(), want.lines().count());
    }

    /// Decode a reply with its record type and encode it again: a field the type does not know, or one it writes
    /// differently, makes the two differ.
    fn same_after_decoding<T: serde::de::DeserializeOwned + Serialize>(
        body: &str,
    ) -> Result<(), String> {
        let orig: Value = serde_json::from_str(body).map_err(|e| e.to_string())?;
        let rec: T = serde_json::from_value(orig.clone()).map_err(|e| e.to_string())?;
        let again = serde_json::to_value(&rec).map_err(|e| e.to_string())?;
        if again != orig {
            return Err(format!("re-encoded as {again}"));
        }
        // and the bytes: the daemon writes exactly what the record encodes to
        if reply(0, &rec).1 != body {
            return Err("other bytes".into());
        }
        Ok(())
    }

    /// The record type of a reply, by route and status.
    fn check_reply(m: &str, p: &str, st: u16, body: &str) -> Result<(), String> {
        if st >= 400 {
            return same_after_decoding::<wire::ErrorReply>(body);
        }
        let path = p.split('?').next().unwrap_or(p);
        let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
        match (m, parts.as_slice()) {
            ("GET", ["version"]) => same_after_decoding::<wire::Version>(body),
            ("GET", ["stats"]) => same_after_decoding::<wire::Stats>(body),
            ("GET", ["logs"]) => same_after_decoding::<wire::Logs>(body),
            ("GET", ["volumes"]) => same_after_decoding::<wire::Volumes>(body),
            ("GET", ["hvlog", ..]) => same_after_decoding::<wire::LogChunk>(body),
            ("GET", ["vms" | "templates"]) => same_after_decoding::<Vec<wire::Vm>>(body),
            ("GET", ["vms", _]) => same_after_decoding::<wire::Vm>(body),
            ("GET", ["vms", _, "console"]) => same_after_decoding::<wire::Console>(body),
            ("GET", ["images"]) => same_after_decoding::<Vec<wire::Image>>(body),
            ("POST", ["vms" | "templates"]) => same_after_decoding::<wire::Created>(body),
            ("POST", [_, _, "fork"]) => same_after_decoding::<wire::Forked>(body),
            ("DELETE", ["vms" | "templates", _]) => same_after_decoding::<wire::Destroyed>(body),
            ("PUT", ["images", _]) => same_after_decoding::<wire::ImageStored>(body),
            ("DELETE", ["images", _]) => same_after_decoding::<wire::ImageDeleted>(body),
            ("POST", ["reset"]) => same_after_decoding::<wire::ResetRequested>(body),
            ("POST", ["restart"]) => same_after_decoding::<wire::RestartRequested>(body),
            _ => Err("no record type for this route".into()),
        }
    }

    #[test]
    fn every_reply_decodes_with_the_record_types() {
        let t = transcript();
        for (m, p, st, body) in &t {
            if body.contains("\"expires_in_s\":T") {
                continue; // normalized for the transcript; the same record is checked below with its number
            }
            if let Err(e) = check_reply(m, p, *st, body) {
                panic!("{m} {p} -> {st} {body}: {e}");
            }
        }
        assert!(t.len() >= 86, "every route is in the transcript");
        // a fork with a time to live, its `published` with and without `host`, a VM with `expires_in_s`
        let (mut a, _, _) = api();
        net_template(&mut a);
        let (st, out) = a.handle(
            "POST",
            "/vms/2/fork",
            br#"{"net":true,"publish":[80],"allow":["10.0.2.2"],"ttl_s":60}"#,
        );
        check_reply("POST", "/vms/2/fork", st, &out).unwrap();
        let (st, out) = a.handle("GET", "/vms/3", b"");
        assert!(out.contains("\"expires_in_s\":") && !out.contains("\"expires_in_s\":null"));
        check_reply("GET", "/vms/3", st, &out).unwrap();
        // the self-check catches an unknown field
        assert!(check_reply("GET", "/version", 200, r#"{"abi":"0x1","api":1,"new":2}"#).is_err());
        assert!(check_reply("POST", "/vms", 201, r#"{"id":1,"ip":null,"extra":true}"#).is_err());
    }

    /// The template and fork replies of the long poll (`serve.rs`) add `snapshot` / `ready`; their records know them.
    #[test]
    fn long_poll_fields_are_in_the_records() {
        check_reply(
            "POST",
            "/templates",
            201,
            r#"{"id":4,"ip":null,"snapshot":true}"#,
        )
        .unwrap();
        check_reply(
            "POST",
            "/templates/4/fork",
            202,
            r#"{"forked_from":4,"id":5,"ip":"10.200.0.3","published":[],"ready":false}"#,
        )
        .unwrap();
    }

    #[test]
    fn pool_reserve_rejects_foreign_and_duplicate_addresses() {
        let mut p = AddrPool::default();
        assert!(p.reserve("10.200.0.2".parse().unwrap()).is_some());
        assert!(p.reserve("10.200.0.2".parse().unwrap()).is_none());
        assert!(p.reserve("10.1.0.2".parse().unwrap()).is_none());
        assert!(p.reserve("10.200.0.1".parse().unwrap()).is_none());
        assert_eq!(p.alloc().unwrap().ip.to_string(), "10.200.0.3");
    }
}
