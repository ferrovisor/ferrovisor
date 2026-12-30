//! The request and reply records of the Ferrovisor management API (HTTP, JSON, port 8080 of the management VM).
//!
//! These types are the one definition of the JSON on the wire: the daemon (`fvctl daemon`) builds its replies from
//! them and parses request bodies into them, and [`Client`](crate::Client) uses them on the other side.
//!
//! | Route | Request | Reply |
//! |---|---|---|
//! | `GET /version` | | [`Version`] |
//! | `GET /stats` | | [`Stats`] |
//! | `GET /logs` | | [`Logs`] |
//! | `GET /hvlog[/prev][?offset=N]` | | [`LogChunk`] |
//! | `GET /volumes` | | [`Volumes`] |
//! | `GET /vms` | | `[`[`Vm`]`]` |
//! | `POST /vms` | [`CreateVm`] | [`Created`] |
//! | `GET /vms/{id}` | | [`Vm`] |
//! | `DELETE /vms/{id}` | | [`Destroyed`] |
//! | `GET /vms/{id}/console[?offset=N]` | | [`Console`] |
//! | `POST /vms/{id}/exec` | [`Exec`] | [`ExecResult`] |
//! | `POST /vms/{id}/exec?stream=1` | [`Exec`] | lines, each an [`ExecEvent`]; `&destroy=1` destroys the VM afterwards |
//! | `PUT /vms/{id}/files?path=/P[&mode=OCTAL]` | the bytes of the file | [`FileStored`] |
//! | `GET /vms/{id}/files?path=/P` | | the bytes of the file |
//! | `POST /vms/{id}/fork[?wait=ready[&timeout_s=N]]` | [`Fork`] (or no body) | [`Forked`] |
//! | `GET /templates` | | `[`[`Vm`]`]` |
//! | `POST /templates[?timeout_s=N]` | [`CreateVm`] | [`Created`] with `snapshot` |
//! | `DELETE /templates/{id}` | | [`Destroyed`] |
//! | `POST /templates/{id}/fork[?wait=ready[&timeout_s=N]]` | [`Fork`] (or no body) | [`Forked`] |
//! | `GET /images` | | `[`[`Image`]`]` |
//! | `PUT /images/{name}` | the image bytes (`Content-Length` required) | [`ImageStored`] |
//! | `DELETE /images/{name}` | | [`ImageDeleted`] |
//! | `POST /reset` | | [`ResetRequested`] |
//! | `POST /restart` | [`Restart`] (or no body) | [`RestartRequested`] |
//!
//! Every error status (4xx, 5xx) carries an [`ErrorReply`].
//!
//! Request records deserialize the way the daemon accepts them: unknown fields are ignored, and a field of the
//! wrong JSON type counts as absent (a string where a number is expected, for example), except for the fields that
//! the daemon checks strictly (`egress`, `ttl_s`, `publish`, `allow`, `mode`), whose errors carry the daemon's
//! messages, and [`Exec`], where every field is checked. Reply records accept unknown fields, so a newer daemon with an added field does not break a client.

use serde::de::{Deserializer, Error as _};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

/// Version of the API described by this module. A daemon reports its own in [`Version::api`]; a change of this
/// number is an incompatible change of the API (a field removed or changed in meaning), and [`Client`](crate::Client)
/// refuses a daemon that reports a different one. Added fields and routes do not change it.
pub const API_VERSION: u32 = 1;

/// Most ports one fork can publish ([`Fork::publish`]).
pub const PUBLISH_MAX: usize = 4;

// ----------------------------------------------------------------------------------------------------------------
// Requests

/// Body of `POST /vms` (a VM) and `POST /templates` (a template: a VM whose snapshot is taken when its guest reports
/// ready; the daemon sets `snapshot` itself).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CreateVm {
    /// Name of a sealed image with the kernel (bzImage). Required.
    #[serde(
        deserialize_with = "lenient::string",
        skip_serializing_if = "Option::is_none"
    )]
    pub kernel: Option<String>,
    /// Name of a sealed image with the initramfs. Required.
    #[serde(
        deserialize_with = "lenient::string",
        skip_serializing_if = "Option::is_none"
    )]
    pub initramfs: Option<String>,
    /// Guest RAM in MiB (default 128).
    #[serde(
        deserialize_with = "lenient::u32",
        skip_serializing_if = "Option::is_none"
    )]
    pub mem_mib: Option<u32>,
    /// Number of vCPUs (default 1).
    #[serde(
        deserialize_with = "lenient::u32",
        skip_serializing_if = "Option::is_none"
    )]
    pub vcpus: Option<u32>,
    /// Kernel command line (default empty).
    #[serde(
        deserialize_with = "lenient::string",
        skip_serializing_if = "Option::is_none"
    )]
    pub cmdline: Option<String>,
    /// Give the VM a virtio-net NIC and an address from the worker pool.
    #[serde(deserialize_with = "lenient::bool", skip_serializing_if = "is_false")]
    pub net: bool,
    /// Give the VM an emulated serial port.
    #[serde(deserialize_with = "lenient::bool", skip_serializing_if = "is_false")]
    pub uart: bool,
    /// Take a snapshot when the guest reports ready (makes the VM a template that can be forked).
    #[serde(deserialize_with = "lenient::bool", skip_serializing_if = "is_false")]
    pub snapshot: bool,
    /// Where a networked VM may connect to (default: nowhere).
    #[serde(
        deserialize_with = "lenient::egress",
        skip_serializing_if = "Option::is_none"
    )]
    pub egress: Option<Egress>,
    /// Name shown in listings: at most 64 printable ASCII characters, no `|` (default empty).
    #[serde(
        deserialize_with = "lenient::string",
        skip_serializing_if = "Option::is_none"
    )]
    pub name: Option<String>,
    /// Host name the guest agent sets: at most 63 characters of `[A-Za-z0-9.-]`.
    #[serde(
        deserialize_with = "lenient::string",
        skip_serializing_if = "Option::is_none"
    )]
    pub hostname: Option<String>,
    /// Free text the guest reads from its configuration blob (at most 256 bytes).
    #[serde(
        deserialize_with = "lenient::string",
        skip_serializing_if = "Option::is_none"
    )]
    pub user_data: Option<String>,
    /// Stop the VM if it has not reported ready within this many milliseconds (default 0: no watchdog).
    #[serde(
        deserialize_with = "lenient::u32",
        skip_serializing_if = "Option::is_none"
    )]
    pub watchdog_ms: Option<u32>,
    /// TCP ports of the VM to publish on the management VM's uplink address (at most 4; needs `net` and `allow`;
    /// not with `snapshot`).
    #[serde(
        deserialize_with = "lenient::publish",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub publish: Vec<u16>,
    /// Clients that may connect to the published ports: IPv4 addresses or CIDRs.
    #[serde(
        deserialize_with = "lenient::allow",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub allow: Vec<String>,
}

impl CreateVm {
    /// A VM from two uploaded images, everything else default.
    pub fn new(kernel: impl Into<String>, initramfs: impl Into<String>) -> CreateVm {
        CreateVm {
            kernel: Some(kernel.into()),
            initramfs: Some(initramfs.into()),
            ..CreateVm::default()
        }
    }
}

/// Body of `POST /vms/{id}/fork` and `POST /templates/{id}/fork`. Every field is optional; an empty body is the
/// same as `{}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Fork {
    /// Name shown in listings (default `fork-of-<template id>`).
    #[serde(
        deserialize_with = "lenient::string",
        skip_serializing_if = "Option::is_none"
    )]
    pub name: Option<String>,
    /// Host name the guest agent sets in the fork.
    #[serde(
        deserialize_with = "lenient::string",
        skip_serializing_if = "Option::is_none"
    )]
    pub hostname: Option<String>,
    /// Free text the fork's guest reads from its configuration blob.
    #[serde(
        deserialize_with = "lenient::string",
        skip_serializing_if = "Option::is_none"
    )]
    pub user_data: Option<String>,
    /// Give the fork its own NIC and address (the template's port was closed by the snapshot).
    #[serde(deserialize_with = "lenient::bool", skip_serializing_if = "is_false")]
    pub net: bool,
    /// Where the fork may connect to (default: nowhere).
    #[serde(
        deserialize_with = "lenient::egress",
        skip_serializing_if = "Option::is_none"
    )]
    pub egress: Option<Egress>,
    /// Destroy the fork after this many seconds (1 to 2592000); kept across a restart of the management VM.
    #[serde(
        deserialize_with = "lenient::ttl",
        skip_serializing_if = "Option::is_none"
    )]
    pub ttl_s: Option<u64>,
    /// TCP ports of the fork to publish on the management VM's uplink address (at most 4; needs `net` and `allow`).
    #[serde(
        deserialize_with = "lenient::publish",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub publish: Vec<u16>,
    /// Clients that may connect to the published ports: IPv4 addresses or CIDRs.
    #[serde(
        deserialize_with = "lenient::allow",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub allow: Vec<String>,
}

/// Egress policy of a networked VM: where it may open connections to (through the management VM's NAT).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Egress {
    /// The internet (`"allow"`): public addresses only. Private, link-local, shared and multicast ranges, so also
    /// the management VM's own LAN, need an entry in a list ([`Egress::Only`]).
    Allow,
    /// Nowhere (`"deny"`, the default).
    Deny,
    /// Only these IPv4 addresses or CIDRs (a JSON list such as `["192.0.2.10", "198.51.100.0/24"]`), private ones
    /// included; `["0.0.0.0/0"]` is everything the management VM can reach.
    Only(Vec<String>),
}

impl Serialize for Egress {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Egress::Allow => s.serialize_str("allow"),
            Egress::Deny => s.serialize_str("deny"),
            Egress::Only(l) => l.serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for Egress {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Egress, D::Error> {
        Egress::from_json(&Value::deserialize(d)?).map_err(D::Error::custom)
    }
}

impl Egress {
    /// The daemon's rules: `"allow"`, `"deny"` or a list of IPv4 addresses / CIDRs, checked in order.
    fn from_json(v: &Value) -> Result<Egress, String> {
        match v {
            Value::String(p) if p == "allow" => Ok(Egress::Allow),
            Value::String(p) if p == "deny" => Ok(Egress::Deny),
            Value::Array(a) => a
                .iter()
                .map(|x| {
                    let s = x.as_str().ok_or("egress entries must be strings")?;
                    if ipv4_or_cidr(s) {
                        Ok(s.to_string())
                    } else {
                        Err(format!("egress entry {s:?} is not an IPv4 address or CIDR"))
                    }
                })
                .collect::<Result<Vec<_>, _>>()
                .map(Egress::Only),
            _ => Err("egress: \"allow\", \"deny\" or a list of addresses".into()),
        }
    }
}

/// Body of `POST /restart` (optional): what the management VM does after the reply.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Restart {
    /// Default [`RestartMode::Restart`].
    #[serde(
        deserialize_with = "lenient::mode",
        skip_serializing_if = "Option::is_none"
    )]
    pub mode: Option<RestartMode>,
}

/// How the management VM goes away in `POST /restart`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RestartMode {
    /// Planned restart through the hypervisor (`HV_RESTART_MGMT`).
    Restart,
    /// Reboot the management VM's kernel: an unplanned restart, for tests of the supervisor.
    Reboot,
    /// Crash the management VM's kernel on purpose, for tests of the supervisor.
    Panic,
    /// Make the management VM hang on purpose (its daemon stops answering and sends no heartbeat), for tests of the
    /// supervisor's heartbeat check: it is stopped and relaunched after the heartbeat timeout.
    Hang,
}

// ----------------------------------------------------------------------------------------------------------------
// Replies

/// Reply of `GET /version`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Version {
    /// Version of this API ([`API_VERSION`]). Absent in daemons older than API version 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api: Option<u32>,
    /// Version of the hypercall ABI between the management VM and the hypervisor, as hex (`"0x50000"`).
    pub abi: String,
}

/// Reply of `GET /stats`: counters of the hypervisor.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stats {
    /// Live VMs, including the management VM.
    pub vms: u32,
    /// CPUs the hypervisor runs on.
    pub cpus: u32,
    /// Milliseconds since the hypervisor started.
    pub uptime_ms: u64,
    /// Size of the guest RAM pool.
    pub pool_total_bytes: u64,
    /// Free part of the pool.
    pub pool_free_bytes: u64,
    /// Copy-on-write memory promised to forks and not yet taken: not available to new VMs.
    pub pool_committed_bytes: u64,
    /// Separate blocks of memory the pool is made of.
    pub pool_extents: u64,
    /// Pool memory held as copy-on-write chunks.
    pub cow_pool_bytes: u64,
    /// The part of the copy-on-write chunks in use.
    pub cow_used_bytes: u64,
    /// Size of the hypervisor heap.
    pub heap_total_bytes: u64,
    /// Bytes in live heap allocations.
    pub heap_used_bytes: u64,
    /// Number of live heap allocations.
    pub heap_allocs: u64,
    /// Heap charged to the hypervisor itself, not to a VM.
    pub heap_hv_bytes: u64,
    /// Heap accounts of live VMs.
    pub accounts_live: u64,
    /// Heap accounts of destroyed VMs that still hold memory.
    pub accounts_draining: u64,
    /// Frames the virtual switch forwarded.
    pub net_forwarded: u64,
    /// Frames dropped for a wrong source MAC or address.
    pub net_spoofed: u64,
    /// Frames dropped for other reasons (full queues, no destination).
    pub net_dropped: u64,
    /// Hypercalls handled.
    pub hypercalls: u64,
}

/// Reply of `GET /logs`: the daemon's recent log lines (at most 1000), oldest first.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Logs {
    /// One entry per line, without line end.
    pub lines: Vec<String>,
}

/// Reply of `GET /hvlog` (this boot) and `GET /hvlog/prev` (the previous boot): a piece of the hypervisor's log.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogChunk {
    /// Stream offset where `text` starts.
    pub start: u64,
    /// Length of the whole stream so far.
    pub total: u64,
    /// Offset to ask for next (`start` + length of `text` in bytes).
    pub next: u64,
    /// The log text (invalid UTF-8 replaced).
    pub text: String,
}

/// Reply of `GET /volumes`. Volumes are not implemented yet: the list is always empty.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Volumes {
    /// Reserved.
    pub volumes: Vec<Value>,
}

/// One VM in `GET /vms`, `GET /vms/{id}` and `GET /templates`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vm {
    /// The VM's id (never reused while the hypervisor runs).
    pub id: u32,
    /// Name given at create or fork time (empty if none).
    pub name: String,
    /// `"created"`, `"running"` or `"stopped"`.
    pub state: String,
    /// Why a stopped VM stopped: `"none"`, `"halted"`, `"reset"`, `"fault"`, `"stopped"`, `"restart"`.
    pub stop_reason: String,
    /// Number of vCPUs.
    pub vcpus: u32,
    /// VM exits handled so far.
    pub exits: u64,
    /// Bytes the guest wrote to its console.
    pub console_bytes: u64,
    /// Frames the VM sent on its NIC.
    pub net_tx_frames: u64,
    /// Frames the VM received on its NIC.
    pub net_rx_frames: u64,
    /// What the VM's memory costs.
    pub mem: VmMemory,
    /// Address of a networked VM (none for a VM without NIC, or a template after its snapshot).
    pub ip: Option<Ipv4Addr>,
    /// Published ports of a fork.
    pub published: Vec<PublishedPort>,
    /// Seconds until a fork with `ttl_s` is destroyed.
    pub expires_in_s: Option<u64>,
    /// A snapshot exists: the VM is a template and can be forked.
    pub snapshot: bool,
    /// The guest reported ready (its agent applied the configuration).
    pub ready: bool,
}

/// Memory of a VM, in bytes unless named otherwise.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmMemory {
    /// Guest RAM block (0 for a fork: it shares its template's RAM).
    pub ram_bytes: u64,
    /// Private copy-on-write pages of a fork.
    pub cow_bytes: u64,
    /// The most a fork may copy (0: not a fork).
    pub cow_cap_bytes: u64,
    /// EPT page-table frames.
    pub ept_bytes: u64,
    /// Kernel and initramfs of a VM that was created but not started yet.
    pub staged_bytes: u64,
    /// Host frames of the vCPUs.
    pub vcpu_bytes: u64,
    /// Hypervisor heap charged to the VM.
    pub heap_bytes: u64,
    /// The most heap charged to the VM so far.
    pub heap_peak_bytes: u64,
    /// The VM is stopped when its heap grows beyond this (`u64::MAX`: no limit).
    pub heap_limit_bytes: u64,
    /// Live heap allocations of the VM (a count).
    pub heap_allocs: u64,
}

/// A published port in a [`Vm`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedPort {
    /// Port on the management VM's uplink address.
    pub port: u16,
    /// Port inside the VM.
    pub guest_port: u16,
}

/// A published port in the reply of a fork: where clients connect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    /// The management VM's uplink address (none if it has none).
    pub host: Option<String>,
    /// Port on that address.
    pub port: u16,
    /// Port inside the fork.
    pub guest_port: u16,
}

/// Reply of `POST /vms` and `POST /templates` (201; 202 for a template whose snapshot did not come in time).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Created {
    /// The new VM's id.
    pub id: u32,
    /// Address of a networked VM.
    pub ip: Option<Ipv4Addr>,
    /// `POST /templates` only: whether the snapshot exists (false: the time ran out, the VM stays).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<bool>,
    /// The published ports, in the order of the request's `publish`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub published: Vec<Endpoint>,
}

/// Reply of a fork (201; 202 with `wait=ready` if the fork was not ready in time).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Forked {
    /// The fork's id.
    pub id: u32,
    /// The template's id.
    pub forked_from: u32,
    /// Address of a fork with `net`.
    pub ip: Option<Ipv4Addr>,
    /// The published ports, in the order of the request's `publish`.
    pub published: Vec<Endpoint>,
    /// With `wait=ready` only: whether the fork's agent reported ready.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready: Option<bool>,
}

/// Reply of `DELETE /vms/{id}` and `DELETE /templates/{id}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Destroyed {
    /// The id of the VM that is gone.
    pub destroyed: u32,
}

/// Reply of `GET /vms/{id}/console`: a piece of the VM's console output.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Console {
    /// Stream offset where `text` starts (later than the asked offset if output was overwritten).
    pub offset: u64,
    /// Offset to ask for next.
    pub next: u64,
    /// Bytes written to the console so far.
    pub total: u64,
    /// Bytes between the asked offset and `offset` that were overwritten before they were read.
    pub lost: u64,
    /// The console text (invalid UTF-8 replaced).
    pub text: String,
}

/// One image in `GET /images`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Image {
    /// The image's id.
    pub id: u32,
    /// The name it was uploaded under.
    pub name: String,
    /// Announced size in bytes.
    pub size: u64,
    /// Bytes stored so far.
    pub written: u64,
    /// Complete and usable by `POST /vms`.
    pub sealed: bool,
}

/// Reply of `PUT /images/{name}` (201).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageStored {
    /// The image's id.
    pub id: u32,
    /// Its name.
    pub name: String,
    /// Its size in bytes.
    pub size: u64,
}

/// Reply of `DELETE /images/{name}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageDeleted {
    /// The name of the image that is gone.
    pub deleted: String,
}

/// Reply of `POST /reset` (202): the machine resets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetRequested {
    /// `"requested"`.
    pub reset: String,
}

/// Reply of `POST /restart` (202): the management VM restarts after the reply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestartRequested {
    /// `"requested"`.
    pub restart: String,
}

/// Bytes, as standard base64 (with padding) in JSON.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Base64(pub Vec<u8>);

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

impl Base64 {
    /// The text form.
    pub fn encode(&self) -> String {
        let mut out = String::with_capacity(self.0.len().div_ceil(3) * 4);
        for c in self.0.chunks(3) {
            let n = c
                .iter()
                .enumerate()
                .fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
            for i in 0..4 {
                out.push(if i <= c.len() {
                    B64[(n >> (18 - 6 * i)) as usize & 63] as char
                } else {
                    '='
                });
            }
        }
        out
    }

    /// The bytes of a text form; `None` for anything [`Base64::encode`] does not write.
    pub fn decode(s: &str) -> Option<Base64> {
        let mut out = Vec::with_capacity(s.len() / 4 * 3);
        let groups = s.as_bytes().chunks(4);
        let last = groups.len().saturating_sub(1);
        for (g, c) in groups.enumerate() {
            let pad = c.iter().rev().take_while(|&&b| b == b'=').count();
            if c.len() != 4 || pad > 2 || (pad > 0 && g != last) {
                return None;
            }
            let mut n = 0u32;
            for &b in &c[..4 - pad] {
                n = n << 6 | B64.iter().position(|&x| x == b)? as u32;
            }
            n <<= 6 * pad;
            let bytes = n.to_be_bytes();
            let (keep, rest) = bytes[1..].split_at(3 - pad);
            if rest.iter().any(|&b| b != 0) {
                return None;
            }
            out.extend_from_slice(keep);
        }
        Some(Base64(out))
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Serialize for Base64 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.encode())
    }
}

impl<'de> Deserialize<'de> for Base64 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Base64, D::Error> {
        Base64::decode(&String::deserialize(d)?).ok_or_else(|| D::Error::custom("not base64"))
    }
}

/// Seconds a command may run if [`Exec::timeout_s`] is absent.
pub const EXEC_TIMEOUT_S: u64 = 60;
/// The largest [`Exec::timeout_s`].
pub const EXEC_TIMEOUT_MAX_S: u64 = 3600;
/// Bytes of standard output, and of standard error, in an [`ExecResult`].
pub const EXEC_OUTPUT_MAX: usize = 1 << 20;
/// Largest file of `PUT` and `GET /vms/{id}/files`.
pub const FILE_MAX: u64 = 64 << 20;

/// Body of `POST /vms/{id}/exec`: a command for the agent in a sandbox guest (an image made with
/// `cargo xtask oci-image --agent`, in a VM with `net`). It runs as root, without a shell.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Exec {
    /// Program and arguments; the program is looked up in the `PATH` of the command's environment.
    pub argv: Vec<String>,
    /// Variables on top of the image's environment.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Working directory (default: the image's).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cwd: String,
    /// Standard input (default: empty). The whole request is limited to 1 MiB.
    #[serde(skip_serializing_if = "Base64::is_empty")]
    pub stdin_b64: Base64,
    /// Kill the command after this many seconds, 1 to [`EXEC_TIMEOUT_MAX_S`] (default [`EXEC_TIMEOUT_S`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_s: Option<u64>,
}

/// How a command ended: `exit_code` or `signal`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecEnd {
    /// Exit code, if it exited.
    pub exit_code: Option<i32>,
    /// Signal that killed it.
    pub signal: Option<i32>,
    /// It was killed because its time was over.
    pub timed_out: bool,
}

/// Reply of `POST /vms/{id}/exec`. Everything in it comes from the guest, which may lie.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecResult {
    /// How the command ended.
    #[serde(flatten)]
    pub end: ExecEnd,
    /// Standard output, at most [`EXEC_OUTPUT_MAX`] bytes.
    pub stdout_b64: Base64,
    /// Standard error, at most [`EXEC_OUTPUT_MAX`] bytes.
    pub stderr_b64: Base64,
    /// There was more standard output.
    pub stdout_truncated: bool,
    /// There was more standard error.
    pub stderr_truncated: bool,
}

/// One line of `POST /vms/{id}/exec?stream=1`. The last line is `exit` or `error`; without it the command's end is
/// unknown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExecEvent {
    /// Standard output as it came.
    Stdout(Base64),
    /// Standard error as it came.
    Stderr(Base64),
    /// The command ended.
    Exit(ExecEnd),
    /// The sandbox was lost.
    Error(String),
}

/// Reply of `PUT /vms/{id}/files` (201).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileStored {
    /// The path in the guest.
    pub path: String,
    /// Bytes written.
    pub size: u64,
}

/// Body of every error reply (4xx, 5xx).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorReply {
    /// What went wrong, in words.
    pub error: String,
}

impl ErrorReply {
    /// An error reply with this text.
    pub fn new(msg: impl Into<String>) -> ErrorReply {
        ErrorReply { error: msg.into() }
    }
}

/// The text the daemon writes for `"requested"` in [`ResetRequested`] and [`RestartRequested`].
pub const REQUESTED: &str = "requested";

// ----------------------------------------------------------------------------------------------------------------
// Helpers

fn is_false(b: &bool) -> bool {
    !*b
}

/// An IPv4 address (`192.0.2.1`) or a strict CIDR (`192.0.2.0/24`, prefix length 0 to 32 in at most two digits).
pub fn ipv4_or_cidr(s: &str) -> bool {
    match s.split_once('/') {
        None => s.parse::<Ipv4Addr>().is_ok(),
        Some((ip, len)) => {
            !len.is_empty()
                && len.len() <= 2
                && len.bytes().all(|b| b.is_ascii_digit())
                && len.parse::<u8>().is_ok_and(|l| l <= 32)
                && ip.parse::<Ipv4Addr>().is_ok()
        }
    }
}

/// The error of a `publish` list with a bad port or too many ports.
pub fn publish_error() -> String {
    format!("publish: a list of at most {PUBLISH_MAX} TCP ports (1-65535)")
}

/// The daemon's acceptance rules for request fields: a value of the wrong JSON type counts as absent, numbers are
/// taken as unsigned 64-bit integers; the strict fields fail with the daemon's messages.
mod lenient {
    use super::*;

    pub fn string<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
        Ok(match Value::deserialize(d)? {
            Value::String(s) => Some(s),
            _ => None,
        })
    }

    /// A number that is not an unsigned integer counts as absent; larger ones keep their low 32 bits.
    pub fn u32<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u32>, D::Error> {
        Ok(Value::deserialize(d)?.as_u64().map(|n| n as u32))
    }

    pub fn bool<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
        Ok(Value::deserialize(d)?.as_bool().unwrap_or(false))
    }

    /// Present means checked: `null` is an error, like any other value that is not a policy.
    pub fn egress<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Egress>, D::Error> {
        Egress::from_json(&Value::deserialize(d)?)
            .map(Some)
            .map_err(D::Error::custom)
    }

    pub fn ttl<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
        match Value::deserialize(d)? {
            Value::Null => Ok(None),
            v => v
                .as_u64()
                .map(Some)
                .ok_or_else(|| D::Error::custom("ttl_s: 1 to 2592000 seconds")),
        }
    }

    pub fn publish<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u16>, D::Error> {
        match Value::deserialize(d)? {
            Value::Null => Ok(Vec::new()),
            Value::Array(a) => a
                .iter()
                .map(|p| p.as_u64().and_then(|p| u16::try_from(p).ok()))
                .collect::<Option<Vec<u16>>>()
                .ok_or_else(|| D::Error::custom(publish_error())),
            _ => Err(D::Error::custom("publish: a list of TCP ports")),
        }
    }

    pub fn allow<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
        let bad = || D::Error::custom("allow: a list of IPv4 addresses or CIDRs");
        match Value::deserialize(d)? {
            Value::Null => Ok(Vec::new()),
            Value::Array(a) => a
                .iter()
                .map(|x| x.as_str().filter(|s| ipv4_or_cidr(s)).map(str::to_string))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(bad),
            _ => Err(bad()),
        }
    }

    pub fn mode<'de, D: Deserializer<'de>>(d: D) -> Result<Option<RestartMode>, D::Error> {
        match Value::deserialize(d)? {
            Value::String(m) => match m.as_str() {
                "restart" => Ok(Some(RestartMode::Restart)),
                "reboot" => Ok(Some(RestartMode::Reboot)),
                "panic" => Ok(Some(RestartMode::Panic)),
                "hang" => Ok(Some(RestartMode::Hang)),
                _ => Err(D::Error::custom(format!(
                    "mode {m:?}: \"restart\", \"reboot\", \"panic\" or \"hang\""
                ))),
            },
            _ => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_is_strict_and_reversible() {
        for (b, t) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"\xff\xfe\xfd", "//79"),
        ] {
            assert_eq!(Base64(b.to_vec()).encode(), t);
            assert_eq!(Base64::decode(t), Some(Base64(b.to_vec())));
        }
        for bad in [
            "Z", "Zg", "Zg=", "Zh==", "Zm9=", "Zg==Zg==", "====", "Zm 9", "Zm9v\n",
        ] {
            assert_eq!(Base64::decode(bad), None, "{bad:?}");
        }
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(
            Base64::decode(&Base64(all.clone()).encode()).unwrap().0,
            all
        );
    }

    #[test]
    fn exec_records_on_the_wire() {
        let e: Exec =
            serde_json::from_str(r#"{"argv":["sh","-c","x"],"stdin_b64":"Zg=="}"#).unwrap();
        assert_eq!((e.argv.len(), &e.stdin_b64.0[..]), (3, &b"f"[..]));
        for bad in [
            r#"{"argv":"sh"}"#,
            r#"{"env":{"A":1}}"#,
            r#"{"stdin_b64":"?"}"#,
            r#"{"timeout_s":-1}"#,
        ] {
            assert!(serde_json::from_str::<Exec>(bad).is_err(), "{bad}");
        }
        let end = ExecEnd {
            exit_code: Some(3),
            ..ExecEnd::default()
        };
        assert_eq!(
            serde_json::to_string(&ExecEvent::Exit(end)).unwrap(),
            r#"{"exit":{"exit_code":3,"signal":null,"timed_out":false}}"#
        );
        assert_eq!(
            serde_json::to_string(&ExecEvent::Stdout(Base64(b"f".to_vec()))).unwrap(),
            r#"{"stdout":"Zg=="}"#
        );
        let r = ExecResult {
            end,
            ..ExecResult::default()
        };
        let t = serde_json::to_string(&r).unwrap();
        assert!(t.starts_with(r#"{"exit_code":3,"#), "{t}");
        assert_eq!(serde_json::from_str::<ExecResult>(&t).unwrap(), r);
    }
    use serde_json::json;

    fn de<T: for<'a> Deserialize<'a>>(v: Value) -> Result<T, String> {
        serde_json::from_value(v).map_err(|e| e.to_string())
    }

    #[test]
    fn create_requests_follow_the_daemons_rules() {
        let c: CreateVm = de(json!({"kernel": "k", "initramfs": 5, "mem_mib": "64",
                                    "vcpus": 4294967298u64, "net": "yes", "uart": true,
                                    "unknown": [1]}))
        .unwrap();
        assert_eq!(c.kernel.as_deref(), Some("k"));
        assert_eq!(c.initramfs, None, "a number is not a name");
        assert_eq!(c.mem_mib, None, "a string is not a size");
        assert_eq!(c.vcpus, Some(2), "the low 32 bits");
        assert!(!c.net && c.uart);
        assert_eq!(
            de::<CreateVm>(json!({"egress": null})).unwrap_err(),
            "egress: \"allow\", \"deny\" or a list of addresses"
        );
        assert_eq!(
            de::<CreateVm>(json!({"egress": ["192.0.2.0/24", 7]})).unwrap_err(),
            "egress entries must be strings"
        );
        assert_eq!(
            de::<CreateVm>(json!({"egress": ["bad", 7]})).unwrap_err(),
            "egress entry \"bad\" is not an IPv4 address or CIDR"
        );
        let c: CreateVm = de(json!({"egress": ["192.0.2.1", "198.51.100.0/24"]})).unwrap();
        assert_eq!(
            c.egress,
            Some(Egress::Only(vec![
                "192.0.2.1".into(),
                "198.51.100.0/24".into()
            ]))
        );
        assert_eq!(de::<CreateVm>(json!({})).unwrap(), CreateVm::default());
    }

    #[test]
    fn fork_requests_follow_the_daemons_rules() {
        let f: Fork =
            de(json!({"ttl_s": null, "publish": null, "allow": null, "name": 3})).unwrap();
        assert_eq!(f, Fork::default());
        for (bad, msg) in [
            (json!({"ttl_s": "x"}), "ttl_s: 1 to 2592000 seconds"),
            (json!({"ttl_s": -1}), "ttl_s: 1 to 2592000 seconds"),
            (
                json!({"publish": [70000]}),
                "publish: a list of at most 4 TCP ports (1-65535)",
            ),
            (json!({"publish": 80}), "publish: a list of TCP ports"),
            (
                json!({"allow": ["nope"]}),
                "allow: a list of IPv4 addresses or CIDRs",
            ),
            (
                json!({"allow": "192.0.2.1"}),
                "allow: a list of IPv4 addresses or CIDRs",
            ),
        ] {
            assert_eq!(de::<Fork>(bad.clone()).unwrap_err(), msg, "{bad}");
        }
        // range and count are the daemon's to check (`ttl_s` 0, port 0, five ports)
        let f: Fork = de(json!({"ttl_s": 0, "publish": [0, 1, 2, 3, 4]})).unwrap();
        assert_eq!((f.ttl_s, f.publish.len()), (Some(0), 5));
    }

    #[test]
    fn requests_serialize_only_what_is_set() {
        assert_eq!(serde_json::to_string(&Fork::default()).unwrap(), "{}");
        let f = Fork {
            net: true,
            egress: Some(Egress::Allow),
            publish: vec![5432],
            allow: vec!["192.0.2.0/24".into()],
            ttl_s: Some(60),
            ..Fork::default()
        };
        let back: Fork = serde_json::from_str(&serde_json::to_string(&f).unwrap()).unwrap();
        assert_eq!(back, f);
        let c = CreateVm::new("k", "i");
        assert_eq!(
            serde_json::to_value(&c).unwrap(),
            json!({"kernel": "k", "initramfs": "i"})
        );
        assert_eq!(
            serde_json::to_value(Egress::Only(vec!["192.0.2.1".into()])).unwrap(),
            json!(["192.0.2.1"])
        );
        assert_eq!(
            serde_json::to_value(Restart {
                mode: Some(RestartMode::Reboot)
            })
            .unwrap(),
            json!({"mode": "reboot"})
        );
        assert_eq!(
            de::<Restart>(json!({"mode": "x"})).unwrap_err(),
            "mode \"x\": \"restart\", \"reboot\", \"panic\" or \"hang\""
        );
        assert_eq!(
            de::<Restart>(json!({"mode": 1})).unwrap(),
            Restart::default()
        );
    }

    #[test]
    fn addresses_and_cidrs() {
        for ok in ["192.0.2.1", "192.0.2.0/24", "0.0.0.0/0", "192.0.2.1/32"] {
            assert!(ipv4_or_cidr(ok), "{ok}");
        }
        for bad in [
            "",
            "example.com",
            "192.0.2.0/33",
            "192.0.2.0/",
            "192.0.2.0/024",
            "192.0.2.0/+4",
            "192.0.2/24",
            "::1",
            "192.0.2.1 } accept; #",
        ] {
            assert!(!ipv4_or_cidr(bad), "{bad}");
        }
    }

    #[test]
    fn version_without_api_is_an_older_daemon() {
        let v: Version = serde_json::from_str(r#"{"abi":"0x50000"}"#).unwrap();
        assert_eq!(v.api, None);
        let v: Version = serde_json::from_str(r#"{"abi":"0x50000","api":1,"new":true}"#).unwrap();
        assert_eq!(v.api, Some(API_VERSION));
    }
}
