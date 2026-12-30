//! fv-hypercall — the VMCALL ABI shared by the hypervisor and `fvctl` (docs/04-architecture.md §9).
//!
//! Calling convention: `RAX = MAGIC | nr`, arguments in `RBX, RCX, RDX, RSI`, result in `RAX`
//! (0 = ok, positive = value, negative = [`Errno`]). Buffers are guest-physical addresses of the
//! caller; the hypervisor validates every range. All structs are versioned, little-endian and
//! encoded by hand (no `unsafe`, no layout assumptions).
#![no_std]

#[cfg(feature = "std")]
extern crate std;

pub const MAGIC: u64 = 0x4656_0000;
pub const MAGIC_MASK: u64 = 0xFFFF_0000;
/// ABI version reported by `FV_VERSION` (major in the high half).
///
/// 5.2: `VM_CREATE` may return `-EAGAIN`: the hypervisor zeroes the new VM's RAM in bounded slices and the caller
/// repeats the same call (ADR-019).
/// 5.1: `HV_HEARTBEAT` (the management daemon's liveness signal, ADR-042).
/// 5.0: image objects (`IMG_*`, ADR-048): `VM_LOAD` is gone, `VmSpec` v4 names the kernel and initramfs images,
/// `VmMem.staged` is gone.
/// 4.1: `ForkSpec` v2 (flags, address and MAC of a fork with a NIC).
/// 4.0: configuration blob (`FV_CONFIG_READ`, [`Config`]/[`ConfigIn`]), `FV_STATE`, `ForkSpec` as the
/// `VM_FORK` argument, `VmSpec` v3 (carries a `ConfigIn`), `VmStatus` v5 (`FLAG_READY`).
/// 3.1: copy-on-write budget of forks in `VmStatus` (`mem.cow_cap`), committed memory, chunks and pool
/// blocks in `HvStats`.
/// 3.0: owner blob in `VmSpec`/`VmStatus`, `VM_LIST`, `HV_RESTART_MGMT`. The ABI is unstable until
/// the first release (ADR-042): every change is a clean cut and the decoders match the version
/// exactly.
pub const ABI_VERSION: u64 = 0x0005_0002;

/// Hypercall numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Nr {
    // unprivileged
    Version = 1,
    LogWrite = 2,
    /// The guest reached its "ready" point: the hypervisor may snapshot it here. Returns 0 in the
    /// original VM and the new VM id in every fork (VM_FORK, P1.10).
    Ready = 3,
    /// `(gpa, len)`: the VM's configuration blob ([`Config`], [`Config::SIZE`] bytes); returns its size.
    ConfigRead = 4,
    /// `(state)`: the guest reports a state, [`GUEST_STATE_READY`] sets `VmStatus::FLAG_READY`.
    State = 5,
    // privileged (management VM only)
    /// `(spec_gpa)` → VM id. `-EAGAIN`: the new VM's RAM is still being zeroed (at most ~50 ms per call, at
    /// least one 2 MiB page); call again with the same spec.
    VmCreate = 0x10,
    VmStart = 0x12,
    VmStop = 0x13,
    VmDestroy = 0x14,
    VmStatus = 0x15,
    /// `(vm, offset, gpa, len)`: console output of `vm`, same reply layout as `LOG_READ`:
    /// `[start: u64][total: u64]` then up to `len - LOG_HDR` bytes from stream offset `offset`.
    /// The hypervisor keeps only the last bytes of each VM's console (a ring), so `start` is
    /// larger than `offset` when output was overwritten. Returns the number of bytes.
    VmConsole = 0x16,
    /// arm a snapshot at the guest's next `FV_READY` (before or after `VM_START`)
    VmSnapshot = 0x17,
    /// create + start a copy-on-write fork of the VM's snapshot; returns the new VM id.
    /// `(template id, owner gpa)`: the buffer is an [`Owner`] ([`Owner::SIZE`] bytes) for the fork.
    VmFork = 0x18,
    /// `(gpa, capacity, after_id)`: up to `capacity / VmStatus::SIZE` [`VmStatus`] records of the
    /// live VMs with an id above `after_id`, in id order; returns the number of records.
    VmList = 0x19,
    /// `(size, name gpa, name len)`: a new image of `size` bytes (state [`ImgStatus::WRITING`]); returns its id.
    /// The name is 1..=[`IMG_NAME_MAX`] printable ASCII bytes and unique.
    ImgCreate = 0x50,
    /// `(img, offset, gpa, len)`: append `len` (1..=[`IMG_WRITE_MAX`]) bytes; `offset` must be the number of
    /// bytes written so far (images are written front to back).
    ImgWrite = 0x51,
    /// `(img)`: the image is complete (all `size` bytes written) and immutable from now on.
    ImgSeal = 0x52,
    /// `(img)`: remove the image; VMs that were created from it keep what they hold.
    ImgDelete = 0x53,
    /// `(gpa, capacity, after_id)`: up to `capacity / ImgStatus::SIZE` [`ImgStatus`] records with an id above
    /// `after_id`, in id order; returns the number of records.
    ImgList = 0x54,
    HvStats = 0x20,
    /// `(which, offset, gpa, len)`: hypervisor log ring (`LOG_CUR`/`LOG_PREV`); the buffer gets
    /// `[start: u64][total: u64]` (`LOG_HDR` bytes) followed by up to `len - LOG_HDR` text bytes
    /// from stream offset `offset` (clamped to the oldest retained byte); returns the text length.
    LogRead = 0x21,
    /// Warm-reset the whole machine (management VM only; lab use: reboot into the next netboot
    /// image without cutting power, so the RAM log ring survives).
    HvReset = 0x22,
    /// The management VM asks to be restarted on purpose (planned restart, ADR-042): the caller is
    /// stopped with stop reason [`STOP_RESTART`] and relaunched by the supervisor.
    HvRestartMgmt = 0x23,
    /// The management daemon is alive (every [`HEARTBEAT_INTERVAL_S`] s). Once the first one arrived, the
    /// supervisor stops and relaunches a management VM that sends none for [`HEARTBEAT_TIMEOUT_S`] s
    /// (a hung kernel or daemon, ADR-042).
    HvHeartbeat = 0x24,
    NetPortConfig = 0x30,
    VolList = 0x40,
}

impl Nr {
    pub fn from_u32(n: u32) -> Option<Nr> {
        Some(match n {
            1 => Nr::Version,
            2 => Nr::LogWrite,
            3 => Nr::Ready,
            4 => Nr::ConfigRead,
            5 => Nr::State,
            0x10 => Nr::VmCreate,
            0x12 => Nr::VmStart,
            0x13 => Nr::VmStop,
            0x14 => Nr::VmDestroy,
            0x15 => Nr::VmStatus,
            0x16 => Nr::VmConsole,
            0x17 => Nr::VmSnapshot,
            0x18 => Nr::VmFork,
            0x19 => Nr::VmList,
            0x50 => Nr::ImgCreate,
            0x51 => Nr::ImgWrite,
            0x52 => Nr::ImgSeal,
            0x53 => Nr::ImgDelete,
            0x54 => Nr::ImgList,
            0x20 => Nr::HvStats,
            0x21 => Nr::LogRead,
            0x22 => Nr::HvReset,
            0x23 => Nr::HvRestartMgmt,
            0x24 => Nr::HvHeartbeat,
            0x30 => Nr::NetPortConfig,
            0x40 => Nr::VolList,
            _ => return None,
        })
    }
    /// Only the management VM may issue this call.
    pub fn privileged(self) -> bool {
        !matches!(
            self,
            Nr::Version | Nr::LogWrite | Nr::Ready | Nr::ConfigRead | Nr::State
        )
    }
}

/// How often the management daemon calls `HV_HEARTBEAT`.
pub const HEARTBEAT_INTERVAL_S: u64 = 5;
/// Heartbeat silence after which the supervisor treats the management VM as hung.
pub const HEARTBEAT_TIMEOUT_S: u64 = 60;
// a few missed heartbeats (a busy or briefly starved daemon) must not count as a hang
const _: () = assert!(HEARTBEAT_TIMEOUT_S >= 10 * HEARTBEAT_INTERVAL_S);

/// Decode `RAX` of a VMCALL: `None` if the magic does not match.
pub fn decode_rax(rax: u64) -> Option<u32> {
    (rax & !0xFFFF == MAGIC && rax & MAGIC_MASK == MAGIC).then_some((rax & 0xFFFF) as u32)
}

pub fn encode_rax(nr: Nr) -> u64 {
    MAGIC | nr as u64
}

/// Errno-style results (negated in `RAX`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i64)]
pub enum Errno {
    Perm = 1,
    NoEnt = 2,
    NoMem = 12,
    Fault = 14,
    Busy = 16,
    Inval = 22,
    NoSys = 38,
    Again = 11,
    TooBig = 7,
}

impl Errno {
    pub fn ret(self) -> u64 {
        (-(self as i64)) as u64
    }
    pub fn from_ret(r: u64) -> Option<Errno> {
        // i64::MIN has no negation (fuzz finding with overflow checks)
        Some(match (r as i64).checked_neg()? {
            1 => Errno::Perm,
            2 => Errno::NoEnt,
            12 => Errno::NoMem,
            14 => Errno::Fault,
            16 => Errno::Busy,
            22 => Errno::Inval,
            38 => Errno::NoSys,
            11 => Errno::Again,
            7 => Errno::TooBig,
            _ => return None,
        })
    }
}

/// `LOG_READ` ring selector and reply header size.
pub const LOG_CUR: u64 = 0;
/// Log of the previous boot, recovered from RAM after a warm reset (if it survived).
pub const LOG_PREV: u64 = 1;
pub const LOG_HDR: usize = 16;

/// VM states as reported by `VM_STATUS`.
pub const STATE_CREATED: u32 = 0;
pub const STATE_RUNNING: u32 = 1;
pub const STATE_STOPPED: u32 = 2;

/// `stop_reason` values of [`VmStatus`].
pub const STOP_NONE: u32 = 0;
pub const STOP_HALTED: u32 = 1;
pub const STOP_RESET: u32 = 2;
pub const STOP_FAULT: u32 = 3;
pub const STOP_REQUEST: u32 = 4;
/// stopped by `HV_RESTART_MGMT` (a planned restart of the management VM)
pub const STOP_RESTART: u32 = 5;

/// Errors of the struct codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    Short,
    Version,
    Invalid,
}

fn u32_at(b: &[u8], o: usize) -> Result<u32, DecodeError> {
    b.get(o..o + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or(DecodeError::Short)
}
fn u64_at(b: &[u8], o: usize) -> Result<u64, DecodeError> {
    b.get(o..o + 8)
        .map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
        .ok_or(DecodeError::Short)
}

pub const CMDLINE_MAX: usize = 256;

/// Opaque per-VM blob of the owner (the management daemon keeps name, egress policy and address of
/// a worker in it, ADR-042). The hypervisor stores it with the VM, charges it to the VM's heap
/// account and returns it in `VM_STATUS` / `VM_LIST`; it never interprets it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owner {
    pub len: u32,
    pub bytes: [u8; OWNER_MAX],
}

pub const OWNER_MAX: usize = 256;

impl Default for Owner {
    fn default() -> Owner {
        Owner {
            len: 0,
            bytes: [0; OWNER_MAX],
        }
    }
}

impl Owner {
    /// Encoded form: `len:u32, bytes:[u8;256]`.
    pub const SIZE: usize = 4 + OWNER_MAX;

    /// `None` if `b` is longer than [`OWNER_MAX`].
    pub fn new(b: &[u8]) -> Option<Owner> {
        if b.len() > OWNER_MAX {
            return None;
        }
        let mut o = Owner::default();
        o.bytes[..b.len()].copy_from_slice(b);
        o.len = b.len() as u32;
        Some(o)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..(self.len as usize).min(OWNER_MAX)]
    }

    pub fn encode(&self, out: &mut [u8]) -> Result<(), DecodeError> {
        let o = out.get_mut(..Self::SIZE).ok_or(DecodeError::Short)?;
        o[0..4].copy_from_slice(&self.len.to_le_bytes());
        o[4..].copy_from_slice(&self.bytes);
        Ok(())
    }

    pub fn decode(b: &[u8]) -> Result<Owner, DecodeError> {
        let len = u32_at(b, 0)?;
        if len as usize > OWNER_MAX {
            return Err(DecodeError::Invalid);
        }
        let mut o = Owner {
            len,
            bytes: [0; OWNER_MAX],
        };
        o.bytes
            .copy_from_slice(b.get(4..Self::SIZE).ok_or(DecodeError::Short)?);
        // bytes past `len` carry nothing; keep the value canonical
        o.bytes[len as usize..].fill(0);
        Ok(o)
    }
}

/// `FV_STATE` argument: the guest finished applying its configuration (sets `VmStatus::FLAG_READY`).
pub const GUEST_STATE_READY: u64 = 1;

pub const HOSTNAME_MAX: usize = 63;
pub const USERDATA_MAX: usize = 256;

/// What the client of the API gives a VM for its configuration blob (ADR-046): a host name
/// and opaque user data (environment, tokens, a post-fork command). Stored with the VM at
/// `VM_CREATE` / `VM_FORK`; the hypervisor does not interpret the data.
/// Encoded: `hostname_len:u32, hostname:[u8;64], data_len:u32, data:[u8;256]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigIn {
    pub hostname_len: u32,
    pub hostname: [u8; HOSTNAME_MAX + 1],
    pub data_len: u32,
    pub data: [u8; USERDATA_MAX],
}

impl Default for ConfigIn {
    fn default() -> ConfigIn {
        ConfigIn {
            hostname_len: 0,
            hostname: [0; HOSTNAME_MAX + 1],
            data_len: 0,
            data: [0; USERDATA_MAX],
        }
    }
}

impl ConfigIn {
    pub const SIZE: usize = 4 + HOSTNAME_MAX + 1 + 4 + USERDATA_MAX;

    /// `None` if a part is too long or the host name is not a valid label sequence
    /// (`[A-Za-z0-9.-]`, may be empty).
    pub fn new(hostname: &str, data: &[u8]) -> Option<ConfigIn> {
        let h = hostname.as_bytes();
        if h.len() > HOSTNAME_MAX || data.len() > USERDATA_MAX || !valid_hostname(h) {
            return None;
        }
        let mut c = ConfigIn::default();
        c.hostname[..h.len()].copy_from_slice(h);
        c.hostname_len = h.len() as u32;
        c.data[..data.len()].copy_from_slice(data);
        c.data_len = data.len() as u32;
        Some(c)
    }
    pub fn hostname_bytes(&self) -> &[u8] {
        &self.hostname[..(self.hostname_len as usize).min(HOSTNAME_MAX)]
    }
    pub fn data_bytes(&self) -> &[u8] {
        &self.data[..(self.data_len as usize).min(USERDATA_MAX)]
    }
    pub fn encode(&self, out: &mut [u8]) -> Result<(), DecodeError> {
        let o = out.get_mut(..Self::SIZE).ok_or(DecodeError::Short)?;
        o[0..4].copy_from_slice(&self.hostname_len.to_le_bytes());
        o[4..68].copy_from_slice(&self.hostname);
        o[68..72].copy_from_slice(&self.data_len.to_le_bytes());
        o[72..].copy_from_slice(&self.data);
        Ok(())
    }
    /// Strict: lengths in range, host name valid, bytes past a length are canonical (zero).
    pub fn decode(b: &[u8]) -> Result<ConfigIn, DecodeError> {
        let b = b.get(..Self::SIZE).ok_or(DecodeError::Short)?;
        let hl = u32_at(b, 0)? as usize;
        let dl = u32_at(b, 68)? as usize;
        if hl > HOSTNAME_MAX || dl > USERDATA_MAX {
            return Err(DecodeError::Invalid);
        }
        let mut c = ConfigIn::default();
        c.hostname.copy_from_slice(&b[4..68]);
        c.data.copy_from_slice(&b[72..]);
        if c.hostname[hl..].iter().any(|&x| x != 0)
            || c.data[dl..].iter().any(|&x| x != 0)
            || !valid_hostname(&c.hostname[..hl])
        {
            return Err(DecodeError::Invalid);
        }
        c.hostname_len = hl as u32;
        c.data_len = dl as u32;
        Ok(c)
    }
}

fn valid_hostname(h: &[u8]) -> bool {
    h.iter()
        .all(|&c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.')
}

/// Result of `FV_CONFIG_READ`, version 1, [`Config::SIZE`] bytes: `version, size` (u32), `flags, vm_id`
/// (u32), `wall_secs` (u64), `entropy` (32 bytes), `ipv4` (4), `mac` (6) + 2 pad, `gateway` (4),
/// then the [`ConfigIn`]. The hypervisor fills `wall_secs` and `entropy` when the VM is created or
/// forked (never inherited from a snapshot), so every VM sees different entropy.
/// The network fields are reserved for forks with a NIC (zero until then).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Config {
    pub flags: u32,
    pub vm_id: u32,
    /// host wall clock (Unix seconds) at creation / fork
    pub wall_secs: u64,
    pub entropy: [u8; 32],
    pub ipv4: [u8; 4],
    pub mac: [u8; 6],
    pub gateway: [u8; 4],
    pub input: ConfigIn,
}

impl Config {
    pub const VERSION: u32 = 1;
    const INPUT_AT: usize = 8 + 4 + 4 + 8 + 32 + 4 + 8 + 4;
    pub const SIZE: usize = Self::INPUT_AT + ConfigIn::SIZE;
    /// the VM is a fork
    pub const F_FORK: u32 = 1;

    pub fn encode(&self, out: &mut [u8]) -> Result<(), DecodeError> {
        let mut p = put_header(out, Self::VERSION, Self::SIZE)?;
        p.u32(self.flags);
        p.u32(self.vm_id);
        p.u64(self.wall_secs);
        p.0[p.1..p.1 + 32].copy_from_slice(&self.entropy);
        p.1 += 32;
        p.0[p.1..p.1 + 4].copy_from_slice(&self.ipv4);
        p.1 += 4;
        p.0[p.1..p.1 + 6].copy_from_slice(&self.mac);
        p.0[p.1 + 6..p.1 + 8].fill(0);
        p.1 += 8;
        p.0[p.1..p.1 + 4].copy_from_slice(&self.gateway);
        p.1 += 4;
        debug_assert_eq!(p.1, Self::INPUT_AT);
        self.input.encode(&mut p.0[p.1..])
    }

    pub fn decode(b: &[u8]) -> Result<Config, DecodeError> {
        let mut g = get_header(b, Self::VERSION, Self::SIZE)?;
        let flags = g.u32()?;
        let vm_id = g.u32()?;
        let wall_secs = g.u64()?;
        let mut c = Config {
            flags,
            vm_id,
            wall_secs,
            ..Config::default()
        };
        let mut o = g.1;
        c.entropy.copy_from_slice(&b[o..o + 32]);
        o += 32;
        c.ipv4.copy_from_slice(&b[o..o + 4]);
        o += 4;
        c.mac.copy_from_slice(&b[o..o + 6]);
        o += 8;
        c.gateway.copy_from_slice(&b[o..o + 4]);
        o += 4;
        debug_assert_eq!(o, Self::INPUT_AT);
        c.input = ConfigIn::decode(&b[o..])?;
        Ok(c)
    }
}

/// `VM_FORK` argument, version 2, [`ForkSpec::SIZE`] bytes: `version, size` (u32), `flags` (u32),
/// `ipv4` (4), `mac` (6) + 2 bytes padding, the [`Owner`] of the fork (260 bytes), the [`ConfigIn`] of the
/// fork. With [`ForkSpec::F_NET`] the fork gets its own switch port bound to `mac` and `ipv4` (the template
/// must have a virtio-net device); the agent in the guest applies both from the configuration blob.
/// Step 4 of the fork plan adds disks.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ForkSpec {
    pub flags: u32,
    pub ipv4: [u8; 4],
    pub mac: [u8; 6],
    pub owner: Owner,
    pub config: ConfigIn,
}

impl ForkSpec {
    pub const VERSION: u32 = 2;
    /// the fork gets a NIC with `ipv4` and `mac`
    pub const F_NET: u32 = 1;
    const OWNER_AT: usize = 8 + 16;
    const CONFIG_AT: usize = Self::OWNER_AT + Owner::SIZE;
    pub const SIZE: usize = Self::CONFIG_AT + ConfigIn::SIZE;

    pub fn encode(&self, out: &mut [u8]) -> Result<(), DecodeError> {
        let p = put_header(out, Self::VERSION, Self::SIZE)?;
        let o = p.0;
        o[8..12].copy_from_slice(&self.flags.to_le_bytes());
        o[12..16].copy_from_slice(&self.ipv4);
        o[16..22].copy_from_slice(&self.mac);
        o[22..24].fill(0);
        self.owner.encode(&mut o[Self::OWNER_AT..])?;
        self.config.encode(&mut o[Self::CONFIG_AT..])
    }
    pub fn decode(b: &[u8]) -> Result<ForkSpec, DecodeError> {
        if u32_at(b, 0)? != Self::VERSION {
            return Err(DecodeError::Version);
        }
        if u32_at(b, 4)? as usize != Self::SIZE || b.len() < Self::SIZE {
            return Err(DecodeError::Short);
        }
        let flags = u32_at(b, 8)?;
        if flags & !Self::F_NET != 0 || b[22] != 0 || b[23] != 0 {
            return Err(DecodeError::Invalid);
        }
        let mut f = ForkSpec {
            flags,
            ..ForkSpec::default()
        };
        f.ipv4.copy_from_slice(&b[12..16]);
        f.mac.copy_from_slice(&b[16..22]);
        if flags & Self::F_NET == 0 && (f.ipv4 != [0; 4] || f.mac != [0; 6]) {
            return Err(DecodeError::Invalid);
        }
        f.owner = Owner::decode(&b[Self::OWNER_AT..Self::CONFIG_AT])?;
        f.config = ConfigIn::decode(&b[Self::CONFIG_AT..])?;
        Ok(f)
    }
}

/// `VM_CREATE` argument, version 4 (total [`VmSpec::SIZE`] bytes):
/// `version:u32, size:u32, mem_mib:u32, vcpus:u32, flags:u32, ipv4:[u8;4], mac:[u8;6], pad:u16,
/// blk_volume:u32, watchdog_ms:u32, kernel_img:u32, initramfs_img:u32, owner:Owner (260 bytes), config:ConfigIn, cmdline_len:u32,
/// cmdline:[u8;252]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmSpec {
    pub mem_mib: u32,
    pub vcpus: u32,
    pub flags: u32,
    /// worker IPv4 address with `F_NET`, chosen by the management VM (ADR-033)
    pub ipv4: [u8; 4],
    pub mac: [u8; 6],
    pub blk_volume: u32,
    pub watchdog_ms: u32,
    /// sealed images ([`Nr::ImgCreate`]) the VM boots from; 0 = none (the VM cannot be started)
    pub kernel_img: u32,
    pub initramfs_img: u32,
    /// the owner's blob, set atomically with the creation
    pub owner: Owner,
    /// host name and user data for the guest's configuration blob
    pub config: ConfigIn,
    pub cmdline_len: u32,
    pub cmdline: [u8; CMDLINE_MAX],
}

impl VmSpec {
    pub const VERSION: u32 = 4;
    const OWNER_AT: usize = 48;
    const CONFIG_AT: usize = Self::OWNER_AT + Owner::SIZE;
    const CMDLINE_AT: usize = Self::CONFIG_AT + ConfigIn::SIZE;
    pub const SIZE: usize = Self::CMDLINE_AT + 4 + CMDLINE_MAX - 4;
    /// virtio-net port on the vswitch
    pub const F_NET: u32 = 1;
    /// 16550 console instead of virtio-console
    pub const F_UART: u32 = 2;
    /// read-only test disk
    pub const F_BLK_TEST: u32 = 4;

    pub fn new(mem_mib: u32, vcpus: u32, flags: u32, cmdline: &str) -> VmSpec {
        let mut s = VmSpec {
            mem_mib,
            vcpus,
            flags,
            ipv4: [0; 4],
            mac: [0; 6],
            blk_volume: 0,
            watchdog_ms: 0,
            kernel_img: 0,
            initramfs_img: 0,
            owner: Owner::default(),
            config: ConfigIn::default(),
            cmdline_len: 0,
            cmdline: [0; CMDLINE_MAX],
        };
        // the encoded form has room for CMDLINE_MAX - 4 bytes (fuzz finding: used to be CMDLINE_MAX)
        let n = cmdline.len().min(CMDLINE_MAX - 4);
        s.cmdline[..n].copy_from_slice(&cmdline.as_bytes()[..n]);
        s.cmdline_len = n as u32;
        s
    }

    pub fn encode(&self, out: &mut [u8]) -> Result<(), DecodeError> {
        let o = out.get_mut(..Self::SIZE).ok_or(DecodeError::Short)?;
        o[0..4].copy_from_slice(&Self::VERSION.to_le_bytes());
        o[4..8].copy_from_slice(&(Self::SIZE as u32).to_le_bytes());
        o[8..12].copy_from_slice(&self.mem_mib.to_le_bytes());
        o[12..16].copy_from_slice(&self.vcpus.to_le_bytes());
        o[16..20].copy_from_slice(&self.flags.to_le_bytes());
        o[20..24].copy_from_slice(&self.ipv4);
        o[24..30].copy_from_slice(&self.mac);
        o[30..32].fill(0);
        o[32..36].copy_from_slice(&self.blk_volume.to_le_bytes());
        o[36..40].copy_from_slice(&self.watchdog_ms.to_le_bytes());
        o[40..44].copy_from_slice(&self.kernel_img.to_le_bytes());
        o[44..48].copy_from_slice(&self.initramfs_img.to_le_bytes());
        self.owner.encode(&mut o[Self::OWNER_AT..])?;
        self.config.encode(&mut o[Self::CONFIG_AT..])?;
        let c = Self::CMDLINE_AT;
        o[c..c + 4].copy_from_slice(&self.cmdline_len.to_le_bytes());
        o[c + 4..c + CMDLINE_MAX].copy_from_slice(&self.cmdline[..CMDLINE_MAX - 4]);
        Ok(())
    }

    /// Strict decoder for hostile input: length, version and every field range are checked.
    pub fn decode(b: &[u8]) -> Result<VmSpec, DecodeError> {
        if u32_at(b, 0)? != Self::VERSION {
            return Err(DecodeError::Version);
        }
        if u32_at(b, 4)? as usize != Self::SIZE || b.len() < Self::SIZE {
            return Err(DecodeError::Short);
        }
        let c = Self::CMDLINE_AT;
        let s = VmSpec {
            mem_mib: u32_at(b, 8)?,
            vcpus: u32_at(b, 12)?,
            flags: u32_at(b, 16)?,
            ipv4: [b[20], b[21], b[22], b[23]],
            mac: [b[24], b[25], b[26], b[27], b[28], b[29]],
            blk_volume: u32_at(b, 32)?,
            watchdog_ms: u32_at(b, 36)?,
            kernel_img: u32_at(b, 40)?,
            initramfs_img: u32_at(b, 44)?,
            owner: Owner::decode(&b[Self::OWNER_AT..Self::CONFIG_AT])?,
            config: ConfigIn::decode(&b[Self::CONFIG_AT..Self::CMDLINE_AT])?,
            cmdline_len: u32_at(b, c)?,
            cmdline: {
                let mut cl = [0u8; CMDLINE_MAX];
                cl[..CMDLINE_MAX - 4].copy_from_slice(&b[c + 4..c + CMDLINE_MAX]);
                cl
            },
        };
        if s.cmdline_len as usize > CMDLINE_MAX - 4 || s.flags & !7 != 0 {
            return Err(DecodeError::Invalid);
        }
        if s.mem_mib == 0 || s.vcpus == 0 {
            return Err(DecodeError::Invalid);
        }
        Ok(s)
    }

    /// The kernel command line (invalid UTF-8 is rejected).
    pub fn cmdline_str(&self) -> Result<&str, DecodeError> {
        core::str::from_utf8(&self.cmdline[..self.cmdline_len as usize])
            .map_err(|_| DecodeError::Invalid)
    }
}

/// Little-endian field writer/reader for the fixed-layout result structs.
struct Put<'a>(&'a mut [u8], usize);
impl Put<'_> {
    fn u32(&mut self, v: u32) {
        self.0[self.1..self.1 + 4].copy_from_slice(&v.to_le_bytes());
        self.1 += 4;
    }
    fn u64(&mut self, v: u64) {
        self.0[self.1..self.1 + 8].copy_from_slice(&v.to_le_bytes());
        self.1 += 8;
    }
}
struct Get<'a>(&'a [u8], usize);
impl Get<'_> {
    fn u32(&mut self) -> Result<u32, DecodeError> {
        let v = u32_at(self.0, self.1)?;
        self.1 += 4;
        Ok(v)
    }
    fn u64(&mut self) -> Result<u64, DecodeError> {
        let v = u64_at(self.0, self.1)?;
        self.1 += 8;
        Ok(v)
    }
}

/// Header of the result structs: `version:u32, size:u32`. The writer fills it; the reader checks
/// the version and that the buffer holds at least the fields it knows (`size` may grow when
/// fields are appended within the same version).
fn put_header(o: &mut [u8], version: u32, size: usize) -> Result<Put<'_>, DecodeError> {
    let o = o.get_mut(..size).ok_or(DecodeError::Short)?;
    let mut p = Put(o, 0);
    p.u32(version);
    p.u32(size as u32);
    Ok(p)
}
fn get_header(b: &[u8], version: u32, size: usize) -> Result<Get<'_>, DecodeError> {
    let mut g = Get(b, 0);
    if g.u32()? != version {
        return Err(DecodeError::Version);
    }
    if (g.u32()? as usize) < size || b.len() < size {
        return Err(DecodeError::Short);
    }
    Ok(g)
}

/// Memory a VM holds, in bytes (`VM_STATUS`). Groundwork for per-VM resource accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VmMem {
    /// guest RAM block from the pool (0 for a fork: it shares its template's RAM)
    pub ram: u64,
    /// private copy-on-write pages of a fork
    pub cow: u64,
    /// what the fork may copy at most (its promise, `fork_cow=` share of the template's RAM); 0 = not a fork
    pub cow_cap: u64,
    /// EPT page-table frames
    pub ept: u64,
    /// kernel + initramfs images a VM that was created but not started yet holds (sizes)
    pub staged: u64,
    /// host frames of the vCPUs (VMCS, I/O and MSR bitmaps)
    pub vcpu: u64,
    /// hypervisor heap charged to this VM (every allocation it caused, incl. headers)
    pub heap: u64,
    pub heap_peak: u64,
    /// soft heap limit; exceeding it stops the VM (`u64::MAX` = none)
    pub heap_limit: u64,
    pub heap_allocs: u64,
}

/// Longest image name and largest single `IMG_WRITE`.
pub const IMG_NAME_MAX: usize = 64;
pub const IMG_WRITE_MAX: usize = 1 << 20;

/// An image name: 1..=[`IMG_NAME_MAX`] printable ASCII characters without spaces and without `| / \\ % ? #` (it is
/// a path component of the API and is never percent-decoded).
pub fn img_name_ok(n: &[u8]) -> bool {
    !n.is_empty()
        && n.len() <= IMG_NAME_MAX
        && n.iter()
            .all(|&c| c.is_ascii_graphic() && !b"|/\\%?#".contains(&c))
}

/// `IMG_LIST` record, version 1, [`ImgStatus::SIZE`] bytes: `version, size` (u32), `id, state` (u32),
/// `size, written` (u64), `name_len` (u32), 4 bytes zero, the name (64 bytes, zero padded).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImgStatus {
    pub id: u32,
    /// [`ImgStatus::WRITING`] or [`ImgStatus::SEALED`]
    pub state: u32,
    pub size: u64,
    pub written: u64,
    pub name_len: u32,
    pub name: [u8; IMG_NAME_MAX],
}

impl ImgStatus {
    pub const VERSION: u32 = 1;
    pub const SIZE: usize = 8 + 8 + 16 + 8 + IMG_NAME_MAX;
    pub const WRITING: u32 = 0;
    pub const SEALED: u32 = 1;

    pub fn name_bytes(&self) -> &[u8] {
        &self.name[..(self.name_len as usize).min(IMG_NAME_MAX)]
    }

    pub fn encode(&self, out: &mut [u8]) -> Result<(), DecodeError> {
        let mut p = put_header(out, Self::VERSION, Self::SIZE)?;
        p.u32(self.id);
        p.u32(self.state);
        p.u64(self.size);
        p.u64(self.written);
        p.u32(self.name_len);
        p.u32(0);
        p.0[p.1..p.1 + IMG_NAME_MAX].copy_from_slice(&self.name);
        Ok(())
    }

    pub fn decode(b: &[u8]) -> Result<ImgStatus, DecodeError> {
        let mut g = get_header(b, Self::VERSION, Self::SIZE)?;
        let (id, state, size, written) = (g.u32()?, g.u32()?, g.u64()?, g.u64()?);
        let name_len = g.u32()?;
        let _pad = g.u32()?;
        if name_len as usize > IMG_NAME_MAX
            || state > Self::SEALED
            || written > size
            || (state == Self::SEALED && written != size)
        {
            return Err(DecodeError::Invalid);
        }
        let mut name = [0u8; IMG_NAME_MAX];
        name[..name_len as usize].copy_from_slice(&b[g.1..g.1 + name_len as usize]);
        Ok(ImgStatus {
            id,
            state,
            size,
            written,
            name_len,
            name,
        })
    }
}

/// `VM_STATUS` result (and one `VM_LIST` record), version 5, [`VmStatus::SIZE`] bytes:
/// `version, size, state, stop_reason, vm_id, vcpus, flags, owner_len` (u32 each), then
/// `exits, console_bytes, net_tx, net_rx, mem.ram, mem.cow, mem.cow_cap, mem.ept, mem.staged, mem.vcpu,
/// mem.heap, mem.heap_peak, mem.heap_limit, mem.heap_allocs` (u64 each), then the owner bytes
/// (256, zero padded).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VmStatus {
    pub state: u32,
    /// one of the `STOP_*` constants
    pub stop_reason: u32,
    pub vm_id: u32,
    pub vcpus: u32,
    /// bit 0: a snapshot exists and can be forked; bit 1: privileged (the management VM); bit 2: ready
    pub flags: u32,
    /// the owner's blob of the VM (see [`Owner`])
    pub owner: Owner,
    pub exits: u64,
    pub console_bytes: u64,
    pub net_tx: u64,
    pub net_rx: u64,
    pub mem: VmMem,
}

impl VmStatus {
    pub const VERSION: u32 = 5;
    pub const SIZE: usize = 144 + OWNER_MAX;
    pub const FLAG_SNAPSHOT: u32 = 1;
    pub const FLAG_PRIVILEGED: u32 = 2;
    /// the guest reported `FV_STATE(READY)` (its agent applied the configuration)
    pub const FLAG_READY: u32 = 4;

    pub fn encode(&self, out: &mut [u8]) -> Result<(), DecodeError> {
        let mut p = put_header(out, Self::VERSION, Self::SIZE)?;
        p.u32(self.state);
        p.u32(self.stop_reason);
        p.u32(self.vm_id);
        p.u32(self.vcpus);
        p.u32(self.flags);
        p.u32(self.owner.len);
        p.u64(self.exits);
        p.u64(self.console_bytes);
        p.u64(self.net_tx);
        p.u64(self.net_rx);
        p.u64(self.mem.ram);
        p.u64(self.mem.cow);
        p.u64(self.mem.cow_cap);
        p.u64(self.mem.ept);
        p.u64(self.mem.staged);
        p.u64(self.mem.vcpu);
        p.u64(self.mem.heap);
        p.u64(self.mem.heap_peak);
        p.u64(self.mem.heap_limit);
        p.u64(self.mem.heap_allocs);
        p.0[p.1..p.1 + OWNER_MAX].copy_from_slice(&self.owner.bytes);
        p.1 += OWNER_MAX;
        debug_assert_eq!(p.1, Self::SIZE);
        Ok(())
    }
    pub fn decode(b: &[u8]) -> Result<VmStatus, DecodeError> {
        let mut g = get_header(b, Self::VERSION, Self::SIZE)?;
        let state = g.u32()?;
        let stop_reason = g.u32()?;
        let vm_id = g.u32()?;
        let vcpus = g.u32()?;
        let flags = g.u32()?;
        let owner_len = g.u32()?;
        if owner_len as usize > OWNER_MAX {
            return Err(DecodeError::Invalid);
        }
        let (exits, console_bytes, net_tx, net_rx) = (g.u64()?, g.u64()?, g.u64()?, g.u64()?);
        let mem = VmMem {
            ram: g.u64()?,
            cow: g.u64()?,
            cow_cap: g.u64()?,
            ept: g.u64()?,
            staged: g.u64()?,
            vcpu: g.u64()?,
            heap: g.u64()?,
            heap_peak: g.u64()?,
            heap_limit: g.u64()?,
            heap_allocs: g.u64()?,
        };
        let mut owner = Owner {
            len: owner_len,
            bytes: [0; OWNER_MAX],
        };
        owner.bytes.copy_from_slice(&b[g.1..g.1 + OWNER_MAX]);
        owner.bytes[owner_len as usize..].fill(0);
        Ok(VmStatus {
            state,
            stop_reason,
            vm_id,
            vcpus,
            flags,
            owner,
            exits,
            console_bytes,
            net_tx,
            net_rx,
            mem,
        })
    }
}
/// `HV_STATS` result, version 3, [`HvStats::SIZE`] bytes: `version, size, vms, cpus` (u32 each),
/// then `uptime_ms, pool_total, pool_free, heap_total, heap_used, heap_allocs, heap_hv,
/// accounts_live, accounts_draining, net_forwarded, net_spoofed, net_dropped, hypercalls,
/// pool_committed, cow_pool, cow_used, pool_extents` (u64 each). Sizes are in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HvStats {
    pub vms: u32,
    pub cpus: u32,
    pub uptime_ms: u64,
    /// guest RAM pool (2 MiB blocks)
    pub pool_total: u64,
    pub pool_free: u64,
    /// hypervisor heap: size, bytes in live allocations, number of live allocations
    pub heap_total: u64,
    pub heap_used: u64,
    pub heap_allocs: u64,
    /// heap charged to the hypervisor itself (not to any VM)
    pub heap_hv: u64,
    /// VM heap accounts in use, and those of destroyed VMs that still hold memory
    pub accounts_live: u64,
    pub accounts_draining: u64,
    pub net_forwarded: u64,
    pub net_spoofed: u64,
    pub net_dropped: u64,
    pub hypercalls: u64,
    /// copy-on-write memory promised to forks and not yet taken (bytes): not available to new VMs
    pub pool_committed: u64,
    /// pool memory held as copy-on-write chunks, and the part of it in use (bytes)
    pub cow_pool: u64,
    pub cow_used: u64,
    /// separate blocks the guest pool is made of
    pub pool_extents: u64,
}

impl HvStats {
    pub const VERSION: u32 = 3;
    pub const SIZE: usize = 152;
    pub fn encode(&self, out: &mut [u8]) -> Result<(), DecodeError> {
        let mut p = put_header(out, Self::VERSION, Self::SIZE)?;
        p.u32(self.vms);
        p.u32(self.cpus);
        p.u64(self.uptime_ms);
        p.u64(self.pool_total);
        p.u64(self.pool_free);
        p.u64(self.heap_total);
        p.u64(self.heap_used);
        p.u64(self.heap_allocs);
        p.u64(self.heap_hv);
        p.u64(self.accounts_live);
        p.u64(self.accounts_draining);
        p.u64(self.net_forwarded);
        p.u64(self.net_spoofed);
        p.u64(self.net_dropped);
        p.u64(self.hypercalls);
        p.u64(self.pool_committed);
        p.u64(self.cow_pool);
        p.u64(self.cow_used);
        p.u64(self.pool_extents);
        debug_assert_eq!(p.1, Self::SIZE);
        Ok(())
    }
    pub fn decode(b: &[u8]) -> Result<HvStats, DecodeError> {
        let mut g = get_header(b, Self::VERSION, Self::SIZE)?;
        Ok(HvStats {
            vms: g.u32()?,
            cpus: g.u32()?,
            uptime_ms: g.u64()?,
            pool_total: g.u64()?,
            pool_free: g.u64()?,
            heap_total: g.u64()?,
            heap_used: g.u64()?,
            heap_allocs: g.u64()?,
            heap_hv: g.u64()?,
            accounts_live: g.u64()?,
            accounts_draining: g.u64()?,
            net_forwarded: g.u64()?,
            net_spoofed: g.u64()?,
            net_dropped: g.u64()?,
            hypercalls: g.u64()?,
            pool_committed: g.u64()?,
            cow_pool: g.u64()?,
            cow_used: g.u64()?,
            pool_extents: g.u64()?,
        })
    }
}

/// Inline-asm VMCALL wrapper for userspace (`fvctl`) and kernels, x86-64 only.
#[cfg(all(feature = "std", target_arch = "x86_64"))]
pub mod call {
    use super::*;

    /// Issue a hypercall. `RBX` cannot be named as an asm operand, so it is swapped through a
    /// scratch register.
    ///
    /// # Safety
    /// Only meaningful inside a Ferrovisor guest; elsewhere VMCALL raises #UD.
    pub unsafe fn raw(nr: Nr, a: [u64; 4]) -> u64 {
        let mut rax = encode_rax(nr);
        // SAFETY: caller contract; register clobbers are declared.
        unsafe {
            core::arch::asm!(
                "xchg {b}, rbx",
                "vmcall",
                "xchg {b}, rbx",
                b = inout(reg) a[0] => _,
                inout("rax") rax,
                in("rcx") a[1],
                in("rdx") a[2],
                in("rsi") a[3],
                options(nostack),
            );
        }
        rax
    }
}

/// The hypercall device `/dev/fvhv` (ADR-037): the hypervisor accepts hypercalls
/// only from CPL 0, so user space asks the guest kernel's driver (`guest/kernel/fvhv/fvhv.c`).
pub mod dev {
    use super::Nr;

    /// `struct fvhv_call` of the driver (72 bytes).
    #[repr(C)]
    #[derive(Debug, Default, Clone, Copy)]
    pub struct Call {
        pub nr: u64,
        pub a: [u64; 4],
        pub buf: u64,
        pub buf_len: u64,
        pub buf_arg: u32,
        pub flags: u32,
        pub ret: i64,
    }

    /// Copy the buffer to the hypervisor before the call / back after it.
    pub const IN: u32 = 1;
    pub const OUT: u32 = 2;

    /// `_IOWR('F', 1, struct fvhv_call)`.
    pub const IOC_CALL: u64 =
        (3 << 30) | ((core::mem::size_of::<Call>() as u64) << 16) | (0x46 << 8) | 1;

    pub const PATH: &str = "/dev/fvhv";

    /// A call without a buffer.
    pub fn plain(nr: Nr, a: [u64; 4]) -> Call {
        Call {
            nr: nr as u64,
            a,
            ..Call::default()
        }
    }

    /// A call whose argument `arg` is the guest-physical address of `len` bytes at `ptr`.
    pub fn with_buf(nr: Nr, a: [u64; 4], arg: u32, ptr: *const u8, len: usize, flags: u32) -> Call {
        Call {
            nr: nr as u64,
            a,
            buf: ptr as u64,
            buf_len: len as u64,
            buf_arg: arg,
            flags,
            ret: 0,
        }
    }

    /// `ioctl(fd, IOC_CALL, c)`: `Ok(RAX of the hypercall)` or the negative errno of the ioctl.
    ///
    /// # Safety
    /// `fd` is an open `/dev/fvhv`; `c.buf .. c.buf + c.buf_len` is valid for the flags given.
    #[cfg(target_arch = "x86_64")]
    pub unsafe fn ioctl(fd: i32, c: &mut Call) -> Result<u64, i64> {
        let r: i64;
        // SAFETY: Linux x86-64 syscall ABI (ioctl = 16); `c` lives across the call.
        unsafe {
            core::arch::asm!(
                "syscall",
                inlateout("rax") 16i64 => r,
                in("rdi") fd as i64,
                in("rsi") IOC_CALL,
                in("rdx") c as *mut Call as u64,
                lateout("rcx") _,
                lateout("r11") _,
                options(nostack),
            );
        }
        if r < 0 {
            Err(r)
        } else {
            Ok(c.ret as u64)
        }
    }
}

#[cfg(test)]
extern crate std as test_std;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rax_encoding() {
        assert_eq!(decode_rax(encode_rax(Nr::VmCreate)), Some(0x10));
        assert_eq!(decode_rax(0x4655_0001), None);
        assert_eq!(decode_rax(0x1_4656_0001), None);
        assert_eq!(Nr::from_u32(0x15), Some(Nr::VmStatus));
        assert_eq!(Nr::from_u32(0x99), None);
        assert!(Nr::VmStart.privileged());
        assert!(!Nr::Version.privileged());
    }

    #[test]
    fn errno_roundtrip() {
        for e in [
            Errno::Perm,
            Errno::NoEnt,
            Errno::Inval,
            Errno::NoSys,
            Errno::Busy,
        ] {
            assert_eq!(Errno::from_ret(e.ret()), Some(e));
        }
        assert_eq!(Errno::from_ret(0), None);
    }

    #[test]
    fn vmspec_roundtrip_and_hostile_input() {
        let s = VmSpec::new(128, 2, VmSpec::F_NET, "console=hvc0 quiet");
        let mut buf = [0u8; VmSpec::SIZE];
        s.encode(&mut buf).unwrap();
        let d = VmSpec::decode(&buf).unwrap();
        assert_eq!(d.mem_mib, 128);
        assert_eq!(d.cmdline_str().unwrap(), "console=hvc0 quiet");
        // wrong version, short buffer, bad flags/lengths
        let mut bad = buf;
        bad[0] = 9;
        assert_eq!(VmSpec::decode(&bad), Err(DecodeError::Version));
        assert_eq!(VmSpec::decode(&buf[..100]), Err(DecodeError::Short));
        let mut bad = buf;
        bad[16] = 0x80;
        assert_eq!(VmSpec::decode(&bad), Err(DecodeError::Invalid));
        let mut bad = buf;
        bad[VmSpec::CMDLINE_AT..VmSpec::CMDLINE_AT + 4].copy_from_slice(&1000u32.to_le_bytes());
        assert_eq!(VmSpec::decode(&bad), Err(DecodeError::Invalid));
        // an owner length beyond the blob is rejected
        let mut bad = buf;
        bad[VmSpec::OWNER_AT..VmSpec::OWNER_AT + 4].copy_from_slice(&257u32.to_le_bytes());
        assert_eq!(VmSpec::decode(&bad), Err(DecodeError::Invalid));
        let mut bad = buf;
        bad[8..12].fill(0);
        assert_eq!(VmSpec::decode(&bad), Err(DecodeError::Invalid));
        // an over-long command line is truncated to what the wire format carries, still decodable
        let long = VmSpec::new(64, 1, 0, &"x".repeat(1000));
        let mut lb = [0u8; VmSpec::SIZE];
        long.encode(&mut lb).unwrap();
        assert_eq!(
            VmSpec::decode(&lb).unwrap().cmdline_len as usize,
            CMDLINE_MAX - 4
        );
        // non-UTF-8 command line is rejected, not a panic
        let mut s2 = s.clone();
        s2.cmdline[0] = 0xFF;
        assert!(s2.cmdline_str().is_err());
    }

    #[test]
    fn image_status_and_names() {
        let mut name = [0u8; IMG_NAME_MAX];
        name[..4].copy_from_slice(b"base");
        let st = ImgStatus {
            id: 7,
            state: ImgStatus::SEALED,
            size: 4096,
            written: 4096,
            name_len: 4,
            name,
        };
        let mut b = [0u8; ImgStatus::SIZE];
        st.encode(&mut b).unwrap();
        assert_eq!(ImgStatus::decode(&b).unwrap(), st);
        assert_eq!(st.name_bytes(), b"base");
        // hostile: sealed but not fully written, written beyond size, long name, wrong version, short
        for (at, v) in [(16usize, 1u8), (24, 99), (32, 200), (0, 9)] {
            let mut bad = b;
            bad[at] = v;
            assert!(ImgStatus::decode(&bad).is_err(), "byte {at}");
        }
        assert!(ImgStatus::decode(&b[..ImgStatus::SIZE - 1]).is_err());
        assert!(img_name_ok(b"worker-vmlinux.1"));
        for bad in [
            &b""[..],
            b"a b",
            b"a|b",
            b"a/b",
            b"a%b",
            b"a?b",
            b"a#b",
            b"a\\b",
            b"\xff",
            &[b'x'; 65][..],
            b"\n",
        ] {
            assert!(!img_name_ok(bad));
        }
        assert_eq!(Nr::from_u32(0x50), Some(Nr::ImgCreate));
        assert!(Nr::ImgWrite.privileged() && Nr::from_u32(0x11).is_none());
    }

    #[test]
    fn owner_blob_roundtrips_in_spec_and_status() {
        let blob = [0xA5u8; OWNER_MAX];
        let mut s = VmSpec::new(64, 1, VmSpec::F_NET, "x");
        s.owner = Owner::new(&blob).unwrap();
        let mut b = [0u8; VmSpec::SIZE];
        s.encode(&mut b).unwrap();
        let d = VmSpec::decode(&b).unwrap();
        assert_eq!(d.owner.as_bytes(), &blob[..]);
        assert_eq!(d, s);
        // empty blob
        let s0 = VmSpec::new(64, 1, 0, "");
        s0.encode(&mut b).unwrap();
        assert_eq!(VmSpec::decode(&b).unwrap().owner.as_bytes(), b"");
        // too long for the wire format: refused at construction, never truncated silently
        assert!(Owner::new(&[0u8; OWNER_MAX + 1]).is_none());
        // the stand-alone form used by VM_FORK
        let o = Owner::new(b"hello").unwrap();
        let mut ob = [0u8; Owner::SIZE];
        o.encode(&mut ob).unwrap();
        assert_eq!(Owner::decode(&ob).unwrap(), o);
        assert_eq!(Owner::decode(&ob[..10]), Err(DecodeError::Short));
        ob[..4].copy_from_slice(&300u32.to_le_bytes());
        assert_eq!(Owner::decode(&ob), Err(DecodeError::Invalid));
        // bytes beyond `len` are not trusted: decoding makes the value canonical
        let mut ob = [0u8; Owner::SIZE];
        ob[..4].copy_from_slice(&2u32.to_le_bytes());
        ob[4..].fill(7);
        let o = Owner::decode(&ob).unwrap();
        assert_eq!(o.as_bytes(), &[7, 7]);
        assert!(o.bytes[2..].iter().all(|&b| b == 0));
        // status: owner_len > 256 is invalid
        let mut sb = [0u8; VmStatus::SIZE];
        VmStatus::default().encode(&mut sb).unwrap();
        sb[28..32].copy_from_slice(&999u32.to_le_bytes());
        assert_eq!(VmStatus::decode(&sb), Err(DecodeError::Invalid));
    }

    #[test]
    fn new_calls_are_privileged_and_numbered() {
        assert_eq!(Nr::from_u32(0x19), Some(Nr::VmList));
        assert_eq!(Nr::from_u32(0x23), Some(Nr::HvRestartMgmt));
        assert!(Nr::VmList.privileged() && Nr::HvRestartMgmt.privileged());
        assert_eq!(Nr::from_u32(0x24), Some(Nr::HvHeartbeat));
        assert!(Nr::HvHeartbeat.privileged());
        assert_eq!(ABI_VERSION >> 16, 5);
        assert_eq!(ABI_VERSION & 0xFFFF, 2);
    }

    #[test]
    fn status_and_stats_roundtrip() {
        let st = VmStatus {
            state: STATE_RUNNING,
            stop_reason: 1,
            vm_id: 5,
            vcpus: 2,
            flags: VmStatus::FLAG_SNAPSHOT | VmStatus::FLAG_PRIVILEGED,
            owner: Owner::new(b"FV1|w1|allow|10.200.0.2").unwrap(),
            exits: 99,
            console_bytes: 7,
            net_tx: 3,
            net_rx: 4,
            mem: VmMem {
                ram: 128 << 20,
                cow: 4096,
                cow_cap: 8192,
                ept: 3 * 4096,
                staged: 10,
                vcpu: 4 * 4096,
                heap: 5000,
                heap_peak: 6000,
                heap_limit: 1 << 20,
                heap_allocs: 42,
            },
        };
        let mut b = [0u8; VmStatus::SIZE];
        st.encode(&mut b).unwrap();
        assert_eq!(VmStatus::decode(&b).unwrap(), st);
        assert!(st.encode(&mut b[..10]).is_err());
        let h = HvStats {
            vms: 2,
            cpus: 4,
            uptime_ms: 1234,
            pool_total: 100 << 20,
            pool_free: 50 << 20,
            heap_total: 64 << 20,
            heap_used: 90_000,
            heap_allocs: 159,
            heap_hv: 40_000,
            pool_committed: 32 << 20,
            cow_pool: 4 << 20,
            cow_used: 1 << 20,
            pool_extents: 3,
            accounts_live: 3,
            accounts_draining: 1,
            net_forwarded: 1,
            net_spoofed: 2,
            net_dropped: 3,
            hypercalls: 4,
        };
        let mut b = [0u8; HvStats::SIZE];
        h.encode(&mut b).unwrap();
        assert_eq!(HvStats::decode(&b).unwrap(), h);
    }

    #[test]
    fn status_and_stats_reject_bad_headers() {
        let mut b = [0u8; VmStatus::SIZE];
        VmStatus::default().encode(&mut b).unwrap();
        // truncated buffer, too small a size field, wrong version
        assert_eq!(
            VmStatus::decode(&b[..VmStatus::SIZE - 1]),
            Err(DecodeError::Short)
        );
        let mut s = b;
        s[4..8].copy_from_slice(&(VmStatus::SIZE as u32 - 8).to_le_bytes());
        assert_eq!(VmStatus::decode(&s), Err(DecodeError::Short));
        let mut v = b;
        v[0] = 1;
        assert_eq!(VmStatus::decode(&v), Err(DecodeError::Version));
        // a larger size from a newer writer of the same version is fine
        let mut big = [0u8; VmStatus::SIZE + 16];
        big[..VmStatus::SIZE].copy_from_slice(&b);
        big[4..8].copy_from_slice(&(VmStatus::SIZE as u32 + 16).to_le_bytes());
        assert!(VmStatus::decode(&big).is_ok());

        let mut h = [0u8; HvStats::SIZE];
        HvStats::default().encode(&mut h).unwrap();
        assert_eq!(HvStats::decode(&h[..40]), Err(DecodeError::Short));
        h[0] = 1;
        assert_eq!(HvStats::decode(&h), Err(DecodeError::Version));
    }

    #[test]
    fn device_abi_matches_the_driver() {
        assert_eq!(core::mem::size_of::<dev::Call>(), 72);
        assert_eq!(dev::IOC_CALL, 0xC048_4601);
    }

    #[test]
    fn errno_from_any_return_value() {
        // fuzz finding: i64::MIN as a result value overflowed the negation
        assert_eq!(Errno::from_ret(i64::MIN as u64), None);
        assert_eq!(Errno::from_ret(Errno::Busy.ret()), Some(Errno::Busy));
        assert_eq!(Errno::from_ret(0), None);
    }

    #[test]
    fn config_roundtrips_and_rejects_hostile_input() {
        let input = ConfigIn::new("fork-7.ci", b"cmd=echo hi\nTOKEN=x").unwrap();
        let c = Config {
            flags: Config::F_FORK,
            vm_id: 7,
            wall_secs: 1_800_000_000,
            entropy: [0xA5; 32],
            ipv4: [10, 0, 0, 9],
            mac: [2, 0, 0, 0, 0, 9],
            gateway: [10, 0, 0, 1],
            input,
        };
        let mut b = [0u8; Config::SIZE];
        c.encode(&mut b).unwrap();
        assert_eq!(Config::decode(&b).unwrap(), c);
        assert_eq!(
            Config::decode(&b[..Config::SIZE - 1]),
            Err(DecodeError::Short)
        );
        let mut bad = b;
        bad[0] = 9;
        assert_eq!(Config::decode(&bad), Err(DecodeError::Version));
        // hostname length beyond the field, garbage after the data, bad host name characters
        let at = Config::INPUT_AT;
        let mut bad = b;
        bad[at..at + 4].copy_from_slice(&64u32.to_le_bytes());
        assert_eq!(Config::decode(&bad), Err(DecodeError::Invalid));
        let mut bad = b;
        bad[Config::SIZE - 1] = 1;
        assert_eq!(Config::decode(&bad), Err(DecodeError::Invalid));
        let mut bad = b;
        bad[at + 4] = b' ';
        assert_eq!(Config::decode(&bad), Err(DecodeError::Invalid));
    }

    #[test]
    fn config_in_limits() {
        assert!(ConfigIn::new("a b", b"").is_none());
        assert!(ConfigIn::new(&"h".repeat(HOSTNAME_MAX + 1), b"").is_none());
        assert!(ConfigIn::new("h", &[0u8; USERDATA_MAX + 1]).is_none());
        assert!(ConfigIn::new(&"h".repeat(HOSTNAME_MAX), &[1u8; USERDATA_MAX]).is_some());
        assert_eq!(ConfigIn::default().hostname_bytes(), b"");
    }

    #[test]
    fn fork_spec_and_status_ready_flag() {
        let fs = ForkSpec {
            flags: ForkSpec::F_NET,
            ipv4: [10, 200, 0, 9],
            mac: [2, 0x46, 0x56, 1, 0, 9],
            owner: Owner::new(b"FV1|f|all|").unwrap(),
            config: ConfigIn::new("f1", b"x").unwrap(),
        };
        let mut b = [0u8; ForkSpec::SIZE];
        fs.encode(&mut b).unwrap();
        assert_eq!(ForkSpec::decode(&b).unwrap(), fs);
        let mut bad = b;
        bad[4] ^= 1;
        assert!(ForkSpec::decode(&bad).is_err());
        assert!(ForkSpec::decode(&b[..ForkSpec::SIZE - 1]).is_err());
        // unknown flags, padding, and an address without F_NET are refused
        let mut bad = b;
        bad[8] = 2;
        assert!(ForkSpec::decode(&bad).is_err());
        let mut bad = b;
        bad[23] = 1;
        assert!(ForkSpec::decode(&bad).is_err());
        let mut bad = b;
        bad[8] = 0;
        assert!(ForkSpec::decode(&bad).is_err());
        bad[12..22].fill(0);
        assert!(ForkSpec::decode(&bad).is_ok());
        let mut spec = VmSpec::new(64, 1, 0, "x");
        spec.config = fs.config;
        let mut sb = [0u8; VmSpec::SIZE];
        spec.encode(&mut sb).unwrap();
        assert_eq!(VmSpec::decode(&sb).unwrap().config, fs.config);
        let st = VmStatus {
            flags: VmStatus::FLAG_READY | VmStatus::FLAG_SNAPSHOT,
            ..VmStatus::default()
        };
        let mut b = [0u8; VmStatus::SIZE];
        st.encode(&mut b).unwrap();
        assert_eq!(VmStatus::decode(&b).unwrap(), st);
        assert!(!Nr::ConfigRead.privileged() && !Nr::State.privileged());
        assert_eq!(Nr::from_u32(4), Some(Nr::ConfigRead));
    }
}
