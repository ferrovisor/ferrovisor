//! Hypervisor boot arguments (`key=value` list) from UEFI LoadOptions (UCS-2) or `\fv.cfg`.
//! Keys: `scenario`, `log`, `serial` (`0x3f8` | `none`), `vtd` (`off`: leave the IOMMU alone), `display` (`fb`: log to the UEFI GOP
//! framebuffer, for machines without serial). Unknown keys are kept out but
//! reported through the `unknown` counter and `bad_keys` so typos are visible.

pub const MAX_ARGS_BYTES: usize = 512;

/// Fixed-capacity ASCII string (no heap needed this early).
#[derive(Clone, Copy)]
pub struct ArrayStr<const N: usize> {
    buf: [u8; N],
    len: usize,
}
impl<const N: usize> ArrayStr<N> {
    pub const fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }
    pub fn set(&mut self, s: &str) -> bool {
        if s.len() > N {
            return false;
        }
        self.buf[..s.len()].copy_from_slice(s.as_bytes());
        self.len = s.len();
        true
    }
    pub fn as_str(&self) -> &str {
        // only ASCII is ever stored (`set` takes &str that came from ASCII-filtered input)
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}
impl<const N: usize> Default for ArrayStr<N> {
    fn default() -> Self {
        Self::new()
    }
}
impl<const N: usize> core::fmt::Debug for ArrayStr<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:?}", self.as_str())
    }
}

/// An IPv4 network `a.b.c.d/len`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    pub addr: [u8; 4],
    pub len: u8,
}

impl Cidr {
    /// Strict `a.b.c.d/len` (len 0..=32): digits, dots and one slash only, so a value can be
    /// passed on to the management VM's kernel command line as is.
    pub fn parse(s: &str) -> Option<Cidr> {
        let (ip, len) = s.split_once('/')?;
        let len: u8 = parse_dec(len)?.try_into().ok()?;
        if len > 32 {
            return None;
        }
        let mut addr = [0u8; 4];
        let mut parts = ip.split('.');
        for b in addr.iter_mut() {
            *b = parse_dec(parts.next()?)?.try_into().ok()?;
        }
        parts.next().is_none().then_some(Cidr { addr, len })
    }
}

impl core::fmt::Display for Cidr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let [a, b, c, d] = self.addr;
        write!(f, "{a}.{b}.{c}.{d}/{}", self.len)
    }
}

fn parse_dec(s: &str) -> Option<u32> {
    if s.is_empty() || s.len() > 3 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// `mgmt_admin=CIDR[,CIDR...]` (may repeat; the lists accumulate): who may use the management
/// API on the uplink (ADR-031). Empty = not configured.
#[derive(Clone, Copy, Debug, Default)]
pub struct AdminList {
    pub nets: [Option<Cidr>; AdminList::MAX],
}

impl AdminList {
    pub const MAX: usize = 8;

    pub fn is_empty(&self) -> bool {
        self.nets.iter().all(|n| n.is_none())
    }

    pub fn iter(&self) -> impl Iterator<Item = Cidr> + '_ {
        self.nets.iter().flatten().copied()
    }

    /// Add every CIDR of a comma-separated list; false (nothing added) if any entry is invalid
    /// or the list would overflow.
    pub fn add_list(&mut self, v: &str) -> bool {
        let mut next = *self;
        for item in v.split(',') {
            let Some(c) = Cidr::parse(item) else {
                return false;
            };
            let Some(slot) = next.nets.iter_mut().find(|n| n.is_none()) else {
                return false;
            };
            *slot = Some(c);
        }
        *self = next;
        true
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SerialCfg {
    Default,
    Port(u16),
    None,
}

/// `ring=`: where the RAM log ring lives (it can survive a warm reset; see `fv-logring`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingCfg {
    /// built-in default address (falls back to any free pages)
    Default,
    Off,
    Addr(u64),
}

#[derive(Clone, Copy, Debug)]
pub struct BootArgs {
    pub scenario: Option<ArrayStr<64>>,
    pub log: Option<ArrayStr<16>>,
    pub serial: SerialCfg,
    /// `display=fb`: mirror the log on the GOP framebuffer (also after ExitBootServices)
    pub fb: bool,
    /// `vtd=off`: skip VT-d initialisation (bring-up of machines with real DMAR tables)
    pub vtd_off: bool,
    /// `vtd=trace`: VT-d init announces and pauses before every step (bare-metal bring-up)
    pub vtd_trace: bool,
    /// `vtd=flush`: write every VT-d table update back to RAM (CLFLUSH) even if the unit reports coherent
    /// table walks (ECAP.C = 1), so QEMU, whose IOMMU is coherent, runs the bare-metal path
    pub vtd_flush: bool,
    /// `pci=census`: log every PCI function with its command/MSI/MSI-X state at boot
    pub pci_census: bool,
    /// `pci=noquirks` (tests): no device-specific resets (`fv_drivers::pci_quirks`), so a passthrough
    /// device without FLR or bus reset must pass the verified D3hot->D0 reset or the hypervisor panics
    pub pci_noquirks: bool,
    /// `pci=noaspm`: before a NIC is passed through, switch off ASPM and the L1 substates on it and
    /// on every bridge above it (the guest cannot change the link state of its virtual bus)
    pub pci_noaspm: bool,
    /// `hold=N`: hw_mgmt keeps the VMs running N seconds after success and then exits (QEMU
    /// tests); absent = run until power-off
    pub hold_s: Option<u32>,
    /// `soak=N`: hw_soak / soak scenarios loop for N seconds (absent: scenario default)
    pub soak_s: Option<u32>,
    pub ring: RingCfg,
    /// `reset=N`: reboot the machine N seconds after the scenario ended or the hypervisor panicked
    /// (default: halt forever, the screen stays readable)
    pub reset_s: Option<u32>,
    /// `wdt=N`: software watchdog; any CPU that makes no scheduler progress for N seconds makes
    /// another CPU log the fact and reset the machine (absent = off)
    pub wdt_s: Option<u32>,
    /// `mgmtnet=reset`: when the management VM has no working uplink 90 s after its launch (`FV-MGMT-NET`), the machine
    /// resets itself so that the next boot can read the log of this one from the RAM ring (lab diagnosis, hw_prod)
    pub mgmt_net_reset: bool,
    /// `mgmt_boot_timeout=S`: a management VM whose daemon has sent no first heartbeat S seconds after the VM's launch
    /// hangs (kernel, init or daemon start) and is relaunched (`FV-MGMT-HANG`); 0 = no deadline (absent = 300)
    pub mgmt_boot_timeout_s: Option<u32>,
    /// `gate=hw`: timing scenarios enforce the bare-metal pass/fail limits (FV-GATE lines)
    pub gate: bool,
    /// `nvme_serial=S`: serial number of the disk the (destructive) NVMe scenarios may use; set by the lab
    /// controller after it identified the disk and found it on its allowlist
    pub nvme_serial: Option<ArrayStr<32>>,
    /// `pci=quiesce`: census, and switch off MSI/MSI-X that firmware left enabled
    pub pci_quiesce: bool,
    /// test hook: number of CPUs the scenario must find online
    pub expect_cpus: Option<u32>,
    /// `smt=on`: also start the sibling hyper-threads (default off: ADR-038)
    pub smt: bool,
    /// `ucode_min=0x..`: operator microcode floor (revision); below it the boot log warns
    pub ucode_min: Option<u32>,
    /// `ucode=strict`: refuse to run when the microcode floor or a mitigation is missing
    pub ucode_strict: bool,
    /// `mgmt_admin=`: sources allowed to use the management API on the uplink
    pub mgmt_admin: AdminList,
    /// `mgmt_token=<64 hex digits>`: SHA-256 of the bearer token clients of the management API must send (ADR-049)
    pub mgmt_token: Option<ArrayStr<64>>,
    /// `mgmt_mem=MiB`, `mgmt_vcpus=N`, `heap=MiB`, `boot_wait=S`: raw values; `config::resolve` validates them
    pub mgmt_mem: Option<u64>,
    pub mgmt_vcpus: Option<u64>,
    pub heap_mib: Option<u64>,
    /// `pool=MiB|auto`: guest page pool size (`None` = everything but a reserve for the hypervisor's frames)
    pub pool_mib: Option<u64>,
    /// `fork_cow=PCT`: share of a template's RAM that each fork may copy (copy-on-write budget)
    pub fork_cow_pct: Option<u32>,
    /// `guest_low=MiB`: guest RAM above this goes above the 4 GiB MMIO hole (ADR-045)
    pub guest_low_mib: Option<u64>,
    /// `guest_seg_max=MiB` (tests): build every VM's RAM from host runs of at most this size
    pub guest_seg_max_mib: Option<u64>,
    /// `pool_scrub=on|off` (tests): idle pCPUs zero dirty pool pages in the background (default on)
    pub pool_scrub: Option<bool>,
    /// `vm_create_stall_s=S` (tests): every `VM_CREATE` first keeps its caller's vCPU this long in the hypervisor
    pub vm_create_stall_s: Option<u32>,
    /// `mgmt_pause_s=S` (tests): pause of the supervisor after five failures of the management VM (default 600)
    pub mgmt_pause_s: Option<u32>,
    pub boot_wait: Option<u32>,
    /// `crash_limit=N`: consecutive host crashes after which the next boot is a safe-mode boot (0 = never)
    pub crash_limit: Option<u32>,
    /// `healthy_s=S`: seconds the management VM must run before the boot counts as healthy (clears the crash counter)
    pub healthy_s: Option<u32>,
    /// `mgmt_nic=first|none|bus:dev.fn`
    pub mgmt_nic: Option<NicArg>,
    /// `on_panic=reset|halt`
    pub on_panic: Option<OnPanic>,
    /// number of unrecognised keys and invalid values
    pub unknown: u32,
    /// their key names (space separated, as far as they fit)
    pub bad_keys: ArrayStr<96>,
}

/// `mgmt_nic=`: which NIC goes to the management VM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NicArg {
    /// the first Ethernet controller (class 02:00)
    First,
    /// no NIC
    None,
    /// PCI function `bus:dev.fn` (segment 0, hex)
    At { bus: u8, dev: u8, func: u8 },
}

impl NicArg {
    /// `first`, `none`, `03:00.0` or `0000:03:00.0`.
    pub fn parse(v: &str) -> Option<NicArg> {
        match v {
            "first" => return Some(NicArg::First),
            "none" => return Some(NicArg::None),
            _ => {}
        }
        let v = v.strip_prefix("0000:").unwrap_or(v);
        let (bus, rest) = v.split_once(':')?;
        let (dev, func) = rest.split_once('.')?;
        let hex = |s: &str, max: u8| {
            if s.is_empty() || s.len() > 2 {
                return None;
            }
            u8::from_str_radix(s, 16).ok().filter(|n| *n <= max)
        };
        Some(NicArg::At {
            bus: hex(bus, 0xFF)?,
            dev: hex(dev, 31)?,
            func: hex(func, 7)?,
        })
    }
}

/// `on_panic=`: what the hypervisor does after a fatal host error (step 4 of the boot path).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnPanic {
    Reset,
    Halt,
}

impl Default for BootArgs {
    fn default() -> Self {
        Self {
            scenario: None,
            log: None,
            serial: SerialCfg::Default,
            fb: false,
            vtd_off: false,
            vtd_trace: false,
            vtd_flush: false,
            pci_census: false,
            pci_noquirks: false,
            pci_noaspm: false,
            hold_s: None,
            soak_s: None,
            ring: RingCfg::Default,
            reset_s: None,
            wdt_s: None,
            mgmt_net_reset: false,
            gate: false,
            nvme_serial: None,
            pci_quiesce: false,
            expect_cpus: None,
            smt: false,
            ucode_min: None,
            ucode_strict: false,
            mgmt_admin: AdminList::default(),
            mgmt_token: None,
            mgmt_mem: None,
            mgmt_vcpus: None,
            mgmt_boot_timeout_s: None,
            heap_mib: None,
            pool_mib: None,
            fork_cow_pct: None,
            guest_low_mib: None,
            guest_seg_max_mib: None,
            pool_scrub: None,
            vm_create_stall_s: None,
            mgmt_pause_s: None,
            boot_wait: None,
            crash_limit: None,
            healthy_s: None,
            mgmt_nic: None,
            on_panic: None,
            unknown: 0,
            bad_keys: ArrayStr::new(),
        }
    }
}

/// Loaders such as iPXE (`chain <url> <args>`) put the image name/URL first in the load options;
/// it is not an argument, so drop a leading token that has no `=`.
pub fn strip_image_name(text: &str) -> &str {
    let first_is_arg = text
        .split_whitespace()
        .next()
        .is_some_and(|t| t.contains('='));
    if first_is_arg {
        text
    } else {
        text.trim_start()
            .split_once(char::is_whitespace)
            .map_or("", |(_, rest)| rest)
    }
}

/// The load options as ASCII text without the image name (what the prompt offers for editing).
pub fn load_options_text(src: &[u16]) -> alloc::string::String {
    let mut buf = [0u8; MAX_ARGS_BYTES];
    let n = ucs2_to_ascii(src, &mut buf);
    let text = core::str::from_utf8(&buf[..n]).unwrap_or("");
    one_line(strip_image_name(text))
}

/// Arguments as one line: comments dropped, tokens separated by single spaces.
pub fn one_line(text: &str) -> alloc::string::String {
    let mut out = alloc::string::String::new();
    for line in text.lines() {
        for tok in line.split('#').next().unwrap_or("").split_whitespace() {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(tok);
        }
    }
    out
}

/// Decode UCS-2 into ASCII bytes (non-ASCII becomes `?`; stops at NUL).
/// Returns the number of bytes written to `out`.
pub fn ucs2_to_ascii(src: &[u16], out: &mut [u8]) -> usize {
    let mut n = 0;
    for &c in src {
        if c == 0 || n == out.len() {
            break;
        }
        out[n] = if c < 0x80 { c as u8 } else { b'?' };
        n += 1;
    }
    n
}

/// Append `key` (space separated) to `list` if it fits.
fn append_key(list: &mut ArrayStr<96>, key: &str) {
    let mut t = ArrayStr::<96>::new();
    let cur = list.as_str();
    let sep = if cur.is_empty() { "" } else { " " };
    if cur.len() + sep.len() + key.len() > 96 {
        return;
    }
    let mut buf = [0u8; 96];
    let n = cur.len() + sep.len() + key.len();
    buf[..cur.len()].copy_from_slice(cur.as_bytes());
    buf[cur.len()..cur.len() + sep.len()].copy_from_slice(sep.as_bytes());
    buf[cur.len() + sep.len()..n].copy_from_slice(key.as_bytes());
    if let Ok(s) = core::str::from_utf8(&buf[..n]) {
        if t.set(s) {
            *list = t;
        }
    }
}

fn parse_hex64(s: &str) -> Option<u64> {
    let h = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    u64::from_str_radix(&h.replace('_', ""), 16).ok()
}

fn parse_port(s: &str) -> Option<u16> {
    let h = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    u16::from_str_radix(h, 16).ok()
}

impl BootArgs {
    /// Count an unrecognised key or invalid value and remember the key name.
    fn bad(&mut self, key: &str) {
        self.unknown += 1;
        append_key(&mut self.bad_keys, key);
    }

    /// Parse whitespace/newline separated `key=value` tokens; `#` starts a comment.
    pub fn parse(text: &str) -> BootArgs {
        let mut a = BootArgs::default();
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("");
            for tok in line.split_whitespace() {
                let (k, v) = tok.split_once('=').unwrap_or((tok, ""));
                match k {
                    "scenario" => {
                        let mut s = ArrayStr::new();
                        if s.set(v) {
                            a.scenario = Some(s);
                        } else {
                            a.bad(k);
                        }
                    }
                    "log" => {
                        let mut s = ArrayStr::new();
                        if s.set(v) {
                            a.log = Some(s);
                        } else {
                            a.bad(k);
                        }
                    }
                    "vtd" => match v {
                        "off" => a.vtd_off = true,
                        "on" => a.vtd_off = false,
                        "trace" => a.vtd_trace = true,
                        "flush" => a.vtd_flush = true,
                        _ => a.bad(k),
                    },
                    "pci" => match v {
                        "census" => a.pci_census = true,
                        "noquirks" => a.pci_noquirks = true,
                        "noaspm" => a.pci_noaspm = true,
                        "quiesce" => {
                            a.pci_census = true;
                            a.pci_quiesce = true;
                        }
                        _ => a.bad(k),
                    },
                    "ring" => match v {
                        "off" => a.ring = RingCfg::Off,
                        "default" => a.ring = RingCfg::Default,
                        _ => match parse_hex64(v) {
                            Some(x) => a.ring = RingCfg::Addr(x),
                            None => a.bad(k),
                        },
                    },
                    "wdt" => match v.parse() {
                        Ok(n) => a.wdt_s = Some(n),
                        Err(_) => a.bad(k),
                    },
                    "mgmt_boot_timeout" => match v.parse() {
                        Ok(n) => a.mgmt_boot_timeout_s = Some(n),
                        Err(_) => a.bad(k),
                    },
                    "mgmtnet" => match v {
                        "reset" => a.mgmt_net_reset = true,
                        "off" => a.mgmt_net_reset = false,
                        _ => a.bad(k),
                    },
                    "reset" => match v.parse() {
                        Ok(n) => a.reset_s = Some(n),
                        Err(_) => a.bad(k),
                    },
                    "gate" => match v {
                        "hw" => a.gate = true,
                        _ => a.bad(k),
                    },
                    "nvme_serial" => {
                        let mut s = ArrayStr::new();
                        if s.set(v) {
                            a.nvme_serial = Some(s);
                        } else {
                            a.bad(k);
                        }
                    }
                    "soak" => match v.parse() {
                        Ok(n) => a.soak_s = Some(n),
                        Err(_) => a.bad(k),
                    },
                    "hold" => match v.parse() {
                        Ok(n) => a.hold_s = Some(n),
                        Err(_) => a.bad(k),
                    },
                    "display" => match v {
                        "fb" => a.fb = true,
                        "none" => a.fb = false,
                        _ => a.bad(k),
                    },
                    "mgmt_admin" => {
                        if !a.mgmt_admin.add_list(v) {
                            a.bad(k);
                        }
                    }
                    "mgmt_token" => {
                        let mut t = ArrayStr::<64>::new();
                        if v.len() == 64
                            && v.bytes()
                                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
                            && t.set(v)
                        {
                            a.mgmt_token = Some(t);
                        } else {
                            a.bad(k);
                        }
                    }
                    "expect_cpus" => match v.parse() {
                        Ok(n) => a.expect_cpus = Some(n),
                        Err(_) => a.bad(k),
                    },
                    "smt" => match v {
                        "on" => a.smt = true,
                        "off" => a.smt = false,
                        _ => a.bad(k),
                    },
                    "ucode_min" => match parse_hex64(v).and_then(|r| u32::try_from(r).ok()) {
                        Some(r) => a.ucode_min = Some(r),
                        None => a.bad(k),
                    },
                    "ucode" => match v {
                        "strict" => a.ucode_strict = true,
                        _ => a.bad(k),
                    },
                    "mgmt_mem" => match v.parse() {
                        Ok(n) => a.mgmt_mem = Some(n),
                        Err(_) => a.bad(k),
                    },
                    "mgmt_vcpus" => match v.parse() {
                        Ok(n) => a.mgmt_vcpus = Some(n),
                        Err(_) => a.bad(k),
                    },
                    "heap" => match v.parse() {
                        Ok(n) => a.heap_mib = Some(n),
                        Err(_) => a.bad(k),
                    },
                    "pool" => match v {
                        "auto" => a.pool_mib = None,
                        _ => match v.parse() {
                            Ok(n) => a.pool_mib = Some(n),
                            Err(_) => a.bad(k),
                        },
                    },
                    "fork_cow" => match v.parse() {
                        Ok(n) => a.fork_cow_pct = Some(n),
                        Err(_) => a.bad(k),
                    },
                    "guest_low" => match v.parse() {
                        Ok(n) => a.guest_low_mib = Some(n),
                        Err(_) => a.bad(k),
                    },
                    "guest_seg_max" => match v.parse() {
                        Ok(n) => a.guest_seg_max_mib = Some(n),
                        Err(_) => a.bad(k),
                    },
                    "pool_scrub" => match v {
                        "on" => a.pool_scrub = Some(true),
                        "off" => a.pool_scrub = Some(false),
                        _ => a.bad(k),
                    },
                    "mgmt_pause_s" => match v.parse() {
                        Ok(n) => a.mgmt_pause_s = Some(n),
                        Err(_) => a.bad(k),
                    },
                    "vm_create_stall_s" => match v.parse() {
                        Ok(n) => a.vm_create_stall_s = Some(n),
                        Err(_) => a.bad(k),
                    },
                    "boot_wait" => match v.parse() {
                        Ok(n) => a.boot_wait = Some(n),
                        Err(_) => a.bad(k),
                    },
                    "healthy_s" => match v.parse() {
                        Ok(n) => a.healthy_s = Some(n),
                        Err(_) => a.bad(k),
                    },
                    "crash_limit" => match v.parse() {
                        Ok(n) => a.crash_limit = Some(n),
                        Err(_) => a.bad(k),
                    },
                    "mgmt_nic" => match NicArg::parse(v) {
                        Some(n) => a.mgmt_nic = Some(n),
                        None => a.bad(k),
                    },
                    "on_panic" => match v {
                        "reset" => a.on_panic = Some(OnPanic::Reset),
                        "halt" => a.on_panic = Some(OnPanic::Halt),
                        _ => a.bad(k),
                    },
                    "serial" => match v {
                        "none" => a.serial = SerialCfg::None,
                        _ => match parse_port(v) {
                            Some(p) => a.serial = SerialCfg::Port(p),
                            None => a.bad(k),
                        },
                    },
                    _ => a.bad(k),
                }
            }
        }
        a
    }

    pub fn parse_ucs2(src: &[u16]) -> BootArgs {
        let mut buf = [0u8; MAX_ARGS_BYTES];
        let n = ucs2_to_ascii(src, &mut buf);
        let text = core::str::from_utf8(&buf[..n]).unwrap_or("");
        BootArgs::parse(strip_image_name(text))
    }

    /// Merge: values set in `self` win, missing ones come from `fallback`.
    pub fn or(mut self, fallback: &BootArgs) -> BootArgs {
        if self.scenario.is_none() {
            self.scenario = fallback.scenario;
        }
        if self.log.is_none() {
            self.log = fallback.log;
        }
        if self.serial == SerialCfg::Default {
            self.serial = fallback.serial;
        }
        self.fb |= fallback.fb;
        self.vtd_off |= fallback.vtd_off;
        self.vtd_trace |= fallback.vtd_trace;
        self.vtd_flush |= fallback.vtd_flush;
        self.pci_census |= fallback.pci_census;
        self.pci_noquirks |= fallback.pci_noquirks;
        self.pci_noaspm |= fallback.pci_noaspm;
        if self.ring == RingCfg::Default {
            self.ring = fallback.ring;
        }
        self.mgmt_net_reset |= fallback.mgmt_net_reset;
        if self.mgmt_boot_timeout_s.is_none() {
            self.mgmt_boot_timeout_s = fallback.mgmt_boot_timeout_s;
        }
        if self.wdt_s.is_none() {
            self.wdt_s = fallback.wdt_s;
        }
        if self.reset_s.is_none() {
            self.reset_s = fallback.reset_s;
        }
        if self.hold_s.is_none() {
            self.hold_s = fallback.hold_s;
        }
        if self.soak_s.is_none() {
            self.soak_s = fallback.soak_s;
        }
        self.pci_quiesce |= fallback.pci_quiesce;
        self.gate |= fallback.gate;
        if self.nvme_serial.is_none() {
            self.nvme_serial = fallback.nvme_serial;
        }
        if self.expect_cpus.is_none() {
            self.expect_cpus = fallback.expect_cpus;
        }
        self.smt |= fallback.smt;
        self.ucode_strict |= fallback.ucode_strict;
        if self.ucode_min.is_none() {
            self.ucode_min = fallback.ucode_min;
        }
        // allow-lists accumulate (load options + fv.cfg); entries beyond the capacity are dropped
        for c in fallback.mgmt_admin.iter() {
            if let Some(slot) = self.mgmt_admin.nets.iter_mut().find(|n| n.is_none()) {
                *slot = Some(c);
            }
        }
        if self.mgmt_token.is_none() {
            self.mgmt_token = fallback.mgmt_token;
        }
        if self.mgmt_mem.is_none() {
            self.mgmt_mem = fallback.mgmt_mem;
        }
        if self.mgmt_vcpus.is_none() {
            self.mgmt_vcpus = fallback.mgmt_vcpus;
        }
        if self.heap_mib.is_none() {
            self.heap_mib = fallback.heap_mib;
        }
        if self.pool_mib.is_none() {
            self.pool_mib = fallback.pool_mib;
        }
        if self.fork_cow_pct.is_none() {
            self.fork_cow_pct = fallback.fork_cow_pct;
        }
        if self.guest_low_mib.is_none() {
            self.guest_low_mib = fallback.guest_low_mib;
        }
        if self.guest_seg_max_mib.is_none() {
            self.guest_seg_max_mib = fallback.guest_seg_max_mib;
        }
        if self.pool_scrub.is_none() {
            self.pool_scrub = fallback.pool_scrub;
        }
        if self.mgmt_pause_s.is_none() {
            self.mgmt_pause_s = fallback.mgmt_pause_s;
        }
        if self.vm_create_stall_s.is_none() {
            self.vm_create_stall_s = fallback.vm_create_stall_s;
        }
        if self.boot_wait.is_none() {
            self.boot_wait = fallback.boot_wait;
        }
        if self.healthy_s.is_none() {
            self.healthy_s = fallback.healthy_s;
        }
        if self.crash_limit.is_none() {
            self.crash_limit = fallback.crash_limit;
        }
        if self.mgmt_nic.is_none() {
            self.mgmt_nic = fallback.mgmt_nic;
        }
        if self.on_panic.is_none() {
            self.on_panic = fallback.on_panic;
        }
        self.unknown += fallback.unknown;
        for k in fallback.bad_keys.as_str().split_whitespace() {
            append_key(&mut self.bad_keys, k);
        }
        self
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn one_line_drops_comments_and_joins_tokens() {
        assert_eq!(
            super::one_line("# c\ndisplay=fb  mgmt_mem=512 # x\n\n  log=info\n"),
            "display=fb mgmt_mem=512 log=info"
        );
        assert_eq!(super::one_line(""), "");
        assert_eq!(super::strip_image_name("fv.efi a=1"), "a=1");
        assert_eq!(super::strip_image_name("a=1 b=2"), "a=1 b=2");
    }

    use super::*;
    use std::vec::Vec;

    #[test]
    fn parses_keys() {
        let a = BootArgs::parse("scenario=boot_smoke log=debug\nserial=0x2f8 # comment\nbogus=1");
        assert_eq!(a.scenario.unwrap().as_str(), "boot_smoke");
        assert_eq!(a.log.unwrap().as_str(), "debug");
        assert_eq!(a.serial, SerialCfg::Port(0x2f8));
        assert_eq!(a.unknown, 1);
        assert_eq!(BootArgs::parse("expect_cpus=4").expect_cpus, Some(4));
        assert_eq!(BootArgs::parse("expect_cpus=x").unknown, 1);
        assert_eq!(BootArgs::parse("serial=none").serial, SerialCfg::None);
        assert!(BootArgs::parse("vtd=off").vtd_off);
        assert!(!BootArgs::parse("vtd=on").vtd_off);
        assert!(BootArgs::parse("vtd=trace").vtd_trace);
        assert!(BootArgs::parse("vtd=flush").vtd_flush);
        assert!(!BootArgs::parse("vtd=on").vtd_flush);
        let q = BootArgs::parse("pci=quiesce");
        assert!(q.pci_census && q.pci_quiesce);
        assert!(BootArgs::parse("pci=noquirks").pci_noquirks);
        assert!(BootArgs::parse("pci=noaspm").pci_noaspm);
        assert!(!BootArgs::parse("pci=census").pci_quiesce);
        assert_eq!(BootArgs::parse("hold=5").hold_s, Some(5));
        assert_eq!(BootArgs::parse("soak=3600").soak_s, Some(3600));
        assert_eq!(BootArgs::parse("reset=25").reset_s, Some(25));
        assert_eq!(BootArgs::parse("wdt=30").wdt_s, Some(30));
        assert_eq!(BootArgs::parse("pool=4096").pool_mib, Some(4096));
        assert_eq!(BootArgs::parse("pool=auto").pool_mib, None);
        assert_eq!(BootArgs::parse("pool=big").unknown, 1);
        assert_eq!(BootArgs::parse("fork_cow=10").fork_cow_pct, Some(10));
        assert_eq!(BootArgs::parse("guest_low=256").guest_low_mib, Some(256));
        assert_eq!(BootArgs::parse("guest_low=x").unknown, 1);
        assert_eq!(
            BootArgs::parse("guest_seg_max=32").guest_seg_max_mib,
            Some(32)
        );
        assert!(BootArgs::parse("mgmtnet=reset").mgmt_net_reset);
        assert_eq!(BootArgs::parse("pool_scrub=off").pool_scrub, Some(false));
        assert_eq!(BootArgs::parse("pool_scrub=no").unknown, 1);
        assert_eq!(
            BootArgs::parse("vm_create_stall_s=25").vm_create_stall_s,
            Some(25)
        );
        assert_eq!(
            BootArgs::parse("mgmt_boot_timeout=0").mgmt_boot_timeout_s,
            Some(0)
        );
        assert_eq!(
            BootArgs::parse("mgmt_boot_timeout=120").mgmt_boot_timeout_s,
            Some(120)
        );
        assert_eq!(BootArgs::parse("x=1").mgmt_boot_timeout_s, None);
        assert_eq!(BootArgs::parse("mgmt_boot_timeout=soon").unknown, 1);
        assert!(!BootArgs::parse("mgmtnet=off").mgmt_net_reset);
        assert!(!BootArgs::parse("log=warn").mgmt_net_reset);
        let g = BootArgs::parse("gate=hw nvme_serial=EXAMPLESERIAL01");
        assert!(g.gate);
        assert_eq!(g.nvme_serial.unwrap().as_str(), "EXAMPLESERIAL01");
        assert!(!BootArgs::parse("scenario=x").gate);
        assert_eq!(BootArgs::parse("gate=no").unknown, 1);
        assert_eq!(BootArgs::parse("ring=off").ring, RingCfg::Off);
        assert_eq!(
            BootArgs::parse("ring=0x1_2000_0000").ring,
            RingCfg::Addr(0x1_2000_0000)
        );
        assert_eq!(BootArgs::parse("ring=zz").unknown, 1);
        assert!(BootArgs::parse("display=fb").fb);
        assert!(!BootArgs::parse("display=zz").fb);
        assert_eq!(BootArgs::parse("display=zz").unknown, 1);
        assert_eq!(BootArgs::parse("serial=zz").serial, SerialCfg::Default);
    }

    #[test]
    fn ucs2_and_overflow() {
        let u: Vec<u16> = "scenario=x log=trace\0junk".encode_utf16().collect();
        let a = BootArgs::parse_ucs2(&u);
        assert_eq!(a.scenario.unwrap().as_str(), "x");
        assert_eq!(a.log.unwrap().as_str(), "trace");
        let long: Vec<u16> = core::iter::repeat_n(b'a' as u16, 2000).collect();
        let _ = BootArgs::parse_ucs2(&long); // must not panic
        let toolong = std::format!("scenario={}", "a".repeat(100));
        assert_eq!(BootArgs::parse(&toolong).unknown, 1);
    }

    #[test]
    fn load_options_skip_image_name() {
        let w = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
        let a = BootArgs::parse_ucs2(&w("http://h:8000/ferrovisor.efi scenario=x wdt=3"));
        assert_eq!(a.unknown, 0);
        assert_eq!(a.scenario.unwrap().as_str(), "x");
        assert_eq!(BootArgs::parse_ucs2(&w("scenario=x")).unknown, 0);
        assert_eq!(BootArgs::parse_ucs2(&w("a.efi")).unknown, 0);
        assert_eq!(BootArgs::parse_ucs2(&w("a.efi bogus")).unknown, 1);
    }

    #[test]
    fn merge() {
        let cli = BootArgs::parse("log=info");
        let file = BootArgs::parse("scenario=s log=trace");
        let m = cli.or(&file);
        assert_eq!(m.log.unwrap().as_str(), "info");
        assert_eq!(m.scenario.unwrap().as_str(), "s");
    }

    #[test]
    fn mgmt_token_is_64_lowercase_hex_digits() {
        let ok = "0123456789abcdef".repeat(4);
        let a = BootArgs::parse(&alloc_fmt(&ok));
        assert_eq!(a.mgmt_token.map(|t| t.as_str().len()), Some(64));
        for bad in [
            "mgmt_token=",
            "mgmt_token=abc",
            &alloc_fmt(&ok.to_uppercase()),
            &alloc_fmt(&std::format!("{ok}0")),
            &alloc_fmt(&std::format!("{}g", &ok[..63])),
        ] {
            let a = BootArgs::parse(bad);
            assert!(a.mgmt_token.is_none(), "{bad}");
        }
        let fb = BootArgs::parse(&alloc_fmt(&ok));
        assert!(BootArgs::parse("log=info").or(&fb).mgmt_token.is_some());
    }

    fn alloc_fmt(hex: &str) -> std::string::String {
        std::format!("mgmt_token={hex}")
    }

    #[test]
    fn mgmt_admin_lists() {
        let a = BootArgs::parse("mgmt_admin=10.0.2.2/32 mgmt_admin=192.168.1.0/24,172.16.0.0/12");
        let c = |addr, len| Some(Cidr { addr, len });
        assert_eq!(
            a.mgmt_admin.nets[..4],
            [
                c([10, 0, 2, 2], 32),
                c([192, 168, 1, 0], 24),
                c([172, 16, 0, 0], 12),
                None
            ]
        );
        assert_eq!(a.unknown, 0);
        for bad in [
            "mgmt_admin=10.0.2.2",
            "mgmt_admin=10.0.2.256/32",
            "mgmt_admin=10.0.2.2/33",
            "mgmt_admin=10.0.2/24",
            "mgmt_admin=10.0.2.2/32;rm",
            "mgmt_admin=1.2.3.4/32,x",
            "mgmt_admin=+1.2.3.4/32",
            "mgmt_admin=",
        ] {
            let a = BootArgs::parse(bad);
            assert!(a.mgmt_admin.is_empty(), "{bad}");
            assert_eq!(a.unknown, 1, "{bad}");
        }
        // merged from load options and fv.cfg
        let m =
            BootArgs::parse("mgmt_admin=1.1.1.1/32").or(&BootArgs::parse("mgmt_admin=2.2.2.0/24"));
        assert_eq!(m.mgmt_admin.iter().count(), 2);
        assert!(!BootArgs::parse("log=info").or(&a).mgmt_admin.is_empty());
        let many = "mgmt_admin=1.1.1.1/32,1.1.1.2/32,1.1.1.3/32,1.1.1.4/32,1.1.1.5/32,1.1.1.6/32,1.1.1.7/32,1.1.1.8/32,1.1.1.9/32";
        assert!(
            BootArgs::parse(many).mgmt_admin.is_empty(),
            "more than 8: refused"
        );
    }

    #[test]
    fn smt_and_microcode_options() {
        let a = BootArgs::parse("smt=on ucode_min=0xf4 ucode=strict");
        assert!(a.smt && a.ucode_strict);
        assert_eq!(a.ucode_min, Some(0xf4));
        assert_eq!(a.unknown, 0);
        let d = BootArgs::parse("");
        assert!(!d.smt && !d.ucode_strict && d.ucode_min.is_none());
        assert_eq!(BootArgs::parse("smt=maybe ucode_min=12").unknown, 2);
        // fv.cfg values survive the merge with the load options
        let m = BootArgs::default().or(&a);
        assert!(m.smt && m.ucode_strict && m.ucode_min == Some(0xf4));
    }
}
