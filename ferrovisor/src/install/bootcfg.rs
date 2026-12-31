//! The boot arguments of the production image (`fv.cfg`): the table of keys with their value rules, a validator that
//! reads a file the way the hypervisor does, and the writer of a commented template.
//!
//! The hypervisor's parser is `fv_boot::args` and `fv_boot::config` (`no_std`, not published). This module carries
//! its own table (ADR-058): the crate must not depend on the hypervisor's crates. The test
//! `crates/fv-boot/tests/installer_grammar.rs` runs this validator and the hypervisor's parser on the same texts and
//! fails when they disagree, when a key exists on one side only, or when a documented key is missing here.
//!
//! What the hypervisor does with `fv.cfg` (`hv/src/lib.rs`, `fv_boot::args::BootArgs::parse`):
//!
//! - the file is read from the root of the file system the image was loaded from (`\fv.cfg`); if it is not valid UTF-8
//!   it is ignored as a whole;
//! - `#` starts a comment up to the end of the line; tokens are separated by white space (spaces, tabs, line breaks);
//!   there is no quoting, so a value cannot contain white space or `#`;
//! - a token is `key=value`; an unknown key or an invalid value is counted and otherwise ignored, and an out-of-range
//!   number falls back to its default (`FV-BOOT-CONFIG: note:`), so the machine always boots. This tool reports every
//!   such case as an error, because on a machine without a screen nobody reads the note;
//! - a key given twice: the later valid value wins, except `mgmt_admin=` (the lists accumulate, 8 networks at most) and
//!   `vtd=`, `pci=` (every word sets its own flag).

use std::collections::BTreeMap;
use std::fmt::Write;

/// The production image's rule for `mgmt_admin=`: at most this many networks in all lists together.
pub const ADMIN_MAX: usize = 8;

/// Who understands a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier {
    /// the production image
    Production,
    /// only the test image of the tests repository; the production image ignores it
    Test,
}

/// What may stand after `=`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    /// one of these words
    Words(&'static [&'static str]),
    /// a decimal number of `bits` (32 or 64) bits in `min..=max` (`even`: only even numbers), or one of `words`
    Uint {
        /// width of the number in the hypervisor's parser
        bits: u8,
        /// smallest value the hypervisor keeps
        min: u64,
        /// largest value the hypervisor keeps
        max: u64,
        /// only even values
        even: bool,
        /// other accepted words
        words: &'static [&'static str],
    },
    /// `0x` and hexadecimal digits (`_` allowed) that fit `bits` bits, or one of `words`
    Hex {
        /// width
        bits: u8,
        /// other accepted words
        words: &'static [&'static str],
    },
    /// `none` or `0x` and a 16-bit hexadecimal port (the UART's I/O port)
    Port,
    /// `first`, `none`, or a PCI function `bus:dev.fn` in hex, optionally with the segment `0000:`
    Nic,
    /// comma-separated IPv4 networks `a.b.c.d/len`
    Cidrs,
    /// 64 lower-case hexadecimal digits
    Sha256,
    /// a log level word: `off`, `error`, `warn`, `info`, `debug`, `trace` (the hypervisor falls back to `info` for any
    /// other word; this tool refuses it)
    LogLevel,
    /// a non-empty string of at most this many bytes
    Str(usize),
}

/// What happens when a key is given more than once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dup {
    /// the later valid value wins
    LastWins,
    /// the values add up (`mgmt_admin=`)
    Accumulate,
    /// every word sets its own flag, so different words do not conflict (`vtd=`, `pci=`)
    Flags,
}

/// One key of `fv.cfg`.
#[derive(Clone, Copy, Debug)]
pub struct Key {
    /// the word before `=`
    pub name: &'static str,
    /// who understands it
    pub tier: Tier,
    /// the values it takes
    pub rule: Rule,
    /// repetition
    pub dup: Dup,
    /// words of `rule` that only the test image understands (the production image counts them as invalid or ignores
    /// them)
    pub test_values: &'static [&'static str],
    /// the value used when the key is absent, in the words of the table of `docs/06-boot-arguments.md`
    pub default: &'static str,
    /// a value the template shows when there is no default
    pub example: &'static str,
    /// the heading of the template section the key belongs to (the first key of a section starts it)
    pub section: &'static str,
    /// one line for the template and `--help`
    pub help: &'static str,
}

const S_MGMT: &str = "Management VM and API";
const S_PLATFORM: &str = "Platform";
const S_DIAG: &str = "Console and diagnosis";
const S_TEST: &str = "Test image only";

const fn uint(bits: u8, min: u64, max: u64) -> Rule {
    Rule::Uint {
        bits,
        min,
        max,
        even: false,
        words: &[],
    }
}

/// The keys. Ranges are those of `fv_boot::config` (`MGMT_MEM_MIN`, `GUEST_MEM_MAX`, ...); the test in `fv-boot`
/// compares them.
pub const KEYS: &[Key] = &[
    Key {
        name: "mgmt_admin",
        tier: Tier::Production,
        rule: Rule::Cidrs,
        dup: Dup::Accumulate,
        test_values: &[],
        default: "",
        example: "192.0.2.0/24",
        section: S_MGMT,
        help: "networks that may use the API on the uplink, comma-separated, up to 8 in all (closed if absent)",
    },
    Key {
        name: "mgmt_token",
        tier: Tier::Production,
        rule: Rule::Sha256,
        dup: Dup::LastWins,
        test_values: &[],
        default: "",
        example: "<64 hex digits from `ferrovisor token`>",
        section: S_MGMT,
        help: "SHA-256 of the bearer token that clients on the uplink must send",
    },
    Key {
        name: "mgmt_mem",
        tier: Tier::Production,
        rule: Rule::Uint {
            bits: 64,
            min: 256,
            max: 56 << 10,
            even: true,
            words: &[],
        },
        dup: Dup::LastWins,
        test_values: &[],
        default: "512",
        example: "",
        section: S_MGMT,
        help: "management VM RAM in MiB, even",
    },
    Key {
        name: "mgmt_vcpus",
        tier: Tier::Production,
        rule: uint(64, 1, 2),
        dup: Dup::LastWins,
        test_values: &[],
        default: "1",
        example: "",
        section: S_MGMT,
        help: "management VM CPUs",
    },
    Key {
        name: "mgmt_nic",
        tier: Tier::Production,
        rule: Rule::Nic,
        dup: Dup::LastWins,
        test_values: &[],
        default: "first",
        example: "",
        section: S_MGMT,
        help: "NIC for the management VM: the first Ethernet controller, none, or a PCI function bus:dev.fn",
    },
    Key {
        name: "boot_wait",
        tier: Tier::Production,
        rule: uint(32, 0, 600),
        dup: Dup::LastWins,
        test_values: &[],
        default: "2",
        example: "",
        section: S_MGMT,
        help: "seconds of \"press any key\" before boot (boot menu); 0 = no wait",
    },
    Key {
        name: "on_panic",
        tier: Tier::Production,
        rule: Rule::Words(&["reset", "halt"]),
        dup: Dup::LastWins,
        test_values: &[],
        default: "reset",
        example: "",
        section: S_MGMT,
        help: "after a fatal host error: reset the machine or halt",
    },
    Key {
        name: "crash_limit",
        tier: Tier::Production,
        rule: uint(32, 0, 20),
        dup: Dup::LastWins,
        test_values: &[],
        default: "3",
        example: "",
        section: S_MGMT,
        help: "host crashes in a row after which the next boot is safe mode (no management VM); 0 = never",
    },
    Key {
        name: "healthy_s",
        tier: Tier::Production,
        rule: uint(32, 1, 3600),
        dup: Dup::LastWins,
        test_values: &[],
        default: "60",
        example: "",
        section: S_MGMT,
        help: "seconds the management VM must run for a boot to count as healthy",
    },
    Key {
        name: "wdt",
        tier: Tier::Production,
        rule: uint(32, 0, u32::MAX as u64),
        dup: Dup::LastWins,
        test_values: &[],
        default: "",
        example: "30",
        section: S_MGMT,
        help: "software watchdog in seconds: a CPU without scheduler progress that long makes another CPU reset the machine (off if absent)",
    },
    Key {
        name: "mgmt_boot_timeout",
        tier: Tier::Production,
        rule: uint(32, 0, u32::MAX as u64),
        dup: Dup::LastWins,
        test_values: &[],
        default: "300",
        example: "120",
        section: S_MGMT,
        help: "seconds after its launch within which the management daemon must send its first heartbeat, else the management VM is relaunched (0 = no deadline)",
    },
    Key {
        name: "mgmtnet",
        tier: Tier::Production,
        rule: Rule::Words(&["reset", "off"]),
        dup: Dup::LastWins,
        test_values: &[],
        default: "off",
        example: "",
        section: S_MGMT,
        help: "reset the machine if the management VM has no uplink 90 s after its launch (the next boot serves the log)",
    },
    Key {
        name: "heap",
        tier: Tier::Production,
        rule: uint(64, 64, 1024),
        dup: Dup::LastWins,
        test_values: &[],
        default: "64",
        example: "",
        section: S_PLATFORM,
        help: "hypervisor heap in MiB",
    },
    Key {
        name: "pool",
        tier: Tier::Production,
        rule: Rule::Uint {
            bits: 64,
            min: 512,
            max: 4 << 20,
            even: false,
            words: &["auto"],
        },
        dup: Dup::LastWins,
        test_values: &[],
        default: "auto",
        example: "",
        section: S_PLATFORM,
        help: "guest page pool in MiB; auto = all free memory but a reserve",
    },
    Key {
        name: "guest_low",
        tier: Tier::Production,
        rule: Rule::Uint {
            bits: 64,
            min: 256,
            max: 3072,
            even: true,
            words: &[],
        },
        dup: Dup::LastWins,
        test_values: &[],
        default: "3072",
        example: "",
        section: S_PLATFORM,
        help: "guest RAM above this many MiB is placed above the 4 GiB MMIO hole",
    },
    Key {
        name: "fork_cow",
        tier: Tier::Production,
        rule: uint(32, 1, 100),
        dup: Dup::LastWins,
        test_values: &[],
        default: "25",
        example: "",
        section: S_PLATFORM,
        help: "percent of a template's RAM that each fork may copy (copy-on-write budget)",
    },
    Key {
        name: "smt",
        tier: Tier::Production,
        rule: Rule::Words(&["on", "off"]),
        dup: Dup::LastWins,
        test_values: &[],
        default: "off",
        example: "",
        section: S_PLATFORM,
        help: "start the sibling hyper-threads too",
    },
    Key {
        name: "ucode_min",
        tier: Tier::Production,
        rule: Rule::Hex {
            bits: 32,
            words: &[],
        },
        dup: Dup::LastWins,
        test_values: &[],
        default: "",
        example: "0xf4",
        section: S_PLATFORM,
        help: "microcode revision floor; the boot log warns below it",
    },
    Key {
        name: "ucode",
        tier: Tier::Production,
        rule: Rule::Words(&["strict"]),
        dup: Dup::LastWins,
        test_values: &[],
        default: "",
        example: "strict",
        section: S_PLATFORM,
        help: "refuse to run when the microcode floor or a mitigation is missing",
    },
    Key {
        name: "vtd",
        tier: Tier::Production,
        rule: Rule::Words(&["off", "on", "trace", "flush"]),
        dup: Dup::Flags,
        test_values: &[],
        default: "on",
        example: "",
        section: S_PLATFORM,
        help: "off = leave the IOMMU alone (no NIC passthrough); trace = announce and pause at every VT-d step; flush = write every VT-d table update back",
    },
    Key {
        name: "log",
        tier: Tier::Production,
        rule: Rule::LogLevel,
        dup: Dup::LastWins,
        test_values: &[],
        default: "info",
        example: "",
        section: S_DIAG,
        help: "log level: off, error, warn, info, debug, trace",
    },
    Key {
        name: "serial",
        tier: Tier::Production,
        rule: Rule::Port,
        dup: Dup::LastWins,
        test_values: &[],
        default: "0x3f8",
        example: "",
        section: S_DIAG,
        help: "the UART's I/O port, or none for no serial log",
    },
    Key {
        name: "display",
        tier: Tier::Production,
        rule: Rule::Words(&["fb", "none"]),
        dup: Dup::LastWins,
        test_values: &[],
        default: "none",
        example: "",
        section: S_DIAG,
        help: "fb = mirror the log on the screen (machines without a serial port)",
    },
    Key {
        name: "pci",
        tier: Tier::Production,
        rule: Rule::Words(&["census", "quiesce", "noquirks", "noaspm"]),
        dup: Dup::Flags,
        test_values: &["noquirks"],
        default: "",
        example: "census",
        section: S_DIAG,
        help: "census = log every PCI function; quiesce = also switch off MSI/MSI-X that firmware left enabled; noaspm = no ASPM on a passed-through NIC and the bridges above it",
    },
    Key {
        name: "ring",
        tier: Tier::Production,
        rule: Rule::Hex {
            bits: 64,
            words: &["off", "default"],
        },
        dup: Dup::LastWins,
        test_values: &[],
        default: "default",
        example: "",
        section: S_DIAG,
        help: "the RAM log ring that survives a reset: off, default, or its address",
    },
    Key {
        name: "scenario",
        tier: Tier::Test,
        rule: Rule::Str(64),
        dup: Dup::LastWins,
        test_values: &[],
        default: "",
        example: "",
        section: S_TEST,
        help: "test scenario to run",
    },
    Key {
        name: "gate",
        tier: Tier::Test,
        rule: Rule::Words(&["hw"]),
        dup: Dup::LastWins,
        test_values: &[],
        default: "",
        example: "",
        section: S_TEST,
        help: "timing limits of bare metal",
    },
    Key {
        name: "hold",
        tier: Tier::Test,
        rule: uint(32, 0, u32::MAX as u64),
        dup: Dup::LastWins,
        test_values: &[],
        default: "",
        example: "",
        section: S_TEST,
        help: "seconds to keep the VMs running after success",
    },
    Key {
        name: "soak",
        tier: Tier::Test,
        rule: uint(32, 0, u32::MAX as u64),
        dup: Dup::LastWins,
        test_values: &[],
        default: "",
        example: "",
        section: S_TEST,
        help: "seconds of a soak scenario",
    },
    Key {
        name: "reset",
        tier: Tier::Test,
        rule: uint(32, 0, u32::MAX as u64),
        dup: Dup::LastWins,
        test_values: &[],
        default: "",
        example: "",
        section: S_TEST,
        help: "reboot this many seconds after a scenario ended or the hypervisor panicked",
    },
    Key {
        name: "expect_cpus",
        tier: Tier::Test,
        rule: uint(32, 0, u32::MAX as u64),
        dup: Dup::LastWins,
        test_values: &[],
        default: "",
        example: "",
        section: S_TEST,
        help: "CPUs a scenario must find online",
    },
    Key {
        name: "nvme_serial",
        tier: Tier::Test,
        rule: Rule::Str(32),
        dup: Dup::LastWins,
        test_values: &[],
        default: "",
        example: "",
        section: S_TEST,
        help: "serial number of the disk the destructive NVMe scenarios may use",
    },
    Key {
        name: "guest_seg_max",
        tier: Tier::Test,
        rule: uint(64, 0, u64::MAX),
        dup: Dup::LastWins,
        test_values: &[],
        default: "",
        example: "",
        section: S_TEST,
        help: "build every VM's RAM from host runs of at most this many MiB",
    },
    Key {
        name: "pool_scrub",
        tier: Tier::Test,
        rule: Rule::Words(&["on", "off"]),
        dup: Dup::LastWins,
        test_values: &[],
        default: "",
        example: "",
        section: S_TEST,
        help: "idle CPUs zero free guest memory in the background (off: VM_CREATE zeroes it in slices)",
    },
    Key {
        name: "vm_create_stall_s",
        tier: Tier::Test,
        rule: uint(32, 0, u32::MAX as u64),
        dup: Dup::LastWins,
        test_values: &[],
        default: "",
        example: "",
        section: S_TEST,
        help: "every VM_CREATE first holds the management VM's vCPU this many seconds",
    },
    Key {
        name: "mgmt_pause_s",
        tier: Tier::Test,
        rule: uint(32, 0, u32::MAX as u64),
        dup: Dup::LastWins,
        test_values: &[],
        default: "",
        example: "",
        section: S_TEST,
        help: "every VM_CREATE first holds the management VM's vCPU this many seconds",
    },
];

/// The key named `name`.
pub fn lookup(name: &str) -> Option<&'static Key> {
    KEYS.iter().find(|k| k.name == name)
}

fn parse_dec(s: &str) -> Option<u32> {
    if s.is_empty() || s.len() > 3 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn cidr_ok(s: &str) -> bool {
    let Some((ip, len)) = s.split_once('/') else {
        return false;
    };
    if parse_dec(len).is_none_or(|l| l > 32) {
        return false;
    }
    let mut parts = ip.split('.');
    for _ in 0..4 {
        if parts.next().and_then(parse_dec).is_none_or(|b| b > 255) {
            return false;
        }
    }
    parts.next().is_none()
}

fn parse_hex64(s: &str) -> Option<u64> {
    let h = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    u64::from_str_radix(&h.replace('_', ""), 16).ok()
}

fn nic_ok(v: &str) -> bool {
    if v == "first" || v == "none" {
        return true;
    }
    let v = v.strip_prefix("0000:").unwrap_or(v);
    let Some((bus, rest)) = v.split_once(':') else {
        return false;
    };
    let Some((dev, func)) = rest.split_once('.') else {
        return false;
    };
    let hex = |s: &str, max: u8| {
        !s.is_empty() && s.len() <= 2 && u8::from_str_radix(s, 16).is_ok_and(|n| n <= max)
    };
    hex(bus, 0xFF) && hex(dev, 31) && hex(func, 7)
}

/// What a rule accepts, in words.
pub fn describe(rule: &Rule) -> String {
    match rule {
        Rule::Words(w) => format!("one of {}", w.join(", ")),
        Rule::Uint {
            min,
            max,
            even,
            words,
            ..
        } => {
            let mut s = format!("a whole number from {min} to {max}");
            if *even {
                s.push_str(", even");
            }
            for w in *words {
                let _ = write!(s, ", or {w}");
            }
            s
        }
        Rule::Hex { bits, words } => {
            let mut s = format!("0x and hexadecimal digits ({bits} bits)");
            for w in *words {
                let _ = write!(s, ", or {w}");
            }
            s
        }
        Rule::Port => "none, or 0x and a hexadecimal I/O port (16 bits)".into(),
        Rule::Nic => "first, none, or a PCI function bus:dev.fn in hex (03:00.0)".into(),
        Rule::Cidrs => {
            format!("IPv4 networks a.b.c.d/len, comma-separated (up to {ADMIN_MAX} in all)")
        }
        Rule::Sha256 => "64 lower-case hexadecimal digits (the SHA-256 of the token)".into(),
        Rule::LogLevel => "one of off, error, warn, info, debug, trace".into(),
        Rule::Str(n) => format!("a word of 1 to {n} bytes"),
    }
}

/// Does `rule` accept `v`? The error says why not, in the terms of the hypervisor's own check: a value that does not
/// parse is ignored by the hypervisor, a number outside its range is replaced by the default.
pub fn check_value(rule: &Rule, v: &str) -> Result<(), String> {
    let bad = || Err(format!("not valid: expected {}", describe(rule)));
    match *rule {
        Rule::Words(w) => {
            if w.contains(&v) {
                Ok(())
            } else {
                bad()
            }
        }
        Rule::Uint {
            bits,
            min,
            max,
            even,
            words,
        } => {
            if words.contains(&v) {
                return Ok(());
            }
            let n = if bits == 32 {
                v.parse::<u32>().ok().map(u64::from)
            } else {
                v.parse::<u64>().ok()
            };
            let Some(n) = n else {
                return bad();
            };
            if !(min..=max).contains(&n) || (even && n % 2 != 0) {
                return Err(format!(
                    "{n} is out of range: {}; the hypervisor would use the default instead",
                    describe(rule)
                ));
            }
            Ok(())
        }
        Rule::Hex { bits, words } => {
            if words.contains(&v) {
                return Ok(());
            }
            match parse_hex64(v) {
                Some(n) if bits == 64 || u32::try_from(n).is_ok() => Ok(()),
                _ => bad(),
            }
        }
        Rule::Port => {
            if v == "none" {
                return Ok(());
            }
            match v
                .strip_prefix("0x")
                .or_else(|| v.strip_prefix("0X"))
                .and_then(|h| u16::from_str_radix(h, 16).ok())
            {
                Some(_) => Ok(()),
                None => bad(),
            }
        }
        Rule::Nic => {
            if nic_ok(v) {
                Ok(())
            } else {
                bad()
            }
        }
        Rule::Cidrs => {
            if v.split(',').all(cidr_ok) {
                Ok(())
            } else {
                bad()
            }
        }
        Rule::Sha256 => {
            if v.len() == 64
                && v.bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            {
                Ok(())
            } else {
                bad()
            }
        }
        Rule::LogLevel => {
            if ["off", "error", "warn", "info", "debug", "trace"].contains(&v) {
                Ok(())
            } else {
                bad()
            }
        }
        Rule::Str(n) => {
            if !v.is_empty() && v.len() <= n {
                Ok(())
            } else {
                bad()
            }
        }
    }
}

/// How serious a finding is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    /// the hypervisor would ignore or replace something, or the file is unusable
    Error,
    /// legal, but probably not what was meant
    Warning,
}

/// One problem, with its place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// line number, counted from 1 (0: the whole file)
    pub line: usize,
    /// the key it is about (empty: the whole file)
    pub key: String,
    /// error or warning
    pub severity: Severity,
    /// what is wrong and what the hypervisor would do
    pub message: String,
}

/// The result of reading a file.
#[derive(Clone, Debug, Default)]
pub struct Report {
    /// every problem, in line order
    pub findings: Vec<Finding>,
    /// the accepted settings in file order: (line, key, value)
    pub settings: Vec<(usize, String, String)>,
}

impl Report {
    /// Number of errors.
    pub fn errors(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Error)
            .count()
    }
    /// Number of warnings.
    pub fn warnings(&self) -> usize {
        self.findings.len() - self.errors()
    }
    /// The findings as lines `name:LINE: error|warning: key: message`.
    pub fn render(&self, name: &str) -> String {
        let mut s = String::new();
        for f in &self.findings {
            let sev = match f.severity {
                Severity::Error => "error",
                Severity::Warning => "warning",
            };
            let line = if f.line == 0 {
                String::new()
            } else {
                format!("{}:", f.line)
            };
            let key = if f.key.is_empty() {
                String::new()
            } else {
                format!("{}: ", f.key)
            };
            let _ = writeln!(s, "{name}:{line} {sev}: {key}{}", f.message);
        }
        s
    }
}

fn distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for i in 1..=a.len() {
        let mut prev = row[0];
        row[0] = i;
        for j in 1..=b.len() {
            let cur = row[j];
            row[j] = (row[j] + 1)
                .min(row[j - 1] + 1)
                .min(prev + usize::from(a[i - 1] != b[j - 1]));
            prev = cur;
        }
    }
    row[b.len()]
}

fn suggestion(key: &str) -> Option<&'static str> {
    let norm = key.replace('-', "_").to_ascii_lowercase();
    KEYS.iter()
        .map(|k| (distance(&norm, k.name), k.name))
        .filter(|(d, _)| *d <= 2)
        .min()
        .map(|(_, n)| n)
}

/// Read the bytes of a file: invalid UTF-8 makes the hypervisor ignore the whole file.
pub fn check_bytes(bytes: &[u8]) -> Report {
    match std::str::from_utf8(bytes) {
        Ok(t) => check_text(t),
        Err(e) => {
            let line = bytes[..e.valid_up_to()]
                .iter()
                .filter(|&&b| b == b'\n')
                .count()
                + 1;
            Report {
                findings: vec![Finding {
                    line,
                    key: String::new(),
                    severity: Severity::Error,
                    message: "the file is not valid UTF-8: the hypervisor ignores the whole file"
                        .into(),
                }],
                settings: vec![],
            }
        }
    }
}

/// Read the text of a file the way `fv_boot::args::BootArgs::parse` does and report every problem.
pub fn check_text(text: &str) -> Report {
    let mut r = Report::default();
    let mut admin_nets = 0usize;
    let mut seen: BTreeMap<&str, Vec<(usize, String)>> = BTreeMap::new();
    let mut warned_test: Vec<&str> = vec![];
    let err = |r: &mut Report, line: usize, key: &str, message: String| {
        r.findings.push(Finding {
            line,
            key: key.into(),
            severity: Severity::Error,
            message,
        })
    };
    for (i, raw) in text.lines().enumerate() {
        let line = i + 1;
        let content = raw.split('#').next().unwrap_or("");
        for tok in content.split_whitespace() {
            let Some((k, v)) = tok.split_once('=') else {
                let hint = lookup(tok)
                    .map(|key| format!(" (write {tok}=VALUE: {})", describe(&key.rule)))
                    .unwrap_or_default();
                err(
                    &mut r,
                    line,
                    tok,
                    format!("`{tok}` is not key=value; the hypervisor counts it as invalid{hint}"),
                );
                continue;
            };
            let Some(key) = lookup(k) else {
                let hint = suggestion(k)
                    .map(|s| format!(" (did you mean `{s}`?)"))
                    .unwrap_or_default();
                err(
                    &mut r,
                    line,
                    k,
                    format!("unknown key; the hypervisor ignores it{hint}"),
                );
                continue;
            };
            if let Err(m) = check_value(&key.rule, v) {
                err(&mut r, line, k, format!("{k}={v}: {m}"));
                continue;
            }
            if key.rule == Rule::Cidrs {
                let n = v.split(',').count();
                if admin_nets + n > ADMIN_MAX {
                    err(
                        &mut r,
                        line,
                        k,
                        format!(
                            "{k}={v}: more than {ADMIN_MAX} networks in all; the hypervisor drops this whole entry"
                        ),
                    );
                    continue;
                }
                admin_nets += n;
            }
            let test_only = key.tier == Tier::Test || key.test_values.contains(&v);
            if test_only && !warned_test.contains(&k) {
                warned_test.push(k);
                let extra = if k == "scenario" {
                    " (a production image logs that it has no test scenarios and stops as failed)"
                } else {
                    ""
                };
                r.findings.push(Finding {
                    line,
                    key: k.into(),
                    severity: Severity::Warning,
                    message: format!(
                        "{k}={v} is for the test image; the production image ignores it{extra}"
                    ),
                });
            }
            seen.entry(key.name).or_default().push((line, v.into()));
            r.settings.push((line, k.into(), v.into()));
        }
    }
    for (name, uses) in &seen {
        let key = lookup(name).expect("key came from the table");
        match key.dup {
            Dup::Accumulate => {}
            Dup::LastWins => {
                for w in uses.windows(2) {
                    r.findings.push(Finding {
                        line: w[1].0,
                        key: (*name).into(),
                        severity: Severity::Warning,
                        message: format!(
                            "{name} is given again (first on line {}: {}); the hypervisor uses the later value {}",
                            w[0].0, w[0].1, w[1].1
                        ),
                    });
                }
            }
            Dup::Flags => {
                for (j, (line, v)) in uses.iter().enumerate() {
                    if let Some((first, _)) = uses[..j].iter().find(|(_, u)| u == v) {
                        r.findings.push(Finding {
                            line: *line,
                            key: (*name).into(),
                            severity: Severity::Warning,
                            message: format!("{name}={v} is given again (line {first})"),
                        });
                    }
                }
                if uses.iter().any(|(_, v)| v == "off") && uses.iter().any(|(_, v)| v == "on") {
                    let (line, _) = uses[uses.len() - 1];
                    r.findings.push(Finding {
                        line,
                        key: (*name).into(),
                        severity: Severity::Warning,
                        message: format!("{name}=off and {name}=on both given; the later one wins"),
                    });
                }
            }
        }
    }
    let has = |k: &str| seen.contains_key(k);
    if has("mgmt_admin") && !has("mgmt_token") {
        let line = seen["mgmt_admin"][0].0;
        r.findings.push(Finding {
            line,
            key: "mgmt_admin".into(),
            severity: Severity::Warning,
            message: "no mgmt_token: everyone in these networks can use the API (make one with `ferrovisor token`)".into(),
        });
    }
    if has("mgmt_token") && !has("mgmt_admin") {
        let line = seen["mgmt_token"][0].0;
        r.findings.push(Finding {
            line,
            key: "mgmt_token".into(),
            severity: Severity::Warning,
            message: "no mgmt_admin: the API stays closed on the uplink, the token has no use"
                .into(),
        });
    }
    r.findings.sort_by_key(|f| f.line);
    r
}

/// The settings of `config new --open`: the log on the screen, and the API for every private address without a token.
pub const OPEN: [(&str, &str); 2] = [
    ("display", "fb"),
    ("mgmt_admin", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"),
];

/// What a file with [`OPEN`] says first.
pub const OPEN_WARNING: &str = "\
# ----------------------------------------------------------------------------------------------------
# WARNING: FOR A QUICK TRY ONLY. The API is open, without a token: EVERYONE IN THE SAME NETWORK can
# start, use and delete virtual machines on this machine. Use it only in a network you trust.
#
# To close it:  1. run `ferrovisor token`: it prints a token and a line mgmt_token=...
#               2. put that line into this file and start the machine again
#               3. give the token to fvctl: export FVCTL_TOKEN=...
# ----------------------------------------------------------------------------------------------------
";

/// A commented `fv.cfg` with the given settings (`key`, `value`) in place of the template's commented defaults. Only
/// production keys; the settings are validated first. Warnings do not stop it.
pub fn render_new(settings: &[(String, String)]) -> Result<(String, Report), Report> {
    let mut given = String::new();
    for (k, v) in settings {
        let _ = writeln!(given, "{k}={v}");
    }
    let report = check_text(&given);
    let mut report_ok = report.clone();
    for (i, (k, _)) in settings.iter().enumerate() {
        if lookup(k).is_some_and(|key| key.tier == Tier::Test) {
            report_ok.findings.push(Finding {
                line: i + 1,
                key: k.clone(),
                severity: Severity::Error,
                message: "a test-image key; `config new` writes production settings".into(),
            });
        }
    }
    if report_ok.errors() > 0 {
        return Err(report_ok);
    }
    let mut out = String::new();
    out.push_str(
        "# fv.cfg: boot arguments of the Ferrovisor production image.\n\
         # Put it at the root of the file system that holds EFI/BOOT/BOOTX64.EFI (an EFI system partition or a stick).\n\
         # key=value, separated by spaces or line breaks; # starts a comment up to the end of the line. The hypervisor\n\
         # ignores an unknown key and replaces an invalid value by its default, so check every change with\n\
         #   ferrovisor config check fv.cfg\n\
         # All keys: docs/06-boot-arguments.md. Lines below that start with # show the default or an example.\n",
    );
    let mut section = "";
    for key in KEYS.iter().filter(|k| k.tier == Tier::Production) {
        if key.section != section {
            section = key.section;
            let _ = write!(out, "\n# --- {section} ---\n");
        }
        let _ = writeln!(out, "# {}", key.help);
        let mine: Vec<&String> = settings
            .iter()
            .filter(|(k, _)| k == key.name)
            .map(|(_, v)| v)
            .collect();
        if mine.is_empty() {
            let shown = if key.default.is_empty() {
                key.example
            } else {
                key.default
            };
            let _ = writeln!(out, "#{}={}", key.name, shown);
        } else {
            for v in mine {
                let _ = writeln!(out, "{}={}", key.name, v);
            }
        }
    }
    Ok((out, report))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msgs(r: &Report) -> Vec<String> {
        r.findings
            .iter()
            .map(|f| format!("{}:{}:{:?}", f.line, f.key, f.severity))
            .collect()
    }

    #[test]
    fn empty_and_comment_only_files_are_fine() {
        assert!(check_text("").findings.is_empty());
        assert!(check_text("# only a comment\n   \n\t# another\n")
            .findings
            .is_empty());
    }

    #[test]
    fn format_is_read_like_the_hypervisor() {
        // comments end the line anywhere, tokens by any white space, CRLF
        let r = check_text(
            "display=fb mgmt_mem=512\t boot_wait=3 # mgmt_mem=1\r\nlog=info\r\n\r\n  serial=none",
        );
        assert!(r.findings.is_empty(), "{:?}", r.findings);
        assert_eq!(r.settings.len(), 5);
        assert_eq!(r.settings[3], (2, "log".into(), "info".into()));
        // a '#' inside a token cuts it
        let r = check_text("mgmt_token=ab#cd\n");
        assert_eq!(r.errors(), 1);
        // there is no quoting
        let r = check_text("display=\"fb\"\n");
        assert_eq!(r.errors(), 1);
    }

    #[test]
    fn unknown_keys_values_and_ranges() {
        let r = check_text("mgmt_mem=100\nmgmt_mem=513\nmgmt_vcpus=3\nbogus=1\nmgmt_nmem=2\nsmt\nheap=x\non_panic=explode\n");
        let m = msgs(&r);
        assert_eq!(r.errors(), 8, "{m:?}");
        assert!(r.findings[0].message.contains("out of range"), "{r:?}");
        assert!(
            r.findings[4].message.contains("did you mean `mgmt_mem`"),
            "{:?}",
            r.findings[4]
        );
        assert!(r.findings[5].message.contains("not key=value"));
        assert!(r.render("fv.cfg").contains(
            "fv.cfg:8: error: on_panic: on_panic=explode: not valid: expected one of reset, halt"
        ));
    }

    #[test]
    fn duplicates_follow_the_hypervisors_rules() {
        let r = check_text("boot_wait=1\nboot_wait=2\n");
        assert_eq!((r.errors(), r.warnings()), (0, 1));
        assert!(r.findings[0].message.contains("later value 2"));
        // the lists add up; so do different flags
        let r = check_text("mgmt_admin=192.0.2.0/24\nmgmt_admin=198.51.100.0/24,203.0.113.0/24\nvtd=trace vtd=flush pci=census pci=quiesce\n");
        assert_eq!(r.errors(), 0);
        assert_eq!(r.warnings(), 1, "{:?}", r.findings); // no token
        let r = check_text("vtd=off\nvtd=off\nvtd=on\n");
        assert_eq!(r.warnings(), 2);
        // too many networks: the entry is dropped like the hypervisor drops it
        let nets: Vec<String> = (0..9).map(|i| format!("192.0.2.{i}/32")).collect();
        let r = check_text(&format!("mgmt_admin={}\n", nets.join(",")));
        assert_eq!(r.errors(), 1);
        let r = check_text(&format!(
            "mgmt_admin={}\nmgmt_admin=10.0.0.0/8\nmgmt_admin=10.1.0.0/16\n",
            nets[..7].join(",")
        ));
        assert_eq!(r.errors(), 1);
    }

    #[test]
    fn test_keys_warn_and_token_needs_admin() {
        let r = check_text("scenario=boot hold=5 pci=noquirks\n");
        assert_eq!((r.errors(), r.warnings()), (0, 3));
        assert!(r.findings[0].message.contains("stops as failed"));
        let h = "0".repeat(64);
        let r = check_text(&format!("mgmt_token={h}\n"));
        assert_eq!(r.warnings(), 1);
        assert!(r.findings[0].message.contains("no mgmt_admin"));
        assert!(
            check_text(&format!("mgmt_token={h}\nmgmt_admin=192.0.2.0/24\n"))
                .findings
                .is_empty()
        );
        assert_eq!(
            check_text(&format!(
                "mgmt_token={}\n",
                h.to_uppercase().replace('0', "A")
            ))
            .errors(),
            1
        );
        assert_eq!(
            check_text(&format!("mgmt_token={}\n", &h[..63])).errors(),
            1
        );
    }

    #[test]
    fn a_file_that_is_not_utf8_is_one_error() {
        let r = check_bytes(b"display=fb\nlog=\xff\n");
        assert_eq!(r.errors(), 1);
        assert_eq!(r.findings[0].line, 2);
        assert!(r.findings[0].message.contains("ignores the whole file"));
        assert_eq!(check_bytes(b"display=fb\n").errors(), 0);
    }

    #[test]
    fn values_of_each_rule() {
        let ok = |k: &str, v: &str| check_value(&lookup(k).unwrap().rule, v).is_ok();
        assert!(
            ok("serial", "0x3f8")
                && ok("serial", "none")
                && !ok("serial", "3f8")
                && !ok("serial", "0x10000")
        );
        assert!(ok("ring", "0xffff_0000") && ok("ring", "off") && !ok("ring", "ffff"));
        assert!(ok("ucode_min", "0xf4") && !ok("ucode_min", "0x1_0000_0000"));
        assert!(
            ok("mgmt_nic", "03:00.0")
                && ok("mgmt_nic", "0000:00:1f.6")
                && !ok("mgmt_nic", "03:00.8")
                && !ok("mgmt_nic", "03:20.0")
        );
        assert!(ok("pool", "auto") && ok("pool", "512") && !ok("pool", "511"));
        assert!(
            ok("mgmt_admin", "10.0.0.0/8,192.0.2.1/32")
                && !ok("mgmt_admin", "10.0.0.0/33")
                && !ok("mgmt_admin", "10.0.0/8")
                && !ok("mgmt_admin", "10.0.0.0/8,")
        );
        assert!(ok("log", "debug") && !ok("log", "verbose"));
    }

    #[test]
    fn the_table_is_consistent() {
        let mut names: Vec<&str> = KEYS.iter().map(|k| k.name).collect();
        names.sort_unstable();
        let n = names.len();
        names.dedup();
        assert_eq!(names.len(), n, "duplicate key in the table");
        for k in KEYS {
            // the default and the example are valid values (unless they are prose in <...>)
            for v in [k.default, k.example] {
                if !v.is_empty() && !v.starts_with('<') && !(k.name == "mgmt_nic" && v == "first") {
                    assert!(check_value(&k.rule, v).is_ok(), "{}={v}", k.name);
                }
            }
        }
    }

    #[test]
    fn a_new_file_passes_the_check_with_and_without_settings() {
        let (t, _) = render_new(&[]).unwrap();
        let r = check_text(&t);
        assert!(
            r.findings.is_empty() && r.settings.is_empty(),
            "{t}\n{:?}",
            r.findings
        );
        let h = "ab".repeat(32);
        let given = vec![
            ("mgmt_admin".to_string(), "192.0.2.0/24".to_string()),
            ("mgmt_token".to_string(), h.clone()),
            ("mgmt_mem".to_string(), "1024".to_string()),
            ("display".to_string(), "fb".to_string()),
        ];
        let (t, _) = render_new(&given).unwrap();
        let r = check_text(&t);
        assert!(r.findings.is_empty(), "{t}\n{:?}", r.findings);
        assert_eq!(r.settings.len(), 4);
        assert!(t.contains(&format!("\nmgmt_token={h}\n")) && t.contains("\n#boot_wait=2\n"));
        // errors and test keys are refused
        assert!(render_new(&[("mgmt_mem".into(), "1".into())]).is_err());
        assert!(render_new(&[("scenario".into(), "x".into())]).is_err());
        assert!(render_new(&[("nope".into(), "x".into())]).is_err());
    }
}
