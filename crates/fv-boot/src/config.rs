//! Validation of the production boot arguments (ADR-040).
//! Invalid or out-of-range values fall back to the default and leave a note: the machine may be
//! remote, so it must still come up.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::args::{BootArgs, NicArg, OnPanic};

/// Management VM RAM in MiB: default, even values only.
pub const MGMT_MEM_DEFAULT: u64 = 512;
/// Minimum: kernel, initramfs (with the embedded guest images) and the daemon. Until ADR-048 the 128 MiB
/// staging window of `VM_LOAD` made it 448.
pub const MGMT_MEM_MIN: u64 = 256;
/// Maximum: as for workers (RAM beyond `guest_low=` goes above the 4 GiB MMIO hole, ADR-045).
pub const MGMT_MEM_MAX: u64 = GUEST_MEM_MAX;
/// Largest RAM of any guest (management VM or worker) in MiB. Not a layout limit any more (RAM
/// continues above 4 GiB, ADR-045): a cap that keeps the guest-physical span far below any host's
/// physical address width (36 bits = 64 GiB at least, the span is 4 GiB + RAM above the split).
pub const GUEST_MEM_MAX: u64 = 56 << 10;
/// Split point of guest RAM in MiB (`guest_low=`): the low region ends here at most, the rest is
/// placed from 4 GiB. Default and maximum 3072 (the hole starts at 0xC000_0000); lower values are
/// for tests (small guests with high RAM) and machines whose 32-bit PCI windows sit lower.
pub const GUEST_LOW_DEFAULT: u64 = 3072;
pub const GUEST_LOW_MIN: u64 = 256;
pub const MGMT_VCPUS_DEFAULT: u64 = 1;
pub const MGMT_VCPUS_MAX: u64 = 2;
/// Hypervisor heap in MiB (ADR-027, N14): the first 64 MiB are claimed before the arguments are read.
pub const HEAP_DEFAULT: u64 = 64;
pub const HEAP_MAX: u64 = 1024;
/// Guest page pool in MiB when given with `pool=` (default: everything but a reserve, `auto`).
pub const POOL_MIN: u64 = 512;
pub const POOL_MAX: u64 = 4 << 20;
/// Share of a template's RAM a fork may copy, in percent (P7).
pub const FORK_COW_DEFAULT: u32 = 25;
/// Seconds the pre-boot key prompt waits (0 = no prompt at all).
pub const BOOT_WAIT_DEFAULT: u32 = 2;
pub const BOOT_WAIT_MAX: u32 = 600;
/// Consecutive host crashes before the next boot is a safe-mode boot (0 = guard off).
pub const CRASH_LIMIT_DEFAULT: u32 = 3;
pub const CRASH_LIMIT_MAX: u32 = 20;
/// Seconds the management VM must have run for a boot to count as healthy.
pub const HEALTHY_DEFAULT: u32 = 60;
pub const HEALTHY_MAX: u32 = 3600;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MgmtSettings {
    pub mem_mib: u64,
    pub vcpus: usize,
    pub nic: NicArg,
    pub heap_mib: u64,
    /// `None` = automatic
    pub pool_mib: Option<u64>,
    pub fork_cow_pct: u32,
    pub guest_low_mib: u64,
    pub on_panic: OnPanic,
    pub boot_wait_s: u32,
    pub crash_limit: u32,
    pub healthy_s: u32,
}

/// Effective settings plus one note per value that was replaced by its default.
pub fn resolve(a: &BootArgs) -> (MgmtSettings, Vec<String>) {
    let mut notes = Vec::new();
    let mut ranged = |key: &str, v: Option<u64>, min: u64, max: u64, def: u64, even: bool| -> u64 {
        match v {
            None => def,
            Some(n) if (min..=max).contains(&n) && (!even || n % 2 == 0) => n,
            Some(n) => {
                let ev = if even { ", even" } else { "" };
                notes.push(format!(
                    "{key}={n} invalid ({min}..={max}{ev}), using {def}"
                ));
                def
            }
        }
    };
    let mem_mib = ranged(
        "mgmt_mem",
        a.mgmt_mem,
        MGMT_MEM_MIN,
        MGMT_MEM_MAX,
        MGMT_MEM_DEFAULT,
        true,
    );
    let vcpus = ranged(
        "mgmt_vcpus",
        a.mgmt_vcpus,
        1,
        MGMT_VCPUS_MAX,
        MGMT_VCPUS_DEFAULT,
        false,
    ) as usize;
    let guest_low_mib = ranged(
        "guest_low",
        a.guest_low_mib,
        GUEST_LOW_MIN,
        GUEST_LOW_DEFAULT,
        GUEST_LOW_DEFAULT,
        true,
    );
    let heap_mib = ranged(
        "heap",
        a.heap_mib,
        HEAP_DEFAULT,
        HEAP_MAX,
        HEAP_DEFAULT,
        false,
    );
    let pool_mib = a.pool_mib.and_then(|n| {
        if (POOL_MIN..=POOL_MAX).contains(&n) {
            Some(n)
        } else {
            notes.push(format!(
                "pool={n} invalid ({POOL_MIN}..={POOL_MAX}), using auto"
            ));
            None
        }
    });
    let fork_cow_pct = match a.fork_cow_pct {
        None => FORK_COW_DEFAULT,
        Some(n) if (1..=100).contains(&n) => n,
        Some(n) => {
            notes.push(format!(
                "fork_cow={n} invalid (1..=100), using {FORK_COW_DEFAULT}"
            ));
            FORK_COW_DEFAULT
        }
    };
    let boot_wait_s = match a.boot_wait {
        None => BOOT_WAIT_DEFAULT,
        Some(n) if n <= BOOT_WAIT_MAX => n,
        Some(n) => {
            notes.push(format!(
                "boot_wait={n} invalid (0..={BOOT_WAIT_MAX}), using {BOOT_WAIT_DEFAULT}"
            ));
            BOOT_WAIT_DEFAULT
        }
    };
    let crash_limit = match a.crash_limit {
        None => CRASH_LIMIT_DEFAULT,
        Some(n) if n <= CRASH_LIMIT_MAX => n,
        Some(n) => {
            notes.push(format!(
                "crash_limit={n} invalid (0..={CRASH_LIMIT_MAX}), using {CRASH_LIMIT_DEFAULT}"
            ));
            CRASH_LIMIT_DEFAULT
        }
    };
    let healthy_s = match a.healthy_s {
        None => HEALTHY_DEFAULT,
        Some(n) if (1..=HEALTHY_MAX).contains(&n) => n,
        Some(n) => {
            notes.push(format!(
                "healthy_s={n} invalid (1..={HEALTHY_MAX}), using {HEALTHY_DEFAULT}"
            ));
            HEALTHY_DEFAULT
        }
    };
    if a.unknown > 0 {
        notes.push(format!(
            "{} unrecognised or invalid argument(s): {}",
            a.unknown,
            a.bad_keys.as_str()
        ));
    }
    (
        MgmtSettings {
            mem_mib,
            vcpus,
            nic: a.mgmt_nic.unwrap_or(NicArg::First),
            heap_mib,
            pool_mib,
            fork_cow_pct,
            guest_low_mib,
            on_panic: a.on_panic.unwrap_or(OnPanic::Reset),
            boot_wait_s,
            crash_limit,
            healthy_s,
        },
        notes,
    )
}

/// Display of a NIC choice as it is written in `fv.cfg`.
pub fn nic_text(n: NicArg) -> String {
    match n {
        NicArg::First => "first".into(),
        NicArg::None => "none".into(),
        NicArg::At { bus, dev, func } => format!("{bus:02x}:{dev:02x}.{func:x}"),
    }
}

impl MgmtSettings {
    /// The `FV-BOOT-CONFIG:` line with the effective values.
    pub fn line(&self, a: &BootArgs) -> String {
        let admin: Vec<String> = a.mgmt_admin.iter().map(|c| format!("{c}")).collect();
        format!(
            "FV-BOOT-CONFIG: mgmt_mem={} mgmt_vcpus={} mgmt_nic={} heap={} on_panic={} boot_wait={} wdt={} mgmt_admin={} crash_limit={} healthy_s={} pool={} fork_cow={} guest_low={}",
            self.mem_mib,
            self.vcpus,
            nic_text(self.nic),
            self.heap_mib,
            match self.on_panic {
                OnPanic::Reset => "reset",
                OnPanic::Halt => "halt",
            },
            self.boot_wait_s,
            a.wdt_s.map_or(String::from("off"), |n| format!("{n}")),
            if admin.is_empty() {
                String::from("closed")
            } else {
                admin.join(",")
            },
            self.crash_limit,
            self.healthy_s,
            self.pool_mib.map_or(String::from("auto"), |n| format!("{n}")),
            self.fork_cow_pct,
            self.guest_low_mib
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults() {
        let (s, n) = resolve(&BootArgs::default());
        assert!(n.is_empty());
        assert_eq!(s.mem_mib, 512);
        assert_eq!(s.vcpus, 1);
        assert_eq!(s.nic, NicArg::First);
        assert_eq!(s.heap_mib, 64);
        assert_eq!((s.pool_mib, s.fork_cow_pct), (None, 25));
        assert_eq!(s.on_panic, OnPanic::Reset);
        assert_eq!(s.boot_wait_s, 2);
    }

    #[test]
    fn pool_and_fork_cow_are_validated() {
        let (s, n) = resolve(&BootArgs::parse("pool=6144 fork_cow=10"));
        assert!(n.is_empty(), "{n:?}");
        assert_eq!((s.pool_mib, s.fork_cow_pct), (Some(6144), 10));
        let (s, n) = resolve(&BootArgs::parse("pool=16 fork_cow=0"));
        assert_eq!((s.pool_mib, s.fork_cow_pct), (None, 25));
        assert_eq!(n.len(), 2, "{n:?}");
        assert!(resolve(&BootArgs::parse("pool=auto")).0.pool_mib.is_none());
        let a = BootArgs::parse("pool=2048");
        assert!(resolve(&a)
            .0
            .line(&a)
            .ends_with(" pool=2048 fork_cow=25 guest_low=3072"));
    }

    #[test]
    fn valid_values_are_taken() {
        let a = BootArgs::parse(
            "mgmt_mem=768 mgmt_vcpus=2 heap=96 mgmt_nic=03:00.0 on_panic=halt boot_wait=0 wdt=30",
        );
        let (s, n) = resolve(&a);
        assert!(n.is_empty(), "{n:?}");
        assert_eq!(
            (s.mem_mib, s.vcpus, s.heap_mib, s.boot_wait_s),
            (768, 2, 96, 0)
        );
        assert_eq!(
            s.nic,
            NicArg::At {
                bus: 3,
                dev: 0,
                func: 0
            }
        );
        assert_eq!(s.on_panic, OnPanic::Halt);
        assert_eq!(
            s.line(&a),
            "FV-BOOT-CONFIG: mgmt_mem=768 mgmt_vcpus=2 mgmt_nic=03:00.0 heap=96 on_panic=halt boot_wait=0 wdt=30 mgmt_admin=closed crash_limit=3 healthy_s=60 pool=auto fork_cow=25 guest_low=3072"
        );
    }

    #[test]
    fn out_of_range_falls_back_with_a_note() {
        for (arg, key) in [
            ("mgmt_mem=100", "mgmt_mem"),
            ("mgmt_mem=65536", "mgmt_mem"),
            ("guest_low=128", "guest_low"),
            ("guest_low=4096", "guest_low"),
            ("guest_low=257", "guest_low"),
            ("mgmt_mem=513", "mgmt_mem"),
            ("mgmt_vcpus=7", "mgmt_vcpus"),
            ("mgmt_vcpus=0", "mgmt_vcpus"),
            ("heap=32", "heap"),
            ("heap=5000", "heap"),
            ("boot_wait=601", "boot_wait"),
            ("crash_limit=21", "crash_limit"),
            ("healthy_s=0", "healthy_s"),
            ("healthy_s=3601", "healthy_s"),
        ] {
            let (s, n) = resolve(&BootArgs::parse(arg));
            assert_eq!(n.len(), 1, "{arg}");
            assert!(n[0].starts_with(key), "{arg}: {n:?}");
            assert_eq!(s.mem_mib, 512);
            assert_eq!(s.vcpus, 1);
            assert_eq!(s.heap_mib, 64);
            assert_eq!(s.boot_wait_s, 2);
            assert_eq!((s.crash_limit, s.healthy_s), (3, 60));
        }
    }

    #[test]
    fn crash_limit_values() {
        for (arg, want) in [("crash_limit=0", 0), ("crash_limit=20", 20), ("wdt=1", 3)] {
            let (s, n) = resolve(&BootArgs::parse(arg));
            assert!(n.is_empty(), "{arg}: {n:?}");
            assert_eq!(s.crash_limit, want, "{arg}");
        }
        // fv.cfg value is kept by `or`, the load-options value wins
        let a = BootArgs::parse("crash_limit=5").or(&BootArgs::parse("crash_limit=7"));
        assert_eq!(resolve(&a).0.crash_limit, 5);
    }

    #[test]
    fn limits_are_inclusive() {
        let (s, n) = resolve(&BootArgs::parse("mgmt_mem=448 heap=1024 boot_wait=600"));
        assert!(n.is_empty());
        assert_eq!((s.mem_mib, s.heap_mib, s.boot_wait_s), (448, 1024, 600));
        let (s, n) = resolve(&BootArgs::parse("mgmt_mem=57344 guest_low=256"));
        assert!(n.is_empty(), "{n:?}");
        assert_eq!((s.mem_mib, s.guest_low_mib), (57344, 256));
    }

    #[test]
    fn unparsable_values_are_reported_by_name() {
        let a = BootArgs::parse("mgmt_mem=lots mgmt_nic=eth0 bogus=1 mgmt_vcpus=2");
        let (s, n) = resolve(&a);
        assert_eq!(s.mem_mib, 512);
        assert_eq!(s.vcpus, 2);
        assert_eq!(s.nic, NicArg::First);
        assert_eq!(n.len(), 1);
        assert!(n[0].contains("3 unrecognised"), "{n:?}");
        assert!(n[0].contains("mgmt_mem mgmt_nic bogus"), "{n:?}");
    }

    #[test]
    fn nic_arg_forms() {
        assert_eq!(NicArg::parse("first"), Some(NicArg::First));
        assert_eq!(NicArg::parse("none"), Some(NicArg::None));
        assert_eq!(
            NicArg::parse("0000:3b:1f.7"),
            Some(NicArg::At {
                bus: 0x3b,
                dev: 0x1f,
                func: 7
            })
        );
        assert_eq!(
            NicArg::parse("3:0.0"),
            Some(NicArg::At {
                bus: 3,
                dev: 0,
                func: 0
            })
        );
        for bad in [
            "",
            "03:20.0",
            "03:00.8",
            "03:00",
            "3b",
            "100:00.0",
            "xx:00.0",
            "03:00.0.1",
        ] {
            assert_eq!(NicArg::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn merge_keeps_the_first_value_and_bad_keys() {
        let a = BootArgs::parse("mgmt_mem=600 bad1=1")
            .or(&BootArgs::parse("mgmt_mem=700 heap=80 bad2=2"));
        assert_eq!(a.mgmt_mem, Some(600));
        assert_eq!(a.heap_mib, Some(80));
        assert_eq!(a.unknown, 2);
        assert_eq!(a.bad_keys.as_str(), "bad1 bad2");
    }

    #[test]
    fn bad_key_list_is_bounded() {
        let mut text = String::new();
        for i in 0..40 {
            text.push_str(&format!("key{i}=1 "));
        }
        let a = BootArgs::parse(&text);
        assert_eq!(a.unknown, 40);
        assert!(a.bad_keys.as_str().len() <= 96);
        assert!(a.bad_keys.as_str().starts_with("key0 key1"));
    }
}
