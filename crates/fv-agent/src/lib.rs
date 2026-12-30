//! fv-agent — what a guest does right after it was forked (ADR-046).
//!
//! The fork continues the template's memory: same kernel random-number state, same host name. The
//! hypervisor therefore gives every VM a configuration blob (`FV_CONFIG_READ`, fresh entropy and
//! wall clock, host name and user data of the API client). The agent reads it, reseeds the kernel,
//! sets the host name, runs the post-fork command, prints a ready marker and reports `FV_STATE(READY)`.
//!
//! The logic is pure: every effect goes through [`Sys`], which the test guest program `guest-init` implements with
//! raw Linux syscalls and the tests here with a recording fake.
//!
//! User data is a list of `key=value` lines. Known keys: `cmd` (program and arguments split at
//! spaces, no shell; run once), `verbose=1` (print the configuration and a sample of the fresh
//! kernel random bytes: for tests, never in production, the sample is a secret).
#![no_std]

use core::fmt::Arguments;
use fv_hypercall::Config;

/// The effects of the agent. Errors are negative errno values from the kernel or the hypervisor.
pub trait Sys {
    /// `FV_CONFIG_READ` into `buf`; returns the number of bytes.
    fn config_read(&mut self, buf: &mut [u8]) -> Result<usize, i64>;
    /// `RNDADDENTROPY` crediting the full length (the bytes come from the host's hardware RNG).
    fn add_entropy(&mut self, bytes: &[u8]) -> Result<(), i64>;
    /// `RNDRESEEDCRNG`: new key for the kernel's generator; also invalidates the vDSO `getrandom` state.
    fn reseed_crng(&mut self) -> Result<(), i64>;
    /// Fill `out` from `getrandom(2)` (to show the generators differ).
    fn random_sample(&mut self, out: &mut [u8]) -> Result<(), i64>;
    fn set_hostname(&mut self, name: &[u8]) -> Result<(), i64>;
    /// Give the NIC of the fork its own identity: MAC, address (/16, the worker network) and the
    /// default route via `gateway`. The template's address and route are replaced.
    fn set_net(&mut self, mac: [u8; 6], ip: [u8; 4], gateway: [u8; 4]) -> Result<(), i64>;
    /// Run `cmd` (program and arguments, split at spaces, no shell) and wait; returns the exit code.
    fn run_command(&mut self, cmd: &[u8]) -> Result<i32, i64>;
    /// `CLOCK_REALTIME` in seconds.
    fn realtime_secs(&mut self) -> u64;
    /// Set `CLOCK_REALTIME` (the guest's TSC continues from the snapshot, so its clock is as old as the
    /// template's freeze: the agent steps it to the host's wall clock from the blob).
    fn set_realtime(&mut self, secs: u64) -> Result<(), i64>;
    /// `FV_STATE(READY)`.
    fn state_ready(&mut self) -> Result<(), i64>;
    /// One console line (the implementation adds the newline).
    fn line(&mut self, args: Arguments<'_>);
}

/// Result of [`run_after_fork`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Outcome {
    /// the configuration was read and valid, `FV_STATE(READY)` was issued
    pub ready: bool,
    /// steps that failed (the agent carries on: a failed host name must not block the job)
    pub failed: u32,
}

/// The value of `key` in user data lines (`key=value`), first match.
pub fn user_value<'a>(data: &'a [u8], key: &str) -> Option<&'a [u8]> {
    data.split(|&b| b == b'\n').find_map(|l| {
        let l = l.strip_suffix(b"\r").unwrap_or(l);
        let rest = l.strip_prefix(key.as_bytes())?;
        rest.strip_prefix(b"=")
    })
}

struct Hex<'a>(&'a [u8]);
impl core::fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

/// Printable ASCII only, anything else as `?` (the data is the client's, the console is shared).
struct Text<'a>(&'a [u8]);
impl core::fmt::Display for Text<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.iter().try_for_each(|&b| {
            let c = if (0x20..0x7f).contains(&b) {
                b as char
            } else {
                '?'
            };
            write!(f, "{c}")
        })
    }
}

/// Apply the configuration of a fork. `id` is what `FV_READY` returned (the fork's VM id).
pub fn run_after_fork(sys: &mut impl Sys, id: u64) -> Outcome {
    let mut out = Outcome::default();
    let mut buf = [0u8; Config::SIZE];
    let cfg = match sys.config_read(&mut buf) {
        Ok(n) if n <= buf.len() => Config::decode(&buf[..n]).ok(),
        _ => None,
    };
    let Some(cfg) = cfg else {
        sys.line(format_args!(
            "FV-AGENT: WARN no valid configuration (id={id})"
        ));
        out.failed += 1;
        return out;
    };
    if u64::from(cfg.vm_id) != id || cfg.flags & Config::F_FORK == 0 {
        sys.line(format_args!(
            "FV-AGENT: WARN configuration is for vm{} (fork={}), not for vm{id}",
            cfg.vm_id,
            cfg.flags & Config::F_FORK != 0
        ));
        out.failed += 1;
        return out;
    }
    let data = cfg.input.data_bytes();
    let verbose = user_value(data, "verbose") == Some(b"1");

    for (r, name) in [
        (sys.add_entropy(&cfg.entropy), "entropy"),
        (sys.reseed_crng(), "reseed"),
    ] {
        if r.is_err() {
            sys.line(format_args!("FV-AGENT: WARN {name} failed"));
            out.failed += 1;
        }
    }
    let host = cfg.input.hostname_bytes();
    if !host.is_empty() && sys.set_hostname(host).is_err() {
        sys.line(format_args!("FV-AGENT: WARN hostname failed"));
        out.failed += 1;
    }
    // the network before the post-fork command: the command may want to reach the gateway
    if cfg.ipv4 != [0; 4] {
        match sys.set_net(cfg.mac, cfg.ipv4, cfg.gateway) {
            Ok(()) => {
                let [a, b, c, d] = cfg.ipv4;
                sys.line(format_args!("FV-AGENT: net ip={a}.{b}.{c}.{d}"));
            }
            Err(e) => {
                sys.line(format_args!("FV-AGENT: WARN network failed ({e})"));
                out.failed += 1;
            }
        }
    }
    // and the clock: what the command writes down as "now" must not be the time of the template
    let before = sys.realtime_secs() as i64 - cfg.wall_secs as i64;
    let mut stepped = None;
    if !(-1..=1).contains(&before) {
        match sys.set_realtime(cfg.wall_secs) {
            Ok(()) => stepped = Some(before),
            Err(e) => {
                sys.line(format_args!("FV-AGENT: WARN clock step failed ({e})"));
                out.failed += 1;
            }
        }
    }
    if let Some(cmd) = user_value(data, "cmd").filter(|c| !c.is_empty()) {
        match sys.run_command(cmd) {
            Ok(0) => {}
            Ok(code) => {
                sys.line(format_args!("FV-AGENT: WARN command exited with {code}"));
                out.failed += 1;
            }
            Err(e) => {
                sys.line(format_args!("FV-AGENT: WARN command failed ({e})"));
                out.failed += 1;
            }
        }
    }
    let skew = sys.realtime_secs() as i64 - cfg.wall_secs as i64;
    if let Some(s) = stepped {
        sys.line(format_args!("FV-AGENT: clock stepped by {} s", -s));
    }
    if verbose {
        sys.line(format_args!(
            "FV-AGENT: config vm={} wall={} host={} data={}",
            cfg.vm_id,
            cfg.wall_secs,
            Text(host),
            Text(data)
        ));
        let mut s = [0u8; 8];
        if sys.random_sample(&mut s).is_ok() {
            sys.line(format_args!("FV-AGENT: urandom={}", Hex(&s)));
        }
    }
    sys.line(format_args!("FV-AGENT: ready id={id} skew_s={skew}"));
    if sys.state_ready().is_err() {
        sys.line(format_args!("FV-AGENT: WARN state failed"));
        out.failed += 1;
    } else {
        out.ready = true;
    }
    out
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;
    use fv_hypercall::ConfigIn;
    use std::string::{String, ToString};
    use std::vec::Vec;

    #[derive(Default)]
    struct Fake {
        blob: Option<Vec<u8>>,
        calls: Vec<String>,
        lines: Vec<String>,
        fail: &'static str,
        now: u64,
    }
    impl Fake {
        fn res(&mut self, what: &str) -> Result<(), i64> {
            self.calls.push(what.to_string());
            if self.fail == what {
                Err(-1)
            } else {
                Ok(())
            }
        }
    }
    impl Sys for Fake {
        fn config_read(&mut self, buf: &mut [u8]) -> Result<usize, i64> {
            self.res("config")?;
            let b = self.blob.as_ref().ok_or(-14)?;
            buf[..b.len()].copy_from_slice(b);
            Ok(b.len())
        }
        fn add_entropy(&mut self, b: &[u8]) -> Result<(), i64> {
            assert_eq!(b.len(), 32);
            self.res("entropy")
        }
        fn reseed_crng(&mut self) -> Result<(), i64> {
            self.res("reseed")
        }
        fn random_sample(&mut self, out: &mut [u8]) -> Result<(), i64> {
            out.fill(0xAB);
            self.res("sample")
        }
        fn set_hostname(&mut self, n: &[u8]) -> Result<(), i64> {
            self.calls
                .push(std::format!("host {}", String::from_utf8_lossy(n)));
            if self.fail == "host" {
                Err(-1)
            } else {
                Ok(())
            }
        }
        fn set_net(&mut self, mac: [u8; 6], ip: [u8; 4], gw: [u8; 4]) -> Result<(), i64> {
            self.calls
                .push(std::format!("net {mac:02x?} {ip:?} {gw:?}"));
            if self.fail == "net" {
                Err(-1)
            } else {
                Ok(())
            }
        }
        fn run_command(&mut self, c: &[u8]) -> Result<i32, i64> {
            self.calls
                .push(std::format!("cmd {}", String::from_utf8_lossy(c)));
            if self.fail == "cmd" {
                Ok(3)
            } else {
                Ok(0)
            }
        }
        fn realtime_secs(&mut self) -> u64 {
            self.now
        }
        fn set_realtime(&mut self, secs: u64) -> Result<(), i64> {
            self.calls.push(std::format!("clock {secs}"));
            self.now = secs;
            if self.fail == "clock" {
                Err(-1)
            } else {
                Ok(())
            }
        }
        fn state_ready(&mut self) -> Result<(), i64> {
            self.res("ready")
        }
        fn line(&mut self, a: Arguments<'_>) {
            self.lines.push(std::format!("{a}"));
        }
    }

    fn blob(id: u32, fork: bool, host: &str, data: &str) -> Vec<u8> {
        let c = Config {
            flags: if fork { Config::F_FORK } else { 0 },
            vm_id: id,
            wall_secs: 1000,
            entropy: [7; 32],
            input: ConfigIn::new(host, data.as_bytes()).unwrap(),
            ..Config::default()
        };
        let mut b = std::vec![0u8; Config::SIZE];
        c.encode(&mut b).unwrap();
        b
    }

    fn net_blob(id: u32) -> Vec<u8> {
        let c = Config {
            flags: Config::F_FORK,
            vm_id: id,
            wall_secs: 1000,
            ipv4: [10, 200, 0, 9],
            mac: [2, 0x46, 0x56, 1, 0, 9],
            gateway: [10, 200, 0, 1],
            ..Config::default()
        };
        let mut b = std::vec![0u8; Config::SIZE];
        c.encode(&mut b).unwrap();
        b
    }

    #[test]
    fn network_is_applied_before_the_command_and_a_failure_is_reported() {
        let mut f = Fake {
            blob: Some(net_blob(4)),
            now: 1000,
            ..Fake::default()
        };
        let o = run_after_fork(&mut f, 4);
        assert!(o.ready && o.failed == 0);
        let net = f.calls.iter().position(|c| c.starts_with("net ")).unwrap();
        assert_eq!(
            f.calls[net],
            "net [02, 46, 56, 01, 00, 09] [10, 200, 0, 9] [10, 200, 0, 1]"
        );
        assert!(net > f.calls.iter().position(|c| c == "reseed").unwrap());
        assert!(f.lines.iter().any(|l| l == "FV-AGENT: net ip=10.200.0.9"));
        // a failure does not stop the agent
        let mut f = Fake {
            blob: Some(net_blob(4)),
            now: 1000,
            fail: "net",
            ..Fake::default()
        };
        let o = run_after_fork(&mut f, 4);
        assert!(o.ready && o.failed == 1);
        assert!(f.lines.iter().any(|l| l.contains("WARN network failed")));
    }

    #[test]
    fn applies_everything_in_order() {
        let mut f = Fake {
            blob: Some(blob(5, true, "job-5", "cmd=/bin/x a b\nverbose=1\nTOKEN=t")),
            now: 1001,
            ..Fake::default()
        };
        let o = run_after_fork(&mut f, 5);
        assert_eq!(
            o,
            Outcome {
                ready: true,
                failed: 0
            }
        );
        assert_eq!(
            f.calls,
            [
                "config",
                "entropy",
                "reseed",
                "host job-5",
                "cmd /bin/x a b",
                "sample",
                "ready"
            ]
        );
        assert!(f.lines.iter().any(|l| l == "FV-AGENT: ready id=5 skew_s=1"));
        assert!(f
            .lines
            .iter()
            .any(|l| l.starts_with("FV-AGENT: urandom=abababab")));
        assert!(f.lines.iter().any(|l| l.contains("host=job-5")));
    }

    #[test]
    fn quiet_by_default_and_no_optional_steps() {
        let mut f = Fake {
            blob: Some(blob(2, true, "", "")),
            now: 1000,
            ..Fake::default()
        };
        assert!(run_after_fork(&mut f, 2).ready);
        assert_eq!(f.calls, ["config", "entropy", "reseed", "ready"]);
        assert_eq!(f.lines, ["FV-AGENT: ready id=2 skew_s=0"]);
    }

    #[test]
    fn failing_steps_are_reported_and_the_agent_carries_on() {
        for step in ["entropy", "reseed", "host", "cmd"] {
            let mut f = Fake {
                blob: Some(blob(2, true, "h", "cmd=/x")),
                fail: step,
                ..Fake::default()
            };
            let o = run_after_fork(&mut f, 2);
            assert_eq!(
                o,
                Outcome {
                    ready: true,
                    failed: 1
                },
                "{step}"
            );
            assert!(
                f.lines.iter().any(|l| l.starts_with("FV-AGENT: WARN")),
                "{step}"
            );
        }
        let mut f = Fake {
            blob: Some(blob(2, true, "", "")),
            fail: "ready",
            ..Fake::default()
        };
        assert_eq!(
            run_after_fork(&mut f, 2),
            Outcome {
                ready: false,
                failed: 1
            }
        );
    }

    #[test]
    fn refuses_a_wrong_or_broken_blob() {
        // not a fork, wrong id, unreadable, garbage
        for (b, id) in [
            (Some(blob(5, false, "", "")), 5),
            (Some(blob(5, true, "", "")), 6),
            (None, 5),
            (Some(std::vec![0u8; Config::SIZE]), 5),
        ] {
            let mut f = Fake {
                blob: b,
                ..Fake::default()
            };
            let o = run_after_fork(&mut f, id);
            assert_eq!(
                o,
                Outcome {
                    ready: false,
                    failed: 1
                }
            );
            assert!(!f.calls.iter().any(|c| c == "ready" || c == "entropy"));
        }
    }

    #[test]
    fn user_values() {
        let d = b"a=1\r\ncmd=/x y\nverbose=1\ncmdx=no";
        assert_eq!(user_value(d, "a"), Some(&b"1"[..]));
        assert_eq!(user_value(d, "cmd"), Some(&b"/x y"[..]));
        assert_eq!(user_value(d, "verbose"), Some(&b"1"[..]));
        assert_eq!(user_value(d, "missing"), None);
        assert_eq!(user_value(b"", "a"), None);
    }

    #[test]
    fn the_command_sees_the_right_time() {
        let mut f = Fake {
            blob: Some(blob(5, true, "", "cmd=/x")),
            now: 1,
            ..Fake::default()
        };
        assert!(run_after_fork(&mut f, 5).ready);
        assert_eq!(
            f.calls,
            [
                "config",
                "entropy",
                "reseed",
                "clock 1000",
                "cmd /x",
                "ready"
            ]
        );
    }

    #[test]
    fn steps_a_stale_clock_to_the_blobs_wall_time() {
        // the fork's TSC stopped while the template was frozen: its clock is 600 s behind
        let mut f = Fake {
            blob: Some(blob(4, true, "", "")),
            now: 400,
            ..Fake::default()
        };
        let o = run_after_fork(&mut f, 4);
        assert_eq!(
            o,
            Outcome {
                ready: true,
                failed: 0
            }
        );
        assert!(f.calls.contains(&"clock 1000".to_string()));
        assert!(f
            .lines
            .iter()
            .any(|l| l == "FV-AGENT: clock stepped by 600 s"));
        assert!(f.lines.iter().any(|l| l == "FV-AGENT: ready id=4 skew_s=0"));
        // a clock within a second is left alone
        let mut f = Fake {
            blob: Some(blob(4, true, "", "")),
            now: 1001,
            ..Fake::default()
        };
        run_after_fork(&mut f, 4);
        assert!(!f.calls.iter().any(|c| c.starts_with("clock")));
        // a failing step is reported
        let mut f = Fake {
            blob: Some(blob(4, true, "", "")),
            now: 5,
            fail: "clock",
            ..Fake::default()
        };
        assert_eq!(run_after_fork(&mut f, 4).failed, 1);
    }

    #[test]
    fn console_text_is_sanitised() {
        assert_eq!(std::format!("{}", Text(b"a\x1b[0m\n")), "a?[0m?");
    }
}
