//! The management VM's `fvctl` (installed as `/bin/fvctl`): `fvctl daemon` serves the JSON API on port 8080 inside
//! the management VM; every other subcommand is the command line of the crate `fvctl`, a client of the same API.

use fvctl::cli::{self, Extension, Usage};
use fvctl_daemon::access::{self, AdminPolicy};
use fvctl_daemon::api::{AfterReply, Api, Egress, Net};
use fvctl_daemon::auth;
use fvctl_daemon::hv::{Hv, RealHv};
use fvctl_daemon::serve::Server;
use std::collections::BTreeMap;
use std::io::Write;
use std::net::{Ipv4Addr, TcpListener};
use std::process::Command;
const UPLINK: &str = "uplink0";
const VMNET: &str = "vmnet0";

fn sh(cmd: &str, args: &[&str], stdin: Option<&str>) -> bool {
    let mut c = Command::new(cmd);
    c.args(args);
    if stdin.is_some() {
        c.stdin(std::process::Stdio::piped());
    }
    match c.spawn() {
        Ok(mut ch) => {
            if let (Some(s), Some(mut si)) = (stdin, ch.stdin.take()) {
                let _ = si.write_all(s.as_bytes());
            }
            ch.wait().map(|s| s.success()).unwrap_or(false)
        }
        Err(e) => {
            eprintln!("fvctl: cannot run {cmd}: {e}");
            false
        }
    }
}

/// vmnet0 10.200.0.1/16, forwarding, NAT to the uplink, the default-drop `forward` chain (workers
/// reach the uplink only through their own egress rule, B7/N2) and the `input` chain that keeps
/// workers and unlisted uplink hosts away from the API (ADR-031). False if nftables refused it:
/// then no networked worker is created.
fn setup_network(policy: &AdminPolicy, port: u16) -> bool {
    sh("ip", &["link", "set", VMNET, "up"], None);
    sh("ip", &["addr", "add", "10.200.0.1/16", "dev", VMNET], None);
    let _ = std::fs::write("/proc/sys/net/ipv4/ip_forward", "1");
    let rules = format!(
        "table ip fv {{\n{} chain post {{ type nat hook postrouting priority 100; oifname \"{UPLINK}\" masquerade; }}\n chain prerouting {{ type nat hook prerouting priority -100; }}\n{}{}{}}}\n",
        access::forward_chain(VMNET, UPLINK),
        access::output_chain(VMNET),
        access::untracked_chains(UPLINK, port),
        access::input_rules(policy, VMNET, UPLINK, port)
    );
    if sh("nft", &["-f", "-"], Some(&rules)) {
        // the files exist once a rule uses connection tracking
        for (file, value) in access::conntrack_settings() {
            let old = std::fs::read_to_string(file).unwrap_or_default();
            match std::fs::write(file, value.to_string()) {
                Ok(()) => eprintln!("fvctl: {file}: {} -> {value}", old.trim()),
                Err(e) => eprintln!("FV-FVCTL: WARN {file} not set to {value}: {e}"),
            }
        }
        eprintln!("fvctl: NAT {VMNET} -> {UPLINK} active, forward default drop, API input filter {policy:?}");
        true
    } else {
        eprintln!("fvctl: nftables setup failed: networked workers will be refused");
        false
    }
}

struct Nft {
    /// the table (with the default-drop forward chain) loaded at daemon start
    ok: bool,
    /// the workers in the set `live`: whose connections pass
    live: BTreeMap<u32, Ipv4Addr>,
}
impl Net for Nft {
    fn ready(&self) -> bool {
        self.ok
    }
    fn apply_egress(&mut self, vm: u32, ip: Ipv4Addr, p: &Egress) -> Result<(), String> {
        let script = access::admit_script(vm, ip, p, VMNET, UPLINK);
        if sh("nft", &["-f", "-"], Some(&script)) {
            self.live.insert(vm, ip);
            Ok(())
        } else {
            Err(format!("nft rejected `{}`", script.trim_end()))
        }
    }
    fn remove_egress(&mut self, vm: u32) {
        // first the connections, then the rules for new ones
        if let Some(ip) = self.live.remove(&vm) {
            if !sh("nft", &["-f", "-"], Some(&access::retire_script(vm, ip))) {
                eprintln!("FV-FVCTL: WARN vm{vm}: its connections could not be ended");
            }
        }
        // egress rules sit in `forward`, publications in `forward` and `prerouting`; all carry the VM's tag
        for chain in ["forward", "prerouting"] {
            let out = Command::new("nft")
                .args(["-a", "list", "chain", "ip", "fv", chain])
                .output();
            let Ok(out) = out else { continue };
            let tag = format!("\"{}\"", access::tag(vm));
            for l in String::from_utf8_lossy(&out.stdout).lines() {
                if l.contains(&tag) {
                    if let Some(h) = l
                        .rsplit("# handle ")
                        .next()
                        .and_then(|h| h.trim().parse::<u32>().ok())
                    {
                        sh(
                            "nft",
                            &[
                                "delete",
                                "rule",
                                "ip",
                                "fv",
                                chain,
                                "handle",
                                &h.to_string(),
                            ],
                            None,
                        );
                    }
                }
            }
        }
    }
    fn publish(
        &mut self,
        vm: u32,
        ip: Ipv4Addr,
        pubs: &[(u16, u16)],
        allow: &[access::Cidr],
    ) -> Result<(), String> {
        if !pubs.is_empty() {
            for limit in access::limit_rules(vm, ip, false, VMNET, UPLINK) {
                if !sh("nft", &["add", "rule", "ip", "fv", "forward", &limit], None) {
                    self.remove_egress(vm);
                    return Err(format!("nft rejected `{limit}`"));
                }
            }
        }
        for (public, guest) in pubs {
            let (pre, fwd) = access::publish_rules(vm, ip, *public, *guest, allow, VMNET, UPLINK);
            if !sh(
                "nft",
                &["add", "rule", "ip", "fv", "prerouting", &pre],
                None,
            ) || !sh("nft", &["add", "rule", "ip", "fv", "forward", &fwd], None)
            {
                self.remove_egress(vm);
                return Err(format!("nft rejected the rules for port {public}"));
            }
        }
        Ok(())
    }
    fn uplink_addr(&self) -> Option<String> {
        let out = Command::new("ip")
            .args(["-4", "-o", "addr", "show", "dev", UPLINK])
            .output()
            .ok()?;
        String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .skip_while(|w| *w != "inet")
            .nth(1)
            .and_then(|a| a.split('/').next())
            .map(str::to_string)
    }
}

fn daemon(
    addr: &str,
    net_setup: bool,
    policy: AdminPolicy,
    token: Option<[u8; 32]>,
) -> Result<(), String> {
    let mut hv = RealHv::open().map_err(|e| format!("/dev/fvhv: {e}"))?;
    let v = hv
        .version()
        .map_err(|e| format!("hypercall failed ({e:?}): not in a Ferrovisor mgmt VM?"))?;
    eprintln!("fvctl: hypervisor ABI {v:#x}");
    let port = addr
        .rsplit(':')
        .next()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8080);
    let net_ok = net_setup && setup_network(&policy, port);
    if policy == AdminPolicy::Open {
        eprintln!("FV-FVCTL: WARNING the API is open to every uplink address (no --admin list)");
    }
    let mut api = Api::new(
        hv,
        Nft {
            ok: net_ok,
            live: BTreeMap::new(),
        },
    );
    // a restarted management VM: take the workers back from the hypervisor (owner blobs)
    let restart = std::fs::read_to_string("/proc/cmdline")
        .ok()
        .and_then(|c| {
            c.split_whitespace().find_map(|w| {
                w.strip_prefix("fvrestart=")
                    .and_then(|v| v.parse::<u32>().ok())
            })
        })
        .unwrap_or(0);
    match api.rebuild() {
        Ok((n, o)) => {
            eprintln!(
                "FV-FVCTL: rebuilt {n} VM(s) from the hypervisor ({o} orphan), fvrestart={restart}"
            )
        }
        Err(e) => eprintln!("FV-FVCTL: rebuild failed ({e:?}), fvrestart={restart}"),
    }
    let l = TcpListener::bind(addr).map_err(|e| format!("bind {addr}: {e}"))?;
    eprintln!("fvctl: API on http://{addr}");
    if token.is_none() {
        eprintln!("FV-FVCTL: no token configured: the --admin list is the only access control");
    }
    let server = Server::new(api, policy, token, Box::new(after_reply));
    server.run(l);
    Ok(())
}

/// What a request asked for after its reply went out.
fn after_reply(a: AfterReply, api: &std::sync::Mutex<Api<RealHv, Nft>>) {
    match a {
        AfterReply::Restart => {
            eprintln!("FV-FVCTL: asking the hypervisor to restart the management VM");
            let r = api
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .hv
                .restart_mgmt();
            if let Err(e) = r {
                eprintln!("FV-FVCTL: HV_RESTART_MGMT failed: {e:?}");
            }
        }
        AfterReply::Reboot => {
            eprintln!("FV-FVCTL: rebooting the guest kernel (unplanned restart, test aid)");
            sh("reboot", &["-f"], None);
        }
        AfterReply::Hang => {
            // a deadlocked daemon: every request and the heartbeat (which goes through this lock) wait forever. Starving
            // user space with a real-time busy loop does not work since Linux 6.12: the fair server keeps giving normal
            // tasks 50 ms per second
            eprintln!("FV-FVCTL: holding the API lock forever (hang test aid): no more requests, no heartbeat");
            let _held = api.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
            }
        }
        AfterReply::Panic => {
            eprintln!("FV-FVCTL: crashing the guest kernel (unplanned restart, test aid)");
            // sysrq `c`: the kernel panics; `panic=-1` on the command line resets the machine at once
            if std::fs::write("/proc/sysrq-trigger", "c").is_err() {
                eprintln!("FV-FVCTL: no sysrq here, rebooting instead");
                sh("reboot", &["-f"], None);
            }
        }
    }
}

/// `fvctl daemon [--listen ADDR] [--no-net-setup] [--admin ...] [--token-hash ...]`: runs until the process ends.
fn daemon_command(args: &[String]) -> Result<i32, Usage> {
    let rest: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut listen = "0.0.0.0:8080".to_string();
    let mut net = true;
    let mut policy = AdminPolicy::Closed;
    let mut token: Option<[u8; 32]> = None;
    let mut i = 0;
    while i < rest.len() {
        match rest[i] {
            "--listen" if i + 1 < rest.len() => {
                listen = rest[i + 1].to_string();
                i += 1;
            }
            "--no-net-setup" => net = false,
            "--token-hash" if i + 1 < rest.len() => {
                token = Some(auth::parse_hash(rest[i + 1]).ok_or_else(|| {
                    eprintln!("fvctl: --token-hash wants 64 lowercase hex digits (SHA-256)");
                    Usage
                })?);
                i += 1;
            }
            "--admin" if i + 1 < rest.len() => {
                policy = AdminPolicy::parse(rest[i + 1]).ok_or_else(|| {
                    eprintln!("fvctl: --admin wants open, closed or CIDR[,CIDR...]");
                    Usage
                })?;
                i += 1;
            }
            _ => return Err(Usage),
        }
        i += 1;
    }
    if let Err(e) = daemon(&listen, net, policy, token) {
        eprintln!("fvctl: {e}");
        return Ok(1);
    }
    Ok(0)
}

fn main() {
    let ext = [Extension {
        command: "daemon",
        usage: "daemon [--listen ADDR] [--no-net-setup] [--admin open|closed|CIDR,...] [--token-hash SHA256HEX]",
        run: &daemon_command,
    }];
    std::process::exit(cli::run(std::env::args().skip(1), &ext))
}
