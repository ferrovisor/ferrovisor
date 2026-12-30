//! Who may use the management API (ADR-031). Two layers enforce the same policy:
//! the nftables `input` chain built by [`input_rules`] and the daemon's per-connection
//! [`peer_allowed`] check (which also holds if nftables failed to load).
//!
//! - Workers (vmnet0, 10.200.0.0/16) never reach the API.
//! - The uplink is limited to the admin allow-list (`--admin`, from the hypervisor's `mgmt_admin=`).
//! - Loopback (the local `fvctl` CLI) is always allowed.

use std::net::{IpAddr, Ipv4Addr};

/// The worker network behind vmnet0.
pub const WORKER_NET: Cidr = Cidr {
    addr: Ipv4Addr::new(10, 200, 0, 0),
    len: 16,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    pub addr: Ipv4Addr,
    pub len: u8,
}

impl Cidr {
    /// Strict `a.b.c.d/len`.
    pub fn parse(s: &str) -> Option<Cidr> {
        let (ip, len) = s.split_once('/')?;
        if len.is_empty() || len.len() > 2 || !len.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let len: u8 = len.parse().ok()?;
        (len <= 32).then_some(())?;
        Some(Cidr {
            addr: ip.parse().ok()?,
            len,
        })
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = if self.len == 0 {
            0
        } else {
            u32::MAX << (32 - self.len)
        };
        u32::from(ip) & mask == u32::from(self.addr) & mask
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

/// Access to the API from the uplink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminPolicy {
    /// nobody on the uplink
    Closed,
    /// anybody on the uplink (transition default while the lab migrates, ADR-031)
    Open,
    /// only these networks
    Allow(Vec<Cidr>),
}

impl AdminPolicy {
    /// `open`, `closed` or a comma-separated CIDR list.
    pub fn parse(s: &str) -> Option<AdminPolicy> {
        match s {
            "open" => Some(AdminPolicy::Open),
            "closed" => Some(AdminPolicy::Closed),
            l => l
                .split(',')
                .map(Cidr::parse)
                .collect::<Option<Vec<_>>>()
                .filter(|v| !v.is_empty())
                .map(AdminPolicy::Allow),
        }
    }
}

/// May `peer` use the API?
pub fn peer_allowed(peer: IpAddr, policy: &AdminPolicy) -> bool {
    let v4 = match peer {
        IpAddr::V4(a) => a,
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(a) => a,
            None => return a.is_loopback(),
        },
    };
    if v4.is_loopback() {
        return true;
    }
    if WORKER_NET.contains(v4) {
        return false;
    }
    match policy {
        AdminPolicy::Closed => false,
        AdminPolicy::Open => true,
        AdminPolicy::Allow(l) => l.iter().any(|c| c.contains(v4)),
    }
}

/// Destinations `egress: "allow"` does not reach (ADR-060): private, link-local, shared (CGNAT), loopback, benchmark,
/// multicast and reserved ranges, so a worker with internet access is not in the operator's LAN. A worker that needs
/// one of them names it in its egress list.
pub const NOT_INTERNET: [Cidr; 10] = [
    net(0, 0, 0, 0, 8),
    net(10, 0, 0, 0, 8),
    net(100, 64, 0, 0, 10),
    net(127, 0, 0, 0, 8),
    net(169, 254, 0, 0, 16),
    net(172, 16, 0, 0, 12),
    net(192, 168, 0, 0, 16),
    net(198, 18, 0, 0, 15),
    net(224, 0, 0, 0, 4),
    net(240, 0, 0, 0, 4),
];

const fn net(a: u8, b: u8, c: u8, d: u8, len: u8) -> Cidr {
    Cidr {
        addr: Ipv4Addr::new(a, b, c, d),
        len,
    }
}

fn join(l: &[Cidr]) -> String {
    l.iter()
        .map(|c| c.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The set `live` and the nftables `forward` chain for table `ip fv` (ADR-033, ADR-060): default drop, so a worker
/// reaches the uplink only through its own accept rule ([`egress_rule`]); worker-to-worker traffic through the
/// management VM and new connections from the uplink to workers are dropped.
///
/// Every accepted connection carries the id of its VM as conntrack mark. Its later packets pass only while `live`
/// holds that VM's address together with that id. Connections outlive their VM in the kernel's table and addresses
/// are reused, ids are not: a new VM gets nothing of a connection of the previous owner of its address, and cannot
/// send into one. A peer on the uplink that still talks to a VM that is gone gets a TCP reset.
pub fn forward_chain(vmnet: &str, uplink: &str) -> String {
    format!(
        " set live {{ type ipv4_addr . mark; }}\n \
         chain forward {{ type filter hook forward priority 0; policy drop;\n  \
         iifname \"{vmnet}\" oifname \"{uplink}\" ct state established,related ip saddr . ct mark @live accept\n  \
         iifname \"{uplink}\" oifname \"{vmnet}\" ct state established,related ip daddr . ct mark @live accept\n  \
         iifname \"{uplink}\" oifname \"{vmnet}\" ct state established meta l4proto tcp reject with tcp reset\n }}\n"
    )
}

/// Connections one VM may have at a time in each direction: opened by it, and to its published ports (ADR-062).
pub const VM_CONNS: u32 = 2048;
/// New connections per second of one VM in each direction, after a burst of [`VM_BURST`].
pub const VM_RATE: u32 = 200;
pub const VM_BURST: u32 = 1000;
/// Entries of the management VM's connection table (about 20 MiB when full).
pub const CONNTRACK_MAX: u32 = 65536;

/// What the connection table is set to: `(file, value)`. The kernel's own size for a VM of 512 MiB is 4,096 entries, which 500
/// sandboxes in two minutes, or one VM with network access, fill up; from then on every new connection is dropped.
pub fn conntrack_settings() -> [(&'static str, u32); 4] {
    [
        (
            "/sys/module/nf_conntrack/parameters/hashsize",
            CONNTRACK_MAX / 4,
        ),
        ("/proc/sys/net/netfilter/nf_conntrack_max", CONNTRACK_MAX),
        // closed connections: 30 s are enough for late packets on a LAN (default 120)
        (
            "/proc/sys/net/netfilter/nf_conntrack_tcp_timeout_time_wait",
            30,
        ),
        // connections whose VM is gone while the peer is silent: three hours, more than TCP's keepalive (default 5 days)
        (
            "/proc/sys/net/netfilter/nf_conntrack_tcp_timeout_established",
            10_800,
        ),
    ]
}

/// The API's connections, from the uplink and on loopback, are not in the connection table (ADR-062): the rules for them need no
/// state, and no VM can keep the operator out by filling the table.
pub fn untracked_chains(uplink: &str, port: u16) -> String {
    format!(
        " chain raw_in {{ type filter hook prerouting priority -300; policy accept;\n  \
         iifname \"lo\" notrack\n  \
         iifname \"{uplink}\" tcp dport {port} notrack\n }}\n \
         chain raw_out {{ type filter hook output priority -300; policy accept;\n  \
         oifname \"lo\" notrack\n  \
         oifname \"{uplink}\" tcp sport {port} notrack\n }}\n"
    )
}

/// The rules in front of a VM's accept rules that drop new connections: over [`VM_RATE`] per second, and over [`VM_CONNS`] at
/// a time. The second does not count closed connections, which stay in the table for a while, and walks a list; the first
/// bounds both.
pub fn limit_rules(
    vm: u32,
    ip: Ipv4Addr,
    outgoing: bool,
    vmnet: &str,
    uplink: &str,
) -> [String; 2] {
    let which = if outgoing {
        format!("iifname \"{vmnet}\" oifname \"{uplink}\" ip saddr {ip}")
    } else {
        format!("iifname \"{uplink}\" oifname \"{vmnet}\" ip daddr {ip}")
    };
    [
        format!("limit rate over {VM_RATE}/second burst {VM_BURST} packets"),
        format!("ct count over {VM_CONNS}"),
    ]
    .map(|l| format!("{which} ct state new {l} drop comment \"{}\"", tag(vm)))
}

/// Matches the packet that opens a TCP connection. `ct state new` is not enough: ports come again, and while the table still has
/// the closed connection of an earlier VM on the address, the kernel counts the new one as part of that.
const OPENS: &str = "tcp flags & (syn | ack) == syn";

/// The map `owner` and the `output` chain (ADR-061): the daemon's own connections to the agent in a sandbox belong to
/// one VM too. The kernel repeats what a peer has not acknowledged; without this the next VM on the address would get
/// the rest of a command's input that was meant for a VM that is gone. A packet that opens a connection belongs to the VM
/// that has the address now, whatever the table still knows about the same ports ([`OPENS`]).
pub fn output_chain(vmnet: &str) -> String {
    let to = format!("oifname \"{vmnet}\" tcp dport {}", fv_exec::PORT);
    format!(
        " map owner {{ type ipv4_addr : mark; }}\n \
         chain output {{ type filter hook output priority 0; policy accept;\n  \
         {to} {OPENS} ct mark set ip daddr map @owner accept\n  \
         {to} ct state established ip daddr . ct mark @live accept\n  \
         {to} drop\n }}\n"
    )
}

/// `add` or `delete` a worker's elements: whose connections pass (`live`), and who has the address (`owner`).
fn elements(verb: &str, vm: u32, ip: Ipv4Addr) -> String {
    format!(
        "{verb} element ip fv live {{ {ip} . {vm} }}\n{verb} element ip fv owner {{ {ip} : {vm} }}\n"
    )
}

/// `nft -f` input that lets a worker onto the network: its entries in `live` and `owner` and its egress rule (none for deny-all),
/// in one transaction.
pub fn admit_script(
    vm: u32,
    ip: Ipv4Addr,
    policy: &crate::api::Egress,
    vmnet: &str,
    uplink: &str,
) -> String {
    let mut s = elements("add", vm, ip);
    if let Some(rule) = egress_rule(vm, ip, policy, vmnet, uplink) {
        for r in limit_rules(vm, ip, true, vmnet, uplink)
            .iter()
            .chain([&rule, &rule.replace("ct state new", OPENS)])
        {
            s += &format!("add rule ip fv forward {r}\n");
        }
    }
    s
}

/// `nft -f` input that ends every connection of a worker.
pub fn retire_script(vm: u32, ip: Ipv4Addr) -> String {
    elements("delete", vm, ip)
}

/// The accept rule for new connections of one worker (`None` for deny-all: the default drop applies). `ip` is the
/// worker's own address; the vswitch guarantees that frames from it carry exactly that source.
pub fn egress_rule(
    vm: u32,
    ip: Ipv4Addr,
    policy: &crate::api::Egress,
    vmnet: &str,
    uplink: &str,
) -> Option<String> {
    use crate::api::Egress;
    let to = match policy {
        Egress::DenyAll => return None,
        Egress::Allow(l) if l.is_empty() => return None,
        Egress::AllowAll => format!(" ip daddr != {{ {} }}", join(&NOT_INTERNET)),
        // 0.0.0.0/0: really everything the management VM can reach
        Egress::Allow(l) if l.iter().any(|c| c.len == 0) => String::new(),
        Egress::Allow(l) => format!(" ip daddr {{ {} }}", join(l)),
    };
    Some(format!(
        "iifname \"{vmnet}\" oifname \"{uplink}\" ip saddr {ip}{to} ct state new ct mark set {vm} accept comment \"{}\"",
        tag(vm)
    ))
}

/// The comment that marks every rule of a VM.
pub fn tag(vm: u32) -> String {
    format!("fv-vm-{vm}")
}

/// The two rules that publish `public` on the uplink as `ip:guest` for the clients in `allow` (ADR-050): a DNAT in
/// `prerouting` and the matching accept of new connections in `forward`, both limited to those clients and tagged.
pub fn publish_rules(
    vm: u32,
    ip: Ipv4Addr,
    public: u16,
    guest: u16,
    allow: &[Cidr],
    vmnet: &str,
    uplink: &str,
) -> (String, String) {
    let (list, tag) = (join(allow), tag(vm));
    (
        format!(
            "iifname \"{uplink}\" ip saddr {{ {list} }} tcp dport {public} dnat to {ip}:{guest} comment \"{tag}\""
        ),
        format!(
            "iifname \"{uplink}\" oifname \"{vmnet}\" ip saddr {{ {list} }} ip daddr {ip} tcp dport {guest} ct state new ct mark set {vm} accept comment \"{tag}\""
        ),
    )
}

/// nftables `input` chain for table `ip fv` (policy accept for everything not mentioned).
pub fn input_rules(policy: &AdminPolicy, vmnet: &str, uplink: &str, port: u16) -> String {
    let mut r = format!(
        " chain input {{ type filter hook input priority 0; policy accept;\n  \
         ct state established,related accept\n  \
         iifname \"{vmnet}\" icmp type echo-request accept\n  \
         iifname \"{vmnet}\" meta l4proto tcp reject with tcp reset\n  \
         iifname \"{vmnet}\" reject\n"
    );
    let api = format!("iifname \"{uplink}\" tcp dport {port}");
    match policy {
        AdminPolicy::Open => {}
        AdminPolicy::Closed => r += &format!("  {api} reject with tcp reset\n"),
        AdminPolicy::Allow(l) => {
            let set: Vec<String> = l.iter().map(|c| c.to_string()).collect();
            r += &format!("  {api} ip saddr {{ {} }} accept\n", set.join(", "));
            r += &format!("  {api} reject with tcp reset\n");
        }
    }
    r + " }\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn cidr_parse_and_match() {
        let c = Cidr::parse("192.0.2.0/24").unwrap();
        assert!(c.contains("192.0.2.77".parse().unwrap()));
        assert!(!c.contains("198.51.100.1".parse().unwrap()));
        assert!(Cidr::parse("0.0.0.0/0")
            .unwrap()
            .contains("8.8.8.8".parse().unwrap()));
        for bad in [
            "1.2.3.4",
            "1.2.3.4/",
            "1.2.3.4/33",
            "1.2.3/24",
            "a.b.c.d/8",
            "1.2.3.4/+8",
            "",
        ] {
            assert_eq!(Cidr::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn policy_parse() {
        assert_eq!(AdminPolicy::parse("open"), Some(AdminPolicy::Open));
        assert_eq!(AdminPolicy::parse("closed"), Some(AdminPolicy::Closed));
        assert_eq!(
            AdminPolicy::parse("10.0.2.2/32,192.0.2.0/24"),
            Some(AdminPolicy::Allow(vec![
                Cidr::parse("10.0.2.2/32").unwrap(),
                Cidr::parse("192.0.2.0/24").unwrap()
            ]))
        );
        assert_eq!(AdminPolicy::parse("10.0.2.2/32,junk"), None);
        assert_eq!(AdminPolicy::parse(""), None);
    }

    #[test]
    fn who_may_call() {
        let allow = AdminPolicy::parse("10.0.2.2/32").unwrap();
        for (peer, open, closed, listed) in [
            ("127.0.0.1", true, true, true),
            ("::1", true, true, true),
            ("10.200.0.2", false, false, false),
            ("10.200.255.9", false, false, false),
            ("::ffff:10.200.0.2", false, false, false),
            ("10.0.2.2", true, false, true),
            ("10.0.2.3", true, false, false),
            ("2001:db8::1", false, false, false),
        ] {
            assert_eq!(
                peer_allowed(ip(peer), &AdminPolicy::Open),
                open,
                "{peer} open"
            );
            assert_eq!(
                peer_allowed(ip(peer), &AdminPolicy::Closed),
                closed,
                "{peer} closed"
            );
            assert_eq!(peer_allowed(ip(peer), &allow), listed, "{peer} allow");
        }
    }

    #[test]
    fn publication_rules_name_the_clients_and_ports() {
        let allow = [
            Cidr::parse("10.0.2.2/32").unwrap(),
            Cidr::parse("192.0.2.0/24").unwrap(),
        ];
        let (pre, fwd) = publish_rules(
            7,
            "10.200.0.3".parse().unwrap(),
            20000,
            5432,
            &allow,
            "vmnet0",
            "uplink0",
        );
        assert_eq!(
            pre,
            "iifname \"uplink0\" ip saddr { 10.0.2.2/32, 192.0.2.0/24 } tcp dport 20000 dnat to 10.200.0.3:5432 comment \"fv-vm-7\""
        );
        assert_eq!(
            fwd,
            "iifname \"uplink0\" oifname \"vmnet0\" ip saddr { 10.0.2.2/32, 192.0.2.0/24 } ip daddr 10.200.0.3 tcp dport 5432 ct state new ct mark set 7 accept comment \"fv-vm-7\""
        );
    }

    #[test]
    fn nft_rules_per_policy() {
        let open = input_rules(&AdminPolicy::Open, "vmnet0", "uplink0", 8080);
        assert!(open.contains("iifname \"vmnet0\" icmp type echo-request accept"));
        assert!(open.contains("iifname \"vmnet0\" reject"));
        assert!(!open.contains("tcp dport 8080"));
        let closed = input_rules(&AdminPolicy::Closed, "vmnet0", "uplink0", 8080);
        assert!(closed.contains("iifname \"uplink0\" tcp dport 8080 reject"));
        let allow = input_rules(
            &AdminPolicy::parse("10.0.2.2/32,192.0.2.0/24").unwrap(),
            "vmnet0",
            "uplink0",
            8080,
        );
        assert!(allow.contains("tcp dport 8080 ip saddr { 10.0.2.2/32, 192.0.2.0/24 } accept"));
        let (acc, rej) = (
            allow.find("accept\n  iifname \"uplink0\"").unwrap(),
            allow.rfind("reject").unwrap(),
        );
        assert!(acc < rej, "the allow rule comes before the reject");
    }

    #[test]
    fn forward_is_default_drop_and_rules_are_per_worker() {
        use crate::api::Egress;
        let ip: Ipv4Addr = "10.200.0.2".parse().unwrap();
        let r = |p: &Egress| egress_rule(2, ip, p, "vmnet0", "uplink0");
        assert!(forward_chain("vmnet0", "uplink0").contains("policy drop"));
        assert_eq!(r(&Egress::DenyAll), None);
        assert_eq!(r(&Egress::Allow(vec![])), None);
        let l = Egress::Allow(vec![
            Cidr::parse("192.0.2.0/24").unwrap(),
            Cidr::parse("8.8.8.8/32").unwrap(),
        ]);
        assert_eq!(
            r(&l).unwrap(),
            "iifname \"vmnet0\" oifname \"uplink0\" ip saddr 10.200.0.2 ip daddr { 192.0.2.0/24, 8.8.8.8/32 } ct state new ct mark set 2 accept comment \"fv-vm-2\""
        );
    }

    #[test]
    fn no_vm_can_use_up_the_connection_table() {
        // the API does not need it, the rest has room for many VMs at their limit
        let c = untracked_chains("uplink0", 8080);
        assert_eq!(c.matches("notrack").count(), 4);
        assert!(c.contains("iifname \"uplink0\" tcp dport 8080 notrack"));
        // what one VM can hold in a direction: open connections, and closed ones for 30 s
        const { assert!(VM_CONNS + VM_BURST + 30 * VM_RATE < CONNTRACK_MAX / 7) };
        let ip = "10.200.0.2".parse().unwrap();
        let which = "iifname \"uplink0\" oifname \"vmnet0\" ip daddr 10.200.0.2 ct state new";
        assert_eq!(
            limit_rules(7, ip, false, "vmnet0", "uplink0"),
            [
                format!("{which} limit rate over 200/second burst 1000 packets drop comment \"fv-vm-7\""),
                format!("{which} ct count over 2048 drop comment \"fv-vm-7\""),
            ]
        );
        let established = conntrack_settings()[3].1;
        assert!(established > 7200, "longer than the TCP keepalive");
    }

    #[test]
    fn allow_is_the_internet_and_not_the_lan() {
        use crate::api::Egress;
        let ip: Ipv4Addr = "10.200.0.2".parse().unwrap();
        let r = |p: &Egress| egress_rule(2, ip, p, "vmnet0", "uplink0").unwrap();
        assert_eq!(
            r(&Egress::AllowAll),
            "iifname \"vmnet0\" oifname \"uplink0\" ip saddr 10.200.0.2 ip daddr != { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, \
             127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/4, 240.0.0.0/4 } \
             ct state new ct mark set 2 accept comment \"fv-vm-2\""
        );
        let blocked = |a: &str| NOT_INTERNET.iter().any(|c| c.contains(a.parse().unwrap()));
        for a in [
            "10.0.2.2",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "100.127.0.1",
            "255.255.255.255",
        ] {
            assert!(blocked(a), "{a}");
        }
        for a in [
            "1.1.1.1",
            "172.32.0.1",
            "192.169.0.1",
            "100.128.0.1",
            "223.255.255.255",
        ] {
            assert!(!blocked(a), "{a}");
        }
        // everything, the LAN too, has to be spelled out
        let all = Egress::Allow(vec![Cidr::parse("0.0.0.0/0").unwrap()]);
        assert!(!r(&all).contains("daddr"));
    }

    #[test]
    fn a_connection_belongs_to_one_vm() {
        use crate::api::Egress;
        let ip: Ipv4Addr = "10.200.0.2".parse().unwrap();
        let c = forward_chain("vmnet0", "uplink0");
        // no rule takes an established connection without its owner
        for l in c.lines().filter(|l| l.contains("established")) {
            assert!(
                l.contains("ct mark @live accept") || l.contains("reject with tcp reset"),
                "{l}"
            );
        }
        assert!(c.rfind("@live").unwrap() < c.find("reject").unwrap());
        // every way in or out marks the connection; also a worker that may not open any is an owner
        let admit = |p: &Egress| admit_script(7, ip, p, "vmnet0", "uplink0");
        assert_eq!(
            admit(&Egress::DenyAll),
            "add element ip fv live { 10.200.0.2 . 7 }\nadd element ip fv owner { 10.200.0.2 : 7 }\n"
        );
        let s = admit(&Egress::AllowAll);
        assert!(s.starts_with(&admit(&Egress::DenyAll)));
        assert!(s.contains("\nadd rule ip fv forward iifname") && s.contains("ct mark set 7"));
        // the limit comes before the rule that accepts
        let (limit, accept) = (s.find("ct count over 2048 drop"), s.find(" accept comment"));
        assert!(limit.unwrap() < accept.unwrap(), "{s}");
        assert_eq!(
            retire_script(7, ip),
            "delete element ip fv live { 10.200.0.2 . 7 }\ndelete element ip fv owner { 10.200.0.2 : 7 }\n"
        );
        // what the daemon sends to an agent: marked with the owner of the address, else dropped
        let o = output_chain("vmnet0");
        let rules: Vec<&str> = o.lines().filter(|l| l.contains("dport 1023")).collect();
        assert_eq!(rules.len(), 3);
        assert!(rules[0].contains("== syn ct mark set ip daddr map @owner accept"));
        assert!(rules[1].contains("ip daddr . ct mark @live accept"));
        assert!(rules[2].ends_with("dport 1023 drop"));
    }
}
