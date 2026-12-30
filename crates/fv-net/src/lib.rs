//! fv-net — hub-and-spoke virtual switch (ADR-010, docs/04-architecture.md §8).
//!
//! Port 0 is the management VM ("hub"). Frames from a worker port go to the hub only, and only if
//! their source MAC is the one assigned to that port; frames from the hub are delivered by
//! destination MAC (broadcast and multicast to every worker). Workers never talk to each other
//! directly. Pure data structure: the hypervisor wires ports to virtio-net devices.
#![no_std]

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::vec::Vec;

pub type PortId = usize;
pub const HUB: PortId = 0;
pub const MIN_FRAME: usize = 14;
pub const MAX_FRAME: usize = 65535;
/// Frames queued per receiving port before the oldest-first policy drops new ones.
pub const RX_DEPTH: usize = 256;
/// Bytes queued per worker port / at the hub (ADR-027): with 64 KiB frames the frame
/// limit alone allowed 16 MiB per port. A frame that does not fit is dropped and counted.
pub const RX_BYTES: usize = 256 << 10;
pub const HUB_RX_BYTES: usize = 2 << 20;

pub type Mac = [u8; 6];

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PortStats {
    pub tx_frames: u64,
    pub tx_bytes: u64,
    pub rx_frames: u64,
    pub rx_bytes: u64,
    /// frames from this port with a foreign source MAC
    pub spoofed: u64,
    /// frames that could not be delivered (no destination, queue full, malformed)
    pub dropped: u64,
    /// frames from a bound port that are neither IPv4 nor ARP (IPv6, VLAN, other ethertypes)
    pub filtered: u64,
}

/// IPv4 address of a worker port.
pub type Ip4 = [u8; 4];

struct Port {
    mac: Mac,
    /// address the port is bound to (workers created through `VM_CREATE`); `None` = MAC check only
    ip: Option<Ip4>,
    rx: VecDeque<Vec<u8>>,
    /// bytes in `rx`
    rx_bytes: usize,
    stats: PortStats,
}

#[derive(Default)]
pub struct Vswitch {
    ports: Vec<Option<Port>>,
}

/// MAC derived from a VM id: `02:46:56:00:hi:lo` (locally administered, unicast).
pub fn mac_for_vm(id: u32) -> Mac {
    [0x02, 0x46, 0x56, 0x00, (id >> 8) as u8, id as u8]
}

/// The worker network behind the hub (ADR-010, docs/04-architecture.md §8): 10.200.0.0/16, the
/// management VM is 10.200.0.1.
pub const WORKER_NET: Ip4 = [10, 200, 0, 0];
pub const GATEWAY: Ip4 = [10, 200, 0, 1];

/// Is (`mac`, `ip`) a valid worker address pair (B8)? MAC: unicast and locally administered; IP:
/// a host of 10.200.0.0/16 other than the network, the gateway and the broadcast address.
pub fn worker_addr_ok(mac: Mac, ip: Ip4) -> bool {
    let mac_ok = mac[0] & 1 == 0 && mac[0] & 2 != 0;
    let in_net = ip[..2] == WORKER_NET[..2];
    mac_ok && in_net && ip != WORKER_NET && ip != GATEWAY && ip != [10, 200, 255, 255]
}

/// May a worker bound to (`mac`, `ip`) send `frame` (ADR-033)? IPv4 must come from `ip`,
/// ARP must name `mac` and `ip` as its sender; nothing else is forwarded (IPv6, VLAN tags, other
/// ethertypes). The source MAC itself is checked before.
pub fn l3_allowed(frame: &[u8], mac: Mac, ip: Ip4) -> L3 {
    match frame.get(12..14) {
        Some([0x08, 0x00]) => match frame.get(26..30) {
            Some(src) if src == ip => L3::Ok,
            _ => L3::Spoofed,
        },
        Some([0x08, 0x06]) => match (frame.get(22..28), frame.get(28..32)) {
            (Some(sha), Some(spa)) if sha == mac && spa == ip => L3::Ok,
            _ => L3::Spoofed,
        },
        _ => L3::Filtered,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L3 {
    Ok,
    Spoofed,
    Filtered,
}

fn is_multicast(m: &[u8]) -> bool {
    m[0] & 1 != 0
}

impl Vswitch {
    pub const fn new() -> Self {
        Vswitch { ports: Vec::new() }
    }

    /// Add a port with the given MAC; the hub (port 0) is created first by the caller.
    pub fn add_port(&mut self, mac: Mac) -> PortId {
        self.insert(mac, None)
    }

    /// Add a worker port bound to `mac` and `ip` (ADR-033). `None` if another port
    /// already uses the MAC or the address.
    pub fn add_port_bound(&mut self, mac: Mac, ip: Ip4) -> Option<PortId> {
        let taken = self
            .ports
            .iter()
            .flatten()
            .any(|p| p.mac == mac || p.ip == Some(ip));
        (!taken).then(|| self.insert(mac, Some(ip)))
    }

    /// (Re-)create the hub in slot 0, e.g. for a restarted management VM; `None` if it exists.
    pub fn add_hub(&mut self, mac: Mac) -> Option<PortId> {
        if self.has_port(HUB) {
            return None;
        }
        if self.ports.is_empty() {
            self.ports.push(None);
        }
        self.ports[HUB] = Some(Port {
            mac,
            ip: None,
            rx: VecDeque::new(),
            rx_bytes: 0,
            stats: PortStats::default(),
        });
        Some(HUB)
    }

    pub fn ip(&self, id: PortId) -> Option<Ip4> {
        self.ports.get(id)?.as_ref()?.ip
    }

    fn insert(&mut self, mac: Mac, ip: Option<Ip4>) -> PortId {
        let p = Port {
            mac,
            ip,
            rx: VecDeque::new(),
            rx_bytes: 0,
            stats: PortStats::default(),
        };
        // slot 0 is reserved for the hub: the very first port is the hub, any later one takes
        // the first free slot after it (N8: it used to give up when slot 0 was the free one)
        if self.ports.is_empty() {
            self.ports.push(Some(p));
            return HUB;
        }
        if let Some(i) = self
            .ports
            .iter()
            .enumerate()
            .position(|(i, x)| x.is_none() && i != HUB)
        {
            self.ports[i] = Some(p);
            return i;
        }
        self.ports.push(Some(p));
        self.ports.len() - 1
    }

    pub fn remove_port(&mut self, id: PortId) {
        if let Some(s) = self.ports.get_mut(id) {
            *s = None;
        }
    }

    pub fn has_port(&self, id: PortId) -> bool {
        matches!(self.ports.get(id), Some(Some(_)))
    }

    pub fn mac(&self, id: PortId) -> Option<Mac> {
        self.ports.get(id)?.as_ref().map(|p| p.mac)
    }

    pub fn stats(&self, id: PortId) -> Option<PortStats> {
        self.ports.get(id)?.as_ref().map(|p| p.stats)
    }

    /// Number of ports in use (hub included).
    pub fn port_count(&self) -> usize {
        self.ports.iter().flatten().count()
    }

    /// Sum over all ports: (forwarded, spoofed, dropped).
    pub fn totals(&self) -> (u64, u64, u64) {
        self.ports.iter().flatten().fold((0, 0, 0), |a, p| {
            (
                a.0 + p.stats.tx_frames,
                a.1 + p.stats.spoofed,
                a.2 + p.stats.dropped,
            )
        })
    }

    /// Bytes of frames waiting in `id`'s receive queue.
    pub fn queued_bytes(&self, id: PortId) -> usize {
        match self.ports.get(id) {
            Some(Some(p)) => p.rx_bytes,
            _ => 0,
        }
    }

    pub fn has_rx(&self, id: PortId) -> bool {
        matches!(self.ports.get(id), Some(Some(p)) if !p.rx.is_empty())
    }

    pub fn recv(&mut self, id: PortId) -> Option<Vec<u8>> {
        let p = self.ports.get_mut(id)?.as_mut()?;
        let f = p.rx.pop_front()?;
        p.rx_bytes -= f.len();
        p.stats.rx_frames += 1;
        p.stats.rx_bytes += f.len() as u64;
        Some(f)
    }

    fn deliver(
        &mut self,
        to: PortId,
        frame: &[u8],
        woke: &mut Vec<PortId>,
        charge: &mut dyn FnMut(PortId),
    ) -> bool {
        let Some(Some(p)) = self.ports.get_mut(to) else {
            return false;
        };
        let cap = if to == HUB { HUB_RX_BYTES } else { RX_BYTES };
        if p.rx.len() >= RX_DEPTH || p.rx_bytes + frame.len() > cap {
            return false;
        }
        // the copy belongs to the receiver (its queue, its memory budget)
        charge(to);
        p.rx.push_back(frame.to_vec());
        p.rx_bytes += frame.len();
        if !woke.contains(&to) {
            woke.push(to);
        }
        true
    }

    /// A frame arrived from `from`. Returns the ports that now have frames to receive.
    pub fn send(&mut self, from: PortId, frame: &[u8]) -> Vec<PortId> {
        self.send_charged(from, frame, &mut |_| {})
    }

    /// [`Vswitch::send`], calling `charge(to)` right before the copy for port `to` is
    /// allocated (the hypervisor switches its heap account to the receiver there).
    pub fn send_charged(
        &mut self,
        from: PortId,
        frame: &[u8],
        charge: &mut dyn FnMut(PortId),
    ) -> Vec<PortId> {
        let mut woke = Vec::new();
        let src_ok = match self.ports.get_mut(from) {
            Some(Some(p)) => {
                p.stats.tx_frames += 1;
                p.stats.tx_bytes += frame.len() as u64;
                true
            }
            _ => false,
        };
        if !src_ok {
            return woke;
        }
        let bad = |s: &mut Self| {
            if let Some(Some(p)) = s.ports.get_mut(from) {
                p.stats.dropped += 1;
            }
        };
        if frame.len() < MIN_FRAME || frame.len() > MAX_FRAME {
            bad(self);
            return woke;
        }
        let (dst, src) = (&frame[0..6], &frame[6..12]);
        if from != HUB {
            // anti-spoofing: the source MAC must be the port's assigned one
            let assigned = self.mac(from).unwrap_or([0; 6]);
            if src != assigned {
                if let Some(Some(p)) = self.ports.get_mut(from) {
                    p.stats.spoofed += 1;
                    p.stats.dropped += 1;
                }
                return woke;
            }
            // a bound worker also has to use its own address (L3 anti-spoofing, B7)
            if let Some(ip) = self.ip(from) {
                let verdict = l3_allowed(frame, assigned, ip);
                if verdict != L3::Ok {
                    if let Some(Some(p)) = self.ports.get_mut(from) {
                        if verdict == L3::Spoofed {
                            p.stats.spoofed += 1;
                        } else {
                            p.stats.filtered += 1;
                        }
                        p.stats.dropped += 1;
                    }
                    return woke;
                }
            }
            // worker -> hub only, whatever the destination says
            if !self.deliver(HUB, frame, &mut woke, charge) {
                bad(self);
            }
            return woke;
        }
        // hub -> workers
        if is_multicast(dst) {
            let ids: Vec<PortId> = (1..self.ports.len()).collect();
            let mut any = false;
            for id in ids {
                any |= self.deliver(id, frame, &mut woke, charge);
            }
            if !any && self.ports.len() > 1 {
                bad(self);
            }
        } else {
            let target = (1..self.ports.len()).find(|&i| self.mac(i).is_some_and(|m| m == dst));
            match target {
                Some(t) => {
                    if !self.deliver(t, frame, &mut woke, charge) {
                        bad(self);
                    }
                }
                None => bad(self),
            }
        }
        woke
    }
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn frame(dst: Mac, src: Mac) -> Vec<u8> {
        let mut f = vec![0u8; 60];
        f[0..6].copy_from_slice(&dst);
        f[6..12].copy_from_slice(&src);
        f[12] = 0x08;
        f
    }

    fn setup() -> (Vswitch, PortId, PortId, PortId) {
        let mut s = Vswitch::new();
        let hub = s.add_port([0x02, 0, 0, 0, 0, 0xAA]);
        let a = s.add_port(mac_for_vm(2));
        let b = s.add_port(mac_for_vm(3));
        (s, hub, a, b)
    }

    #[test]
    fn worker_frames_go_to_the_hub_only() {
        let (mut s, hub, a, b) = setup();
        assert_eq!(hub, HUB);
        // even a frame addressed to the other worker only reaches the hub
        let f = frame(mac_for_vm(3), mac_for_vm(2));
        assert_eq!(s.send(a, &f), vec![HUB]);
        assert!(s.has_rx(HUB) && !s.has_rx(b));
        assert_eq!(s.recv(HUB).unwrap(), f);
        // broadcast too
        let f = frame([0xFF; 6], mac_for_vm(2));
        assert_eq!(s.send(a, &f), vec![HUB]);
        assert!(!s.has_rx(b));
    }

    #[test]
    fn hub_delivers_by_destination_mac() {
        let (mut s, hub, a, b) = setup();
        let f = frame(mac_for_vm(3), [0x02, 0, 0, 0, 0, 0xAA]);
        assert_eq!(s.send(hub, &f), vec![b]);
        assert!(!s.has_rx(a));
        assert_eq!(s.recv(b).unwrap(), f);
        // broadcast and multicast reach all workers
        let f = frame([0xFF; 6], [0x02, 0, 0, 0, 0, 0xAA]);
        let mut w = s.send(hub, &f);
        w.sort();
        assert_eq!(w, vec![a, b]);
        let f = frame([0x01, 0, 0x5E, 0, 0, 1], [0x02, 0, 0, 0, 0, 0xAA]);
        assert_eq!(s.send(hub, &f).len(), 2);
        // unknown unicast is dropped and counted
        let f = frame(mac_for_vm(9), [0x02, 0, 0, 0, 0, 0xAA]);
        assert!(s.send(hub, &f).is_empty());
        assert_eq!(s.stats(hub).unwrap().dropped, 1);
    }

    #[test]
    fn vswitch_spoof() {
        let (mut s, hub, a, _b) = setup();
        // foreign source MAC (another worker's, and a made-up one)
        for src in [mac_for_vm(3), [0x02, 9, 9, 9, 9, 9], [0; 6]] {
            let f = frame([0xFF; 6], src);
            assert!(s.send(a, &f).is_empty());
        }
        assert!(!s.has_rx(hub));
        let st = s.stats(a).unwrap();
        assert_eq!((st.spoofed, st.dropped), (3, 3));
        // the legitimate MAC still works afterwards
        assert_eq!(s.send(a, &frame([0xFF; 6], mac_for_vm(2))), vec![hub]);
        assert_eq!(s.totals().1, 3);
    }

    #[test]
    fn malformed_and_full_queues() {
        let (mut s, hub, a, _) = setup();
        assert!(s.send(a, &[0u8; 5]).is_empty());
        assert!(s.send(a, &vec![0u8; MAX_FRAME + 1]).is_empty());
        assert_eq!(s.stats(a).unwrap().dropped, 2);
        let f = frame([0xFF; 6], mac_for_vm(2));
        for _ in 0..RX_DEPTH + 10 {
            s.send(a, &f);
        }
        assert_eq!(s.stats(a).unwrap().dropped, 2 + 10);
        let mut n = 0;
        while s.recv(hub).is_some() {
            n += 1;
        }
        assert_eq!(n, RX_DEPTH);
        // unknown sender port: nothing happens
        assert!(s.send(77, &f).is_empty());
    }

    #[test]
    fn byte_budget_per_port() {
        let (mut s, hub, a, b) = setup();
        // worker -> hub: 64 KiB frames stop at HUB_RX_BYTES
        let mut big = vec![0u8; 64000];
        big[0..6].copy_from_slice(&[0xFF; 6]);
        big[6..12].copy_from_slice(&mac_for_vm(2));
        for _ in 0..100 {
            s.send(a, &big);
        }
        let fit = HUB_RX_BYTES / big.len();
        assert_eq!(s.queued_bytes(hub), fit * big.len());
        assert_eq!(s.stats(a).unwrap().dropped, (100 - fit) as u64);
        // draining frees budget again
        assert!(s.recv(hub).is_some());
        assert_eq!(s.queued_bytes(hub), (fit - 1) * big.len());
        // hub -> worker: RX_BYTES; the charge hook names the receiver of every copy
        let mut down = big.clone();
        down[0..6].copy_from_slice(&mac_for_vm(3));
        down[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 0xAA]);
        let mut charged = std::vec::Vec::new();
        for _ in 0..10 {
            s.send_charged(hub, &down, &mut |to| charged.push(to));
        }
        assert_eq!(s.queued_bytes(b), (RX_BYTES / down.len()) * down.len());
        assert!(charged.iter().all(|&p| p == b));
        assert_eq!(charged.len(), RX_BYTES / down.len());
    }

    #[test]
    fn ports_can_be_removed_and_reused() {
        let (mut s, _hub, a, b) = setup();
        s.remove_port(a);
        assert!(!s.has_port(a));
        let c = s.add_port(mac_for_vm(4));
        assert_eq!(c, a); // slot reuse, never slot 0
        assert!(s.has_port(b));
        assert_eq!(s.mac(c), Some(mac_for_vm(4)));
    }

    fn eth(src: Mac, ty: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![0xFF; 6];
        f.extend_from_slice(&src);
        f.extend_from_slice(&ty.to_be_bytes());
        f.extend_from_slice(payload);
        f.resize(60, 0);
        f
    }

    fn ip4(src: Ip4) -> Vec<u8> {
        let mut h = vec![0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0];
        h.extend_from_slice(&src);
        h.extend_from_slice(&[10, 200, 0, 1]);
        h
    }

    fn arp(sha: Mac, spa: Ip4) -> Vec<u8> {
        let mut a = vec![0, 1, 8, 0, 6, 4, 0, 1];
        a.extend_from_slice(&sha);
        a.extend_from_slice(&spa);
        a.extend_from_slice(&[0; 10]);
        a
    }

    #[test]
    fn bound_port_sends_only_its_own_address() {
        let mut s = Vswitch::new();
        let hub = s.add_port([0x02, 0, 0, 0, 0, 0xAA]);
        let (mac, ip) = (mac_for_vm(5), [10, 200, 0, 5]);
        let w = s.add_port_bound(mac, ip).unwrap();
        // MAC or IP already used
        assert!(s.add_port_bound(mac, [10, 200, 0, 6]).is_none());
        assert!(s.add_port_bound(mac_for_vm(6), ip).is_none());
        assert_eq!(s.send(w, &eth(mac, 0x0800, &ip4(ip))), vec![hub]);
        assert_eq!(s.send(w, &eth(mac, 0x0806, &arp(mac, ip))), vec![hub]);
        assert!(s
            .send(w, &eth(mac, 0x0800, &ip4([10, 200, 0, 6])))
            .is_empty());
        assert!(s
            .send(w, &eth(mac, 0x0806, &arp(mac, [10, 200, 0, 6])))
            .is_empty());
        assert!(s
            .send(w, &eth(mac, 0x0806, &arp(mac_for_vm(6), ip)))
            .is_empty());
        assert!(s.send(w, &eth(mac, 0x86DD, &[0x60])).is_empty());
        assert!(s.send(w, &eth(mac, 0x8100, &[0; 4])).is_empty());
        let st = s.stats(w).unwrap();
        assert_eq!((st.spoofed, st.filtered, st.dropped), (3, 2, 5));
        // an unbound port (hub, test ports) is only MAC-checked
        let u = s.add_port(mac_for_vm(7));
        assert_eq!(s.send(u, &eth(mac_for_vm(7), 0x88B5, &[])), vec![hub]);
    }

    #[test]
    fn hub_slot_is_reserved_and_can_be_recreated() {
        let mut s = Vswitch::new();
        assert_eq!(s.add_port([2, 0, 0, 0, 0, 1]), HUB);
        let a = s.add_port(mac_for_vm(2));
        s.remove_port(HUB);
        // a worker never takes slot 0, and the free slot does not make it append forever
        let b = s.add_port(mac_for_vm(3));
        assert!(b != HUB && b != a);
        s.remove_port(b);
        assert_eq!(
            s.add_port(mac_for_vm(4)),
            b,
            "the free worker slot is reused (N8)"
        );
        assert_eq!(s.add_hub([2, 0, 0, 0, 0, 1]), Some(HUB));
        assert_eq!(s.add_hub([2, 0, 0, 0, 0, 1]), None);
    }

    #[test]
    fn worker_addresses() {
        let m = [0x02, 0x46, 0x56, 0x01, 0, 2];
        assert!(worker_addr_ok(m, [10, 200, 0, 2]));
        assert!(worker_addr_ok(m, [10, 200, 17, 0]));
        for ip in [
            [10, 200, 0, 0],
            [10, 200, 0, 1],
            [10, 200, 255, 255],
            [10, 201, 0, 2],
            [192, 168, 0, 2],
        ] {
            assert!(!worker_addr_ok(m, ip), "{ip:?}");
        }
        assert!(
            !worker_addr_ok([0x03, 0, 0, 0, 0, 1], [10, 200, 0, 2]),
            "multicast"
        );
        assert!(
            !worker_addr_ok([0x00, 0x11, 0, 0, 0, 1], [10, 200, 0, 2]),
            "global MAC"
        );
    }
}
