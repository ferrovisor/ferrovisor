//! Glue between the pure vswitch (`fv-net`) and the VMs: a global switch, virtio-net backends
//! that are switch ports, and wake-up of the receiving VM.

use crate::vm::Vm;
use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use fv_devices::virtio_net::NetBackend;
use fv_net::{Mac, PortId, PortStats, Vswitch};
use spin::Mutex;

struct Switch {
    sw: Vswitch,
    /// owning VM of each port and its heap account (frames queued for a port are charged to it)
    owners: Vec<Option<(Weak<Vm>, u32)>>,
}

static SWITCH: Mutex<Switch> = Mutex::new(Switch {
    sw: Vswitch::new(),
    owners: Vec::new(),
});

/// Create a port. The first port ever created is the hub (management VM).
pub fn new_port(mac: Mac) -> PortId {
    // the port table outlives every VM: its growth is the hypervisor's
    let _hv = crate::account::charge_to(crate::account::HV);
    let mut g = SWITCH.lock();
    let id = g.sw.add_port(mac);
    if g.owners.len() <= id {
        g.owners.resize(id + 1, None);
    }
    g.owners[id] = None;
    id
}

/// The hub port (slot 0) for the management VM, also after a previous hub was removed (N8).
/// `None` if a hub exists.
pub fn new_hub_port(mac: Mac) -> Option<PortId> {
    let _hv = crate::account::charge_to(crate::account::HV);
    let mut g = SWITCH.lock();
    let id = g.sw.add_hub(mac)?;
    if g.owners.len() <= id {
        g.owners.resize(id + 1, None);
    }
    g.owners[id] = None;
    Some(id)
}

/// A worker port bound to `mac` and `ip` (anti-spoofing at L3, ADR-033); `None` if another
/// port already uses either.
pub fn new_port_bound(mac: Mac, ip: fv_net::Ip4) -> Option<PortId> {
    let _hv = crate::account::charge_to(crate::account::HV);
    let mut g = SWITCH.lock();
    let id = g.sw.add_port_bound(mac, ip)?;
    if g.owners.len() <= id {
        g.owners.resize(id + 1, None);
    }
    g.owners[id] = None;
    Some(id)
}

/// Record which VM owns `port` so it can be woken when frames arrive.
pub fn bind(port: PortId, vm: &Arc<Vm>) {
    let mut g = SWITCH.lock();
    if let Some(o) = g.owners.get_mut(port) {
        *o = Some((Arc::downgrade(vm), vm.account));
    }
}

pub fn remove_port(port: PortId) {
    let mut g = SWITCH.lock();
    g.sw.remove_port(port);
    if let Some(o) = g.owners.get_mut(port) {
        *o = None;
    }
}

/// Ports in use (scenarios check that none is left behind).
pub fn port_count() -> usize {
    SWITCH.lock().sw.port_count()
}

pub fn totals() -> (u64, u64, u64) {
    SWITCH.lock().sw.totals()
}

/// Bytes waiting in `port`'s receive queue.
pub fn queued_bytes(port: PortId) -> usize {
    SWITCH.lock().sw.queued_bytes(port)
}

pub fn port_stats(port: PortId) -> Option<PortStats> {
    SWITCH.lock().sw.stats(port)
}

/// virtio-net backend: one port on the global switch.
pub struct SwitchBackend(pub PortId);

impl NetBackend for SwitchBackend {
    fn transmit(&mut self, frame: &[u8]) {
        let (woke, owners): (Vec<PortId>, Vec<Option<Weak<Vm>>>) = {
            let mut g = SWITCH.lock();
            let Switch { sw, owners } = &mut *g;
            // each queued copy is charged to its receiver (an unbound port: the hypervisor)
            let prev = crate::account::current();
            let woke = sw.send_charged(self.0, frame, &mut |to| {
                let a = owners
                    .get(to)
                    .and_then(|o| o.as_ref().map(|(_, a)| *a))
                    .unwrap_or(crate::account::HV);
                crate::account::set_current(a);
            });
            crate::account::set_current(prev);
            let owners = woke
                .iter()
                .map(|&p| {
                    owners
                        .get(p)
                        .and_then(|o| o.as_ref().map(|(w, _)| w.clone()))
                })
                .collect();
            (woke, owners)
        };
        // wake receivers after the switch lock is gone (lock order: vm.dev -> switch)
        for (_, o) in woke.iter().zip(owners) {
            if let Some(vm) = o.and_then(|w| w.upgrade()) {
                vm.net_wake();
            }
        }
    }
    fn receive(&mut self) -> Option<Vec<u8>> {
        SWITCH.lock().sw.recv(self.0)
    }
}

pub fn backend(port: PortId) -> Box<dyn NetBackend> {
    Box::new(SwitchBackend(port))
}
