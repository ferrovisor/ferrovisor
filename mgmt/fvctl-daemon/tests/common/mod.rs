//! The daemon's `Server` with a fake hypervisor on a loopback socket, shared by the end-to-end tests.
#![allow(dead_code)] // each test binary uses a part

use fv_hypercall::*;
use fvctl_daemon::access::{AdminPolicy, Cidr};
use fvctl_daemon::api::{Api, Egress, Net};
use fvctl_daemon::auth;
use fvctl_daemon::hv::{Hv, HvLogChunk};
use fvctl_daemon::serve::Server;
use std::net::{Ipv4Addr, TcpListener};
use std::sync::Arc;

pub const TOKEN: &str = "test-token-0123456789";

/// A hypervisor with VMs, snapshots, forks and images. A snapshot exists as soon as it is armed; a fork is ready at
/// once unless `forks_never_ready`.
#[derive(Default)]
pub struct FakeHv {
    pub next: u32,
    /// (id, flags)
    pub vms: Vec<(u32, u32)>,
    /// (id, name, size, written, sealed)
    pub imgs: Vec<(u32, String, u64, u64, bool)>,
    pub forks_never_ready: bool,
}

impl FakeHv {
    fn add(&mut self, flags: u32) -> u32 {
        self.next += 1;
        let id = self.next + 1;
        self.vms.push((id, flags));
        id
    }
    fn vm(&mut self, id: u32) -> Result<&mut (u32, u32), Errno> {
        self.vms.iter_mut().find(|v| v.0 == id).ok_or(Errno::NoEnt)
    }
}

impl Hv for FakeHv {
    fn version(&mut self) -> Result<u64, Errno> {
        Ok(ABI_VERSION)
    }
    fn create(&mut self, _: &VmSpec) -> Result<u32, Errno> {
        Ok(self.add(0))
    }
    fn img_create(&mut self, name: &str, size: u64) -> Result<u32, Errno> {
        let id = 100 + self.imgs.len() as u32;
        self.imgs.push((id, name.into(), size, 0, false));
        Ok(id)
    }
    fn img_write(&mut self, img: u32, _: u64, d: &[u8]) -> Result<(), Errno> {
        let i = self
            .imgs
            .iter_mut()
            .find(|i| i.0 == img)
            .ok_or(Errno::NoEnt)?;
        i.3 += d.len() as u64;
        Ok(())
    }
    fn img_seal(&mut self, img: u32) -> Result<(), Errno> {
        self.imgs
            .iter_mut()
            .find(|i| i.0 == img)
            .ok_or(Errno::NoEnt)?
            .4 = true;
        Ok(())
    }
    fn img_delete(&mut self, img: u32) -> Result<(), Errno> {
        self.imgs.retain(|i| i.0 != img);
        Ok(())
    }
    fn img_list(&mut self) -> Result<Vec<ImgStatus>, Errno> {
        Ok(self
            .imgs
            .iter()
            .map(|(id, n, size, written, sealed)| {
                let mut name = [0u8; IMG_NAME_MAX];
                name[..n.len()].copy_from_slice(n.as_bytes());
                ImgStatus {
                    id: *id,
                    state: if *sealed {
                        ImgStatus::SEALED
                    } else {
                        ImgStatus::WRITING
                    },
                    size: *size,
                    written: *written,
                    name_len: n.len() as u32,
                    name,
                }
            })
            .collect())
    }
    fn start(&mut self, vm: u32) -> Result<(), Errno> {
        self.vm(vm).map(drop)
    }
    fn stop(&mut self, vm: u32) -> Result<(), Errno> {
        self.vm(vm).map(drop)
    }
    fn destroy(&mut self, vm: u32) -> Result<(), Errno> {
        self.vm(vm)?;
        self.vms.retain(|v| v.0 != vm);
        Ok(())
    }
    fn snapshot(&mut self, vm: u32) -> Result<(), Errno> {
        self.vm(vm)?.1 |= VmStatus::FLAG_SNAPSHOT;
        Ok(())
    }
    fn fork(&mut self, vm: u32, _: &ForkSpec) -> Result<u32, Errno> {
        if self.vm(vm)?.1 & VmStatus::FLAG_SNAPSHOT == 0 {
            return Err(Errno::Inval);
        }
        let ready = if self.forks_never_ready {
            0
        } else {
            VmStatus::FLAG_READY
        };
        Ok(self.add(ready))
    }
    fn list(&mut self) -> Result<Vec<VmStatus>, Errno> {
        let ids: Vec<u32> = self.vms.iter().map(|v| v.0).collect();
        ids.into_iter().map(|id| self.status(id)).collect()
    }
    fn restart_mgmt(&mut self) -> Result<(), Errno> {
        Ok(())
    }
    fn status(&mut self, vm: u32) -> Result<VmStatus, Errno> {
        let flags = self.vm(vm)?.1;
        Ok(VmStatus {
            state: STATE_RUNNING,
            vm_id: vm,
            vcpus: 1,
            flags,
            ..Default::default()
        })
    }
    fn console(&mut self, _: u32, offset: u64) -> Result<HvLogChunk, Errno> {
        let all = b"console text";
        let start = offset.min(all.len() as u64);
        Ok(HvLogChunk {
            start,
            total: all.len() as u64,
            data: all[start as usize..].to_vec(),
        })
    }
    fn stats(&mut self) -> Result<HvStats, Errno> {
        Ok(HvStats {
            vms: self.vms.len() as u32 + 1,
            cpus: 4,
            ..Default::default()
        })
    }
    fn reset(&mut self) -> Result<(), Errno> {
        Ok(())
    }
    fn hvlog(&mut self, _: u64, _: u64) -> Result<HvLogChunk, Errno> {
        Err(Errno::NoEnt)
    }
}

/// Packet filter in place, rules accepted, uplink at a documentation address.
pub struct FakeNet;
impl Net for FakeNet {
    fn apply_egress(&mut self, _: u32, _: Ipv4Addr, _: &Egress) -> Result<(), String> {
        Ok(())
    }
    fn remove_egress(&mut self, _: u32) {}
    fn publish(&mut self, _: u32, _: Ipv4Addr, _: &[(u16, u16)], _: &[Cidr]) -> Result<(), String> {
        Ok(())
    }
    fn uplink_addr(&self) -> Option<String> {
        Some("192.0.2.10".into())
    }
}

/// The daemon's server on a loopback port with a token; loopback is not trusted, so the token is checked.
pub fn daemon(hv: FakeHv) -> (String, Arc<Server<FakeHv, FakeNet>>) {
    daemon_with(hv, None)
}

/// A daemon whose networked VMs all have the real sandbox agent, on this machine.
pub fn sandboxes() -> (String, Arc<Server<FakeHv, FakeNet>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = l.local_addr().unwrap();
    daemon_with(FakeHv::default(), Some((l, at)))
}

fn daemon_with(
    hv: FakeHv,
    agent: Option<(TcpListener, std::net::SocketAddr)>,
) -> (String, Arc<Server<FakeHv, FakeNet>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let mut srv = Server::new(
        Api::new(hv, FakeNet),
        AdminPolicy::Open,
        Some(auth::sha256(TOKEN.as_bytes())),
        Box::new(|_, _| {}),
    );
    Arc::get_mut(&mut srv).unwrap().trust_loopback = false;
    if let Some((l, at)) = agent {
        let last = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let asked = last.clone();
        // remembers which VM was asked for: its id is in the greeting of the agent (one operation at a time)
        Arc::get_mut(&mut srv).unwrap().agent = Box::new(move |ip| {
            asked.store(u32::from(ip), std::sync::atomic::Ordering::SeqCst);
            at
        });
        let api = srv.api.clone();
        std::thread::spawn(move || {
            for c in l.incoming().flatten() {
                let ip = Ipv4Addr::from(last.load(std::sync::atomic::Ordering::SeqCst)).to_string();
                let api = api.clone();
                std::thread::spawn(move || {
                    let vms = api.lock().unwrap().handle("GET", "/vms", b"").1;
                    let vms: Vec<ferrovisor::api::Vm> = serde_json::from_str(&vms).unwrap();
                    let id = vms
                        .iter()
                        .find(|v| v.ip.is_some_and(|i| i.to_string() == ip));
                    let d = fv_guest_agent::Defaults::default();
                    let _ = fv_guest_agent::handle(&c, id.map_or(0, |v| v.id), &d, false);
                });
            }
        });
    }
    let me = srv.clone();
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            me.accept(c);
        }
    });
    (url, srv)
}
