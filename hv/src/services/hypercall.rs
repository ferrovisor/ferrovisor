//! Hypercall dispatch (`fv-hypercall` ABI). Privileged calls are reserved for the management VM;
//! every guest pointer is a guest-physical address of the *caller* and goes through the bounds
//! checked `GuestMemory` accessor. Nothing here panics on guest-controlled values.
// guest-chosen addresses and lengths: no unchecked arithmetic (ADR-035)
#![warn(clippy::arithmetic_side_effects)]

use crate::images;
use crate::vm::{Life, StopReason, Vm, VmParams};
use crate::{boot_cfg, vmm, vsw};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use fv_hypercall::*;
use fv_mm::GuestMemory;
use fv_vmx::guest_setup::Layout;

/// What a VM that was created but not started yet holds: its spec and the images it boots from
/// (shared with other VMs created from the same images, ADR-048).
#[derive(Default)]
pub struct Staged {
    pub kernel: Option<Arc<crate::images::Image>>,
    pub initramfs: Option<Arc<crate::images::Image>>,
    pub spec: Option<VmSpec>,
}

impl Staged {
    /// Bytes of the images this VM will boot from (shared, charged to the image budget, not to the VM).
    pub fn bytes(&self) -> u64 {
        [&self.kernel, &self.initramfs]
            .iter()
            .map(|i| i.as_ref().map_or(0, |i| i.size() as u64))
            .sum()
    }
}

pub static CALLS: AtomicU64 = AtomicU64::new(0);

/// Test knob (`vm_create_stall_s=`, feature `test-hooks` only): every `VM_CREATE` first holds its caller's vCPU this
/// long (a guest kernel that reports the stall, explained by the call: `FV-IRQ-DIAG` at INFO).
pub static VM_CREATE_STALL_S: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Largest worker RAM: what the guest layout allows (RAM must end below the virtio window); the pool decides
/// what is actually available (`-ENOMEM` when it is not).
const MAX_GUEST_MIB: u32 = fv_boot::config::GUEST_MEM_MAX as u32;
const MAX_GUEST_VCPUS: u32 = 4;
const LOG_BYTES_PER_SEC: u64 = 2048;

/// An image id from a 64-bit argument (ids are 32 bits).
fn id32(v: u64) -> Result<u32, Errno> {
    u32::try_from(v).map_err(|_| Errno::Inval)
}

fn err(e: Errno) -> u64 {
    e.ret()
}

/// Copy `len` bytes out of the caller's memory.
fn read_caller(vm: &Vm, gpa: u64, len: usize) -> Result<Vec<u8>, Errno> {
    let mut v = alloc::vec![0u8; len];
    let ram = vm.ram();
    ram.read(gpa, &mut v).map_err(|_| Errno::Fault)?;
    Ok(v)
}

/// Reply of `LOG_READ`/`VM_CONSOLE`: `[start][total]` then up to `room` stream bytes from
/// `offset`, copied in 4 KiB pieces through the stack (no heap buffer of the caller's size).
/// `read(off, out) -> (start, total, n)` reads from a stream that may have dropped old bytes.
fn copy_chunks(
    caller: &Vm,
    gpa: u64,
    room: usize,
    mut read: impl FnMut(u64, &mut [u8]) -> Option<(u64, u64, usize)>,
    offset: u64,
) -> Result<u64, Errno> {
    let mut tmp = [0u8; 4096];
    // where reading really starts (an overwritten offset is raised to the oldest byte)
    let (start, total, _) = read(offset, &mut []).ok_or(Errno::NoEnt)?;
    let mut done = 0usize;
    while done < room {
        let want = room.saturating_sub(done).min(tmp.len());
        let Some(at) = start.checked_add(done as u64) else {
            break;
        };
        let (from, _, n) = read(at, &mut tmp[..want]).ok_or(Errno::NoEnt)?;
        // the stream moved on underneath us (overwritten): stop at what is consistent
        if n == 0 || from != at {
            break;
        }
        // the caller's buffer may sit at the very top of the address space (N4)
        let dst = gpa
            .checked_add(LOG_HDR as u64)
            .and_then(|g| g.checked_add(done as u64))
            .ok_or(Errno::Fault)?;
        write_caller(caller, dst, &tmp[..n])?;
        done = done.saturating_add(n);
    }
    let mut hdr = [0u8; LOG_HDR];
    hdr[..8].copy_from_slice(&start.to_le_bytes());
    hdr[8..16].copy_from_slice(&total.to_le_bytes());
    write_caller(caller, gpa, &hdr)?;
    Ok(done as u64)
}

fn write_caller(vm: &Vm, gpa: u64, data: &[u8]) -> Result<(), Errno> {
    let mut ram = vm.ram();
    ram.write(gpa, data).map_err(|_| Errno::Fault)
}

/// A hypercall this slow is logged (its time is also credited to the caller's heartbeat).
const SLOW_CALL_US: u64 = 10_000_000;

/// Entry point from the VM-exit handler. `rax` carries the ABI magic (checked by the caller).
pub fn dispatch(caller: &Arc<Vm>, rax: u64, a: [u64; 4]) -> u64 {
    CALLS.fetch_add(1, Ordering::Relaxed);
    let Some(nr) = decode_rax(rax).and_then(Nr::from_u32) else {
        return err(Errno::NoSys);
    };
    if nr.privileged() && !caller.privileged {
        if caller.may_log() {
            log::warn!("vm{}: privileged hypercall {nr:?} denied", caller.id);
        }
        return err(Errno::Perm);
    }
    let t0 = crate::time::now_us();
    let r = run(caller, nr, a);
    let took = crate::time::now_us().saturating_sub(t0);
    // the caller's vCPU was in the hypervisor meanwhile: that time is no silence of its daemon (the heartbeat
    // check counts only time the guest could run; a 62 s VM_CREATE on a loaded CI runner restarted a healthy
    // management VM)
    caller.credit_heartbeat(took);
    if took >= SLOW_CALL_US {
        caller.note_slow_call(nr, took);
    }
    if took >= SLOW_CALL_US && caller.may_log() {
        log::info!("vm{}: hypercall {nr:?} took {} ms", caller.id, took / 1000);
    }
    match r {
        Ok(v) => v,
        // VM_CREATE zeroing the new VM's RAM in slices: the daemon calls again at once (pool.rs logs the total)
        Err(Errno::Again) if nr == Nr::VmCreate => err(Errno::Again),
        Err(e) => {
            if !caller.may_log() {
                return err(e);
            }
            // a full pool is a resource decision the pool has already logged with its reason; destroying a VM
            // whose stop is still taking effect on another CPU is a retry the management daemon expects
            // (it asks again within 20 ms), not a warning
            let level = if e == Errno::NoMem || (nr == Nr::VmDestroy && e == Errno::Busy) {
                log::Level::Info
            } else {
                log::Level::Warn
            };
            log::log!(
                level,
                "vm{}: hypercall {nr:?}({:#x}, {:#x}, {:#x}, {:#x}) -> {e:?}",
                caller.id,
                a[0],
                a[1],
                a[2],
                a[3]
            );
            err(e)
        }
    }
}

fn find(id: u64) -> Result<Arc<Vm>, Errno> {
    u32::try_from(id)
        .ok()
        .and_then(vmm::find)
        .ok_or(Errno::NoEnt)
}

fn run(caller: &Arc<Vm>, nr: Nr, a: [u64; 4]) -> Result<u64, Errno> {
    match nr {
        Nr::Version => Ok(ABI_VERSION),
        // handled in the VM-exit path (needs the vCPU); reaching here means a non-snapshotting VM
        Nr::Ready => Ok(0),
        Nr::ConfigRead => {
            // (gpa, len): the caller's own blob; one encode into a stack buffer, one guest write
            if (a[1] as usize) < Config::SIZE {
                return Err(Errno::TooBig);
            }
            let mut buf = [0u8; Config::SIZE];
            caller.config.encode(&mut buf).map_err(|_| Errno::Inval)?;
            write_caller(caller, a[0], &buf)?;
            Ok(Config::SIZE as u64)
        }
        Nr::State => {
            if a[0] != GUEST_STATE_READY {
                return Err(Errno::Inval);
            }
            caller.ready.store(true, Ordering::Release);
            Ok(0)
        }
        Nr::LogWrite => {
            let len = (a[1] as usize).min(256);
            // token bucket: LOG_BYTES_PER_SEC per second
            let now = fv_arch::regs::rdtsc();
            {
                let mut b = caller.log_budget.lock();
                let hz = crate::time::tsc_hz();
                if now.saturating_sub(b.0) > hz {
                    *b = (now, 0);
                }
                if b.1.saturating_add(len as u64) > LOG_BYTES_PER_SEC {
                    return Err(Errno::Again);
                }
                b.1 = b.1.saturating_add(len as u64);
            }
            // tiny writes would pass the byte budget as hundreds of lines per second
            if !caller.may_log() {
                return Err(Errno::Again);
            }
            let data = read_caller(caller, a[0], len)?;
            let text = String::from_utf8_lossy(&data);
            log::info!("vm{} log: {}", caller.id, text.trim_end());
            Ok(len as u64)
        }
        Nr::VmCreate => {
            let stall =
                u64::from(VM_CREATE_STALL_S.load(Ordering::Relaxed)).saturating_mul(1_000_000);
            if stall > 0 {
                let t0 = crate::time::now_us();
                while crate::time::now_us().saturating_sub(t0) < stall {
                    core::hint::spin_loop();
                }
            }
            let raw = read_caller(caller, a[0], VmSpec::SIZE)?;
            let spec = VmSpec::decode(&raw).map_err(|_| Errno::Inval)?;
            spec.cmdline_str().map_err(|_| Errno::Inval)?;
            if spec.mem_mib > MAX_GUEST_MIB || spec.vcpus > MAX_GUEST_VCPUS {
                return Err(Errno::TooBig);
            }
            // the images the VM boots from must exist and be sealed (0 = none: such a VM cannot start)
            let pick = |id: u32| -> Result<Option<Arc<images::Image>>, Errno> {
                if id == 0 {
                    Ok(None)
                } else {
                    images::sealed(id).map(Some)
                }
            };
            let (kernel, initramfs) = (pick(spec.kernel_img)?, pick(spec.initramfs_img)?);
            // the RAM's dirty pages are zeroed in bounded slices first, with the management VM running in between
            // (one call zeroing them all froze its only vCPU for 22 s on a loaded CI runner); the same spec comes
            // again
            if !vmm::prezero_ram(
                crate::vm::ram_bytes(spec.mem_mib as u64),
                vmm::ZERO_SLICE_US,
            ) {
                return Err(Errno::Again);
            }
            let id = vmm::next_id();
            // a networked worker gets its MAC and address from the management VM's pool (B8); the
            // switch binds the port to both, refuses duplicates and drops forged ones (B7)
            let (mac, port) = if spec.flags & VmSpec::F_NET != 0 {
                if !fv_net::worker_addr_ok(spec.mac, spec.ipv4) {
                    return Err(Errno::Inval);
                }
                let p = vsw::new_port_bound(spec.mac, spec.ipv4).ok_or(Errno::Busy)?;
                (spec.mac, Some(p))
            } else {
                (fv_net::mac_for_vm(id), None)
            };
            let prm = VmParams {
                ram_mib: spec.mem_mib as u64,
                vcpus: spec.vcpus as usize,
                watchdog_ms: spec.watchdog_ms as u64,
                virtio_console: spec.flags & VmSpec::F_UART == 0,
                blk_image: (spec.flags & VmSpec::F_BLK_TEST != 0
                    && !crate::payloads::TEST_EROFS.is_empty())
                .then_some(crate::payloads::TEST_EROFS),
                blk: None,
                virtio_net: false,
                net_port: port,
                net_mac: mac,
                privileged: false,
                console_cap: crate::vm::DEFAULT_CONSOLE_CAP,
                owner: spec.owner,
                config: spec.config,
            };
            let vm = vmm::create_vm_id(id, prm).map_err(|_| {
                if let Some(p) = port {
                    vsw::remove_port(p);
                }
                Errno::NoMem
            })?;
            if let Some(p) = port {
                vsw::bind(p, &vm);
            }
            {
                let mut st = vm.staged.lock();
                st.spec = Some(spec);
                st.kernel = kernel;
                st.initramfs = initramfs;
            }
            log::info!("hypercall: vm{} created by vm{}", vm.id, caller.id);
            Ok(vm.id as u64)
        }
        Nr::ImgCreate => {
            if a[2] == 0 || a[2] > IMG_NAME_MAX as u64 {
                return Err(Errno::Inval);
            }
            let name = read_caller(caller, a[1], a[2] as usize)?;
            images::create(&name, a[0]).map(u64::from)
        }
        Nr::ImgWrite => {
            images::write(caller, id32(a[0])?, a[1], a[2], a[3])?;
            Ok(0)
        }
        Nr::ImgSeal => images::seal(id32(a[0])?).map(|_| 0),
        Nr::ImgDelete => images::delete(id32(a[0])?).map(|_| 0),
        Nr::ImgList => {
            // up to 16 records per call, like VM_LIST
            let room = (a[1] as usize)
                .checked_div(ImgStatus::SIZE)
                .unwrap_or(0)
                .min(16);
            let recs = images::list(id32(a[2])?, room);
            let mut buf = alloc::vec![0u8; ImgStatus::SIZE.saturating_mul(recs.len())];
            for (r, c) in recs.iter().zip(buf.chunks_mut(ImgStatus::SIZE)) {
                r.encode(c).map_err(|_| Errno::Inval)?;
            }
            write_caller(caller, a[0], &buf)?;
            Ok(recs.len() as u64)
        }
        Nr::VmStart => {
            let vm = find(a[0])?;
            if !vm.transition(Life::Created, Life::Starting) {
                return Err(Errno::Busy);
            }
            let _charge = crate::account::charge_to(vm.account);
            start_vm(&vm).map_err(|e| {
                // the VM stays, without vCPUs, until VM_DESTROY (N1)
                log::warn!("VM_START vm{}: {e}", vm.id);
                vm.start_failed("VM_START failed");
                vm.staged.lock().kernel = None;
                vm.staged.lock().initramfs = None;
                Errno::Inval
            })?;
            Ok(0)
        }
        Nr::VmStop => {
            let vm = find(a[0])?;
            if vm.privileged {
                return Err(Errno::Perm);
            }
            vm.request_stop(StopReason::Stopped);
            Ok(0)
        }
        Nr::VmDestroy => {
            let vm = find(a[0])?;
            if vm.privileged {
                return Err(Errno::Perm);
            }
            if vm.life() == Life::Running {
                vm.request_stop(StopReason::Stopped);
            }
            // refused while vCPUs are still leaving or another hypercall holds the VM in
            // Loading/Starting: the caller retries (B11)
            if !vmm::destroy_vm(&vm) {
                return Err(Errno::Busy);
            }
            Ok(0)
        }
        Nr::VmStatus => {
            let vm = find(a[0])?;
            let st = status_of(&vm);
            let mut buf = [0u8; VmStatus::SIZE];
            st.encode(&mut buf).map_err(|_| Errno::Inval)?;
            write_caller(caller, a[1], &buf)?;
            Ok(0)
        }
        Nr::VmList => {
            // (gpa, capacity, after_id) -> number of records; ascending ids, one VmStatus each
            let cap = (a[1] as usize).min(1 << 20) / VmStatus::SIZE;
            let after = u32::try_from(a[2]).map_err(|_| Errno::Inval)?;
            let mut vms: Vec<Arc<Vm>> = vmm::all().into_iter().filter(|v| v.id > after).collect();
            vms.sort_by_key(|v| v.id);
            vms.truncate(cap);
            let mut buf = alloc::vec![0u8; vms.len().saturating_mul(VmStatus::SIZE)];
            for (v, rec) in vms.iter().zip(buf.chunks_mut(VmStatus::SIZE)) {
                status_of(v).encode(rec).map_err(|_| Errno::Inval)?;
            }
            write_caller(caller, a[0], &buf)?;
            Ok(vms.len() as u64)
        }
        Nr::HvRestartMgmt => {
            // planned restart of the management VM: the supervisor relaunches it (ADR-042)
            log::info!("FV-MGMT: vm{} requests a planned restart", caller.id);
            caller.request_stop(StopReason::RestartRequested);
            Ok(0)
        }
        Nr::HvHeartbeat => {
            // the management daemon is alive; the supervisor watches the time (ADR-042)
            caller.heartbeat();
            Ok(0)
        }
        Nr::VmConsole => {
            // (vm, offset, gpa, len) -> bytes; reply = [start][total][bytes] like LOG_READ
            let vm = find(a[0])?;
            let room = (a[3] as usize).min(1 << 20).saturating_sub(LOG_HDR);
            copy_chunks(
                caller,
                a[2],
                room,
                |off, out| {
                    let (from, n, total) = vm.console_read(off, out);
                    Some((from, total, n))
                },
                a[1],
            )
        }
        Nr::VmSnapshot => {
            let vm = find(a[0])?;
            if vm.privileged || vm.nvcpus != 1 {
                return Err(Errno::Perm);
            }
            // a template whose devices cannot be forked (NIC, disk) would only fail at FV_READY
            if !vm.forkable_devices() {
                return Err(Errno::Perm);
            }
            vm.snap_on_ready.store(true, Ordering::Release);
            Ok(0)
        }
        Nr::VmFork => {
            let vm = find(a[0])?;
            let snap = vm.snapshot.lock().clone().ok_or(Errno::NoEnt)?;
            // the fork's owner blob and configuration, in the caller's memory at a[1]
            let spec = ForkSpec::decode(&read_caller(caller, a[1], ForkSpec::SIZE)?)
                .map_err(|_| Errno::Inval)?;
            // a fork with a NIC gets a port bound to its own MAC and address, like a worker (B7, B8)
            let (net, port) = if spec.flags & ForkSpec::F_NET != 0 {
                if !snap
                    .inner
                    .lock()
                    .dev
                    .virtio
                    .iter()
                    .any(|v| v.dev.device_id() == fv_devices::virtio::ID_NET)
                {
                    return Err(Errno::Inval);
                }
                if !fv_net::worker_addr_ok(spec.mac, spec.ipv4) {
                    return Err(Errno::Inval);
                }
                let p = vsw::new_port_bound(spec.mac, spec.ipv4).ok_or(Errno::Busy)?;
                let n = crate::vm::ForkNet {
                    port: p,
                    mac: spec.mac,
                    ip: spec.ipv4,
                };
                (Some(n), Some(p))
            } else {
                (None, None)
            };
            let fork = vmm::fork_vm(&snap, spec.owner, spec.config, net).map_err(|_| {
                if let Some(p) = port {
                    vsw::remove_port(p);
                }
                Errno::NoMem
            })?;
            if let Some(p) = port {
                vsw::bind(p, &fork);
            }
            let cpus = boot_cfg::all_cpus();
            let pick = worker_cpus(&cpus, fork.id, 1);
            let dummy = Layout {
                cr3: 0,
                gdt_base: 0,
                gdt_limit: 0,
                entry: 0,
                stack_top: 0,
                cs: 0,
                ds: 0,
                rsi: 0,
            };
            log::info!(
                "hypercall: vm{} forked from vm{} by vm{}, cpu{}",
                fork.id,
                vm.id,
                caller.id,
                pick[0].index
            );
            fork.start(dummy, &pick);
            Ok(fork.id as u64)
        }
        Nr::HvStats => {
            let (fwd, spoof, drop) = vsw::totals();
            let pool = vmm::pool_stats();
            let heap = crate::mem::heap_stats();
            let own = crate::account::usage(crate::account::HV);
            let (live, draining, _) = crate::account::ACCOUNTS.summary();
            let cow = vmm::cow_stats();
            let hs = HvStats {
                vms: vmm::vm_count() as u32,
                cpus: crate::percpu::all().len() as u32,
                uptime_ms: crate::time::now_us() / 1000,
                pool_total: pool.map_or(0, |p| (p.total as u64).saturating_mul(fv_mm::pool::PAGE)),
                pool_free: pool.map_or(0, |p| {
                    (p.total.saturating_sub(p.used) as u64).saturating_mul(fv_mm::pool::PAGE)
                }),
                heap_total: heap.total as u64,
                heap_used: heap.used as u64,
                heap_allocs: heap.allocs as u64,
                heap_hv: own.map_or(0, |u| u.bytes as u64),
                accounts_live: live as u64,
                accounts_draining: draining as u64,
                net_forwarded: fwd,
                net_spoofed: spoof,
                net_dropped: drop,
                hypercalls: CALLS.load(Ordering::Relaxed),
                pool_committed: cow.promised.saturating_mul(4096),
                cow_pool: cow.chunks.saturating_mul(fv_mm::pool::PAGE),
                cow_used: cow.used_frames.saturating_mul(4096),
                pool_extents: pool.map_or(0, |p| p.extents as u64),
            };
            let mut buf = [0u8; HvStats::SIZE];
            hs.encode(&mut buf).map_err(|_| Errno::Inval)?;
            write_caller(caller, a[0], &buf)?;
            Ok(0)
        }
        Nr::LogRead => {
            // (which, offset, gpa, len) -> text bytes; buffer = [start][total][text]
            let room = (a[3] as usize).min(1 << 20).saturating_sub(LOG_HDR);
            let which = a[0];
            copy_chunks(
                caller,
                a[2],
                room,
                |off, out| crate::logring::read(which, off, out),
                a[1],
            )
        }
        Nr::HvReset => {
            crate::fatal!(
                "FV-HW: HV_RESET requested by vm{}, resetting the machine",
                caller.id
            );
            crate::reset::system_reset()
        }
        Nr::NetPortConfig | Nr::VolList => Err(Errno::NoSys),
    }
}

fn status_of(vm: &Arc<Vm>) -> VmStatus {
    let staged = vm.staged.lock().bytes();
    let life = vm.life();
    let (ram, cow, ept) = vm.mem_usage();
    let heap = crate::account::usage(vm.account);
    let (tx, rx) = vm.net_frames().unwrap_or((0, 0));
    let stop = vm.stop_reason();
    VmStatus {
        state: match life {
            Life::Created | Life::Starting => STATE_CREATED,
            Life::Failed | Life::Dead => STATE_STOPPED,
            Life::Running if vm.is_finished() => STATE_STOPPED,
            Life::Running => STATE_RUNNING,
        },
        stop_reason: match stop {
            None => STOP_NONE,
            Some(StopReason::Halted) => STOP_HALTED,
            Some(StopReason::Reset) => STOP_RESET,
            Some(StopReason::Fault(_)) => STOP_FAULT,
            Some(StopReason::Stopped) => STOP_REQUEST,
            Some(StopReason::RestartRequested) => STOP_RESTART,
        },
        exits: vm.stats().total,
        console_bytes: vm.console_total(),
        net_tx: tx,
        net_rx: rx,
        vm_id: vm.id,
        vcpus: vm.nvcpus as u32,
        flags: if vm.snapshot.lock().is_some() {
            VmStatus::FLAG_SNAPSHOT
        } else {
            0
        } | if vm.privileged {
            VmStatus::FLAG_PRIVILEGED
        } else {
            0
        } | if vm.ready.load(Ordering::Acquire) {
            VmStatus::FLAG_READY
        } else {
            0
        },
        owner: vm.owner,
        mem: VmMem {
            ram,
            cow,
            cow_cap: vm.cow_cap_bytes(),
            ept,
            staged,
            vcpu: vm.vcpu_bytes(),
            heap: heap.map_or(0, |u| u.bytes as u64),
            heap_peak: heap.map_or(0, |u| u.peak as u64),
            heap_limit: heap.map_or(0, |u| u.limit.min(u64::MAX as usize) as u64),
            heap_allocs: heap.map_or(0, |u| u.allocs as u64),
        },
    }
}

/// The pCPUs for a worker's `n` vCPUs: after the management VM's pCPU 0, round robin by VM id,
/// distinct as long as there are enough (all vCPUs of a VM used to share one pCPU).
fn worker_cpus(
    cpus: &[&'static crate::percpu::PerCpu],
    id: u32,
    n: usize,
) -> Vec<&'static crate::percpu::PerCpu> {
    // pCPU 0 belongs to the management VM; with only one CPU everything shares it
    let workers = cpus
        .get(1..)
        .filter(|w| !w.is_empty())
        .unwrap_or(&cpus[..1]);
    let start = (id as usize).checked_rem(workers.len()).unwrap_or(0);
    // `n` distinct pCPUs where possible (B14), round robin from `start`
    (0..n.max(1))
        .map(|i| {
            workers[start
                .wrapping_add(i)
                .checked_rem(workers.len())
                .unwrap_or(0)]
        })
        .collect()
}

/// Build the boot image from the staged kernel/initramfs and queue the vCPUs.
fn start_vm(vm: &Arc<Vm>) -> Result<(), String> {
    let (kernel, initramfs, spec) = {
        let mut st = vm.staged.lock();
        let spec = st.spec.clone().ok_or("no spec")?;
        if st.kernel.is_none() || st.initramfs.is_none() {
            return Err("kernel or initramfs image not given".into());
        }
        (
            st.kernel.take().ok_or("no kernel")?,
            st.initramfs.take().ok_or("no initramfs")?,
            spec,
        )
    };
    let uart = spec.flags & VmSpec::F_UART != 0;
    let [a, b, c, d] = spec.ipv4;
    let mut extra = alloc::string::String::new();
    if spec.flags & VmSpec::F_NET != 0 {
        // static address from the management VM's pool (docs/04-architecture.md §8)
        extra.push_str(&alloc::format!(
            "ip={a}.{b}.{c}.{d}::10.200.0.1:255.255.0.0::eth0:off "
        ));
    }
    extra.push_str(spec.cmdline_str().map_err(|_| "bad cmdline")?);
    let cmdline = crate::virt::linux_boot::cmdline(vm, uart, false, &extra);
    let n = vm.nvcpus;
    let layout = crate::virt::linux_boot::load(
        vm,
        kernel.as_slice().ok_or("kernel image is not sealed")?,
        initramfs
            .as_slice()
            .ok_or("initramfs image is not sealed")?,
        spec.mem_mib as u64 * (1 << 20),
        n,
        &cmdline,
    )
    .map_err(|e| alloc::format!("{e:?}"))?;
    // the images are in guest RAM now: this VM lets go of them (they stay while others use them)
    drop((kernel, initramfs));
    // workers go to the physical CPUs after the management VM's (round robin from CPU 1)
    let cpus = boot_cfg::all_cpus();
    let pick = worker_cpus(&cpus, vm.id, n);
    let idx: Vec<u32> = pick.iter().map(|p| p.index).collect();
    let distinct = idx
        .iter()
        .collect::<alloc::collections::BTreeSet<_>>()
        .len();
    log::info!(
        "hypercall: vm{} starting on {distinct} distinct pCPU(s) {idx:?} ({} MiB, {} vCPU, ip {a}.{b}.{c}.{d})",
        vm.id,
        spec.mem_mib,
        n,
    );
    vm.start(layout, &pick);
    Ok(())
}
