//! Supervision of the management VM (ADR-042).
//!
//! The boot CPU's scheduler hook calls [`poll`] on every pass. When the management VM has stopped
//! the supervisor logs why (stop reason, console tail), destroys the VM (which releases the NIC:
//! device reset, IOMMU domain freed), and launches a new one after the back-off decided by
//! `fv_boot::supervise::Policy`. The workers keep running meanwhile; their frames towards the
//! missing hub are dropped and counted by the vswitch. A fresh `fvctl` rebuilds its state from
//! the owner blobs of the workers (`VM_LIST`).

use crate::mgmt::{self, MgmtConfig, MgmtError};
use crate::vm::{StopReason, Vm, VmFault};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use fv_boot::args::AdminList;
use fv_boot::config::MGMT_MEM_DEFAULT;
use fv_boot::supervise::{Decision, Policy};
use spin::Mutex;

/// What the management VM is launched with, kept for every relaunch.
#[derive(Clone, Copy)]
pub struct Settings {
    pub ram_mib: u64,
    pub vcpus: usize,
    pub nic: Option<(u8, u8, u8)>,
    pub nonic_code: Option<&'static str>,
    pub admin: AdminList,
}

/// Host resources that must come back after a destroy (leak check between restarts).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Res {
    frames: usize,
    pool_used: usize,
    domains: usize,
    accounts: usize,
    vms: usize,
}

fn resources() -> Res {
    Res {
        frames: crate::mem::free_frames(),
        pool_used: crate::vmm::pool_stats().map_or(0, |p| p.used),
        domains: crate::vtd::domain_count(),
        accounts: crate::account::ACCOUNTS.summary().0,
        vms: crate::vmm::vm_count(),
    }
}

enum State {
    Up {
        vm: Arc<Vm>,
        since_us: u64,
    },
    /// stopped; waiting for `destroy_vm` to be accepted (vCPUs leaving, lifecycle op running)
    Destroying {
        vm: Arc<Vm>,
        then: Decision,
        tries: u32,
    },
    Waiting {
        until_us: u64,
    },
}

struct Supervisor {
    set: Settings,
    policy: Policy,
    state: State,
    /// relaunches so far (`fvrestart=` of the next launch)
    restarts: u32,
    /// resources after the previous destroy, to compare with the next one
    last: Option<Res>,
    /// vswitch drops when the VM stopped
    drops_at_stop: u64,
    /// when to check that the management VM got its uplink working (`NET_CHECK_US` after a launch with a
    /// NIC); cleared once checked
    net_check_us: Option<u64>,
    /// the API's address is on the screen (or there is no NIC, so there will be none)
    api_shown: bool,
}

/// A management VM with a NIC prints `FV-MGMT-NET-OK` within seconds of its kernel booting (DHCP lease
/// and gateway ping). If it is still missing this long after the launch, the uplink does not work: the
/// API is unreachable although the VM runs, and the hypervisor is the only one who can say so.
const NET_CHECK_US: u64 = 90_000_000;

/// A management VM whose daemon sent a heartbeat once and then none for this long hangs (a kernel stuck in a
/// loop, a deadlocked daemon): it is stopped and relaunched like one that stopped by itself.
const HEARTBEAT_TIMEOUT_US: u64 = fv_hypercall::HEARTBEAT_TIMEOUT_S * 1_000_000;

/// `mgmt_boot_timeout=`: a management VM without a first heartbeat this many seconds after its launch hangs before
/// its daemon came up (kernel, init, daemon start or crash) and is relaunched; 0 = no deadline. The slowest boot
/// measured (nested QEMU under heavy load) sent its first heartbeat about 75 s after the launch, bare metal in seconds.
pub static BOOT_TIMEOUT_S: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(300);

/// `mgmtnet=reset`: reset the machine when the management VM never got its uplink (the API is unreachable, so the
/// log in the RAM ring is the only way to see why; the next boot serves it as the previous boot's log).
pub static NET_FAIL_RESET: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

static SUP: Mutex<Option<Supervisor>> = Mutex::new(None);

/// Launch the management VM; falls back like the first boot always did: without NIC if the
/// assignment fails, with the default RAM size if a custom one does not fit. `restart` is the
/// number of the launch (0 = boot) and goes to the guest as `fvrestart=`.
fn launch(set: &Settings, restart: u32) -> Result<(Arc<Vm>, bool), MgmtError> {
    let (mut mem, mut nic, mut code) = (set.ram_mib, set.nic, set.nonic_code);
    let mut last = None;
    for _ in 0..3 {
        let extra = format!("fvrestart={restart}");
        let cfg = MgmtConfig {
            ram_mib: mem,
            vcpus: set.vcpus,
            uart_console: true,
            nic: nic.map(|(bus, dev, func)| fv_drivers::pci::Bdf { bus, dev, func }),
            nonic_code: code,
            hub: true,
            admin: set.admin,
            extra_cmdline: &extra,
        };
        match mgmt::launch(&cfg) {
            Ok(vm) => return Ok((vm, nic.is_some())),
            Err(MgmtError::Assign(e)) if nic.is_some() => {
                let msg =
                    format!("FV-NIC: management VM starts WITHOUT NIC: assignment failed: {e}");
                log::warn!("{msg}");
                log::warn!("FV-NIC: hint: mgmt_nic=none avoids the attempt; another NIC may work (mgmt_nic=<bus:dev.fn>)");
                crate::fbcon::status_banner(&msg, fv_fbcon::YELLOW);
                nic = None;
                code = Some("assign-failed");
                last = Some(MgmtError::Assign(e));
            }
            Err(e @ (MgmtError::VmCreate(_) | MgmtError::BootLoad(_)))
                if mem != MGMT_MEM_DEFAULT =>
            {
                log::warn!(
                    "FV-BOOT-CONFIG: note: management VM with mgmt_mem={mem} failed ({e}), retrying with {MGMT_MEM_DEFAULT}"
                );
                mem = MGMT_MEM_DEFAULT;
                last = Some(e);
            }
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or(MgmtError::PayloadsMissing))
}

/// First launch at boot. The supervisor takes over from [`poll`] afterwards.
pub fn start(set: Settings) -> Result<(Arc<Vm>, bool), MgmtError> {
    let (vm, nic) = launch(&set, 0)?;
    *SUP.lock() = Some(Supervisor {
        set,
        policy: Policy::new(),
        state: State::Up {
            vm: vm.clone(),
            since_us: crate::time::now_us(),
        },
        restarts: 0,
        last: None,
        drops_at_stop: 0,
        net_check_us: nic.then(|| crate::time::now_us() + NET_CHECK_US),
        api_shown: !nic,
    });
    Ok((vm, nic))
}

fn reason_text(r: &Option<StopReason>) -> String {
    match r {
        None => "none".into(),
        Some(StopReason::RestartRequested) => "restart requested (HV_RESTART_MGMT)".into(),
        Some(StopReason::Reset) => "guest reset (reboot or kernel panic)".into(),
        Some(StopReason::Halted) => "guest halted".into(),
        Some(StopReason::Stopped) => "stopped".into(),
        Some(StopReason::Fault(f)) => format!("fault {f:?}"),
    }
}

/// The last 2 KiB of the stopped VM's console, one log line each (for humans).
fn log_console_tail(vm: &Vm, warn: bool) {
    let total = vm.console_total();
    let mut buf = [0u8; 2048];
    let (_, n, _) = vm.console_read(total.saturating_sub(buf.len() as u64), &mut buf);
    let text = String::from_utf8_lossy(&buf[..n]);
    let lines: alloc::vec::Vec<&str> = text.lines().collect();
    for l in lines.iter().skip(lines.len().saturating_sub(30)) {
        if warn {
            log::warn!("FV-MGMT-TAIL: {}", l.trim_end());
        } else {
            log::info!("FV-MGMT-TAIL: {}", l.trim_end());
        }
    }
}

/// Once the management VM has an address: say on the screen where the API is and who may use it.
fn show_api(console: &str, admin: bool) -> bool {
    use fv_boot::apinote::{uplink_addr, Access};
    let Some(addr) = uplink_addr(console) else {
        return false;
    };
    let access = Access::new(admin, mgmt::TOKEN.lock().is_some());
    let note = access.note(addr);
    log::info!("FV-API: {note}");
    let color = match access {
        Access::Token => fv_fbcon::GREEN,
        Access::Closed | Access::Open => fv_fbcon::YELLOW,
    };
    crate::fbcon::status_banner(&note, color);
    true
}

/// Does the VM's console (as far as the ring still holds it) contain `needle`?
fn console_contains(vm: &Vm, needle: &str) -> bool {
    console_text(vm).contains(needle)
}

/// The VM's console as far as the ring still holds it.
fn console_text(vm: &Vm) -> String {
    let total = vm.console_total();
    let mut buf = [0u8; 4096];
    let mut text = String::new();
    let mut off = 0u64;
    while off < total && text.len() < (1 << 20) {
        let (start, n, _) = vm.console_read(off, &mut buf);
        if n == 0 {
            break;
        }
        text.push_str(&String::from_utf8_lossy(&buf[..n]));
        off = start + n as u64;
    }
    text
}

/// When the console is searched for `FV-MGMT-NET-OK` next (once a second while the check is pending).
static NEXT_NET_POLL_US: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// When the VT-d fault registers are read next (once a second; one MMIO read when there is none).
static NEXT_FAULT_POLL_US: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Called on every pass of the boot CPU's scheduler. Cheap while the management VM runs.
pub fn poll() {
    let Some(mut g) = SUP.try_lock() else { return };
    let Some(s) = g.as_mut() else { return };
    let now = crate::time::now_us();
    if now >= NEXT_FAULT_POLL_US.load(core::sync::atomic::Ordering::Relaxed) {
        NEXT_FAULT_POLL_US.store(now + 1_000_000, core::sync::atomic::Ordering::Relaxed);
        if crate::vtd::enabled() {
            crate::vtd::log_faults();
            crate::passthrough::diag_tick(now);
        }
    }
    // every arm sets the next state
    match core::mem::replace(&mut s.state, State::Waiting { until_us: u64::MAX }) {
        State::Up { vm, since_us } => {
            if !vm.is_finished() {
                // The marker is looked for in the VM's console ring, which keeps only the last bytes: a
                // busy management VM (an API log line per request) overwrites it long before the check
                // at NET_CHECK_US (hw_pilot_db: the box reset itself at 90 s with the uplink working).
                // So note it as soon as it is there.
                if (s.net_check_us.is_some() || !s.api_shown)
                    && now >= NEXT_NET_POLL_US.load(core::sync::atomic::Ordering::Relaxed)
                {
                    NEXT_NET_POLL_US.store(now + 1_000_000, core::sync::atomic::Ordering::Relaxed);
                    let console = console_text(&vm);
                    if console.contains("FV-MGMT-NET-OK") {
                        s.net_check_us = None;
                    }
                    if !s.api_shown {
                        s.api_shown = show_api(&console, !s.set.admin.is_empty());
                    }
                }
                if s.net_check_us.is_some_and(|t| now >= t) {
                    s.net_check_us = None;
                    if !console_contains(&vm, "FV-MGMT-NET-OK") {
                        log::warn!(
                            "FV-MGMT-NET: vm{} has a NIC but did not report FV-MGMT-NET-OK within {} s: the uplink is not working, the API is unreachable (last NIC reset: {}; console tail below)",
                            vm.id,
                            NET_CHECK_US / 1_000_000,
                            crate::pci::last_reset()
                        );
                        log_console_tail(&vm, true);
                        if NET_FAIL_RESET.load(core::sync::atomic::Ordering::Relaxed) {
                            log::warn!("FV-MGMT-NET: mgmtnet=reset: resetting the machine so that the next boot can read this log");
                            crate::arch::reset::system_reset();
                        }
                    }
                }
                let boot_s = BOOT_TIMEOUT_S.load(core::sync::atomic::Ordering::Relaxed) as u64;
                let hang = match vm.last_heartbeat_us() {
                    Some(hb) => {
                        let silent = now.saturating_sub(hb);
                        (silent >= HEARTBEAT_TIMEOUT_US).then(|| {
                            format!(
                                "sent no heartbeat for {} s (its kernel or daemon hangs)",
                                silent / 1_000_000
                            )
                        })
                    }
                    None => (boot_s != 0 && now.saturating_sub(since_us) >= boot_s * 1_000_000)
                        .then(|| {
                            format!(
                                "sent no first heartbeat within {boot_s} s of its launch (its boot, init or daemon start hangs; mgmt_boot_timeout=)"
                            )
                        }),
                };
                if let (Some(what), None) = (hang, vm.stop_reason()) {
                    log::warn!(
                        "FV-MGMT-HANG: vm{} {what}; stopping it (console tail below)",
                        vm.id
                    );
                    log_console_tail(&vm, true);
                    vm.request_stop(StopReason::Fault(VmFault::Internal("no heartbeat")));
                }
                s.state = State::Up { vm, since_us };
                return;
            }
            let reason = vm.stop_reason();
            let planned = reason == Some(StopReason::RestartRequested);
            let uptime = now.saturating_sub(since_us);
            log::warn!(
                "FV-MGMT-STOP: vm{} {} after {} s (planned={})",
                vm.id,
                reason_text(&reason),
                uptime / 1_000_000,
                if planned { "yes" } else { "no" }
            );
            log_console_tail(&vm, false);
            s.drops_at_stop = crate::vsw::totals().2;
            let then = s.policy.on_stop(now, uptime, planned);
            s.state = State::Destroying { vm, then, tries: 0 };
        }
        State::Destroying { vm, then, tries } => {
            // releases the NIC (reset, IOMMU domain) and the hub port; refused while a vCPU is
            // still leaving or a lifecycle operation holds the VM
            if !crate::vmm::destroy_vm(&vm) {
                if tries % 1000 == 999 {
                    log::warn!(
                        "FV-MGMT: vm{} cannot be destroyed yet ({} tries)",
                        vm.id,
                        tries + 1
                    );
                }
                s.state = State::Destroying {
                    vm,
                    then,
                    tries: tries + 1,
                };
                return;
            }
            let res = resources();
            match s.last {
                Some(prev) if prev.vms == res.vms && prev.accounts == res.accounts => {
                    if prev == res {
                        log::info!(
                            "FV-MGMT-RESTART: resources back at the previous level after destroy"
                        );
                    } else {
                        log::warn!("FV-MGMT-RESTART: leak after destroy: {prev:?} -> {res:?}");
                    }
                }
                Some(_) => {
                    log::info!("FV-MGMT-RESTART: VM set changed meanwhile, no leak check: {res:?}")
                }
                None => log::info!("FV-MGMT-BASELINE: after the first destroy {res:?}"),
            }
            s.last = Some(res);
            match then {
                Decision::Restart { delay_us, failures } => {
                    log::info!(
                        "FV-MGMT: relaunch in {} ms ({failures} unexpected stop(s) in the window)",
                        delay_us / 1000
                    );
                    s.state = State::Waiting {
                        until_us: now.saturating_add(delay_us),
                    };
                }
                Decision::Pause { delay_us, failures } => s.state = pause(now, delay_us, failures),
            }
        }
        State::Waiting { until_us } => {
            if now < until_us {
                s.state = State::Waiting { until_us };
                return;
            }
            s.restarts += 1;
            match launch(&s.set, s.restarts) {
                Ok((vm, nic)) => {
                    let drops = crate::vsw::totals().2.saturating_sub(s.drops_at_stop);
                    log::info!(
                        "FV-MGMT-RESTART: vm{} up (restart #{}{}); workers dropped {drops} frame(s) while the hub was down",
                        vm.id,
                        s.restarts,
                        if nic { "" } else { ", without NIC" }
                    );
                    s.net_check_us = nic.then(|| crate::time::now_us() + NET_CHECK_US);
                    s.api_shown = !nic;
                    s.state = State::Up {
                        vm,
                        since_us: crate::time::now_us(),
                    };
                }
                Err(e) => {
                    log::error!("FV-MGMT: relaunch failed: {e}");
                    match s.policy.on_stop(now, 0, false) {
                        Decision::Restart { delay_us, .. } => {
                            s.state = State::Waiting {
                                until_us: now.saturating_add(delay_us.max(1_000_000)),
                            }
                        }
                        Decision::Pause { delay_us, failures } => {
                            s.state = pause(now, delay_us, failures)
                        }
                    }
                }
            }
        }
    }
}

/// `mgmt_pause_s=` (tests): the pause after too many failures, instead of ten minutes.
pub static PAUSE_S: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

fn pause(now: u64, delay_us: u64, failures: usize) -> State {
    let delay_us = match PAUSE_S.load(core::sync::atomic::Ordering::Relaxed) {
        0 => delay_us,
        s => u64::from(s) * 1_000_000,
    };
    let msg = format!(
        "FV-MGMT-GIVEUP: the management VM stopped {failures} times within ten minutes; next try in {} s (workers keep running)",
        delay_us / 1_000_000
    );
    log::error!("{msg}");
    crate::fbcon::status_banner(&msg, fv_fbcon::RED);
    State::Waiting {
        until_us: now.saturating_add(delay_us),
    }
}
