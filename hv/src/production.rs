//! Production boot: what runs when no `scenario=` is given. Starts the management VM and never returns.
//! The machine always comes up: a missing NIC, a rejected NIC or a bad value in `fv.cfg` falls back
//! to something that boots, and the log (screen, serial, log ring) says why.

use crate::boot_cfg::all_cpus;
use crate::mgmt;
use crate::supervisor;
use crate::{fatal, percpu, sched};
use fv_boot::args::BootArgs;
use fv_boot::config;
use fv_boot::crashguard::{self, Guard};

/// A boot counts as healthy once the management VM has run this long (`healthy_s=`); then the
/// consecutive-crash counter is cleared (see `fatal`).
static UP_AT_US: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// What earlier host crashes mean for this boot (ADR-041): logs
/// `FV-PREV-CRASH:` and returns the decision. Shared by the production path and the crash scenario.
pub fn guard(limit: u32) -> Guard {
    let (n, seq, last) = crate::logring::crash_info();
    let g = crashguard::decide(n, limit);
    if n > 0 {
        log::warn!(
            "FV-PREV-CRASH: boot #{seq} was the {n}. host crash in a row (crash_limit={limit}): {}",
            last.as_deref()
                .unwrap_or("no FV-CRASH record found in its log")
        );
    }
    g
}

/// Safe mode: the box crashed `n` times in a row, so the management VM is not started. Shows why
/// on every output and parks; a power cycle, `crash_limit=` in `fv.cfg` or `c` in the boot menu
/// leads out.
pub fn safe_mode(n: u32, limit: u32) -> ! {
    let (_, _, last) = crate::logring::crash_info();
    let msg = alloc::format!(
        "FV-SAFE-MODE: {n} host crashes in a row (crash_limit={limit}), management VM not started; last: {}",
        last.as_deref().unwrap_or("no record")
    );
    log::error!("{msg}");
    log::error!(
        "FV-SAFE-MODE: read the previous boot logs (FV-CRASH lines), then power-cycle, or set crash_limit=0 (or a higher value) in fv.cfg, or press `c` in the boot menu (boot_wait>0)"
    );
    crate::fbcon::status_banner(&msg, fv_fbcon::RED);
    halt()
}

/// Bring up the remaining CPUs, launch the management VM and run the boot CPU's scheduler forever.
pub fn run(args: &BootArgs) -> ! {
    let (st, notes) = config::resolve(args);
    log::info!("{}", st.line(args));
    for n in &notes {
        log::warn!("FV-BOOT-CONFIG: note: {n}");
    }
    match guard(st.crash_limit) {
        Guard::Safe(n) => safe_mode(n, st.crash_limit),
        Guard::AfterCrash(n) => log::warn!(
            "FV-PREV-CRASH: booting normally ({n} of {} crashes allowed in a row)",
            st.crash_limit
        ),
        Guard::Normal => {}
    }
    let cpus = all_cpus();
    log::info!("FV-BOOT: {} CPU(s) online", cpus.len());

    crate::vmm::set_fork_cow_pct(st.fork_cow_pct);
    crate::vmm::set_guest_low_mib(st.guest_low_mib);
    match crate::vmm::init_pool_auto(st.pool_mib) {
        Ok(mib) => log::info!("FV-POOL: {mib} MiB of guest memory"),
        Err(e) => {
            log::error!("FV-BOOT: guest memory pool failed: {e:?}");
            fatal::fatal_stop(
                fatal::Kind::Init,
                None,
                format_args!("guest memory pool failed: {e:?}"),
            );
        }
    }
    *mgmt::TOKEN.lock() = args.mgmt_token;
    if args.mgmt_token.is_none() {
        log::info!("FV-MGMT-API: no mgmt_token=: remote API clients need no credentials, only the mgmt_admin list stands between them and the API");
    }
    let plan = mgmt::plan_nic(st.nic, st.mem_mib);
    let set = supervisor::Settings {
        ram_mib: st.mem_mib,
        vcpus: st.vcpus,
        nic: plan.chosen,
        nonic_code: plan.code,
        admin: args.mgmt_admin,
    };
    let (vm, with_nic) = match supervisor::start(set) {
        Ok(r) => r,
        Err(e) => {
            log::error!("FV-BOOT: management VM failed: {e}");
            crate::fbcon::status_banner(
                &alloc::format!("management VM failed: {e}"),
                fv_fbcon::RED,
            );
            fatal::fatal_stop(
                fatal::Kind::Init,
                None,
                format_args!("management VM failed: {e}"),
            );
        }
    };
    log::info!(
        "FV-BOOT: management VM up (vm{}){}",
        vm.id,
        if with_nic { "" } else { " without NIC" }
    );
    let Some(bsp) = percpu::current() else {
        log::error!("FV-BOOT: no per-CPU data on the boot CPU");
        halt();
    };
    UP_AT_US.store(
        crate::time::now_us().max(1),
        core::sync::atomic::Ordering::Relaxed,
    );
    let healthy_us = u64::from(st.healthy_s) * 1_000_000;
    let hook = core::cell::Cell::new(false);
    sched::run_forever(bsp, &|| {
        supervisor::poll();
        if hook.get() {
            return;
        }
        let up = UP_AT_US.load(core::sync::atomic::Ordering::Relaxed);
        if crate::time::now_us().saturating_sub(up) >= healthy_us {
            hook.set(true);
            crate::logring::clear_crashes();
            log::info!(
                "FV-BOOT: boot healthy ({} s up), crash counter cleared",
                st.healthy_s
            );
        }
    })
}

fn halt() -> ! {
    loop {
        // SAFETY: `hlt` stops this CPU until an interrupt; no memory is touched.
        unsafe { core::arch::asm!("hlt", options(nomem, nostack)) };
    }
}
