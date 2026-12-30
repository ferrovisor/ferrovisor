//! Launching the management VM (production code; the scenarios call it too).
#![warn(clippy::arithmetic_side_effects)]

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use fv_boot::args::{AdminList, NicArg};
use fv_boot::nicplan::{self, NicCand, NicInputs, NicPlan, VtdState};
use fv_drivers::pci::Bdf;

use crate::boot_cfg::all_cpus;
use crate::virt::linux_boot;
use crate::vm::{Vm, VmParams};
use crate::{vmm, vsw};

/// MAC of the management VM's hub port (vmnet0).
pub const MGMT_MAC: [u8; 6] = [0x02, 0x46, 0x56, 0xFF, 0x00, 0x01];

/// SHA-256 (hex) of the API's bearer token (`mgmt_token=`, ADR-049): kept for every relaunch of the management VM.
pub static TOKEN: spin::Mutex<Option<fv_boot::args::ArrayStr<64>>> = spin::Mutex::new(None);

pub struct MgmtConfig<'a> {
    pub ram_mib: u64,
    pub vcpus: usize,
    /// serial console (true) or virtio-console
    pub uart_console: bool,
    /// NIC to pass through (from `plan_nic`), if any
    pub nic: Option<Bdf>,
    /// why there is no NIC (`nicplan::reason_code`): goes to the guest as `fvnonic=` so its
    /// console and `FV-MGMT-NONET` line say so
    pub nonic_code: Option<&'a str>,
    /// attach the virtio-net to the vswitch hub port (port 0)
    pub hub: bool,
    /// uplink API allow-list (`mgmt_admin=`, ADR-031)
    pub admin: AdminList,
    /// appended to the command line before `fvadmin=`
    pub extra_cmdline: &'a str,
}

/// Decide which NIC the management VM gets (before the VM exists) and log why, `FV-NIC:` lines.
/// Never fails: no NIC is a valid outcome with a reason.
pub fn plan_nic(sel: NicArg, ram_mib: u64) -> NicPlan {
    let vtd_state = crate::vtd::state();
    let mut pci_ok = false;
    let mut functions = 0;
    let mut cands = Vec::new();
    if sel != NicArg::None {
        if let Some(acpi) = crate::acpi::INFO.get() {
            pci_ok = crate::pci::init(&acpi.mcfg);
        }
        if pci_ok {
            let devs = crate::pci::scan();
            functions = devs.len();
            for d in devs.iter().filter(|d| d.class == 2 && d.subclass == 0) {
                let verdict = if vtd_state == VtdState::On {
                    crate::passthrough::preflight(d.bdf, ram_mib << 20)
                } else {
                    Ok(())
                };
                cands.push(NicCand {
                    bdf: (d.bdf.bus, d.bdf.dev, d.bdf.func),
                    vendor: d.vendor,
                    device: d.device,
                    verdict,
                });
            }
        }
    }
    let inputs = NicInputs {
        sel,
        vtd: &vtd_state,
        pci_ok,
        pci_functions: functions,
        cands: &cands,
    };
    let mut plan = nicplan::plan(&inputs);
    if plan.chosen.is_none() {
        plan.code = Some(nicplan::reason_code(&inputs));
    }
    for l in &plan.lines {
        if plan.chosen.is_some() {
            log::info!("{l}");
        } else {
            log::warn!("{l}");
        }
    }
    if let Some(r) = &plan.reason {
        crate::fbcon::status_banner(&alloc::format!("NO NIC: {r}"), fv_fbcon::YELLOW);
    }
    plan
}

#[derive(Debug)]
pub enum MgmtError {
    PayloadsMissing,
    VmCreate(String),
    BootLoad(String),
    Assign(String),
}

impl core::fmt::Display for MgmtError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::PayloadsMissing => {
                write!(
                    f,
                    "guest payloads missing: run `cargo xtask guest-kernel` and rebuild"
                )
            }
            Self::VmCreate(e) => write!(f, "VM create: {e}"),
            Self::BootLoad(e) => write!(f, "boot loader: {e}"),
            Self::Assign(e) => write!(f, "device assignment failed: {e}"),
        }
    }
}

/// The management VM's kernel command line: `base` plus `fvadmin=` with the uplink API allow-list,
/// or `fvadmin=closed` without one: then only the local CLI reaches the API.
pub fn cmdline(base: &str, admin: &AdminList) -> String {
    // the token's hash goes to the daemon on the command line (a hash, not the token)
    let base = match *TOKEN.lock() {
        Some(t) => format!("{base} fvtoken={}", t.as_str()),
        None => base.into(),
    };
    let base = base.as_str();
    if admin.is_empty() {
        log::info!("FV-MGMT-API: uplink closed (no mgmt_admin=CIDR)");
        return format!("{base} fvadmin=closed").trim().into();
    }
    let list: Vec<String> = admin.iter().map(|c| format!("{c}")).collect();
    log::info!("FV-MGMT-API: uplink allow-list {}", list.join(","));
    format!("{base} fvadmin={}", list.join(",")).trim().into()
}

/// Create the management VM, optionally pass a NIC through, and start it on pCPU 0.
pub fn launch(cfg: &MgmtConfig) -> Result<Arc<Vm>, MgmtError> {
    use crate::payloads as p;
    let kernel = if p::MGMT_VMLINUX.is_empty() {
        p::MGMT_KERNEL
    } else {
        p::MGMT_VMLINUX
    };
    let initramfs = p::MGMT_INITRAMFS;
    if kernel.is_empty() || initramfs.is_empty() {
        return Err(MgmtError::PayloadsMissing);
    }
    let hub_port = if cfg.hub {
        Some(
            vsw::new_hub_port(MGMT_MAC)
                .ok_or(MgmtError::VmCreate("hub port already exists".into()))?,
        )
    } else {
        None
    };
    let vm = vmm::create_vm(VmParams {
        ram_mib: cfg.ram_mib,
        vcpus: cfg.vcpus,
        watchdog_ms: 0,
        virtio_console: !cfg.uart_console,
        blk_image: None,
        blk: None,
        virtio_net: cfg.hub,
        net_port: hub_port,
        net_mac: if hub_port.is_some() {
            MGMT_MAC
        } else {
            [0x02, 0x46, 0x56, 0x00, 0x00, 0x01]
        },
        privileged: true,
        console_cap: crate::vm::DEFAULT_CONSOLE_CAP,
        owner: Default::default(),
        config: Default::default(),
    })
    .map_err(|e| {
        if let Some(p) = hub_port {
            vsw::remove_port(p);
        }
        MgmtError::VmCreate(format!("{e:?}"))
    })?;
    if let Some(port) = hub_port {
        vsw::bind(port, &vm);
    }
    // from here on a failure must not leave a half-built VM behind
    let fail = |e: MgmtError| {
        vmm::destroy_vm(&vm);
        e
    };
    let extra = match (cfg.nic, cfg.nonic_code) {
        (None, Some(code)) => format!("{} fvnonic={code}", cfg.extra_cmdline),
        _ => String::from(cfg.extra_cmdline),
    };
    let cmd = cmdline(extra.trim(), &cfg.admin);
    let layout = linux_boot::load(
        &vm,
        kernel,
        initramfs,
        cfg.ram_mib << 20,
        cfg.vcpus,
        &linux_boot::cmdline(&vm, cfg.uart_console, true, &cmd),
    )
    .map_err(|e| fail(MgmtError::BootLoad(format!("{e:?}"))))?;
    if let Some(bdf) = cfg.nic {
        log::info!("FV-MGMT: passing {bdf} to the management VM");
        crate::passthrough::assign(&vm, bdf).map_err(|e| fail(MgmtError::Assign(e)))?;
    }
    vm.start(layout, &all_cpus()[..1]);
    Ok(vm)
}
