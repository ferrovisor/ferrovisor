//! `ferrovisor check`: can this machine run Ferrovisor? Run it on the target machine under Linux. It only reads
//! `/proc` and `/sys` (no MSR access, no root needed) and says which checks it had to skip.
//!
//! The parsing and the verdicts are pure functions of the files' contents ([`Facts`], [`evaluate`]) so that the tests
//! can feed them the text of a machine that must pass and of machines that must fail.
//!
//! Requirements (docs/01-goals.md, ADR-003, docs/07-real-hardware.md, `fv_vmx::caps::VmxCaps::check_required`):
//! Intel CPU with VT-x, EPT, VPID and unrestricted guest; x2APIC with TSC-deadline timer; invariant TSC; VT-d (a DMAR
//! table) for passing the NIC to the management VM; UEFI boot with Secure Boot off.
//!
//! What it cannot check from `/proc` and `/sys`, and the hypervisor checks itself at boot: the VMX capability MSRs
//! (4-level EPT walk with write-back memory type, the control bits), the microcode floor (ADR-038: the hypervisor
//! looks at what the microcode enumerates, `IA32_ARCH_CAPABILITIES`, `L1D_FLUSH`, `MD_CLEAR`, `IBPB`, `SSBD`, not at a
//! revision number, so there is no table to carry here), and the VT-d registers.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// Outcome of one check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// meets the requirement
    Ok,
    /// works, but something deserves a look
    Warn,
    /// a hard requirement is not met: Ferrovisor will not run (or has no management network)
    Fail,
    /// information without a verdict
    Info,
    /// could not be read
    Skip,
}

impl Status {
    fn tag(self) -> &'static str {
        match self {
            Status::Ok => "OK  ",
            Status::Warn => "WARN",
            Status::Fail => "FAIL",
            Status::Info => "INFO",
            Status::Skip => "SKIP",
        }
    }
}

/// One line of the report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    /// the check
    pub name: String,
    /// what was found
    pub value: String,
    /// the verdict
    pub status: Status,
    /// one sentence why
    pub why: String,
}

/// A file that could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unread {
    /// does not exist
    Absent,
    /// exists, but this user may not read it
    Denied,
    /// any other error
    Error(String),
}

/// The contents of a file, or why there are none.
pub type Source<T> = Result<T, Unread>;

fn read<T>(path: &Path, f: impl FnOnce(&Path) -> std::io::Result<T>) -> Source<T> {
    f(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => Unread::Absent,
        std::io::ErrorKind::PermissionDenied => Unread::Denied,
        _ => Unread::Error(e.to_string()),
    })
}

/// A PCI function as `/sys/bus/pci/devices/<addr>` shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PciRaw {
    /// `0000:03:00.0`
    pub addr: String,
    /// contents of `class` (`0x020000`)
    pub class: String,
    /// contents of `vendor`
    pub vendor: String,
    /// contents of `device`
    pub device: String,
    /// the file `reset` exists: Linux knows a reset method for the function
    pub has_reset: bool,
    /// name of the bound driver
    pub driver: Option<String>,
}

/// Everything `check` looks at.
#[derive(Clone, Debug)]
pub struct Facts {
    /// `/proc/cpuinfo`
    pub cpuinfo: Source<String>,
    /// `/proc/meminfo`
    pub meminfo: Source<String>,
    /// `/sys/devices/system/cpu/smt/active`
    pub smt_active: Source<String>,
    /// `/sys/firmware/acpi/tables/DMAR` (usually readable by root only)
    pub dmar: Source<Vec<u8>>,
    /// `/sys/firmware/efi` exists
    pub efi: bool,
    /// the `SecureBoot` EFI variable
    pub secure_boot: Source<Vec<u8>>,
    /// PCI functions
    pub pci: Source<Vec<PciRaw>>,
}

/// Read the facts below `root` (`/` on a real machine).
pub fn gather(root: &Path) -> Facts {
    let p = |s: &str| -> PathBuf { root.join(s.trim_start_matches('/')) };
    let text = |s: &str| read(&p(s), |q| std::fs::read_to_string(q));
    let efi = p("/sys/firmware/efi").is_dir();
    let pci = read(&p("/sys/bus/pci/devices"), |d| {
        let mut v = vec![];
        for e in std::fs::read_dir(d)? {
            let dir = e?.path();
            let rd = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap_or_default();
            v.push(PciRaw {
                addr: dir.file_name().unwrap_or_default().to_string_lossy().into(),
                class: rd("class"),
                vendor: rd("vendor"),
                device: rd("device"),
                has_reset: dir.join("reset").exists(),
                driver: std::fs::read_link(dir.join("driver"))
                    .ok()
                    .and_then(|l| l.file_name().map(|n| n.to_string_lossy().into())),
            });
        }
        v.sort_by(|a, b| a.addr.cmp(&b.addr));
        Ok(v)
    });
    Facts {
        cpuinfo: text("/proc/cpuinfo"),
        meminfo: text("/proc/meminfo"),
        smt_active: text("/sys/devices/system/cpu/smt/active"),
        dmar: read(&p("/sys/firmware/acpi/tables/DMAR"), |q| std::fs::read(q)),
        efi,
        secure_boot: read(
            &p("/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"),
            |q| std::fs::read(q),
        ),
        pci,
    }
}

/// What the first processor block of `/proc/cpuinfo` says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cpu {
    /// `vendor_id`
    pub vendor: String,
    /// `model name`
    pub model_name: String,
    /// family, model, stepping
    pub fms: (u32, u32, u32),
    /// `microcode` revision
    pub microcode: Option<u32>,
    /// `flags`
    pub flags: BTreeSet<String>,
    /// `vmx flags` (absent on kernels that do not list them)
    pub vmx_flags: Option<BTreeSet<String>>,
    /// number of logical processors
    pub logical: usize,
    /// number of distinct `physical id`s
    pub packages: usize,
}

/// Parse `/proc/cpuinfo` (x86 layout).
pub fn parse_cpuinfo(text: &str) -> Cpu {
    let mut c = Cpu::default();
    let mut ids = BTreeSet::new();
    let mut first = true;
    for block in text.split("\n\n").filter(|b| !b.trim().is_empty()) {
        c.logical += 1;
        for line in block.lines() {
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            let (k, v) = (k.trim(), v.trim());
            if k == "physical id" {
                ids.insert(v.to_string());
            }
            if !first {
                continue;
            }
            let num = |s: &str| s.parse::<u32>().unwrap_or(0);
            match k {
                "vendor_id" => c.vendor = v.into(),
                "model name" => c.model_name = v.into(),
                "cpu family" => c.fms.0 = num(v),
                "model" => c.fms.1 = num(v),
                "stepping" => c.fms.2 = num(v),
                "microcode" => {
                    c.microcode = u32::from_str_radix(v.trim_start_matches("0x"), 16).ok()
                }
                "flags" => c.flags = v.split_whitespace().map(String::from).collect(),
                "vmx flags" => c.vmx_flags = Some(v.split_whitespace().map(String::from).collect()),
                _ => {}
            }
        }
        first = false;
    }
    c.packages = ids.len().max(usize::from(c.logical > 0));
    c
}

/// `MemTotal` of `/proc/meminfo` in MiB.
pub fn parse_mem_mib(text: &str) -> Option<u64> {
    let l = text.lines().find(|l| l.starts_with("MemTotal:"))?;
    let kb: u64 = l.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb / 1024)
}

/// The value byte of an EFI variable file (4 attribute bytes, then the data): `SecureBoot` is 1 when enabled.
pub fn parse_secure_boot(bytes: &[u8]) -> Option<bool> {
    (bytes.len() >= 5).then(|| bytes[4] == 1)
}

/// DMAR table (ACPI): the flags byte at offset 37; bit 0 INTR_REMAP (VT-d spec 8.1). `None` if it is not a DMAR table.
pub fn dmar_interrupt_remapping(bytes: &[u8]) -> Option<bool> {
    if bytes.len() < 48 || &bytes[..4] != b"DMAR" {
        return None;
    }
    Some(bytes[37] & 1 != 0)
}

/// Is a PCI class an Ethernet controller (`0x0200xx`)?
pub fn is_ethernet(class: &str) -> bool {
    parse_hex(class).is_some_and(|c| c >> 8 == 0x0200)
}

/// Value of a sysfs hex file (`0x8086`).
pub fn parse_hex(s: &str) -> Option<u32> {
    u32::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok()
}

fn vendor_name(id: u32) -> &'static str {
    match id {
        0x8086 => "Intel",
        0x10ec => "Realtek",
        0x14e4 => "Broadcom",
        0x15b3 => "Mellanox",
        0x1969 => "Qualcomm Atheros",
        0x1106 => "VIA",
        _ => "unknown vendor",
    }
}

/// Drivers of the management VM's kernel (docs/07-real-hardware.md).
const MGMT_DRIVERS: &[&str] = &["e1000e", "igb", "igc", "r8169"];

/// Smallest and comfortable RAM in MiB: the management VM alone has 512 MiB, the hypervisor heap 64 MiB and the guest
/// page pool at least 512 MiB (`pool=`).
pub const MEM_FAIL_MIB: u64 = 1024;
/// Below this the machine runs few VMs.
pub const MEM_WARN_MIB: u64 = 4096;

fn line(name: &str, value: impl Into<String>, status: Status, why: &str) -> Line {
    Line {
        name: name.into(),
        value: value.into(),
        status,
        why: why.into(),
    }
}

fn skipped(name: &str, u: &Unread, what: &str) -> Line {
    let (value, why) = match u {
        Unread::Absent => (
            "not present".to_string(),
            format!("{what} does not exist on this system"),
        ),
        Unread::Denied => (
            "permission denied".to_string(),
            format!("{what} needs root; run `sudo ferrovisor check` to include it"),
        ),
        Unread::Error(e) => (e.clone(), format!("{what} could not be read")),
    };
    line(name, value, Status::Skip, &why)
}

/// Turn the facts into the report lines.
pub fn evaluate(f: &Facts) -> Vec<Line> {
    let mut out = vec![];
    match &f.cpuinfo {
        Err(u) => out.push(skipped("CPU", u, "/proc/cpuinfo")),
        Ok(t) => cpu_lines(&parse_cpuinfo(t), &mut out),
    }
    match &f.smt_active {
        Ok(s) if s.trim() == "1" => out.push(line(
            "SMT",
            "active",
            Status::Info,
            "Ferrovisor starts only the first thread of each core unless smt=on is set (ADR-038)",
        )),
        Ok(_) => out.push(line(
            "SMT",
            "off or not present",
            Status::Ok,
            "no sibling threads share a core with a guest",
        )),
        Err(Unread::Absent) => out.push(line(
            "SMT",
            "no sysfs control",
            Status::Info,
            "this kernel does not report SMT; Ferrovisor reads the topology itself",
        )),
        Err(u) => out.push(skipped("SMT", u, "the SMT state")),
    }
    match &f.meminfo {
        Err(u) => out.push(skipped("Memory", u, "/proc/meminfo")),
        Ok(t) => match parse_mem_mib(t) {
            None => out.push(line("Memory", "unknown", Status::Skip, "MemTotal not found in /proc/meminfo")),
            Some(m) if m < MEM_FAIL_MIB => out.push(line("Memory", format!("{m} MiB"), Status::Fail, "the management VM (512 MiB), the heap and the smallest guest page pool (512 MiB) need about 1.2 GiB")),
            Some(m) if m < MEM_WARN_MIB => out.push(line("Memory", format!("{m} MiB"), Status::Warn, "runs few VMs; 4 GiB or more is comfortable")),
            Some(m) => out.push(line("Memory", format!("{m} MiB"), Status::Ok, "enough for the management VM and a pool of guests")),
        },
    }
    match &f.dmar {
        Ok(b) => {
            out.push(line("VT-d (DMAR table)", format!("present, {} bytes", b.len()), Status::Ok, "the NIC can be passed through to the management VM"));
            match dmar_interrupt_remapping(b) {
                Some(true) => out.push(line("Interrupt remapping", "supported (DMAR flags)", Status::Ok, "passed-through devices get remapped interrupts")),
                Some(false) => out.push(line("Interrupt remapping", "not announced", Status::Warn, "DMAR flags do not announce interrupt remapping; check the firmware's VT-d settings")),
                None => out.push(line("Interrupt remapping", "DMAR table unreadable", Status::Warn, "the table does not look like a DMAR table")),
            }
        }
        Err(Unread::Denied) => {
            out.push(line("VT-d (DMAR table)", "present (not readable)", Status::Ok, "the file exists, so the firmware announces VT-d"));
            out.push(skipped("Interrupt remapping", &Unread::Denied, "the DMAR table"));
        }
        Err(Unread::Absent) => out.push(line("VT-d (DMAR table)", "no DMAR table", Status::Fail, "without VT-d the NIC cannot be passed to the management VM (vtd=off boots without a network); enable VT-d in the firmware")),
        Err(u) => out.push(skipped("VT-d (DMAR table)", u, "the DMAR table")),
    }
    if f.efi {
        out.push(line(
            "UEFI boot",
            "this Linux booted via UEFI",
            Status::Ok,
            "Ferrovisor is a UEFI application",
        ));
        match &f.secure_boot {
            Ok(b) => match parse_secure_boot(b) {
                Some(true) => out.push(line("Secure Boot", "enabled", Status::Warn, "the image is not signed: turn Secure Boot off in the firmware before booting it")),
                Some(false) => out.push(line("Secure Boot", "disabled", Status::Ok, "the unsigned image can boot")),
                None => out.push(line("Secure Boot", "variable too short", Status::Skip, "cannot tell")),
            },
            Err(Unread::Absent) => out.push(line("Secure Boot", "no SecureBoot variable", Status::Info, "the firmware has no Secure Boot, or does not expose it")),
            Err(u) => out.push(skipped("Secure Boot", u, "the SecureBoot variable")),
        }
    } else {
        out.push(line("UEFI boot", "this Linux booted in BIOS mode", Status::Warn, "Ferrovisor needs UEFI mode (not CSM); the firmware may still offer it, but this Linux cannot see the UEFI variables"));
    }
    match &f.pci {
        Err(u) => out.push(skipped("NIC", u, "/sys/bus/pci/devices")),
        Ok(devs) => {
            let nics: Vec<&PciRaw> = devs.iter().filter(|d| is_ethernet(&d.class)).collect();
            if nics.is_empty() {
                out.push(line("NIC", "no Ethernet controller", Status::Warn, "the management VM would have no network; boot with mgmt_nic=none for a machine without one"));
            }
            for d in nics {
                let (v, dev) = (
                    parse_hex(&d.vendor).unwrap_or(0),
                    parse_hex(&d.device).unwrap_or(0),
                );
                let drv = d.driver.as_deref().unwrap_or("none");
                let value = format!(
                    "{} {:04x}:{:04x} ({}), driver {drv}, reset {}",
                    d.addr,
                    v,
                    dev,
                    vendor_name(v),
                    if d.has_reset { "known" } else { "not known" }
                );
                let (st, why) = if !d.has_reset {
                    (Status::Warn, "Linux knows no reset method for it; Ferrovisor then tries a bus reset of its bridge and otherwise does not pass it through (FV-NIC lines)")
                } else if MGMT_DRIVERS.contains(&drv) {
                    (Status::Ok, "a candidate for mgmt_nic=: the management VM's kernel has this driver and Linux can reset the device")
                } else {
                    (Status::Warn, "the management VM's kernel has drivers for e1000e, igb, igc and r8169 only; this one may not work there")
                };
                out.push(line("NIC", value, st, why));
            }
        }
    }
    out
}

fn cpu_lines(c: &Cpu, out: &mut Vec<Line>) {
    let has = |f: &str| c.flags.contains(f);
    let vmx_has = |f: &str| c.vmx_flags.as_ref().is_some_and(|v| v.contains(f)) || has(f);
    let model = format!(
        "{} (family {}, model {}, stepping {}), {} logical CPU(s) in {} package(s)",
        if c.model_name.is_empty() {
            "?"
        } else {
            &c.model_name
        },
        c.fms.0,
        c.fms.1,
        c.fms.2,
        c.logical,
        c.packages
    );
    if c.logical == 0 {
        out.push(line(
            "CPU",
            "no processor entries",
            Status::Skip,
            "/proc/cpuinfo has an unexpected layout",
        ));
        return;
    }
    if c.vendor == "GenuineIntel" {
        out.push(line("CPU", model, Status::Ok, "Intel CPU"));
    } else {
        out.push(line(
            "CPU",
            format!("{} [{}]", model, c.vendor),
            Status::Fail,
            "Ferrovisor supports Intel VT-x only (no AMD, ADR-003)",
        ));
    }
    let yes = |name: &str, found: bool, ok: &str, bad: &str| {
        if found {
            line(name, "yes", Status::Ok, ok)
        } else {
            line(name, "no", Status::Fail, bad)
        }
    };
    out.push(yes("VT-x (vmx)", has("vmx"), "hardware virtualization is available", "no vmx flag: not an Intel VT-x CPU, VT-x is off in the firmware, or this is a virtual machine without nested VMX"));
    let listed = c.vmx_flags.is_some();
    out.push(yes(
        "EPT",
        vmx_has("ept"),
        "nested page tables are available",
        "Ferrovisor needs EPT",
    ));
    out.push(yes(
        "VPID",
        vmx_has("vpid"),
        "tagged TLBs are available",
        "Ferrovisor needs VPID",
    ));
    if listed || !has("vmx") {
        out.push(yes(
            "Unrestricted guest",
            vmx_has("unrestricted_guest"),
            "guests can start in real mode",
            "Ferrovisor needs unrestricted guest",
        ));
    } else {
        out.push(line("Unrestricted guest", "not listed", Status::Warn, "this kernel does not list the VMX capabilities (no `vmx flags` line); the hypervisor checks them at boot"));
    }
    out.push(yes(
        "x2APIC",
        has("x2apic"),
        "the hypervisor runs the local APIC in x2APIC mode",
        "Ferrovisor needs x2APIC (check the firmware's x2APIC / interrupt-remapping setting)",
    ));
    out.push(yes(
        "TSC-deadline timer",
        has("tsc_deadline_timer"),
        "the guests' timers use it",
        "Ferrovisor needs the TSC-deadline timer",
    ));
    out.push(if has("constant_tsc") && has("nonstop_tsc") {
        line(
            "Invariant TSC",
            "yes (constant_tsc, nonstop_tsc)",
            Status::Ok,
            "the TSC runs at one rate in every power state (approximated from Linux's flags)",
        )
    } else {
        line(
            "Invariant TSC",
            "no",
            Status::Fail,
            "Ferrovisor passes the TSC through and needs it invariant",
        )
    });
    out.push(if has("xsave") {
        line(
            "XSAVE",
            "yes",
            Status::Ok,
            "guest vector state is saved with XSAVE",
        )
    } else {
        line(
            "XSAVE",
            "no",
            Status::Warn,
            "the hypervisor falls back to FXSAVE; guests cannot use AVX",
        )
    });
    let missing: Vec<&str> = ["md_clear", "flush_l1d", "ibpb", "ssbd"]
        .into_iter()
        .filter(|f| !has(f))
        .collect();
    out.push(if missing.is_empty() {
        line("Mitigation microcode", "md_clear, flush_l1d, ibpb, ssbd enumerated", Status::Ok, "the mitigations the hypervisor uses between VMs are present")
    } else {
        line("Mitigation microcode", format!("not enumerated: {}", missing.join(", ")), Status::Warn, "CPUs not affected by a flaw need no fix for it; for the others update the microcode (the hypervisor decides at boot from IA32_ARCH_CAPABILITIES, ucode=strict refuses to run)")
    });
    out.push(match c.microcode {
        Some(r) => line("Microcode revision", format!("{r:#x}"), Status::Info, "no verdict: the hypervisor's floor is a set of enumerated features, not a revision (ADR-038); `ucode_min=0x...` sets a revision floor of your own"),
        None => line("Microcode revision", "not reported", Status::Info, "no verdict: /proc/cpuinfo has no microcode line"),
    });
    if has("hypervisor") {
        out.push(line("Environment", "running under another hypervisor", Status::Warn, "this is a virtual machine; Ferrovisor needs nested VMX and the VM's CPUID, not the real machine's, is shown here"));
    }
}

/// The report as text, and whether a hard requirement failed.
pub fn render(lines: &[Line]) -> (String, bool) {
    let mut s = String::new();
    let w = lines.iter().map(|l| l.name.len()).max().unwrap_or(0);
    for l in lines {
        let _ = writeln!(s, "[{}] {:<w$}  {}", l.status.tag(), l.name, l.value);
        let _ = writeln!(s, "       {:w$}  {}", "", l.why);
    }
    let n = |st: Status| lines.iter().filter(|l| l.status == st).count();
    let skipped: Vec<&str> = lines
        .iter()
        .filter(|l| l.status == Status::Skip)
        .map(|l| l.name.as_str())
        .collect();
    let _ = writeln!(s);
    if !skipped.is_empty() {
        let _ = writeln!(
            s,
            "Skipped (not readable or not present): {}",
            skipped.join(", ")
        );
    }
    let _ = writeln!(
        s,
        "Not checked by this tool: the VMX capability MSRs (EPT walk and memory type, control bits), the VT-d registers\nand IA32_ARCH_CAPABILITIES need MSR or register access; the hypervisor checks them at boot and logs FV- lines."
    );
    let _ = writeln!(
        s,
        "{} OK, {} WARN, {} FAIL, {} skipped",
        n(Status::Ok),
        n(Status::Warn),
        n(Status::Fail),
        n(Status::Skip)
    );
    let failed = n(Status::Fail) > 0;
    let _ = writeln!(
        s,
        "{}",
        if failed {
            "Result: this machine cannot run Ferrovisor as it is (see FAIL)."
        } else {
            "Result: no hard requirement failed."
        }
    );
    (s, failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FLAGS_GOOD: &str = "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush dts acpi mmx fxsr sse sse2 ss ht tm pbe syscall nx pdpe1gb rdtscp lm constant_tsc art arch_perfmon pebs bts rep_good nopl xtopology nonstop_tsc cpuid aperfmperf pni pclmulqdq dtes64 monitor ds_cpl vmx est tm2 ssse3 sdbg fma cx16 xtpr pdcm pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand lahf_lm abm ibrs ibpb stibp ssbd md_clear flush_l1d ept vpid";
    const VMX_GOOD: &str = "vnmi preemption_timer posted_intr invvpid ept_x_only ept_ad ept_1gb flexpriority apicv tsc_offset vtpr mtf vapic ept vpid unrestricted_guest vapic_reg vid ple shadow_vmcs";

    fn cpuinfo(vendor: &str, flags: &str, vmx: Option<&str>, cpus: usize) -> String {
        let mut s = String::new();
        for i in 0..cpus {
            let _ = write!(
                s,
                "processor\t: {i}\nvendor_id\t: {vendor}\ncpu family\t: 6\nmodel\t\t: 142\nmodel name\t: Fixture CPU @ 2.00GHz\nstepping\t: 10\nmicrocode\t: 0xf4\ncpu MHz\t\t: 2000.000\nphysical id\t: 0\nflags\t\t: {flags}\n"
            );
            if let Some(v) = vmx {
                let _ = writeln!(s, "vmx flags\t: {v}");
            }
            s.push('\n');
        }
        s
    }

    fn nic(addr: &str, vendor: &str, driver: Option<&str>, reset: bool) -> PciRaw {
        PciRaw {
            addr: addr.into(),
            class: "0x020000\n".into(),
            vendor: format!("{vendor}\n"),
            device: "0x15f3\n".into(),
            has_reset: reset,
            driver: driver.map(Into::into),
        }
    }

    fn good() -> Facts {
        let mut dmar = vec![0u8; 64];
        dmar[..4].copy_from_slice(b"DMAR");
        dmar[37] = 1;
        Facts {
            cpuinfo: Ok(cpuinfo("GenuineIntel", FLAGS_GOOD, Some(VMX_GOOD), 4)),
            meminfo: Ok("MemTotal:       16318040 kB\nMemFree:  1 kB\n".into()),
            smt_active: Ok("1\n".into()),
            dmar: Ok(dmar),
            efi: true,
            secure_boot: Ok(vec![6, 0, 0, 0, 0]),
            pci: Ok(vec![
                PciRaw {
                    addr: "0000:00:02.0".into(),
                    class: "0x030000\n".into(),
                    vendor: "0x8086\n".into(),
                    device: "0x3e92\n".into(),
                    has_reset: false,
                    driver: None,
                },
                nic("0000:03:00.0", "0x8086", Some("igc"), true),
            ]),
        }
    }

    fn status_of(lines: &[Line], name: &str) -> Vec<Status> {
        lines
            .iter()
            .filter(|l| l.name == name)
            .map(|l| l.status)
            .collect()
    }

    #[test]
    fn a_good_machine_has_no_failure() {
        let l = evaluate(&good());
        let (text, failed) = render(&l);
        assert!(!failed, "{text}");
        for n in [
            "VT-x (vmx)",
            "EPT",
            "VPID",
            "Unrestricted guest",
            "x2APIC",
            "Invariant TSC",
            "VT-d (DMAR table)",
            "UEFI boot",
            "Secure Boot",
            "Memory",
        ] {
            assert_eq!(status_of(&l, n), vec![Status::Ok], "{n}\n{text}");
        }
        assert_eq!(status_of(&l, "Interrupt remapping"), vec![Status::Ok]);
        assert_eq!(status_of(&l, "NIC"), vec![Status::Ok]);
        assert!(
            text.contains("0000:03:00.0 8086:15f3 (Intel), driver igc, reset known"),
            "{text}"
        );
        assert!(
            text.contains("Microcode revision")
                && text.contains("0xf4")
                && text.contains("no verdict")
        );
    }

    #[test]
    fn a_machine_without_vmx_and_dmar_fails() {
        let flags = FLAGS_GOOD.replace(" vmx ", " ").replace(" ept vpid", "");
        let mut f = good();
        f.cpuinfo = Ok(cpuinfo("GenuineIntel", &flags, None, 2));
        f.dmar = Err(Unread::Absent);
        f.efi = false;
        let l = evaluate(&f);
        let (text, failed) = render(&l);
        assert!(failed, "{text}");
        assert_eq!(status_of(&l, "VT-x (vmx)"), vec![Status::Fail]);
        assert_eq!(status_of(&l, "EPT"), vec![Status::Fail]);
        assert_eq!(status_of(&l, "Unrestricted guest"), vec![Status::Fail]);
        assert_eq!(status_of(&l, "VT-d (DMAR table)"), vec![Status::Fail]);
        assert_eq!(status_of(&l, "UEFI boot"), vec![Status::Warn]);
        assert!(text.contains("Result: this machine cannot run Ferrovisor"));
    }

    #[test]
    fn a_non_intel_cpu_fails() {
        let mut f = good();
        f.cpuinfo = Ok(cpuinfo(
            "AuthenticAMD",
            &FLAGS_GOOD.replace(" vmx ", " svm "),
            None,
            8,
        ));
        let l = evaluate(&f);
        assert_eq!(status_of(&l, "CPU"), vec![Status::Fail]);
        assert_eq!(status_of(&l, "VT-x (vmx)"), vec![Status::Fail]);
        assert!(render(&l).1);
    }

    #[test]
    fn missing_permission_is_a_skip_not_a_failure() {
        let mut f = good();
        f.dmar = Err(Unread::Denied);
        f.secure_boot = Err(Unread::Denied);
        let l = evaluate(&f);
        let (text, failed) = render(&l);
        assert!(!failed, "{text}");
        assert_eq!(status_of(&l, "VT-d (DMAR table)"), vec![Status::Ok]);
        assert_eq!(status_of(&l, "Interrupt remapping"), vec![Status::Skip]);
        assert_eq!(status_of(&l, "Secure Boot"), vec![Status::Skip]);
        assert!(
            text.contains(
                "Skipped (not readable or not present): Interrupt remapping, Secure Boot"
            ),
            "{text}"
        );
    }

    #[test]
    fn warnings_for_secure_boot_nics_and_old_kernels() {
        let mut f = good();
        f.secure_boot = Ok(vec![6, 0, 0, 0, 1]);
        f.pci = Ok(vec![
            nic("0000:01:00.0", "0x14e4", Some("tg3"), false),
            nic("0000:02:00.0", "0x8086", Some("ixgbe"), true),
        ]);
        f.cpuinfo = Ok(cpuinfo(
            "GenuineIntel",
            &FLAGS_GOOD.replace(" md_clear", ""),
            None,
            1,
        ));
        f.smt_active = Err(Unread::Absent);
        f.meminfo = Ok("MemTotal: 2097152 kB\n".into());
        let l = evaluate(&f);
        assert!(!render(&l).1);
        assert_eq!(status_of(&l, "Secure Boot"), vec![Status::Warn]);
        assert_eq!(status_of(&l, "NIC"), vec![Status::Warn, Status::Warn]);
        // `ept` and `vpid` are in `flags`; unrestricted guest cannot be told without `vmx flags`
        assert_eq!(status_of(&l, "Unrestricted guest"), vec![Status::Warn]);
        assert_eq!(status_of(&l, "Mitigation microcode"), vec![Status::Warn]);
        assert_eq!(status_of(&l, "Memory"), vec![Status::Warn]);
        assert_eq!(status_of(&l, "SMT"), vec![Status::Info]);
        f.pci = Ok(vec![]);
        f.meminfo = Ok("MemTotal: 524288 kB\n".into());
        let l = evaluate(&f);
        assert_eq!(status_of(&l, "NIC"), vec![Status::Warn]);
        assert_eq!(status_of(&l, "Memory"), vec![Status::Fail]);
    }

    #[test]
    fn a_virtual_machine_is_flagged() {
        let mut f = good();
        f.cpuinfo = Ok(cpuinfo(
            "GenuineIntel",
            &format!("{FLAGS_GOOD} hypervisor"),
            Some(VMX_GOOD),
            1,
        ));
        assert_eq!(status_of(&evaluate(&f), "Environment"), vec![Status::Warn]);
    }

    #[test]
    fn parsers() {
        let c = parse_cpuinfo(&cpuinfo("GenuineIntel", FLAGS_GOOD, Some(VMX_GOOD), 3));
        assert_eq!(
            (c.logical, c.packages, c.fms, c.microcode),
            (3, 1, (6, 142, 10), Some(0xf4))
        );
        assert!(c.flags.contains("vmx") && c.vmx_flags.unwrap().contains("unrestricted_guest"));
        assert_eq!(parse_cpuinfo("").logical, 0);
        assert_eq!(parse_mem_mib("MemTotal:  2048 kB\n"), Some(2));
        assert_eq!(parse_mem_mib("nothing"), None);
        assert_eq!(parse_secure_boot(&[6, 0, 0, 0, 1]), Some(true));
        assert_eq!(parse_secure_boot(&[6, 0, 0, 0, 0]), Some(false));
        assert_eq!(parse_secure_boot(&[1]), None);
        assert_eq!(dmar_interrupt_remapping(b"short"), None);
        let mut d = vec![0u8; 48];
        d[..4].copy_from_slice(b"DMAR");
        assert_eq!(dmar_interrupt_remapping(&d), Some(false));
        d[37] = 3;
        assert_eq!(dmar_interrupt_remapping(&d), Some(true));
        assert!(
            is_ethernet("0x020000\n")
                && is_ethernet("0x020001")
                && !is_ethernet("0x028000\n")
                && !is_ethernet("0x060400")
        );
    }

    #[test]
    fn gather_reads_a_tree() {
        let root = std::env::temp_dir().join(format!("fv-check-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let w = |p: &str, c: &str| {
            let p = root.join(p);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, c).unwrap();
        };
        w(
            "proc/cpuinfo",
            &cpuinfo("GenuineIntel", FLAGS_GOOD, Some(VMX_GOOD), 1),
        );
        w("proc/meminfo", "MemTotal: 8388608 kB\n");
        w("sys/bus/pci/devices/0000:03:00.0/class", "0x020000\n");
        w("sys/bus/pci/devices/0000:03:00.0/vendor", "0x8086\n");
        w("sys/bus/pci/devices/0000:03:00.0/device", "0x15f3\n");
        w("sys/bus/pci/devices/0000:03:00.0/reset", "");
        let f = gather(&root);
        assert!(!f.efi && f.dmar == Err(Unread::Absent) && f.smt_active == Err(Unread::Absent));
        let l = evaluate(&f);
        assert_eq!(status_of(&l, "NIC"), vec![Status::Warn]); // no driver link: not one of the management kernel's
        assert!(render(&l).1, "no DMAR in the tree");
        let _ = std::fs::remove_dir_all(&root);
    }
}
