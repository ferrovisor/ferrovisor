//! Ferrovisor under QEMU/KVM: what the PC needs, and the machine that the production image runs in. Used by `ferrovisor try`
//! and by the build tool of the repository (`cargo xtask qemu`).

use std::path::{Path, PathBuf};
use std::process::Command;

/// Port of the management API inside the guest.
pub const API_PORT: u16 = 8080;

/// May this user open `/dev/kvm`?
pub fn kvm_usable() -> bool {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .is_ok()
}

/// The UEFI firmware for QEMU.
pub struct Ovmf {
    /// the firmware itself, read-only
    pub code: PathBuf,
    /// its empty settings, to be copied
    pub vars: PathBuf,
}

/// Look for the firmware where the distributions install it.
pub fn probe_ovmf() -> Result<Ovmf, String> {
    let first = |c: &[&str]| c.iter().map(PathBuf::from).find(|p| p.exists());
    let code = first(&[
        "/usr/share/OVMF/OVMF_CODE_4M.fd",
        "/usr/share/OVMF/OVMF_CODE.fd",
        "/usr/share/edk2/x64/OVMF_CODE.4m.fd",
        "/usr/share/edk2/x64/OVMF_CODE.fd",
        "/usr/share/qemu/OVMF_CODE.fd",
    ]);
    let vars = first(&[
        "/usr/share/OVMF/OVMF_VARS_4M.fd",
        "/usr/share/OVMF/OVMF_VARS.fd",
        "/usr/share/edk2/x64/OVMF_VARS.4m.fd",
        "/usr/share/edk2/x64/OVMF_VARS.fd",
        "/usr/share/qemu/OVMF_VARS.fd",
    ]);
    match (code, vars) {
        (Some(code), Some(vars)) => Ok(Ovmf { code, vars }),
        _ => Err("the UEFI firmware for QEMU (OVMF) was not found: install the package `ovmf` (Fedora: `edk2-ovmf`)".into()),
    }
}

/// What the kernel's virtualization modules say.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Kvm {
    /// `/dev/kvm` exists
    pub device: bool,
    /// and this user may open it
    pub usable: bool,
    /// `/sys/module/kvm_intel/parameters/nested`
    pub intel_nested: Option<String>,
    /// the module of AMD processors is loaded
    pub amd: bool,
}

impl Kvm {
    /// Ask this PC.
    pub fn probe() -> Kvm {
        Kvm {
            device: Path::new("/dev/kvm").exists(),
            usable: kvm_usable(),
            intel_nested: std::fs::read_to_string("/sys/module/kvm_intel/parameters/nested").ok(),
            amd: Path::new("/sys/module/kvm_amd").exists(),
        }
    }

    /// Why Ferrovisor cannot run here, in words that say what to do.
    pub fn check(&self) -> Result<(), String> {
        if self.amd && self.intel_nested.is_none() {
            return Err(
                "this PC has an AMD processor: Ferrovisor needs an Intel processor with VT-x"
                    .into(),
            );
        }
        if !self.device {
            return Err("there is no /dev/kvm: Ferrovisor needs an Intel processor with VT-x, switched on in the firmware setup \
                        (\"Intel Virtualization Technology\"); inside a virtual machine, nested virtualization has to be on"
                .into());
        }
        if !self.usable {
            return Err(
                "you may not use /dev/kvm: run `sudo usermod -aG kvm $USER`, log out and in again"
                    .into(),
            );
        }
        match self.intel_nested.as_deref().map(str::trim) {
            Some("Y" | "y" | "1") => Ok(()),
            Some(_) => Err("nested virtualization is off: run \
                            `echo 'options kvm_intel nested=1' | sudo tee /etc/modprobe.d/kvm-nested.conf` and restart the PC"
                .into()),
            None => Err("the kernel module kvm_intel is not loaded: Ferrovisor needs an Intel processor with VT-x".into()),
        }
    }
}

/// Can this PC run Ferrovisor under QEMU? `ports` of 127.0.0.1 have to be free.
pub fn preflight(ports: impl IntoIterator<Item = u16>) -> Result<Ovmf, String> {
    Kvm::probe().check()?;
    let found = Command::new("qemu-system-x86_64").arg("--version").output();
    if found.is_err() {
        return Err("QEMU was not found: install the package `qemu-system-x86` (Fedora: `qemu-system-x86-core`)".into());
    }
    let ovmf = probe_ovmf()?;
    for p in ports {
        if std::net::TcpListener::bind(("127.0.0.1", p)).is_err() {
            return Err(format!(
                "port {p} on 127.0.0.1 is in use: choose another one (--port)"
            ));
        }
    }
    Ok(ovmf)
}

/// The machine: chipset with an IOMMU, processor, memory, firmware and the directory `esp` as the disk it boots from.
/// `vars` is a writable copy of [`Ovmf::vars`].
pub fn machine_args(
    smp: u32,
    mem: &str,
    code: &Path,
    vars: &Path,
    esp: &Path,
    kvm: bool,
) -> Vec<String> {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let mut a = s(&[
        "-machine",
        if kvm {
            "q35,accel=kvm,kernel-irqchip=split"
        } else {
            "q35"
        },
        "-cpu",
        if kvm { "host" } else { "max" },
        // before the PCI devices it translates for
        "-device",
        "intel-iommu,intremap=on,caching-mode=on,eim=on,aw-bits=48",
    ]);
    a.extend(s(&["-smp", &smp.to_string(), "-m", mem]));
    for d in [
        format!("if=pflash,format=raw,readonly=on,file={}", code.display()),
        format!("if=pflash,format=raw,file={}", vars.display()),
        format!("format=raw,file=fat:rw:{}", esp.display()),
    ] {
        a.extend(["-drive".into(), d]);
    }
    a
}

/// QEMU's user network with an e1000e (the management VM has no driver for virtio-pci) and the API forwarded to
/// `127.0.0.1:port` only: a PC that tries Ferrovisor must not offer it to its network. The same for each port of `publish`:
/// host port N reaches the management VM's port N, where a published guest port lives.
pub fn net_args(port: u16, publish: impl IntoIterator<Item = u16>) -> Vec<String> {
    let mut netdev = format!("user,id=n0,hostfwd=tcp:127.0.0.1:{port}-:{API_PORT}");
    for p in publish {
        netdev.push_str(&format!(",hostfwd=tcp:127.0.0.1:{p}-:{p}"));
    }
    vec![
        "-netdev".into(),
        netdev,
        "-device".into(),
        "e1000e,netdev=n0".into(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_missing_thing_is_named() {
        let good = Kvm {
            device: true,
            usable: true,
            intel_nested: Some("Y\n".into()),
            amd: false,
        };
        assert_eq!(good.check(), Ok(()));
        let says = |k: Kvm, w: &str| {
            assert!(
                k.check().is_err_and(|e| e.contains(w)),
                "{w}: {:?}",
                k.check()
            )
        };
        says(
            Kvm {
                amd: true,
                intel_nested: None,
                ..good.clone()
            },
            "AMD",
        );
        says(
            Kvm {
                device: false,
                usable: false,
                ..good.clone()
            },
            "/dev/kvm",
        );
        says(
            Kvm {
                usable: false,
                ..good.clone()
            },
            "usermod",
        );
        says(
            Kvm {
                intel_nested: Some("N\n".into()),
                ..good.clone()
            },
            "nested=1",
        );
        says(
            Kvm {
                intel_nested: None,
                ..good
            },
            "kvm_intel",
        );
    }

    #[test]
    fn the_api_is_on_the_local_machine_only() {
        let a = net_args(9000, [20000]).join(" ");
        assert!(
            a.contains("hostfwd=tcp:127.0.0.1:9000-:8080")
                && a.contains("tcp:127.0.0.1:20000-:20000")
        );
        assert_eq!(
            a.matches("hostfwd=tcp:127.0.0.1:").count(),
            a.matches("hostfwd=").count()
        );
    }
}
