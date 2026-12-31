use anyhow::{bail, Result};
use std::path::Path;
use std::process::Command;

/// QEMU arguments for an NVMe disk (the serial number is part of the VOL_INIT safety check).
pub const NVME_SERIAL: &str = "FVNVME0001";
pub fn nvme_args(img: &Path) -> Vec<String> {
    vec![
        "-drive".into(),
        format!("file={},if=none,id=nvm0,format=raw", img.display()),
        "-device".into(),
        format!("nvme,serial={NVME_SERIAL},drive=nvm0"),
    ]
}

pub use ferrovisor::install::qemu::{kvm_usable, probe_ovmf, Ovmf};

pub struct Machine<'a> {
    pub smp: u32,
    pub mem: &'a str,
    pub esp: &'a Path,
    /// directory for VARS copy and logs
    pub workdir: &'a Path,
    pub serial: Serial,
    pub gdb: bool,
    /// leave QEMU running across a guest-initiated reset (no `-no-reboot`)
    pub reboot: bool,
    pub extra: &'a [String],
}

pub enum Serial {
    Stdio,
    File,
    /// Unix socket `serial.sock`: the harness reads the port into `serial.log` and can type into
    /// it (the firmware reads it as console input). QEMU stalls the UART if nobody reads.
    Socket,
}

/// The standard Phase-1 QEMU machine. Devices that later steps need
/// (NVMe, e1000e, intel-iommu devices) are added when those steps land.
pub fn command(m: &Machine) -> Result<Command> {
    let ovmf = probe_ovmf().map_err(anyhow::Error::msg)?;
    std::fs::create_dir_all(m.workdir)?;
    let vars = m.workdir.join("OVMF_VARS.fd");
    std::fs::copy(&ovmf.vars, &vars)?;
    let mut c = Command::new("qemu-system-x86_64");
    c.args(ferrovisor::install::qemu::machine_args(
        m.smp,
        m.mem,
        &ovmf.code,
        &vars,
        m.esp,
        kvm_usable(),
    ));
    match m.serial {
        Serial::Stdio => {
            c.args(["-serial", "stdio"]);
        }
        Serial::File => {
            c.arg("-serial")
                .arg(format!("file:{}", m.workdir.join("serial.log").display()));
        }
        Serial::Socket => {
            c.arg("-chardev").arg(format!(
                "socket,id=ser0,path={},server=on,wait=off",
                m.workdir.join("serial.sock").display()
            ));
            c.args(["-serial", "chardev:ser0"]);
        }
    }
    c.arg("-debugcon")
        .arg(format!("file:{}", m.workdir.join("debugcon.log").display()));
    c.args(["-global", "isa-debugcon.iobase=0xe9"]);
    c.args(["-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"]);
    c.args(["-display", "none", "-monitor", "none"]);
    if !m.reboot {
        c.arg("-no-reboot");
    }
    if m.gdb {
        c.args(["-gdb", "tcp::1234"]);
    }
    c.args(m.extra);
    Ok(c)
}

// ---------------------------------------------------------------------------------------------
// `cargo xtask qemu`: the production image in QEMU, for trying Ferrovisor out
// ---------------------------------------------------------------------------------------------

pub struct QemuOpts {
    pub smp: u32,
    pub mem: String,
    /// host port that reaches the management API (bound to 127.0.0.1 only)
    pub port: u16,
    /// host ports forwarded to the same public ports of the management VM (guests published with
    /// `--publish`; bound to 127.0.0.1 only), `None`: none
    pub publish: Option<PortRange>,
    /// extra boot arguments (`key=value`), they win over the defaults
    pub args: Vec<String>,
}

/// The management daemon hands out public ports from this range (ADR-050).
const PUBLIC_FIRST: u16 = 20000;
const PUBLIC_LAST: u16 = 29999;
/// QEMU gets one forward per port: more than this is a typo.
const PORT_RANGE_MAX: u32 = 256;

/// A range of ports, both ends included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub first: u16,
    pub last: u16,
}

impl PortRange {
    /// `20000-20015`, a single port, or `0` / `none` for no range (`None`).
    pub fn parse(s: &str) -> Result<Option<PortRange>, String> {
        if matches!(s, "0" | "none") {
            return Ok(None);
        }
        let num = |t: &str| {
            t.trim()
                .parse::<u16>()
                .map_err(|_| format!("`{s}` is not a port range like 20000-20015"))
        };
        let (first, last) = match s.split_once('-') {
            Some((a, b)) => (num(a)?, num(b)?),
            None => (num(s)?, num(s)?),
        };
        if first > last {
            return Err(format!("`{s}`: the first port is after the last"));
        }
        if first < PUBLIC_FIRST || last > PUBLIC_LAST {
            return Err(format!(
                "`{s}`: the management VM publishes ports {PUBLIC_FIRST}-{PUBLIC_LAST}, choose from those"
            ));
        }
        if u32::from(last - first) + 1 > PORT_RANGE_MAX {
            return Err(format!("`{s}`: at most {PORT_RANGE_MAX} ports"));
        }
        Ok(Some(PortRange { first, last }))
    }

    pub fn ports(&self) -> impl Iterator<Item = u16> {
        self.first..=self.last
    }
}

impl Default for PortRange {
    /// The first 16 public ports: the first guest published gets 20000.
    fn default() -> Self {
        PortRange {
            first: PUBLIC_FIRST,
            last: PUBLIC_FIRST + 15,
        }
    }
}

/// Boot arguments of a QEMU run: no key wait (nobody sits at the keyboard), and the management API
/// open to QEMU's user-mode network, where the host is 10.0.2.2 (ADR-031: closed without it).
pub fn default_boot_args() -> Vec<String> {
    vec!["boot_wait=0".into(), "mgmt_admin=10.0.2.2/32".into()]
}

/// `defaults` and `user` as one list: a user argument replaces the default with the same key.
pub fn merge_args(defaults: &[String], user: &[String]) -> Vec<String> {
    let key = |a: &str| a.split('=').next().unwrap_or(a).to_string();
    let mut out: Vec<String> = defaults
        .iter()
        .filter(|d| !user.iter().any(|u| key(u) == key(d)))
        .cloned()
        .collect();
    out.extend(user.iter().cloned());
    out
}

/// [`ferrovisor::install::qemu::net_args`] with a range of published ports.
/// (The guest's ssh server, for example, is then `ssh -p 20000 root@127.0.0.1`.)
pub fn net_args(port: u16, publish: Option<PortRange>) -> Vec<String> {
    let ports = publish.iter().flat_map(|r| r.ports());
    ferrovisor::install::qemu::net_args(port, ports)
}

/// Why this host cannot run the hypervisor under QEMU/KVM, in words that say what to do.
pub fn preflight(port: u16, publish: Option<PortRange>) -> Result<()> {
    if let Some(r) = publish.filter(|r| r.ports().any(|p| p == port)) {
        bail!(
            "--port {port} is inside the --publish-ports range {}-{}",
            r.first,
            r.last
        );
    }
    let ports = std::iter::once(port).chain(publish.iter().flat_map(|r| r.ports()));
    ferrovisor::install::qemu::preflight(ports)
        .map(drop)
        .map_err(anyhow::Error::msg)
}

/// Shell-quoted command line, for `--print`.
pub fn command_line(c: &Command) -> String {
    let q = |s: &str| {
        if s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_=,.:/@+".contains(c))
        {
            s.to_string()
        } else {
            format!("'{}'", s.replace('\'', "'\\''"))
        }
    };
    std::iter::once(c.get_program())
        .chain(c.get_args())
        .map(|s| q(&s.to_string_lossy()))
        .collect::<Vec<_>>()
        .join(" ")
}

/// QEMU for the production image in `esp` (a directory), serial console on stdio. Does not start it.
pub fn production_command(o: &QemuOpts, esp: &Path, workdir: &Path) -> Result<Command> {
    let extra = net_args(o.port, o.publish);
    command(&Machine {
        smp: o.smp,
        mem: &o.mem,
        esp,
        workdir,
        serial: Serial::Stdio,
        gdb: false,
        reboot: false,
        extra: &extra,
    })
}

/// Host tools `write_esp_image` needs, with the package that has each.
const IMAGE_TOOLS: [(&str, &str); 4] = [
    ("sgdisk", "gdisk"),
    ("mkfs.vfat", "dosfstools"),
    ("mmd", "mtools"),
    ("mcopy", "mtools"),
];

/// The last usable sector of partition 1 in the output of `sgdisk -p`.
fn sgdisk_last_sector(out: &str) -> Option<u64> {
    out.lines()
        .map(str::trim_start)
        .find(|l| l.starts_with("1 "))
        .and_then(|l| l.split_whitespace().nth(2))
        .and_then(|s| s.parse().ok())
}

fn tool(prog: &str, args: &[&str]) -> Result<String> {
    let o = Command::new(prog).args(args).output()?;
    if !o.status.success() {
        bail!(
            "`{prog} {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&o.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&o.stdout).into_owned())
}

/// The partition table of [`write_esp_image`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Table {
    /// GPT with an EFI system partition: for a disk
    Gpt,
    /// MBR with an ordinary FAT32 partition: for a USB stick. Firmware starts removable media from any FAT partition, and Windows
    /// shows a system partition to nobody, so `fv.cfg` could not be edited there.
    Mbr,
}

/// A master boot record with one active FAT32 (LBA) partition.
fn write_mbr(img: &Path, first: u32, sectors: u32) -> Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    let mut mbr = [0u8; 512];
    // the disk's signature: Windows writes one itself if it is zero
    mbr[440..444].copy_from_slice(b"FVUS");
    let e = &mut mbr[446..462];
    e[0] = 0x80;
    e[4] = 0x0C;
    // no CHS addresses (the usual "use LBA" value)
    e[1..4].copy_from_slice(&[0xFE, 0xFF, 0xFF]);
    e[5..8].copy_from_slice(&[0xFE, 0xFF, 0xFF]);
    e[8..12].copy_from_slice(&first.to_le_bytes());
    e[12..16].copy_from_slice(&sectors.to_le_bytes());
    mbr[510..].copy_from_slice(&[0x55, 0xAA]);
    let mut f = std::fs::OpenOptions::new().write(true).open(img)?;
    f.seek(SeekFrom::Start(0))?;
    Ok(f.write_all(&mbr)?)
}

/// A raw disk image (GPT, one EFI System Partition, FAT32) holding the files of `esp`
/// (`EFI/BOOT/BOOTX64.EFI`, `fv.cfg`): for virtual machines that boot from a disk (Proxmox, ...).
/// Built with host tools, no root and no mount. `size_mib` must leave room for FAT32 (at least 34).
pub fn write_esp_image(esp: &Path, out: &Path, size_mib: u64, table: Table) -> Result<()> {
    let missing: Vec<_> = IMAGE_TOOLS.iter().filter(|(t, _)| !on_path(t)).collect();
    if !missing.is_empty() {
        let mut pkgs: Vec<&str> = missing.iter().map(|(_, p)| *p).collect();
        pkgs.dedup();
        bail!(
            "missing tools ({}): `sudo apt install {}`",
            missing
                .iter()
                .map(|(t, _)| *t)
                .collect::<Vec<_>>()
                .join(", "),
            pkgs.join(" ")
        );
    }
    if size_mib < 34 {
        bail!("an image needs at least 34 MiB (FAT32)");
    }
    let _ = std::fs::remove_file(out);
    std::fs::File::create(out)?.set_len(size_mib << 20)?;
    let img = out.to_string_lossy().to_string();
    const START: u64 = 2048; // 1 MiB, aligned
    let end = match table {
        Table::Gpt => {
            let part = format!("1:{START}:0");
            let args = ["-o", "-n", &part, "-t", "1:EF00", "-c", "1:ESP", &img];
            tool("sgdisk", &args)?;
            sgdisk_last_sector(&tool("sgdisk", &["-p", &img])?)
                .ok_or_else(|| anyhow::anyhow!("could not read the partition table of {img}"))?
        }
        Table::Mbr => {
            write_mbr(out, START as u32, (size_mib << 11) as u32 - START as u32)?;
            (size_mib << 11) - 1
        }
    };
    let kib = (end - START).div_ceil(2); // sectors in the partition / 2, rounded down
    let (start, kib) = (START.to_string(), kib.to_string());
    let label = match table {
        Table::Gpt => "FVESP",
        Table::Mbr => "FERROVISOR",
    };
    let args = [
        "-F", "32", "-S", "512", "-h", &start, "--offset", &start, "-n", label, &img, &kib,
    ];
    tool("mkfs.vfat", &args)?;
    let part = format!("{img}@@1M");
    tool("mmd", &["-i", &part, "::EFI", "::EFI/BOOT"])?;
    tool(
        "mcopy",
        &[
            "-i",
            &part,
            &esp.join("EFI/BOOT/BOOTX64.EFI").to_string_lossy(),
            "::EFI/BOOT/BOOTX64.EFI",
        ],
    )?;
    tool(
        "mcopy",
        &[
            "-i",
            &part,
            &esp.join("fv.cfg").to_string_lossy(),
            "::fv.cfg",
        ],
    )?;
    Ok(())
}

fn on_path(prog: &str) -> bool {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join(prog).exists()))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stick_has_one_ordinary_fat32_partition() {
        let p = std::env::temp_dir().join(format!("fv-mbr-{}", std::process::id()));
        std::fs::write(&p, [0u8; 1024]).unwrap();
        write_mbr(&p, 2048, 129_024).unwrap();
        let b = std::fs::read(&p).unwrap();
        std::fs::remove_file(&p).unwrap();
        assert_eq!(b.len(), 1024);
        assert_eq!((b[446], b[450]), (0x80, 0x0C));
        assert_eq!(b[454..462], [0, 8, 0, 0, 0, 0xF8, 1, 0]);
        assert!(b[462..510].iter().all(|x| *x == 0));
        assert_eq!(b[510..512], [0x55, 0xAA]);
    }

    #[test]
    fn defaults_open_the_api_to_qemus_host_address() {
        let d = default_boot_args();
        assert!(d.contains(&"boot_wait=0".to_string()));
        assert!(d.contains(&"mgmt_admin=10.0.2.2/32".to_string()));
    }

    #[test]
    fn user_arguments_replace_defaults_by_key() {
        let d = default_boot_args();
        let m = merge_args(&d, &["boot_wait=3".into(), "log=trace".into()]);
        assert_eq!(m, ["mgmt_admin=10.0.2.2/32", "boot_wait=3", "log=trace"]);
        assert_eq!(merge_args(&d, &[]), d);
        let m = merge_args(&d, &["mgmt_admin=192.0.2.0/24".into()]);
        assert_eq!(m, ["boot_wait=0", "mgmt_admin=192.0.2.0/24"]);
    }

    #[test]
    fn the_api_forward_is_loopback_only() {
        let a = net_args(18080, None);
        assert_eq!(a[0], "-netdev");
        assert_eq!(a[1], "user,id=n0,hostfwd=tcp:127.0.0.1:18080-:8080");
        assert_eq!(a[3], "e1000e,netdev=n0");
    }

    #[test]
    fn published_ports_are_forwarded_to_the_same_port_on_loopback() {
        let r = PortRange::parse("20000-20002").unwrap();
        let a = net_args(8080, r);
        assert_eq!(
            a[1],
            "user,id=n0,hostfwd=tcp:127.0.0.1:8080-:8080,hostfwd=tcp:127.0.0.1:20000-:20000,\
             hostfwd=tcp:127.0.0.1:20001-:20001,hostfwd=tcp:127.0.0.1:20002-:20002"
        );
        assert!(!a[1].contains("hostfwd=tcp::") && !a[1].contains("hostfwd=tcp:0.0.0.0"));
        assert_eq!(
            net_args(8080, Some(PortRange::default()))[1]
                .matches("hostfwd")
                .count(),
            17
        );
    }

    #[test]
    fn port_ranges() {
        let r = |a, b| Ok(Some(PortRange { first: a, last: b }));
        assert_eq!(PortRange::parse("20000-20015"), r(20000, 20015));
        assert_eq!(PortRange::parse("20007"), r(20007, 20007));
        assert_eq!(PortRange::parse("0"), Ok(None));
        assert_eq!(PortRange::parse("none"), Ok(None));
        for bad in [
            "",
            "x",
            "20015-20000",
            "19999-20003",
            "29990-30000",
            "20000-20300",
            "20000-",
        ] {
            assert!(PortRange::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn command_line_quotes_what_needs_it() {
        let mut c = Command::new("qemu-system-x86_64");
        c.args([
            "-drive",
            "if=pflash,format=raw,file=/x y/OVMF.fd",
            "-m",
            "4G",
        ]);
        assert_eq!(
            command_line(&c),
            "qemu-system-x86_64 -drive 'if=pflash,format=raw,file=/x y/OVMF.fd' -m 4G"
        );
    }

    #[test]
    fn partition_end_from_sgdisk() {
        let out = "Disk x.img: 131072 sectors, 64.0 MiB\nNumber  Start (sector)    End (sector)  Size       Code  Name\n   1            2048          131038   63.0 MiB    EF00  ESP\n";
        assert_eq!(sgdisk_last_sector(out), Some(131038));
        assert_eq!(sgdisk_last_sector("no partitions"), None);
    }
}
