//! The commands of Ferrovisor's build tooling (the library is in `lib.rs`). A tests repository with
//! this tree as a submodule has its own binary that uses the library and offers these commands too.
use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use xtask::{build, guest, Extras, Shared};

#[derive(Parser)]
#[command(name = "xtask")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Build the production image (release, no test code, management payloads only) at
    /// target/prod/hv.efi and an ESP without `scenario=` at target/esp-prod
    Build {
        /// accepted for compatibility with the test binary; this binary builds nothing else
        #[arg(long)]
        production: bool,
    },
    /// Try Ferrovisor in QEMU: build the production image, boot it under QEMU/KVM (OVMF, vIOMMU, e1000e) with the
    /// hypervisor log on this terminal, and forward the management API to 127.0.0.1:PORT (`fvctl vm list` then
    /// works without options). Needs an Intel host with nested virtualization. `--image` writes a disk image
    /// instead, for virtual machines that boot from a disk (Proxmox, see docs/10-try-it-in-a-vm.md).
    Qemu {
        /// do not build, use target/prod/hv.efi as it is
        #[arg(long)]
        no_build: bool,
        #[arg(long, default_value_t = 4)]
        smp: u32,
        #[arg(long, default_value = "4G")]
        mem: String,
        /// host port for the management API (listens on 127.0.0.1 only)
        #[arg(long, default_value_t = 8080)]
        port: u16,
        /// host ports forwarded (127.0.0.1 only) to the same public ports of the management VM, where published
        /// guest ports appear (`fvctl vm create --publish 22 --allow 10.0.2.2/32`, then `ssh -p 20000 ...`);
        /// a range within 20000-29999, `0` for none
        #[arg(long, default_value = "20000-20015", value_name = "FIRST-LAST")]
        publish_ports: String,
        /// hypervisor boot argument, e.g. --args log=trace --args mgmt_admin=192.0.2.0/24 (repeatable);
        /// defaults: boot_wait=0 and, for QEMU, mgmt_admin=10.0.2.2/32 (the host as QEMU's user network shows it)
        #[arg(long = "args")]
        args: Vec<String>,
        /// build everything, print the QEMU command line and do not start it
        #[arg(long)]
        print: bool,
        /// write a raw GPT/FAT32 disk image with the image and fv.cfg to FILE instead of starting QEMU
        /// (needs sgdisk, mkfs.vfat, mtools); only --args are written to its fv.cfg (no QEMU defaults)
        #[arg(long, value_name = "FILE")]
        image: Option<PathBuf>,
    },
    /// Build (cached) the management and worker guest kernels and the management initramfs
    GuestKernel {
        #[arg(long)]
        force: bool,
    },
    /// Build the first guest: an initramfs with busybox and an SSH server (dropbear) for the worker kernel, in
    /// target/guest/out/hello.cpio (docs/11-first-guest.md). Needs musl-tools, make, curl, bzip2 and what a kernel build needs.
    GuestImage {
        /// public key file (e.g. ~/.ssh/id_ed25519.pub) that may log in as root; without it a random root
        /// password is generated and shown (it is part of the image file)
        #[arg(long, value_name = "FILE")]
        ssh_key: Option<PathBuf>,
    },
    /// Build the files of a release for people who do not build it themselves: the programs and the image, a USB stick, the sources
    /// of the GPL parts and SHA256SUMS (ADR-064)
    ReleaseBundle {
        /// directory for the files (emptied first; default target/release-bundle)
        #[arg(long, value_name = "DIR")]
        out: Option<PathBuf>,
        /// accept a working tree with changes (for a test)
        #[arg(long)]
        allow_dirty: bool,
    },
    /// Build target/guest/out/hello-sandbox.cpio: busybox and the guest agent, the first sandbox template of `ferrovisor try`
    SandboxImage,
    /// Turn a local container image (`docker save IMAGE -o img.tar`, or an OCI layout directory) into a guest
    /// initramfs: the layers are unpacked, a busybox and an /init that runs the image's Entrypoint/Cmd are added
    /// (docs/11-first-guest.md). Arguments after `--` replace the image's Cmd.
    OciImage {
        image: PathBuf,
        /// output file (default target/guest/out/<image name>.cpio)
        #[arg(short, long, value_name = "FILE")]
        out: Option<PathBuf>,
        /// replace the image's Entrypoint (like `docker run --entrypoint`)
        #[arg(long)]
        entrypoint: Option<String>,
        /// make a sandbox image (<image name>-sandbox.cpio): the guest agent is its /init and runs commands on request
        /// instead of the image's Entrypoint/Cmd (ADR-061)
        #[arg(long)]
        agent: bool,
        /// replace the image's Cmd
        #[arg(last = true)]
        cmd: Vec<String>,
    },
    /// Host unit tests of the workspace (every crate except the UEFI binary `hv`; no QEMU)
    Test,
    /// Export the tracked files of HEAD as one commit into a checkout of the public repository (ADR-059)
    ReleaseExport {
        /// checkout of the public repository (outside this one, clean, with its own git identity)
        public: PathBuf,
        /// the CHANGELOG.md section to export (default: the first versioned one)
        #[arg(long)]
        version: Option<String>,
        /// deny-check script (`denycheck.py` of the lab repository)
        #[arg(long, requires = "denylist")]
        denycheck: Option<PathBuf>,
        /// deny list for the script
        #[arg(long, requires = "denycheck")]
        denylist: Option<PathBuf>,
        /// export without the deny check (tests only)
        #[arg(long)]
        no_denycheck: bool,
        /// export from this branch instead of `main` (tests only)
        #[arg(long)]
        allow_branch: Option<String>,
        /// run every check and list what would change, change nothing
        #[arg(long)]
        dry_run: bool,
    },
    #[command(flatten)]
    Shared(Shared),
}

fn main() -> Result<()> {
    xtask::export_revision();
    let x = Extras::NONE;
    match Cli::parse().cmd {
        Cmd::Build { production } => {
            if !production {
                bail!("this binary only builds the production image: `build --production`");
            }
            let efi = build::build_production(&x)?;
            let esp = build::make_production_esp(&build::root().join("target/esp-prod"), &[])?;
            println!(
                "production image: {}\nESP ready: {}",
                efi.display(),
                esp.display()
            );
            Ok(())
        }
        Cmd::Qemu {
            no_build,
            smp,
            mem,
            port,
            publish_ports,
            args,
            print,
            image,
        } => qemu_cmd(
            &x,
            no_build,
            smp,
            mem,
            port,
            publish_ports,
            args,
            print,
            image,
        ),
        Cmd::GuestKernel { force } => {
            guest::kernel(force)?;
            guest::mgmt_initramfs(&x)
        }
        Cmd::GuestImage { ssh_key } => {
            if let Some(pw) = xtask::hello::guest_image(ssh_key.as_deref())? {
                println!(
                    "\nWARNING: no --ssh-key given. The root password of this image is\n\n    {pw}\n\n\
                     It is stored in the image file (hashed): do not share target/guest/out/hello.cpio.\n\
                     With --ssh-key FILE.pub only that key may log in and there is no password."
                );
            }
            Ok(())
        }
        Cmd::ReleaseBundle { out, allow_dirty } => {
            let out = out.unwrap_or_else(|| build::root().join("target/release-bundle"));
            xtask::bundle::release_bundle(&x, &out, allow_dirty)
        }
        Cmd::SandboxImage => {
            println!("{}", xtask::oci::hello_sandbox()?.display());
            Ok(())
        }
        Cmd::OciImage {
            image,
            out,
            entrypoint,
            agent,
            cmd,
        } => xtask::oci::convert(&xtask::oci::Options {
            image,
            out,
            entrypoint,
            agent,
            cmd,
        })
        .map(|_| ()),
        Cmd::Test => xtask::host_tests(&x),
        Cmd::ReleaseExport {
            public,
            version,
            denycheck,
            denylist,
            no_denycheck,
            allow_branch,
            dry_run,
        } => xtask::export::run(&xtask::export::Options {
            source: xtask::public_root(),
            public,
            version,
            deny: xtask::export::deny_from_args(denycheck, denylist, no_denycheck)?,
            allow_branch,
            dry_run,
        })
        .map(|_| ()),
        Cmd::Shared(s) => s.run(&x),
    }
}

#[allow(clippy::too_many_arguments)]
fn qemu_cmd(
    x: &Extras,
    no_build: bool,
    smp: u32,
    mem: String,
    port: u16,
    publish_ports: String,
    args: Vec<String>,
    print: bool,
    image: Option<PathBuf>,
) -> Result<()> {
    use xtask::qemu;
    let root = build::root();
    let publish = qemu::PortRange::parse(&publish_ports)
        .map_err(|e| anyhow::anyhow!("--publish-ports {e}"))?;
    if image.is_none() && !print {
        qemu::preflight(port, publish)?;
    }
    if !no_build {
        build::build_production(x)?;
    }
    // an image is for another machine: QEMU's host address in mgmt_admin means nothing there
    let boot_args = if image.is_some() {
        qemu::merge_args(&["boot_wait=0".to_string()], &args)
    } else {
        qemu::merge_args(&qemu::default_boot_args(), &args)
    };
    let esp = build::make_production_esp(&root.join("target/esp-qemu"), &boot_args)?;
    if let Some(out) = image {
        qemu::write_esp_image(&esp, &out, 64, qemu::Table::Gpt)?;
        println!(
            "disk image: {}  (fv.cfg: {})",
            out.display(),
            boot_args.join(" ")
        );
        if !boot_args.iter().any(|a| a.starts_with("mgmt_admin=")) {
            println!("note: without mgmt_admin= the management API is closed on the network; rebuild with e.g. --args mgmt_admin=192.0.2.0/24");
        }
        return Ok(());
    }
    let opts = qemu::QemuOpts {
        smp,
        mem,
        port,
        publish,
        args: boot_args.clone(),
    };
    let mut c = qemu::production_command(&opts, &esp, &root.join("target/qemu-prod"))?;
    if print {
        println!("{}", qemu::command_line(&c));
        return Ok(());
    }
    eprintln!(
        "Ferrovisor under QEMU/KVM (boot arguments: {}).\n\
         The hypervisor log follows. When FV-MGMT-READY appears (about 20-60 s), the management API answers:\n\
           fvctl{} vm list\n\
         {}Quit with Ctrl-C.",
        boot_args.join(" "),
        if port == 8080 {
            String::new()
        } else {
            format!(" --addr 127.0.0.1:{port}")
        },
        match publish {
            Some(r) => format!(
                "Guests published with `vm create --publish GUEST_PORT --allow 10.0.2.2/32` are reachable on 127.0.0.1, ports {}-{}.\n",
                r.first, r.last
            ),
            None => String::new(),
        }
    );
    let st = c.status()?;
    // Ctrl-C is the way to quit: not an error
    use std::os::unix::process::ExitStatusExt;
    if !st.success() && st.signal() != Some(2) {
        bail!("QEMU ended with {st}");
    }
    Ok(())
}
