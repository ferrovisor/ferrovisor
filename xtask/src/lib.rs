//! Build and check tooling of Ferrovisor, as a library plus the binary `xtask`.
//! A tests repository that has this tree as a submodule builds its own tool on this library: it sets
//! the two roots ([`Roots`], [`set_roots`]) and passes what only it knows, its test crates and files,
//! in an [`Extras`]; the binary of this tree passes none.
pub mod audit;
pub mod build;
pub mod bundle;
pub mod export;
pub mod guest;
pub mod hello;
pub mod layering;
pub mod oci;
pub mod package;
pub mod qemu;
pub mod specaudit;
pub mod thirdparty;

pub use build::{export_revision, public_root, revision, root, roots, set_roots, sh, Roots};

use anyhow::Result;
use clap::Subcommand;

/// What a checkout may have beyond the public tree. Every field is empty for the public binary
/// ([`Extras::NONE`]); all paths are relative to the work root ([`root`], see [`Roots`]).
#[derive(Clone, Copy)]
pub struct Extras<'a> {
    /// crates left out of the workspace-wide host clippy run (UEFI-only crates)
    pub clippy_exclude: &'a [&'a str],
    /// UEFI crates to run clippy on, one `cargo clippy` invocation per group (features stay apart)
    pub clippy_uefi: &'a [&'a [&'a str]],
    /// crates left out of the host unit test run (`host_tests`)
    pub test_exclude: &'a [&'a str],
    /// crate directories the layering check reads in addition to the public ones
    pub layer_dirs: &'a [&'a str],
    /// layer of every crate in `layer_dirs` and of crates they may depend on (crate name, layer)
    pub layers: &'a [(&'a str, u8)],
    /// directories the unsafe audit scans in addition to the public ones
    pub audit_dirs: &'a [&'a str],
    /// extra lines of the "where the unsafe code lives" list in `docs/unsafe-audit.md`
    pub audit_why: &'a [(&'a str, &'a str)],
    /// files from `target/guest/out` that go into the management VM's image store besides the
    /// worker kernels
    pub mgmt_images: &'a [&'a str],
    /// extra files of the management VM's initramfs: (path inside the initramfs, source file), installed
    /// executable; `guest/mgmt/mgmt-run.sh` sources `etc/mgmt-run.d/*.sh` once the daemon is up
    pub mgmt_files: &'a [(&'a str, &'a str)],
    /// source file that must still contain the scenario marker, so `check-production` cannot pass
    /// because the marker was renamed
    pub marker_src: Option<&'a str>,
}

impl Extras<'static> {
    /// The public tree: nothing beyond it.
    pub const NONE: Extras<'static> = Extras {
        clippy_exclude: &[],
        clippy_uefi: &[],
        test_exclude: &[],
        layer_dirs: &[],
        layers: &[],
        audit_dirs: &[],
        audit_why: &[],
        mgmt_images: &[],
        mgmt_files: &[],
        marker_src: None,
    };
}

// Commands that do the same in the public binary and in the test binary (flattened into both).
#[derive(Subcommand)]
pub enum Shared {
    /// Time-boxed fuzzing of a guest-facing component (e.g. `fuzz virtqueue --time 300`)
    Fuzz {
        target: String,
        /// seconds
        #[arg(long, default_value_t = 60)]
        time: u64,
    },
    /// Check that crates only depend on lower layers (docs/04-architecture.md § 14)
    Layering,
    /// What `cargo package` would publish of `ferrovisor` and `fvctl`: file lists against the manifests' `include`,
    /// licence and README present, crates.io fields set (ADR-058)
    PackageCheck,
    /// Speculation audit of the release image: no jump tables (ADR-039)
    SpecAudit,
    /// List every `unsafe` site, require SAFETY comments, keep device models unsafe-free
    UnsafeAudit {
        /// regenerate docs/unsafe-audit.md
        #[arg(long)]
        write: bool,
    },
    /// cargo fmt --check
    FmtCheck,
    /// build the production binary `hv` without `test-hooks` and check that no scenario code is in it
    /// (production code must not depend on test code)
    CheckProduction,
    /// clippy with -D warnings on all crates (host + UEFI target)
    Clippy,
}

impl Shared {
    pub fn run(self, x: &Extras) -> Result<()> {
        match self {
            Shared::Fuzz { target, time } => fuzz(&target, time),
            Shared::Layering => layering::run(x),
            Shared::PackageCheck => package::run(),
            Shared::SpecAudit => specaudit::run(),
            Shared::UnsafeAudit { write } => audit::run(write, x),
            Shared::CheckProduction => build::check_production(x),
            Shared::FmtCheck => fmt_check(),
            Shared::Clippy => clippy(x),
        }
    }
}

pub fn fmt_check() -> Result<()> {
    sh("cargo", &["fmt", "--all", "--", "--check"])
}

/// Fuzz targets of `fuzz/`; `all` runs each for `time` seconds.
pub fn fuzz(target: &str, time: u64) -> Result<()> {
    let targets: Vec<&str> = if target == "all" {
        vec![
            "virtqueue",
            "mmio_decode",
            "bootparams",
            "hypercall",
            "vswitch",
            "ramlayout",
            "exec",
        ]
    } else {
        vec![target]
    };
    for t in targets {
        build::sh_public(&[
            "run",
            "--profile",
            "fuzz",
            "-p",
            "fv-fuzz",
            "--bin",
            t,
            "--",
            "--time",
            &time.to_string(),
        ])?;
    }
    Ok(())
}

/// `--exclude hv` when the work root's workspace is this tree (elsewhere `hv` is no member).
fn exclude_hv() -> &'static [&'static str] {
    if roots().is_split() {
        &[]
    } else {
        &["--exclude", "hv"]
    }
}

/// Host unit tests of the work root's workspace without the UEFI crates (`hv` and `x.test_exclude`).
pub fn host_tests(x: &Extras) -> Result<()> {
    let mut args = vec!["test", "--workspace"];
    args.extend(exclude_hv());
    for c in x.test_exclude {
        args.extend(["--exclude", c]);
    }
    sh("cargo", &args)
}

pub fn clippy(x: &Extras) -> Result<()> {
    let mut args = vec!["clippy", "--workspace"];
    args.extend(exclude_hv());
    for c in x.clippy_exclude {
        args.extend(["--exclude", c]);
    }
    args.extend(["--all-targets", "--", "-D", "warnings"]);
    sh("cargo", &args)?;
    // production crate on its own (without `test-hooks`), then the other UEFI crates; one invocation
    // for both would unify the features
    build::sh_public(&[
        "clippy",
        "-p",
        "hv",
        "--target",
        "x86_64-unknown-uefi",
        "--",
        "-D",
        "warnings",
    ])?;
    for group in x.clippy_uefi {
        let mut args = vec!["clippy"];
        for p in *group {
            args.extend(["-p", p]);
        }
        args.extend(["--target", "x86_64-unknown-uefi", "--", "-D", "warnings"]);
        sh("cargo", &args)?;
    }
    Ok(())
}
