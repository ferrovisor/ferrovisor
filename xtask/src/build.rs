use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use crate::Extras;

/// The two directories the tools work in. In this repository both are its root. A checkout that holds
/// this tree as a subdirectory (a tests repository with it as a submodule) sets `work` to its own root
/// with [`set_roots`] before calling anything else; neither side derives the other's layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Roots {
    /// This tree: sources of `hv`, the crates, `fvctl`, the guest kernel configuration and the
    /// management initramfs recipe. Its workspace builds the production image.
    pub public: PathBuf,
    /// The calling tool's workspace: cargo commands of [`sh`] run here, build outputs go to its
    /// `target/` (cargo artefacts, `target/guest`, `target/prod`), and `Extras` paths are relative to it.
    pub work: PathBuf,
}

impl Roots {
    /// This tree on its own: both roots are the parent of this crate's directory.
    pub fn public_only() -> Roots {
        let public = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .to_path_buf();
        Roots {
            work: public.clone(),
            public,
        }
    }

    /// True if the calling workspace is not this tree.
    pub fn is_split(&self) -> bool {
        self.public != self.work
    }
}

static ROOTS: OnceLock<Roots> = OnceLock::new();

/// Set the roots once, before the first call that uses them (otherwise [`Roots::public_only`]).
pub fn set_roots(r: Roots) -> Result<()> {
    ROOTS
        .set(r)
        .map_err(|_| anyhow::anyhow!("xtask roots were already set or used"))?;
    export_revision();
    Ok(())
}

/// The revision string of the public tree for the boot banner: the short commit id, with `-dirty` when
/// tracked files differ from it; without git, the content of the tracked file `REVISION` (written when the
/// tree is exported without its git directory); else `unknown`.
pub fn compose_revision(sha: Option<&str>, dirty: bool, file: Option<&str>) -> String {
    let ok = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    match (sha.map(str::trim), file.map(str::trim)) {
        (Some(s), _) if ok(s) => format!("{s}{}", if dirty { "-dirty" } else { "" }),
        (_, Some(f)) if ok(f) => f.to_string(),
        _ => "unknown".into(),
    }
}

/// [`compose_revision`] for the public root, asked from git once per run.
pub fn revision() -> &'static str {
    static REV: OnceLock<String> = OnceLock::new();
    REV.get_or_init(|| {
        let public = public_root();
        let git = |args: &[&str]| {
            Command::new("git")
                .arg("-C")
                .arg(&public)
                .args(args)
                .output()
                .ok()
        };
        let sha = git(&["rev-parse", "--short=10", "HEAD"])
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
        // tracked files only: an untracked note in the checkout does not change what is built from git
        let dirty = git(&["diff", "--quiet", "HEAD"]).is_some_and(|o| !o.status.success());
        let file = std::fs::read_to_string(public.join("REVISION")).ok();
        compose_revision(sha.as_deref(), dirty, file.as_deref())
    })
}

/// Put the revision into this process's environment as `FV_GIT_SHA`: every cargo this tool starts hands
/// it to `hv/build.rs`, which rebuilds when it changes. Called by [`set_roots`]; a tool that keeps the
/// default roots calls it once at start.
pub fn export_revision() {
    std::env::set_var("FV_GIT_SHA", revision());
}

pub fn roots() -> &'static Roots {
    ROOTS.get_or_init(Roots::public_only)
}

/// The work root: where cargo runs and `target/` is (see [`Roots`]).
pub fn root() -> PathBuf {
    roots().work.clone()
}

/// The public tree (see [`Roots`]).
pub fn public_root() -> PathBuf {
    roots().public.clone()
}

/// The cargo output directory of the work root; builds of the public workspace use it too.
pub fn target_dir() -> PathBuf {
    root().join("target")
}

pub fn sh(prog: &str, args: &[&str]) -> Result<()> {
    let st = Command::new(prog).args(args).current_dir(root()).status()?;
    if !st.success() {
        bail!("`{prog} {}` failed: {st}", args.join(" "));
    }
    Ok(())
}

/// `cargo <args>` on the public workspace (its `Cargo.toml`, `Cargo.lock` and profiles), run from the work
/// root (so the work root's `.cargo/config.toml` and toolchain file apply, which must equal this tree's),
/// with the output in [`target_dir`] and the guest payloads of `target/guest/out` (`FV_GUEST_DIR`). In
/// this repository alone that is plain `cargo <args>`. `args[0]` is the cargo subcommand.
pub fn cargo_public(args: &[&str]) -> Command {
    let mut c = Command::new("cargo");
    c.arg(args[0])
        .arg("--manifest-path")
        .arg(public_root().join("Cargo.toml"))
        .args(&args[1..])
        .current_dir(root())
        .env("CARGO_TARGET_DIR", target_dir())
        .env("FV_GUEST_DIR", crate::guest::out_dir());
    c
}

/// Run [`cargo_public`] and fail on a non-zero exit.
pub fn sh_public(args: &[&str]) -> Result<()> {
    let st = cargo_public(args).status()?;
    if !st.success() {
        bail!("`cargo {}` (public workspace) failed: {st}", args.join(" "));
    }
    Ok(())
}

/// Guest payloads of the production image: the management VM only (workers come from its initramfs).
pub const PROD_PAYLOADS: &str = "mgmt-bzImage,mgmt-initramfs.cpio";

/// Size budget of the production image (hypervisor + management kernel + initramfs, no debug info):
/// ~14.5 MiB today; the limit leaves room for growth but catches e.g. debug info or all payloads.
const PROD_MAX_BYTES: u64 = 24 << 20;

/// Build the production image (`-p hv`: release, no test code, management payloads only) and copy
/// it to `target/prod/hv.efi`: the guest kernels, the management initramfs (`x.mgmt_images` go into
/// its image store), then [`build_production_image`].
pub fn build_production(x: &Extras) -> Result<PathBuf> {
    crate::guest::kernel(false)?;
    crate::guest::mgmt_initramfs(x)?;
    build_production_image(x)
}

/// The second half of [`build_production`], for callers that make the payloads themselves: check that
/// they exist, build `hv` for the release target, copy it to `target/prod/hv.efi`, and run the size
/// budget, the speculation audit and the test-code check on it.
pub fn build_production_image(x: &Extras) -> Result<PathBuf> {
    for f in PROD_PAYLOADS.split(',') {
        if !crate::guest::out_dir().join(f).exists() {
            bail!(
                "guest payload {f} is missing in {}",
                crate::guest::out_dir().display()
            );
        }
    }
    let st = cargo_public(&[
        "build",
        "-p",
        "hv",
        "--target",
        "x86_64-unknown-uefi",
        "--release",
    ])
    .env("CARGO_PROFILE_RELEASE_DEBUG", "0")
    .env("FV_PAYLOADS", PROD_PAYLOADS)
    .status()?;
    if !st.success() {
        bail!("production build failed: {st}");
    }
    let out = root().join("target/prod/hv.efi");
    std::fs::create_dir_all(out.parent().unwrap())?;
    std::fs::copy(
        target_dir().join("x86_64-unknown-uefi/release/hv.efi"),
        &out,
    )?;
    // gates that cost seconds: size budget and the speculation audit (no jump tables) of what ships
    let size = std::fs::metadata(&out)?.len();
    println!(
        "production image: {} bytes ({:.1} MiB, budget {} MiB)",
        size,
        size as f64 / 1048576.0,
        PROD_MAX_BYTES >> 20
    );
    if size > PROD_MAX_BYTES {
        bail!("production image is {size} bytes, over the budget of {PROD_MAX_BYTES}: check what grew (payloads? debug info?)");
    }
    crate::specaudit::audit(&out)?;
    assert_no_test_code(&out, x)?;
    Ok(out)
}

/// A string that only the scenario dispatcher logs; it must not be in a production image. When the
/// caller names the source file that holds it (`Extras::marker_src`), the check also fails if the
/// string has gone from that file, so a renamed marker cannot make the check pass by accident.
const SCENARIO_MARKER: &str = "FV-SCENARIO: ";

/// Fail if the PE image at `efi` contains scenario code (ADR-052).
fn assert_no_test_code(efi: &Path, x: &Extras) -> Result<()> {
    if let Some(rel) = x.marker_src {
        let src = std::fs::read_to_string(root().join(rel))?;
        if !src.contains(SCENARIO_MARKER) {
            bail!("the scenario marker `{SCENARIO_MARKER}` is gone from {rel}: update SCENARIO_MARKER in xtask/src/build.rs");
        }
    }
    let img = std::fs::read(efi).with_context(|| format!("read {}", efi.display()))?;
    if img
        .windows(SCENARIO_MARKER.len())
        .any(|w| w == SCENARIO_MARKER.as_bytes())
    {
        bail!(
            "{} contains `{SCENARIO_MARKER}`: test scenario code is linked into the production image",
            efi.display()
        );
    }
    Ok(())
}

/// `cargo xtask check-production`: the production binary builds on its own (no `test-hooks`) and its
/// image carries no scenario code.
pub fn check_production(x: &Extras) -> Result<()> {
    sh_public(&[
        "build",
        "-p",
        "hv",
        "--no-default-features",
        "--target",
        "x86_64-unknown-uefi",
    ])?;
    let efi = target_dir().join("x86_64-unknown-uefi/debug/hv.efi");
    assert_no_test_code(&efi, x)?;
    println!(
        "check-production: {} has no test scenario code",
        efi.display()
    );
    Ok(())
}

/// ESP with the production image and the given boot arguments (no `scenario=`).
pub fn make_production_esp(esp: &Path, args: &[String]) -> Result<PathBuf> {
    let efi = root().join("target/prod/hv.efi");
    if !efi.exists() {
        bail!(
            "{} missing: run `cargo xtask build --production`",
            efi.display()
        );
    }
    if esp.exists() {
        std::fs::remove_dir_all(esp)?;
    }
    std::fs::create_dir_all(esp.join("EFI/BOOT"))?;
    std::fs::copy(&efi, esp.join("EFI/BOOT/BOOTX64.EFI"))?;
    std::fs::write(esp.join("fv.cfg"), args.join("\n") + "\n")?;
    Ok(esp.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_only_roots_are_this_tree() {
        let r = Roots::public_only();
        assert!(!r.is_split());
        assert!(r.public.join("xtask/src/build.rs").exists());
        let split = Roots {
            public: r.public.clone(),
            work: r.public.join(".."),
        };
        assert!(split.is_split());
    }

    #[test]
    fn revision_string() {
        assert_eq!(
            compose_revision(Some("0123456789\n"), false, None),
            "0123456789"
        );
        assert_eq!(
            compose_revision(Some("0123456789"), true, Some("ffff")),
            "0123456789-dirty"
        );
        // no git directory: the exported tree's REVISION file
        assert_eq!(
            compose_revision(None, false, Some("abcdef0123\n")),
            "abcdef0123"
        );
        assert_eq!(compose_revision(None, true, None), "unknown");
        // nothing but [0-9A-Za-z-] reaches the image
        assert_eq!(compose_revision(Some("a b"), false, Some("x;y")), "unknown");
    }

    #[test]
    fn cargo_public_names_the_public_manifest() {
        let c = cargo_public(&["build", "-p", "hv"]);
        let args: Vec<_> = c
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args[0], "build");
        assert_eq!(args[1], "--manifest-path");
        assert!(args[2].ends_with("Cargo.toml"));
        assert_eq!(&args[3..], ["-p", "hv"]);
        assert!(c
            .get_envs()
            .any(|(k, v)| k == "CARGO_TARGET_DIR" && v.is_some()));
    }
}
