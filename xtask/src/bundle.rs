//! `cargo xtask release-bundle`: the files of a release for people who do not build it themselves (ADR-064):
//!
//! | File | |
//! |---|---|
//! | `ferrovisor-X-x86_64.tar.gz` | image, `ferrovisor` and `fvctl` (static), guest image of the first template, `fv.cfg`, licences |
//! | `ferrovisor-X-usb.img.gz` | the same image as a bootable USB stick |
//! | `ferrovisor-X-sources.tar` | the sources of everything in it that is not in this repository, and this repository |
//! | `SHA256SUMS` | |

use crate::build::{cargo_public, public_root, sh_public, target_dir};
use crate::guest::{guest_dir, run};
use crate::{build, oci, qemu, thirdparty, Extras};
use anyhow::{bail, Context, Result};
use ferrovisor::install::bootcfg;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const MUSL: &str = "x86_64-unknown-linux-musl";
/// The packages whose code is in the released programs.
const PROGRAMS: [&str; 5] = [
    "hv",
    "fvctl-daemon",
    "fvctl",
    "ferrovisor",
    "fv-guest-agent",
];
/// musl's licence as Debian and Ubuntu install it with `musl-tools`.
const MUSL_LICENCE: &str = "/usr/share/doc/musl-dev/copyright";
/// The stick's size; the image needs 13 MiB, FAT32 at least 34.
const STICK_MIB: u64 = 64;

const README: &str = include_str!("../../guest/release/README.txt");

fn output(c: &mut Command) -> Result<String> {
    let o = c.output()?;
    if !o.status.success() {
        bail!(
            "{c:?} failed: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        );
    }
    Ok(String::from_utf8(o.stdout)?)
}

fn git(args: &[&str]) -> Result<String> {
    let mut c = Command::new("git");
    Ok(output(c.current_dir(public_root()).args(args))?
        .trim()
        .to_string())
}

/// `fv.cfg` of the package and the stick: `ferrovisor config new --open`.
pub fn open_config() -> Result<String> {
    let settings = bootcfg::OPEN.map(|(k, v)| (k.to_string(), v.to_string()));
    match bootcfg::render_new(&settings) {
        Ok((text, _)) => Ok(format!("{}{text}", bootcfg::OPEN_WARNING)),
        Err(r) => bail!("the open configuration has errors:\n{}", r.render("fv.cfg")),
    }
}

/// A dependency from crates.io that is linked into a released program.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Crate {
    name: String,
    version: String,
    licence: String,
    dir: PathBuf,
}

/// The lines `name vVERSION|licence` of `cargo tree`, without this repository's own packages.
fn parse_tree(text: &str) -> Vec<(String, String)> {
    let mut v: Vec<_> = text
        .lines()
        .filter(|l| !l.contains("(/"))
        .filter_map(|l| {
            let mut w = l.split(['|', ' ']);
            let (name, version) = (w.next()?, w.next()?.strip_prefix('v')?);
            Some((name.to_string(), version.to_string()))
        })
        .collect();
    v.sort();
    v.dedup();
    v
}

fn crates() -> Result<Vec<Crate>> {
    let meta: serde_json::Value =
        serde_json::from_str(&output(cargo_public(&["metadata"]).args([
            "--format-version",
            "1",
            "--locked",
        ]))?)?;
    let mut known = BTreeMap::new();
    for p in meta["packages"]
        .as_array()
        .context("cargo metadata has no packages")?
    {
        let s = |k: &str| p[k].as_str().unwrap_or_default().to_string();
        known.insert(
            (s("name"), s("version")),
            (s("license"), PathBuf::from(s("manifest_path"))),
        );
    }
    let mut tree = String::new();
    for p in PROGRAMS {
        tree += &output(
            cargo_public(&["tree"])
                .args(["-p", p, "-e", "normal", "--prefix", "none", "-f", "{p}|{l}"]),
        )?;
    }
    parse_tree(&tree)
        .into_iter()
        .map(|(name, version)| {
            let (licence, manifest) = known
                .get(&(name.clone(), version.clone()))
                .with_context(|| format!("cargo metadata does not know {name} {version}"))?
                .clone();
            let dir = manifest
                .parent()
                .context("no crate directory")?
                .to_path_buf();
            Ok(Crate {
                name,
                version,
                licence,
                dir,
            })
        })
        .collect()
}

/// Does a file of this name carry licence text?
fn is_licence(name: &str) -> bool {
    let n = name.to_ascii_uppercase();
    [
        "LICENSE",
        "LICENCE",
        "COPYING",
        "COPYRIGHT",
        "UNLICENSE",
        "NOTICE",
    ]
    .iter()
    .any(|p| n.starts_with(p))
}

fn copy_licences(from: &Path, to: &Path) -> Result<usize> {
    fs::create_dir_all(to)?;
    let mut n = 0;
    for e in fs::read_dir(from).with_context(|| format!("read {}", from.display()))? {
        let e = e?;
        let name = e.file_name().to_string_lossy().into_owned();
        if is_licence(&name) && e.file_type()?.is_file() {
            fs::copy(e.path(), to.join(name))?;
            n += 1;
        }
    }
    Ok(n)
}

/// `licenses/`: an overview and the texts.
fn licences(dir: &Path, work: &Path) -> Result<()> {
    let mut list = String::from(
        "Ferrovisor is free software under the GNU Affero General Public License, version 3 only (LICENSE).\n\
         Its Linux driver fvhv is under the GNU General Public License, version 2.\n\n\
         The programs in this archive contain these other works. The sources of the first group are in the archive\n\
         ferrovisor-*-sources.tar of the same release; the crates are on https://crates.io.\n\n",
    );
    let kernel = crate::guest::kernel_version()?;
    list += &format!(
        "Linux {} (management and worker kernel): GPL-2.0-only WITH Linux-syscall-note\n",
        kernel.version
    );
    let linux = dir.join("linux");
    fs::create_dir_all(&linux)?;
    let src = crate::guest::kernel_source("worker")?;
    fs::copy(src.join("COPYING"), linux.join("COPYING"))?;
    for f in ["preferred/GPL-2.0", "exceptions/Linux-syscall-note"] {
        let name = f.rsplit('/').next().unwrap_or(f);
        fs::copy(src.join("LICENSES").join(f), linux.join(name))?;
    }
    for (name, s) in thirdparty::sources()? {
        list += &format!("{name} {}: {}\n", s.version, s.license);
        let tree = thirdparty::unpack(&s, work)?;
        if copy_licences(&tree, &dir.join(&name))? == 0 {
            bail!("no licence text in the sources of {name}");
        }
    }
    list += "musl (C library, from the build system's musl-tools): MIT\n";
    fs::create_dir_all(dir.join("musl"))?;
    fs::copy(MUSL_LICENCE, dir.join("musl/copyright"))
        .with_context(|| format!("{MUSL_LICENCE} is missing (apt install musl-tools)"))?;
    list += "The Rust standard library: MIT OR Apache-2.0\n\nCrates:\n\n";
    let sysroot = PathBuf::from(
        output(
            Command::new("rustc")
                .current_dir(public_root())
                .args(["--print", "sysroot"]),
        )?
        .trim(),
    );
    let rust = dir.join("rust");
    fs::create_dir_all(&rust)?;
    let doc = sysroot.join("share/doc/rust");
    fs::copy(
        doc.join("COPYRIGHT-library.html"),
        rust.join("COPYRIGHT-library.html"),
    )
    .context("the toolchain has no licence texts of the standard library")?;
    for c in crates()? {
        list += &format!("{} {}: {}\n", c.name, c.version, c.licence);
        if copy_licences(
            &c.dir,
            &dir.join("crates").join(format!("{}-{}", c.name, c.version)),
        )? == 0
        {
            list += "    (the crate has no licence file; the text of the licence is with other crates here)\n";
        }
    }
    fs::write(dir.join("THIRD-PARTY.txt"), list)?;
    Ok(())
}

/// `tar` without the builder's name, times and order.
fn tar(out: &Path, parent: &Path, name: &str, epoch: &str) -> Result<()> {
    run(Command::new("tar")
        .args([
            "--sort=name",
            "--owner=0",
            "--group=0",
            "--numeric-owner",
            "--format=gnu",
        ])
        .arg(format!("--mtime=@{epoch}"))
        .arg("-cf")
        .arg(out)
        .arg("-C")
        .arg(parent)
        .arg(name))
}

fn gzip(file: &Path) -> Result<()> {
    run(Command::new("gzip").args(["-9", "-n", "-f"]).arg(file))
}

/// Everything into `out` (emptied first).
pub fn release_bundle(x: &Extras, out: &Path, allow_dirty: bool) -> Result<()> {
    if !allow_dirty && !git(&["status", "--porcelain"])?.is_empty() {
        bail!("the working tree has changes: the archive must match a commit (--allow-dirty for a test)");
    }
    let version = ferrovisor::VERSION;
    let epoch = git(&["log", "-1", "--format=%ct"])?;
    let name = format!("ferrovisor-{version}");
    let used = fs::read_dir(out).is_ok_and(|mut d| d.next().is_some());
    if used && !out.join("SHA256SUMS").exists() {
        bail!(
            "{} has other files in it: name an empty directory",
            out.display()
        );
    }
    let _ = fs::remove_dir_all(out);
    fs::create_dir_all(out)?;
    let work = guest_dir().join("release-work");
    let _ = fs::remove_dir_all(&work);
    let kit = work.join(&name);
    fs::create_dir_all(&kit)?;

    let image = build::build_production(x)?;
    sh_public(&[
        "build",
        "--release",
        "-p",
        "ferrovisor",
        "-p",
        "fvctl",
        "--target",
        MUSL,
    ])?;
    for p in ["ferrovisor", "fvctl"] {
        let bin = target_dir().join(MUSL).join("release").join(p);
        run(Command::new("strip").arg("-o").arg(kit.join(p)).arg(bin))?;
    }
    fs::copy(&image, kit.join("hv.efi"))?;
    fs::copy(
        oci::hello_sandbox()?,
        kit.join(ferrovisor::install::trial::GUEST),
    )?;
    fs::write(kit.join("fv.cfg"), open_config()?)?;
    fs::write(kit.join("README.txt"), README.replace("@VERSION@", version))?;
    fs::copy(public_root().join("LICENSE"), kit.join("LICENSE"))?;
    licences(&kit.join("licenses"), &work.join("unpacked"))?;
    set_modes(&kit)?;
    let archive = out.join(format!("{name}-x86_64.tar"));
    tar(&archive, &work, &name, &epoch)?;
    gzip(&archive)?;

    let esp = build::make_production_esp(&work.join("esp"), &[])?;
    fs::write(esp.join("fv.cfg"), open_config()?)?;
    let stick = out.join(format!("{name}-usb.img"));
    qemu::write_esp_image(&esp, &stick, STICK_MIB, qemu::Table::Mbr)?;
    gzip(&stick)?;

    let sources = format!("{name}-sources");
    let dir = work.join(&sources);
    fs::create_dir_all(&dir)?;
    let k = crate::guest::kernel_version()?;
    let mut files = vec![thirdparty::download(&k.url, &k.sha256)?];
    for s in thirdparty::sources()?.values() {
        files.push(thirdparty::download(&s.url, &s.sha256)?);
    }
    for f in files {
        fs::copy(&f, dir.join(f.file_name().context("no file name")?))?;
    }
    let own = dir.join(format!("{name}.tar.gz"));
    run(Command::new("git")
        .current_dir(public_root())
        .args([
            "archive",
            "--format=tar.gz",
            &format!("--prefix={name}/"),
            "-o",
        ])
        .arg(&own)
        .arg("HEAD"))?;
    fs::write(
        dir.join("README.txt"),
        format!(
            "The complete sources of the programs in {name}-x86_64.tar.gz and {name}-usb.img.gz.\n\n\
             {name}.tar.gz has Ferrovisor, the configurations of the kernels (guest/kernel), the driver fvhv and the program that builds\n\
             everything: `cargo xtask release-bundle`. The other archives are the unchanged originals; put them into target/guest to build\n\
             without downloading them.\n"
        ),
    )?;
    set_modes(&dir)?;
    tar(&out.join(format!("{sources}.tar")), &work, &sources, &epoch)?;
    fs::remove_dir_all(&work)?;

    let mut names: Vec<String> = fs::read_dir(out)?
        .map(|e| Ok(e?.file_name().to_string_lossy().into_owned()))
        .collect::<Result<_>>()?;
    names.sort();
    let sums = output(Command::new("sha256sum").current_dir(out).args(&names))?;
    fs::write(out.join("SHA256SUMS"), &sums)?;
    println!("{sums}release files in {}", out.display());
    Ok(())
}

/// Directories and programs 755, everything else 644, whatever the builder's umask is.
fn set_modes(dir: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let set = |p: &Path, m| fs::set_permissions(p, fs::Permissions::from_mode(m));
    set(dir, 0o755)?;
    for e in fs::read_dir(dir)? {
        let p = e?.path();
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        if p.is_dir() {
            set_modes(&p)?;
        } else {
            set(
                &p,
                if matches!(name, "ferrovisor" | "fvctl") {
                    0o755
                } else {
                    0o644
                },
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_packages_and_repeats_are_no_third_parties() {
        let t = "hv v0.1.0 (/x/hv)|AGPL-3.0-only\nlog v0.4.35|MIT OR Apache-2.0\nserde_derive v1.0.230 (proc-macro)|MIT\nlog v0.4.35|MIT OR Apache-2.0 (*)\n";
        let want = [("log", "0.4.35"), ("serde_derive", "1.0.230")]
            .map(|(a, b)| (a.to_string(), b.to_string()));
        assert_eq!(parse_tree(t), want);
    }

    #[test]
    fn licence_files() {
        for n in [
            "LICENSE",
            "LICENSE-MIT",
            "License.txt",
            "COPYING",
            "UNLICENSE",
            "NOTICE",
        ] {
            assert!(is_licence(n), "{n}");
        }
        assert!(!is_licence("README.md") && !is_licence("Cargo.toml"));
    }

    #[test]
    fn the_configuration_of_the_stick_is_open_and_says_so() {
        let c = open_config().unwrap();
        assert!(c.contains("WARNING") && c.contains("\nmgmt_admin=10.0.0.0/8"));
        assert_eq!(bootcfg::check_text(&c).errors(), 0);
        assert!(!c.contains("0.0.0.0/0"));
    }
}
