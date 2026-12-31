//! Programs of other projects in the management VM and in guests, built from pinned sources (`guest/thirdparty.toml`,
//! ADR-063): busybox and `nft`, both static against musl. Nothing is copied from the build machine, so the sources
//! named there are the sources of what ships. Cached in `target/guest/`.

use crate::build::public_root;
use crate::guest::{guest_dir, kernel_source, run, sha256_of};
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Deserialize, Clone, Debug)]
pub struct Source {
    pub version: String,
    pub url: String,
    pub sha256: String,
    pub license: String,
}

impl Source {
    /// The archive's file name.
    pub fn file(&self) -> &str {
        self.url.rsplit('/').next().unwrap_or(&self.url)
    }
}

/// `guest/thirdparty.toml`.
pub fn sources() -> Result<BTreeMap<String, Source>> {
    let p = public_root().join("guest/thirdparty.toml");
    toml::from_str(&fs::read_to_string(&p).with_context(|| format!("read {}", p.display()))?)
        .with_context(|| format!("parse {}", p.display()))
}

/// Download `url` to `target/guest/<file>` unless it is there; the content must have the checksum.
pub fn download(url: &str, sha256: &str) -> Result<PathBuf> {
    let gd = guest_dir();
    fs::create_dir_all(&gd)?;
    let file = gd.join(url.rsplit('/').next().unwrap_or("download"));
    if file.exists() && sha256_of(&file)? == sha256 {
        return Ok(file);
    }
    println!("downloading {url}");
    run(Command::new("curl")
        .args(["-fL", "--retry", "3", "-o"])
        .arg(&file)
        .arg(url))?;
    let got = sha256_of(&file)?;
    if got != sha256 {
        let _ = fs::remove_file(&file);
        bail!("{url} has sha256 {got}, expected {sha256}");
    }
    Ok(file)
}

/// Changes of busybox's `defconfig`: static, and without `tc`, which needs kernel headers that are gone.
const BUSYBOX_CONFIG: [(&str, bool); 3] = [
    ("STATIC", true),
    ("TC", false),
    ("FEATURE_TC_INGRESS", false),
];

/// `defconfig` with [`BUSYBOX_CONFIG`] applied.
fn busybox_config(defconfig: &str) -> Result<String> {
    let mut c = defconfig.to_string();
    for (k, on) in BUSYBOX_CONFIG {
        let (yes, no) = (
            format!("CONFIG_{k}=y\n"),
            format!("# CONFIG_{k} is not set\n"),
        );
        let (from, to) = if on { (&no, &yes) } else { (&yes, &no) };
        if c.contains(from.as_str()) {
            c = c.replacen(from.as_str(), to, 1);
        } else if !c.contains(to.as_str()) {
            bail!("busybox has no option {k}");
        }
    }
    Ok(c)
}

const NFT_CONFIGURE: [&str; 7] = [
    "--sysconfdir=/etc",
    "--with-mini-gmp",
    "--with-cli=no",
    "--without-json",
    "--without-xtables",
    "--disable-man-doc",
    "--disable-debug",
];

/// `target/guest/<name>-<key>`: the program, built if the recipe or a source changed.
fn cached(
    name: &str,
    key: &str,
    build: impl FnOnce(&Path, &Path) -> Result<()>,
) -> Result<PathBuf> {
    let h = key.bytes().fold(0xcbf2_9ce4_8422_2325u64, |a, b| {
        (a ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
    });
    let out = guest_dir().join(format!("{name}-{h:016x}"));
    if out.exists() {
        return Ok(out);
    }
    if !Command::new("which")
        .arg("musl-gcc")
        .output()?
        .status
        .success()
    {
        bail!("`musl-gcc` is needed to build {name} (apt install musl-tools)");
    }
    println!("building {name}");
    let work = guest_dir().join(format!("{name}-build"));
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work)?;
    let program = work.join("result");
    build(&work, &program)?;
    fs::rename(&program, &out)?;
    let _ = fs::remove_dir_all(&work);
    Ok(out)
}

/// Unpack a source archive below `work`; returns its directory.
pub fn unpack(s: &Source, work: &Path) -> Result<PathBuf> {
    fs::create_dir_all(work)?;
    let tar = download(&s.url, &s.sha256)?;
    run(Command::new("tar").arg("xf").arg(&tar).arg("-C").arg(work))?;
    let name = s.file();
    let dir = name.split(".tar.").next().unwrap_or(name);
    Ok(work.join(dir))
}

/// Compiler options: the pinned kernel's user headers behind musl's own, and no path of the build machine in the result.
fn cflags(work: &Path) -> Result<String> {
    let linux = kernel_source("worker")?;
    if !linux.join("usr/include/linux/netfilter").exists() {
        run(Command::new("make")
            .current_dir(&linux)
            .args(["-s", "ARCH=x86_64", "headers"]))?;
    }
    Ok(format!(
        "-Os -idirafter {} -ffile-prefix-map={}=.",
        linux.join("usr/include").display(),
        work.display()
    ))
}

fn make(dir: &Path, args: &[&str]) -> Result<()> {
    let jobs = std::thread::available_parallelism().map_or(2, |n| n.get());
    run(Command::new("make")
        .current_dir(dir)
        // no build time in the programs
        .env("KCONFIG_NOTIMESTAMP", "1")
        .env("SOURCE_DATE_EPOCH", "0")
        .args(["-s", &format!("-j{jobs}")])
        .args(args))
}

fn strip(from: &Path, to: &Path) -> Result<()> {
    run(Command::new("strip").arg("-o").arg(to).arg(from))
}

/// Static busybox.
pub fn busybox() -> Result<PathBuf> {
    let all = sources()?;
    let s = all
        .get("busybox")
        .context("no busybox in thirdparty.toml")?;
    cached(
        "busybox",
        &format!("{s:?}{BUSYBOX_CONFIG:?}"),
        |work, out| {
            let dir = unpack(s, work)?;
            let flags = format!("EXTRA_CFLAGS={}", cflags(work)?);
            make(&dir, &["defconfig"])?;
            let config = dir.join(".config");
            fs::write(&config, busybox_config(&fs::read_to_string(&config)?)?)?;
            make(&dir, &["CC=musl-gcc", &flags, "busybox"])?;
            strip(&dir.join("busybox"), out)
        },
    )
}

/// Static `nft` without its interactive mode, JSON and xtables.
pub fn nft() -> Result<PathBuf> {
    let all = sources()?;
    let get = |n: &str| {
        all.get(n)
            .with_context(|| format!("no {n} in thirdparty.toml"))
    };
    let (mnl, nftnl, nftables) = (get("libmnl")?, get("libnftnl")?, get("nftables")?);
    cached(
        "nft",
        &format!("{mnl:?}{nftnl:?}{nftables:?}{NFT_CONFIGURE:?}"),
        |work, out| {
            let prefix = work.join("prefix");
            let (inc, lib) = (prefix.join("include"), prefix.join("lib"));
            let cflags = cflags(work)?;
            for (s, extra, make_args) in [
                (mnl, &[][..], &["install"][..]),
                (nftnl, &[][..], &["install"][..]),
                (
                    nftables,
                    &NFT_CONFIGURE[..],
                    &["LDFLAGS=-all-static", "MAKE_STAMP=0"][..],
                ),
            ] {
                let dir = unpack(s, work)?;
                run(Command::new("./configure")
                    .current_dir(&dir)
                    .args([
                        "--quiet",
                        "--host=x86_64-linux-musl",
                        "--enable-static",
                        "--disable-shared",
                    ])
                    .arg(format!("--prefix={}", prefix.display()))
                    .args(extra)
                    .env("CC", "musl-gcc")
                    .env("CFLAGS", &cflags)
                    .env("LIBMNL_CFLAGS", format!("-I{}", inc.display()))
                    .env("LIBMNL_LIBS", format!("-L{} -lmnl", lib.display()))
                    .env("LIBNFTNL_CFLAGS", format!("-I{}", inc.display()))
                    .env(
                        "LIBNFTNL_LIBS",
                        format!("-L{} -lnftnl -lmnl", lib.display()),
                    ))?;
                make(&dir, make_args)?;
            }
            let dir = nftables.file().split(".tar.").next().unwrap_or_default();
            strip(&work.join(dir).join("src/nft"), out)
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_source_is_pinned() {
        let all = sources().unwrap();
        assert_eq!(all.len(), 4);
        for (name, s) in all {
            assert!(s.url.starts_with("https://"), "{name}");
            assert!(
                s.file().starts_with(&format!("{name}-{}.tar.", s.version)),
                "{name}"
            );
            assert!(
                s.sha256.len() == 64 && s.sha256.bytes().all(|b| b.is_ascii_hexdigit()),
                "{name}"
            );
            assert!(s.license.contains("GPL"), "{name}");
        }
    }

    #[test]
    fn busybox_options() {
        let c = busybox_config(
            "# CONFIG_STATIC is not set\nCONFIG_TC=y\n# CONFIG_FEATURE_TC_INGRESS is not set\n",
        )
        .unwrap();
        assert_eq!(
            c,
            "CONFIG_STATIC=y\n# CONFIG_TC is not set\n# CONFIG_FEATURE_TC_INGRESS is not set\n"
        );
        assert!(busybox_config("CONFIG_TC=y\n").is_err());
    }
}
