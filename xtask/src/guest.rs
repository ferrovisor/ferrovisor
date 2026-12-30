//! Guest kernel + management initramfs tooling (`cargo xtask guest-kernel`). Everything lands in
//! `target/guest/` (cached, never committed).

use crate::build::{public_root, root, sh_public, target_dir};
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Deserialize)]
struct Version {
    version: String,
    url: String,
    sha256: String,
}

/// Cache and output of the guest builds: `target/guest` of the work root.
pub fn guest_dir() -> PathBuf {
    root().join("target/guest")
}
/// A kernel configuration file of this tree (`guest/kernel/<name>`), for [`build_kernel`].
pub fn kernel_config(name: &str) -> PathBuf {
    public_root().join("guest/kernel").join(name)
}
pub fn out_dir() -> PathBuf {
    guest_dir().join("out")
}

pub fn run(cmd: &mut Command) -> Result<()> {
    let st = cmd.status()?;
    if !st.success() {
        bail!("{cmd:?} failed: {st}");
    }
    Ok(())
}

pub(crate) fn sha256_of(p: &Path) -> Result<String> {
    let o = Command::new("sha256sum").arg(p).output()?;
    Ok(String::from_utf8_lossy(&o.stdout)
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_string())
}

/// Build all guest kernels (worker + management VM).
pub fn kernel(force: bool) -> Result<()> {
    build_kernel("worker", &[kernel_config("worker.config")], force)?;
    build_kernel(
        "mgmt",
        &[kernel_config("worker.config"), kernel_config("mgmt.config")],
        force,
    )
}

/// Download, verify, extract, configure and build one guest kernel variant. Every variant has
/// its own extracted source tree (`linux-<ver>-<name>`) so that switching configs never forces a
/// full rebuild of the other one. The result is `out/<name>-bzImage`.
/// `frags` are configuration fragments applied in order on top of `guest/kernel/base.config`: files of
/// this tree ([`kernel_config`]) or any other path, so a caller can build a variant from its own fragment.
/// The cache key is the content of the files, not their paths.
pub fn build_kernel(name: &str, frags: &[PathBuf], force: bool) -> Result<()> {
    let v: Version = toml::from_str(&fs::read_to_string(kernel_config("version.toml"))?)?;
    let gd = guest_dir();
    fs::create_dir_all(&gd)?;
    fs::create_dir_all(out_dir())?;
    let out_img = out_dir().join(format!("{name}-bzImage"));
    let stamp = out_dir().join(format!("{name}-bzImage.stamp"));
    let cfg_hash = {
        let mut h = String::new();
        for f in ["version.toml", "base.config", "fvhv/fvhv.c"]
            .iter()
            .map(|f| kernel_config(f))
            .chain(frags.iter().cloned())
        {
            h += &fs::read_to_string(&f).with_context(|| format!("read {}", f.display()))?;
        }
        format!(
            "{:x}",
            h.bytes().fold(0u64, |a, b| a
                .wrapping_mul(1099511628211)
                .wrapping_add(b as u64))
        )
    };
    let vmlinux_out = out_dir().join(format!("{name}-vmlinux"));
    if !force && out_img.exists() && fs::read_to_string(&stamp).ok().as_deref() == Some(&cfg_hash) {
        println!("guest kernel `{name}` up to date: {}", out_img.display());
        if !vmlinux_out.exists() {
            let built = if name == "worker" {
                guest_dir().join(format!("linux-{}/vmlinux", v.version))
            } else {
                guest_dir().join(format!("linux-{}-{name}/vmlinux", v.version))
            };
            if built.exists() {
                run(Command::new("strip")
                    .args(["--strip-all", "-o"])
                    .arg(&vmlinux_out)
                    .arg(&built))?;
            }
        }
        return Ok(());
    }
    let tar = gd.join(format!("linux-{}.tar.xz", v.version));
    if !tar.exists() || sha256_of(&tar)? != v.sha256 {
        println!("downloading {}", v.url);
        run(Command::new("curl")
            .args(["-fL", "--retry", "3", "-o"])
            .arg(&tar)
            .arg(&v.url))?;
    }
    let got = sha256_of(&tar)?;
    if got != v.sha256 {
        bail!(
            "checksum mismatch for {}: expected {}, got {got}",
            tar.display(),
            v.sha256
        );
    }
    // the worker tree keeps its historical name
    let src = if name == "worker" {
        gd.join(format!("linux-{}", v.version))
    } else {
        gd.join(format!("linux-{}-{name}", v.version))
    };
    if !src.exists() {
        println!("extracting for `{name}`");
        let tmp = gd.join(format!("extract-{name}"));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp)?;
        run(Command::new("tar").arg("-xf").arg(&tar).arg("-C").arg(&tmp))?;
        fs::rename(tmp.join(format!("linux-{}", v.version)), &src)?;
        let _ = fs::remove_dir_all(&tmp);
    }
    let make = |args: &[&str]| -> Result<()> {
        run(Command::new("make")
            .current_dir(&src)
            .env("ARCH", "x86_64")
            .args(args))
    };
    install_fvhv(&src)?;
    make(&["allnoconfig"])?;
    let mut paths = vec![kernel_config("base.config")];
    paths.extend(frags.iter().cloned());
    let mut mc = Command::new("scripts/kconfig/merge_config.sh");
    mc.current_dir(&src)
        .env("ARCH", "x86_64")
        .args(["-m", ".config"]);
    for p in &paths {
        mc.arg(p);
    }
    run(&mut mc)?;
    make(&["olddefconfig"])?;
    let refs: Vec<&Path> = paths.iter().map(|p| p.as_path()).collect();
    check_config(&src.join(".config"), &refs)?;
    let jobs = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .to_string();
    make(&["-j", &jobs, "bzImage"])?;
    fs::copy(src.join("arch/x86/boot/bzImage"), &out_img)?;
    // uncompressed kernel for direct boot (skips the decompressor, ADR-024)
    run(Command::new("strip")
        .args(["--strip-all", "-o"])
        .arg(&vmlinux_out)
        .arg(src.join("vmlinux")))?;
    fs::copy(
        src.join(".config"),
        out_dir().join(format!("{name}.config.final")),
    )?;
    fs::write(&stamp, &cfg_hash)?;
    println!(
        "built {} ({} bytes)",
        out_img.display(),
        fs::metadata(&out_img)?.len()
    );
    Ok(())
}

/// Put the hypercall device driver (`guest/kernel/fvhv/fvhv.c`, ADR-037) into the kernel
/// tree as `drivers/misc/fvhv.c` with its Kconfig symbol `FVHV` and Makefile line (idempotent).
fn install_fvhv(src: &Path) -> Result<()> {
    let misc = src.join("drivers/misc");
    fs::copy(kernel_config("fvhv/fvhv.c"), misc.join("fvhv.c"))?;
    let kconfig = misc.join("Kconfig");
    let k = fs::read_to_string(&kconfig)?;
    if !k.contains("config FVHV\n") {
        let entry = "config FVHV\n\tbool \"Ferrovisor hypercall device (/dev/fvhv)\"\n\tdepends on X86_64\n\thelp\n\t  Hypercalls from user space go through this device (CPL 0 only).\n\n";
        let at = k.rfind("endmenu").unwrap_or(k.len());
        fs::write(&kconfig, format!("{}{entry}{}", &k[..at], &k[at..]))?;
    }
    let makefile = misc.join("Makefile");
    let m = fs::read_to_string(&makefile)?;
    if !m.contains("fvhv.o") {
        fs::write(&makefile, m + "obj-$(CONFIG_FVHV)\t\t+= fvhv.o\n")?;
    }
    Ok(())
}

/// Every `CONFIG_X=y` / `# CONFIG_X is not set` line of the fragments must survive olddefconfig;
/// otherwise a dependency is missing and we'd silently boot a different kernel than intended.
fn check_config(final_cfg: &Path, fragments: &[&Path]) -> Result<()> {
    let fin = fs::read_to_string(final_cfg)?;
    let mut bad = vec![];
    // later fragments override earlier ones: only the last request per symbol must be honoured
    let mut want: Vec<(String, String)> = vec![];
    for f in fragments {
        for l in fs::read_to_string(f)?.lines() {
            let l = l.trim();
            let sym = if let Some(r) = l.strip_prefix("# ") {
                r.split_whitespace().next().unwrap_or("")
            } else {
                l.split('=').next().unwrap_or("")
            };
            if !sym.starts_with("CONFIG_") {
                continue;
            }
            // `CONFIG_X=n` is the merge_config spelling of "not set"
            let norm = if l.ends_with("=n") {
                format!("# {sym} is not set")
            } else {
                l.to_string()
            };
            want.retain(|(s, _)| s != sym);
            want.push((sym.to_string(), norm));
        }
    }
    for (sym, l) in &want {
        // a symbol whose dependencies are off is absent from .config: that is also "not set"
        let unset_absent =
            l.starts_with("# ") && !fin.lines().any(|x| x.starts_with(&format!("{sym}=")));
        if !unset_absent && !fin.lines().any(|x| x == l) {
            bad.push(l.clone());
        }
    }
    if !bad.is_empty() {
        println!(
            "WARNING: {} requested config lines were not honoured:",
            bad.len()
        );
        for b in &bad {
            println!("  {b}");
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ initramfs (cpio newc)
pub struct Entry<'a> {
    pub path: &'a str,
    pub mode: u32,
    pub rdev: (u32, u32),
    pub data: &'a [u8],
}

pub fn cpio_newc(entries: &[Entry]) -> Vec<u8> {
    let mut out = vec![];
    let mut ino = 1u32;
    let mut put = |e: &Entry, out: &mut Vec<u8>| {
        let name = format!("{}\0", e.path);
        let hdr = format!(
            "070701{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}",
            ino,
            e.mode,
            0,
            0,
            1,
            0,
            e.data.len(),
            0,
            0,
            e.rdev.0,
            e.rdev.1,
            name.len(),
            0
        );
        ino += 1;
        out.extend_from_slice(hdr.as_bytes());
        out.extend_from_slice(name.as_bytes());
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        out.extend_from_slice(e.data);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    };
    for e in entries {
        put(e, &mut out);
    }
    put(
        &Entry {
            path: "TRAILER!!!",
            mode: 0,
            rdev: (0, 0),
            data: &[],
        },
        &mut out,
    );
    out
}

/// A directory tree as a cpio (newc): directories, regular files (executable bit kept) and symlinks,
/// plus the console and null device nodes the kernel needs before `/init` runs.
pub fn pack_dir(dir: &Path) -> Result<Vec<u8>> {
    use std::os::unix::fs::PermissionsExt;
    struct Item {
        path: String,
        mode: u32,
        rdev: (u32, u32),
        data: Vec<u8>,
    }
    fn walk(base: &Path, rel: &Path, out: &mut Vec<Item>) -> Result<()> {
        let mut names: Vec<_> = fs::read_dir(base.join(rel))?
            .map(|e| e.map(|e| e.file_name()))
            .collect::<std::io::Result<_>>()?;
        names.sort();
        for n in names {
            let r = rel.join(&n);
            let full = base.join(&r);
            let md = fs::symlink_metadata(&full)?;
            let path = r.to_string_lossy().into_owned();
            if md.file_type().is_symlink() {
                let t = fs::read_link(&full)?;
                out.push(Item {
                    path,
                    mode: 0o120777,
                    rdev: (0, 0),
                    data: t.to_string_lossy().into_owned().into_bytes(),
                });
            } else if md.is_dir() {
                out.push(Item {
                    path,
                    mode: 0o040755,
                    rdev: (0, 0),
                    data: vec![],
                });
                walk(base, &r, out)?;
            } else {
                let x = md.permissions().mode() & 0o111 != 0;
                out.push(Item {
                    path,
                    mode: if x { 0o100755 } else { 0o100644 },
                    rdev: (0, 0),
                    data: fs::read(&full)?,
                });
            }
        }
        Ok(())
    }
    let mut items = vec![];
    walk(dir, Path::new(""), &mut items)?;
    // device nodes (dev/ is staged as an empty directory)
    items.push(Item {
        path: "dev/console".into(),
        mode: 0o020600,
        rdev: (5, 1),
        data: vec![],
    });
    items.push(Item {
        path: "dev/null".into(),
        mode: 0o020666,
        rdev: (1, 3),
        data: vec![],
    });
    let entries: Vec<Entry> = items
        .iter()
        .map(|i| Entry {
            path: &i.path,
            mode: i.mode,
            rdev: i.rdev,
            data: &i.data,
        })
        .collect();
    Ok(cpio_newc(&entries))
}

/// Management VM initramfs (busybox, fvctl, nft + its shared libraries, an image store with the
/// worker kernels and the caller's extra images `x.mgmt_images`, the caller's extra files `x.mgmt_files`,
/// ADR-023): `out/mgmt-initramfs.cpio`. `/usr/bin/busybox` must be the
/// statically linked build (Debian/Ubuntu `busybox-static`); `nft` is optional.
pub fn mgmt_initramfs(x: &crate::Extras) -> Result<()> {
    let bb = fs::read("/usr/bin/busybox")
        .context("busybox-static is required for the management initramfs")?;
    let init = include_str!("../../guest/mgmt/init.sh").as_bytes().to_vec();
    let dhcp = include_str!("../../guest/mgmt/udhcpc.script")
        .as_bytes()
        .to_vec();
    let run = include_str!("../../guest/mgmt/mgmt-run.sh")
        .as_bytes()
        .to_vec();

    // fvctl (static musl): the package `fvctl-daemon`, whose binary is the command line of the crate `fvctl` plus
    // `daemon`. Its file is `fvctl-daemon` (the package `fvctl` has a binary `fvctl` in the same target directory);
    // the initramfs installs it as `/bin/fvctl` (ADR-057).
    sh_public(&[
        "build",
        "--release",
        "-p",
        "fvctl-daemon",
        "--bin",
        "fvctl-daemon",
        "--target",
        "x86_64-unknown-linux-musl",
    ])?;
    let fvctl_path = target_dir().join("x86_64-unknown-linux-musl/release/fvctl-daemon");
    let stripped = fvctl_path.with_extension("stripped");
    fs::copy(&fvctl_path, &stripped)?;
    let _ = Command::new("strip").arg(&stripped).status();
    let fvctl = fs::read(&stripped)?;

    // (path, mode, data)
    let mut files: Vec<(String, u32, Vec<u8>)> = vec![
        ("bin/busybox".into(), 0o100755, bb),
        ("bin/fvctl".into(), 0o100755, fvctl),
        ("etc/udhcpc.script".into(), 0o100755, dhcp),
        ("etc/mgmt-run".into(), 0o100755, run),
        ("init".into(), 0o100755, init),
    ];
    // nftables with the shared libraries it needs (dynamic binary from the host)
    if let Ok(out) = Command::new("ldd").arg("/usr/sbin/nft").output() {
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        files.push(("sbin/nft".into(), 0o100755, fs::read("/usr/sbin/nft")?));
        for l in text.lines() {
            let path = l
                .split("=>")
                .nth(1)
                .unwrap_or(l)
                .split_whitespace()
                .next()
                .unwrap_or("");
            if path.starts_with('/') && Path::new(path).exists() {
                let real = fs::canonicalize(path)?;
                // keep the path the loader looks for (the symlink name), contents of the target
                files.push((
                    path.trim_start_matches('/').to_string(),
                    0o100755,
                    fs::read(&real)?,
                ));
            }
        }
        if Path::new("/lib64/ld-linux-x86-64.so.2").exists() {
            files.push((
                "lib64/ld-linux-x86-64.so.2".into(),
                0o100755,
                fs::read("/lib64/ld-linux-x86-64.so.2")?,
            ));
        }
    } else {
        println!("WARNING: ldd/nft missing, management initramfs has no NAT");
    }
    // image store for fvctl
    // the worker kernels, plus the caller's extra files from `out/` (a worker initramfs)
    for src in ["worker-bzImage", "worker-vmlinux"]
        .iter()
        .chain(x.mgmt_images.iter())
    {
        if let Ok(d) = fs::read(out_dir().join(src)) {
            files.push((format!("images/{src}"), 0o100644, d));
        }
    }
    // the caller's files (e.g. scripts for the extension point /etc/mgmt-run.d of `mgmt-run.sh`)
    for (dest, src) in x.mgmt_files {
        let p = root().join(src);
        let d = fs::read(&p).with_context(|| format!("read {}", p.display()))?;
        files.push((dest.to_string(), 0o100755, d));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    files.dedup_by(|a, b| a.0 == b.0);

    // directories first
    let mut dirs: Vec<String> = [
        "bin", "sbin", "usr", "usr/bin", "usr/sbin", "etc", "dev", "proc", "sys", "tmp", "var",
        "var/run", "images", "root",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    for (p, _, _) in &files {
        let mut cur = String::new();
        let parts: Vec<&str> = p.split('/').collect();
        for part in &parts[..parts.len() - 1] {
            if !cur.is_empty() {
                cur.push('/');
            }
            cur += part;
            if !dirs.contains(&cur) {
                dirs.push(cur.clone());
            }
        }
    }
    dirs.sort();
    let mut entries: Vec<Entry> = dirs
        .iter()
        .map(|d| Entry {
            path: d,
            mode: 0o040755,
            rdev: (0, 0),
            data: &[],
        })
        .collect();
    entries.push(Entry {
        path: "dev/console",
        mode: 0o020600,
        rdev: (5, 1),
        data: &[],
    });
    entries.push(Entry {
        path: "dev/null",
        mode: 0o020666,
        rdev: (1, 3),
        data: &[],
    });
    for (p, m, d) in &files {
        entries.push(Entry {
            path: p,
            mode: *m,
            rdev: (0, 0),
            data: d,
        });
    }
    let cpio = cpio_newc(&entries);
    // xz-compressed: the kernel unpacks it itself (CONFIG_RD_XZ) and the image shrinks from ~30 MB
    // (mostly the two worker kernels in /images) to ~9 MB. CRC32 and a 4 MiB dictionary are what the
    // kernel's decoder wants (no CRC64/SHA, dictionary allocated from the guest's RAM).
    let raw = out_dir().join("mgmt-initramfs.cpio.raw");
    let packed = out_dir().join("mgmt-initramfs.cpio");
    fs::write(&raw, &cpio)?;
    let st = Command::new("xz")
        .args(["--check=crc32", "--lzma2=preset=6,dict=4MiB", "-c"])
        .arg(&raw)
        .stdout(fs::File::create(&packed)?)
        .status()
        .context("xz (package xz-utils) is needed to pack the management initramfs")?;
    if !st.success() {
        bail!("xz failed: {st}");
    }
    fs::remove_file(&raw)?;
    println!(
        "mgmt initramfs: {} bytes cpio, {} bytes xz ({} files)",
        cpio.len(),
        fs::metadata(&packed)?.len(),
        files.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpio_layout() {
        let c = cpio_newc(&[Entry {
            path: "init",
            mode: 0o100755,
            rdev: (0, 0),
            data: b"abc",
        }]);
        assert!(c.starts_with(b"070701"));
        assert_eq!(c.len() % 4, 0);
        // trailer present
        assert!(c.windows(10).any(|w| w == b"TRAILER!!!"));
        // header is 110 bytes, name "init\0" padded to 4 => data starts at 116
        assert_eq!(&c[116..119], b"abc");
    }
}
