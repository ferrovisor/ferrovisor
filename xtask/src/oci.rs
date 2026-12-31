//! A container image as a guest initramfs (`cargo xtask oci-image`, docs/11-first-guest.md): the layers of a local
//! `docker save` / OCI image tarball (or OCI layout directory) are unpacked in order, a static busybox and an `/init`
//! that runs the image's entrypoint are added, and the tree is packed as a cpio for `fvctl image put`.
//! No registry, no container runtime. Ownership becomes root and modes are reduced to 0755/0644 (what `pack_dir` keeps);
//! device nodes, fifos and extended attributes are skipped.

use crate::build::{sh_public, target_dir};
use crate::guest::{guest_dir, out_dir, pack_dir};
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

/// The hypervisor's limit for one image object (`IMG_CREATE`).
pub const IMAGE_MAX: u64 = 1 << 30;

/// What `docker run` would start: the image's configuration.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Config {
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub env: Vec<String>,
    pub workdir: String,
    pub user: String,
}

fn strings(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// The `config` object of an image configuration JSON (`Entrypoint`, `Cmd`, `Env`, `WorkingDir`, `User`).
pub fn parse_config(json: &str) -> Result<Config> {
    let v: Value = serde_json::from_str(json).context("image configuration is not JSON")?;
    let c = v.get("config").unwrap_or(&Value::Null);
    if let Some(a) = v.get("architecture").and_then(Value::as_str) {
        if a != "amd64" {
            bail!("the image is for `{a}`, Ferrovisor runs x86_64 (amd64) guests");
        }
    }
    Ok(Config {
        entrypoint: strings(c, "Entrypoint"),
        cmd: strings(c, "Cmd"),
        env: strings(c, "Env"),
        workdir: c
            .get("WorkingDir")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        user: c
            .get("User")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
    })
}

/// A normal relative path: no `..`, no root, no empty path.
pub fn rel_path(p: &Path) -> Result<PathBuf> {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::Normal(n) => out.push(n),
            Component::CurDir => {}
            _ => bail!("path {} leaves the image's root", p.display()),
        }
    }
    Ok(out)
}

/// `rel` below `root` with every symbolic link on the way followed as a container runtime would: inside `root`, an
/// absolute target starts at `root`. A layer that has a link `evil -> /` and then a file `evil/etc/x` therefore writes
/// `root/etc/x`, never the host's `/etc/x`. The last component is followed only with `follow_last` (a directory to
/// write into); an entry's own name is not (a link is replaced, not followed).
pub fn resolve(root: &Path, rel: &Path, follow_last: bool) -> Result<PathBuf> {
    let mut stack: Vec<OsString> = Vec::new();
    let mut queue: Vec<OsString> = rel
        .components()
        .rev()
        .map(|c| c.as_os_str().to_owned())
        .collect();
    let mut hops = 0;
    while let Some(n) = queue.pop() {
        if n == "." || n.is_empty() {
            continue;
        }
        if n == ".." {
            stack.pop();
            continue;
        }
        let last = queue.is_empty();
        let here = stack
            .iter()
            .fold(root.to_path_buf(), |p, s| p.join(s))
            .join(&n);
        match fs::symlink_metadata(&here) {
            Ok(m) if m.file_type().is_symlink() && (follow_last || !last) => {
                hops += 1;
                if hops > 40 {
                    bail!("too many symbolic links in {}", rel.display());
                }
                let t = fs::read_link(&here)?;
                if t.has_root() {
                    stack.clear();
                }
                queue.extend(t.components().rev().map(|c| match c {
                    Component::RootDir => OsString::new(),
                    c => c.as_os_str().to_owned(),
                }));
            }
            _ => stack.push(n),
        }
    }
    Ok(stack.iter().fold(root.to_path_buf(), |p, s| p.join(s)))
}

fn remove_any(p: &Path) -> Result<()> {
    match fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => fs::remove_dir_all(p)?,
        Ok(_) => fs::remove_file(p)?,
        Err(_) => {}
    }
    Ok(())
}

/// Apply one layer (an uncompressed tar file) to `root`: whiteouts first (`.wh.NAME` deletes NAME of the lower
/// layers, `.wh..wh..opq` empties the directory), then the entries of this layer.
pub fn apply_layer(tar_file: &Path, root: &Path) -> Result<()> {
    // pass 1: deletions, which concern the lower layers only
    let mut ar = tar::Archive::new(fs::File::open(tar_file)?);
    for e in ar.entries()? {
        let e = e?;
        let path = rel_path(&e.path()?)?;
        let (Some(name), Some(parent)) = (path.file_name().and_then(|n| n.to_str()), path.parent())
        else {
            continue;
        };
        if name == ".wh..wh..opq" {
            let dir = resolve(root, parent, true)?;
            if let Ok(rd) = fs::read_dir(&dir) {
                for c in rd {
                    remove_any(&c?.path())?;
                }
            }
        } else if let Some(victim) = name.strip_prefix(".wh.") {
            remove_any(&resolve(root, &parent.join(victim), false)?)?;
        }
    }
    // pass 2: the entries
    use std::os::unix::fs::PermissionsExt;
    let mut ar = tar::Archive::new(fs::File::open(tar_file)?);
    for e in ar.entries()? {
        let mut e = e?;
        let path = rel_path(&e.path()?)?;
        let Some(name) = path.file_name().map(|n| n.to_owned()) else {
            continue; // the root itself
        };
        if name.to_string_lossy().starts_with(".wh.") {
            continue;
        }
        let parent = resolve(root, path.parent().unwrap_or(Path::new("")), true)?;
        fs::create_dir_all(&parent)?;
        let dest = parent.join(&name);
        let ty = e.header().entry_type();
        if ty.is_dir() {
            if !fs::symlink_metadata(&dest)
                .map(|m| m.is_dir())
                .unwrap_or(false)
            {
                remove_any(&dest)?;
                fs::create_dir(&dest)?;
            }
        } else if ty.is_file() {
            remove_any(&dest)?;
            let exec = e.header().mode().unwrap_or(0o644) & 0o111 != 0;
            let mut f = fs::File::create(&dest)?;
            std::io::copy(&mut e, &mut f)?;
            fs::set_permissions(
                &dest,
                fs::Permissions::from_mode(if exec { 0o755 } else { 0o644 }),
            )?;
        } else if ty.is_symlink() {
            let t = e
                .link_name()?
                .context("symbolic link without a target")?
                .into_owned();
            remove_any(&dest)?;
            std::os::unix::fs::symlink(t, &dest)?;
        } else if ty.is_hard_link() {
            let t = rel_path(&e.link_name()?.context("hard link without a target")?)?;
            let src = resolve(root, t.parent().unwrap_or(Path::new("")), true)?
                .join(t.file_name().context("hard link target")?);
            remove_any(&dest)?;
            fs::copy(&src, &dest).with_context(|| format!("hard link to {}", t.display()))?;
        }
        // device nodes, fifos, extended headers: skipped
    }
    Ok(())
}

/// `src` as an uncompressed tar in `dst`: gzip and zstd layers go through the host tools.
fn decompress(src: &Path, dst: &Path) -> Result<()> {
    let mut magic = [0u8; 4];
    let n = fs::File::open(src)?.read(&mut magic)?;
    let tool = match &magic[..n.min(4)] {
        [0x1f, 0x8b, ..] => Some(("gzip", "gzip")),
        [0x28, 0xb5, 0x2f, 0xfd] => Some(("zstd", "zstd")),
        _ => None,
    };
    match tool {
        None => {
            fs::copy(src, dst)?;
        }
        Some((cmd, pkg)) => {
            let out = fs::File::create(dst)?;
            let st = Command::new(cmd)
                .arg("-dc")
                .arg(src)
                .stdout(out)
                .status()
                .with_context(|| {
                    format!("`{cmd}` is needed for this image's layers (apt install {pkg})")
                })?;
            if !st.success() {
                bail!("{cmd} could not unpack {}", src.display());
            }
        }
    }
    Ok(())
}

/// The layers (files, bottom first) and the configuration of an image in `dir` (an unpacked `docker save` or OCI layout).
pub fn read_image(dir: &Path) -> Result<(Vec<PathBuf>, Config)> {
    let json = |p: &Path| -> Result<Value> {
        Ok(serde_json::from_str(
            &fs::read_to_string(p).with_context(|| format!("read {}", p.display()))?,
        )?)
    };
    let file = |rel: &str| -> Result<PathBuf> { Ok(dir.join(rel_path(Path::new(rel))?)) };
    let blob = |digest: &str| -> Result<PathBuf> {
        let (alg, hex) = digest.split_once(':').context("bad digest")?;
        file(&format!("blobs/{alg}/{hex}"))
    };
    if dir.join("manifest.json").exists() {
        // docker save
        let m = json(&dir.join("manifest.json"))?;
        let first = m.get(0).context("manifest.json has no image")?;
        if m.as_array().map(|a| a.len()).unwrap_or(0) > 1 {
            bail!("the archive holds several images; save one (docker save IMAGE -o file.tar)");
        }
        let cfg = fs::read_to_string(file(first["Config"].as_str().context("Config")?)?)?;
        let layers = first["Layers"]
            .as_array()
            .context("Layers")?
            .iter()
            .map(|l| file(l.as_str().unwrap_or("")))
            .collect::<Result<Vec<_>>>()?;
        return Ok((layers, parse_config(&cfg)?));
    }
    if dir.join("index.json").exists() {
        // OCI layout: index -> manifest (possibly through an index of platforms)
        let mut m = json(&dir.join("index.json"))?;
        for _ in 0..3 {
            if m.get("layers").is_some() {
                break;
            }
            let list = m["manifests"]
                .as_array()
                .context("index.json has no manifests")?;
            let pick = list
                .iter()
                .find(|d| {
                    d["platform"]["architecture"] == "amd64" && d["platform"]["os"] == "linux"
                })
                .or(if list.len() == 1 { list.first() } else { None })
                .context("no linux/amd64 image in the index; save a single-platform image")?;
            m = json(&blob(pick["digest"].as_str().context("digest")?)?)?;
        }
        let cfg = fs::read_to_string(blob(
            m["config"]["digest"].as_str().context("config digest")?,
        )?)?;
        let layers = m["layers"]
            .as_array()
            .context("layers")?
            .iter()
            .map(|l| blob(l["digest"].as_str().unwrap_or("")))
            .collect::<Result<Vec<_>>>()?;
        return Ok((layers, parse_config(&cfg)?));
    }
    bail!("neither manifest.json (docker save) nor index.json (OCI layout) found: not a container image archive")
}

/// Unpack a plain tar file (the outer archive) into an empty `dir`, with the same path rules as the layers.
fn unpack_outer(tar_file: &Path, dir: &Path) -> Result<()> {
    apply_layer(tar_file, dir)
}

fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// `docker run` semantics: `--entrypoint` replaces the image's, arguments replace its `Cmd`.
pub fn command_of(c: &Config, entrypoint: Option<&str>, cmd: &[String]) -> Vec<String> {
    let ep = match entrypoint {
        Some(e) => vec![e.to_string()],
        None => c.entrypoint.clone(),
    };
    let cmd = if !cmd.is_empty() {
        cmd.to_vec()
    } else if entrypoint.is_some() {
        Vec::new() // docker: an overridden entrypoint drops the image's Cmd
    } else {
        c.cmd.clone()
    };
    ep.into_iter().chain(cmd).collect()
}

/// `/init`: mount the pseudo file systems, set the image's environment and working directory, run the command as a
/// child (init must not exit), report its status and stay alive so the console stays readable.
pub fn init_script(c: &Config, argv: &[String]) -> String {
    let mut s = String::from(
        "#!/.fv/busybox sh\nB=/.fv/busybox\n\
         $B mount -t proc proc /proc\n$B mount -t sysfs sysfs /sys\n$B mount -t devtmpfs devtmpfs /dev 2>/dev/null\n\
         $B mkdir -p /dev/pts /dev/shm /tmp /run\n\
         $B ln -sf /proc/self/fd /dev/fd; $B ln -sf /proc/self/fd/0 /dev/stdin; $B ln -sf /proc/self/fd/1 /dev/stdout; $B ln -sf /proc/self/fd/2 /dev/stderr\n\
         $B mount -t tmpfs tmpfs /dev/shm\n$B mount -t devpts devpts /dev/pts\n$B mount -t tmpfs tmpfs /tmp\n$B mount -t tmpfs tmpfs /run\n\
         $B ip link set lo up\n\
         export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root TERM=linux\n",
    );
    for e in &c.env {
        s.push_str(&format!("export {}\n", quote(e)));
    }
    if !c.workdir.is_empty() {
        s.push_str(&format!("cd {} 2>/dev/null || cd /\n", quote(&c.workdir)));
    }
    if !c.user.is_empty() && c.user != "root" && c.user != "0" {
        s.push_str(&format!(
            "echo {}\n",
            quote(&format!(
                "FV-GUEST-WARN: image user {} ignored, running as root",
                c.user
            ))
        ));
    }
    s.push_str("echo \"FV-GUEST-HELLO: container image on Ferrovisor (kernel $($B uname -r))\"\n");
    if argv.is_empty() {
        s.push_str(
            "echo \"FV-GUEST-EXIT: the image has no Entrypoint or Cmd (give one after --)\"\n",
        );
    } else {
        let line: Vec<String> = argv.iter().map(|a| quote(a)).collect();
        s.push_str(&format!(
            "{}\nrc=$?\necho \"FV-GUEST-EXIT: status $rc\"\n",
            line.join(" ")
        ));
    }
    s.push_str("while true; do $B sleep 3600; done\n");
    s
}

/// `/.fv/defaults` of a sandbox image: environment and directory for the agent (ADR-061).
pub fn agent_defaults(c: &Config) -> Result<Vec<u8>> {
    let env = c.env.iter().map(String::as_bytes);
    let mut out = Vec::new();
    fv_exec::Message::Exec(fv_exec::Exec {
        cwd: c.workdir.as_bytes(),
        // an entry without a value means nothing to a command
        env: env
            .filter(|e| e.iter().skip(1).any(|&b| b == b'='))
            .collect(),
        ..fv_exec::Exec::default()
    })
    .encode(&mut out)
    .map_err(|e| anyhow::anyhow!("the image's environment cannot be used: {e:?}"))?;
    Ok(out)
}

/// The guest agent, static against musl.
fn build_agent() -> Result<Vec<u8>> {
    let target = "x86_64-unknown-linux-musl";
    let p = "fv-guest-agent";
    sh_public(&["build", "--release", "-p", p, "--target", target])?;
    let bin = target_dir().join(target).join("release").join(p);
    let stripped = bin.with_extension("stripped");
    fs::copy(&bin, &stripped)?;
    let _ = Command::new("strip").arg(&stripped).status();
    Ok(fs::read(&stripped)?)
}

/// RAM (MiB) a guest needs for an initramfs of `bytes`: the kernel unpacks it next to its own copy (twice the size),
/// plus the kernel, the init and what the image runs, rounded up to 64 MiB. Too little shows up as odd errors
/// (`nginx: not found` for a binary that exists), not as a clear out-of-memory message.
pub fn suggested_mem_mib(bytes: u64) -> u64 {
    let mib = bytes.div_ceil(1 << 20);
    (2 * mib + 192).div_ceil(64) * 64
}

pub struct Options {
    pub image: PathBuf,
    pub out: Option<PathBuf>,
    pub entrypoint: Option<String>,
    pub cmd: Vec<String>,
    /// a sandbox image: the guest agent is `/init` and runs what the API asks for, not the image's command
    pub agent: bool,
}

/// `cargo xtask sandbox-image`: `out/hello-sandbox.cpio`, the guest of `ferrovisor try`: busybox and the guest agent.
pub fn hello_sandbox() -> Result<PathBuf> {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let busybox = crate::thirdparty::busybox()?;
    let root = guest_dir().join("hello-sandbox-root");
    let _ = fs::remove_dir_all(&root);
    for d in [
        "bin", "dev", "etc", "proc", "root", "run", "sys", "tmp", ".fv",
    ] {
        fs::create_dir_all(root.join(d))?;
    }
    for (name, data) in [
        ("init", build_agent()?),
        ("bin/busybox", fs::read(&busybox)?),
    ] {
        fs::write(root.join(name), data)?;
        fs::set_permissions(root.join(name), fs::Permissions::from_mode(0o755))?;
    }
    let list = Command::new(&busybox).arg("--list").output()?;
    for applet in String::from_utf8(list.stdout)?.lines() {
        if applet != "busybox" {
            symlink("busybox", root.join("bin").join(applet))?;
        }
    }
    fs::write(root.join("etc/passwd"), "root:*:0:0:root:/root:/bin/sh\n")?;
    fs::write(root.join("etc/group"), "root:x:0:\n")?;
    let config =
        parse_config(r#"{"config":{"Env":["PATH=/bin","HOME=/root"],"WorkingDir":"/root"}}"#)?;
    fs::write(root.join(".fv/defaults"), agent_defaults(&config)?)?;
    let out = out_dir().join("hello-sandbox.cpio");
    fs::create_dir_all(out_dir())?;
    fs::write(&out, pack_dir(&root)?)?;
    let _ = fs::remove_dir_all(&root);
    Ok(out)
}

/// `cargo xtask oci-image`: returns the output file.
pub fn convert(o: &Options) -> Result<PathBuf> {
    // the init, and what it needs next to it
    let tool = if o.agent {
        if o.entrypoint.is_some() || !o.cmd.is_empty() {
            bail!("--agent runs commands on request: it takes no --entrypoint and no command");
        }
        build_agent()?
    } else {
        fs::read(crate::thirdparty::busybox()?)?
    };
    let work = guest_dir().join(format!("oci-work-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work)?;
    let r = (|| -> Result<(PathBuf, u64)> {
        let src = if o.image.is_dir() {
            o.image.clone()
        } else {
            let d = work.join("image");
            fs::create_dir_all(&d)?;
            unpack_outer(&o.image, &d)?;
            d
        };
        let (layers, config) = read_image(&src)?;
        let root = work.join("root");
        fs::create_dir_all(&root)?;
        for (i, l) in layers.iter().enumerate() {
            println!("layer {}/{}", i + 1, layers.len());
            let plain = work.join(format!("layer{i}.tar"));
            decompress(l, &plain)?;
            apply_layer(&plain, &root)?;
            fs::remove_file(&plain)?;
        }
        // our own files: the agent, or busybox for the init script (the image may have no shell) and that script
        use std::os::unix::fs::PermissionsExt;
        let executable = |p: &Path, data: &[u8]| -> Result<()> {
            fs::write(p, data)?;
            Ok(fs::set_permissions(p, fs::Permissions::from_mode(0o755))?)
        };
        let fv = resolve(&root, Path::new(".fv"), false)?;
        remove_any(&fv)?;
        fs::create_dir_all(&fv)?;
        let init = resolve(&root, Path::new("init"), false)?;
        remove_any(&init)?;
        if o.agent {
            executable(&init, &tool)?;
            fs::write(fv.join("defaults"), agent_defaults(&config)?)?;
        } else {
            executable(&fv.join("busybox"), &tool)?;
            let argv = command_of(&config, o.entrypoint.as_deref(), &o.cmd);
            executable(&init, init_script(&config, &argv).as_bytes())?;
        }
        for d in ["dev", "proc", "sys", "tmp", "run"] {
            fs::create_dir_all(resolve(&root, Path::new(d), true)?)?;
        }
        let cpio = pack_dir(&root)?;
        let name = o
            .image
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("image")
            .to_string()
            + if o.agent { "-sandbox" } else { "" };
        let out = o
            .out
            .clone()
            .unwrap_or_else(|| out_dir().join(format!("{name}.cpio")));
        if let Some(p) = out.parent() {
            fs::create_dir_all(p)?;
        }
        fs::write(&out, &cpio)?;
        Ok((out, cpio.len() as u64))
    })();
    let _ = fs::remove_dir_all(&work);
    let (out, size) = r?;
    println!(
        "initramfs: {} ({} MiB); create the VM with at least --mem {}",
        out.display(),
        size >> 20,
        suggested_mem_mib(size)
    );
    if size > IMAGE_MAX {
        bail!("the initramfs is {} MiB; the hypervisor holds an image object of at most 1 GiB (use a smaller image)", size >> 20);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_agent_gets_the_images_environment_and_directory() {
        let c = Config {
            env: vec!["PATH=/opt/bin".into(), "BROKEN".into(), "X=".into()],
            workdir: "/app".into(),
            ..Config::default()
        };
        let f = agent_defaults(&c).unwrap();
        let (ty, _) = fv_exec::decode_header(f[..fv_exec::HEADER].try_into().unwrap()).unwrap();
        let m = fv_exec::Message::decode(ty, &f[fv_exec::HEADER..]).unwrap();
        let want = fv_exec::Exec {
            cwd: b"/app",
            env: vec![b"PATH=/opt/bin", b"X="],
            ..Default::default()
        };
        assert_eq!(m, fv_exec::Message::Exec(want));
        assert!(agent_defaults(&Config::default()).is_ok());
    }

    /// A tar entry with any name, even one `tar::Builder` would refuse (`..`, absolute).
    fn raw(
        b: &mut tar::Builder<Vec<u8>>,
        name: &str,
        ty: tar::EntryType,
        link: &str,
        data: &[u8],
        mode: u32,
    ) {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(ty);
        h.set_mode(mode);
        h.set_size(data.len() as u64);
        h.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
        if !link.is_empty() {
            h.as_old_mut().linkname[..link.len()].copy_from_slice(link.as_bytes());
        }
        h.set_cksum();
        b.append(&h, data).unwrap();
    }
    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("fv-oci-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }
    fn layer(d: &Path, name: &str, f: impl FnOnce(&mut tar::Builder<Vec<u8>>)) -> PathBuf {
        let mut b = tar::Builder::new(Vec::new());
        f(&mut b);
        let p = d.join(name);
        fs::write(&p, b.into_inner().unwrap()).unwrap();
        p
    }
    use tar::EntryType as T;

    #[test]
    fn layers_apply_in_order_with_whiteouts() {
        let d = tmp("wh");
        let root = d.join("root");
        fs::create_dir_all(&root).unwrap();
        let l1 = layer(&d, "l1", |b| {
            raw(b, "etc/", T::Directory, "", b"", 0o755);
            raw(b, "etc/a", T::Regular, "", b"one", 0o644);
            raw(b, "etc/b", T::Regular, "", b"b", 0o644);
            raw(b, "var/", T::Directory, "", b"", 0o755);
            raw(b, "var/x", T::Regular, "", b"x", 0o644);
            raw(b, "var/y", T::Regular, "", b"y", 0o644);
            raw(b, "bin/run", T::Regular, "", b"#!", 0o755);
        });
        let l2 = layer(&d, "l2", |b| {
            raw(b, "etc/.wh.b", T::Regular, "", b"", 0o644); // delete etc/b
            raw(b, "etc/a", T::Regular, "", b"two", 0o644); // replace etc/a
            raw(b, "var/.wh..wh..opq", T::Regular, "", b"", 0o644); // empty var/
            raw(b, "var/z", T::Regular, "", b"z", 0o644);
        });
        apply_layer(&l1, &root).unwrap();
        apply_layer(&l2, &root).unwrap();
        assert_eq!(fs::read_to_string(root.join("etc/a")).unwrap(), "two");
        assert!(!root.join("etc/b").exists());
        assert!(!root.join("var/x").exists() && !root.join("var/y").exists());
        assert_eq!(fs::read_to_string(root.join("var/z")).unwrap(), "z");
        assert!(!root.join("etc/.wh.b").exists());
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(root.join("bin/run"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_layer_cannot_write_outside_the_root() {
        let d = tmp("esc");
        let root = d.join("root");
        let outside = d.join("outside");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        for bad in ["../outside/x", "/abs/x", "a/../../outside/x"] {
            let l = layer(&d, "bad", |b| raw(b, bad, T::Regular, "", b"x", 0o644));
            assert!(apply_layer(&l, &root).is_err(), "{bad}");
        }
        // a link to the host's directories, then a file below it: lands inside the root
        let l = layer(&d, "link", |b| {
            raw(
                b,
                "evil",
                T::Symlink,
                &outside.display().to_string(),
                b"",
                0o777,
            );
            raw(b, "evil/pwned", T::Regular, "", b"x", 0o644);
            raw(b, "up", T::Symlink, "../../..", b"", 0o777);
            raw(b, "up/pwned2", T::Regular, "", b"x", 0o644);
            raw(b, "hl", T::Link, "../outside/y", b"", 0o644);
        });
        let r = apply_layer(&l, &root);
        assert!(r.is_err()); // the hard link to ../outside is refused
        assert!(!outside.join("pwned").exists() && !outside.join("pwned2").exists());
        assert!(!d.join("pwned2").exists());
        assert!(root
            .join(outside.strip_prefix("/").unwrap())
            .join("pwned")
            .is_file());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn links_inside_the_root_are_followed_like_a_runtime_does() {
        let d = tmp("lnk");
        let root = d.join("root");
        fs::create_dir_all(&root).unwrap();
        let l = layer(&d, "l", |b| {
            raw(b, "usr/lib/", T::Directory, "", b"", 0o755);
            raw(b, "lib", T::Symlink, "usr/lib", b"", 0o777);
            raw(b, "lib/libc.so", T::Regular, "", b"c", 0o644);
            raw(b, "bin", T::Symlink, "/usr/bin", b"", 0o777);
            raw(b, "bin/tool", T::Regular, "", b"t", 0o755);
            raw(
                b,
                "usr/lib/libc.so.1",
                T::Link,
                "usr/lib/libc.so",
                b"",
                0o644,
            );
        });
        apply_layer(&l, &root).unwrap();
        assert!(root.join("usr/lib/libc.so").is_file());
        assert!(root.join("usr/bin/tool").is_file());
        assert_eq!(fs::read(root.join("usr/lib/libc.so.1")).unwrap(), b"c");
        assert!(fs::symlink_metadata(root.join("lib"))
            .unwrap()
            .file_type()
            .is_symlink());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn config_and_command_follow_docker() {
        let c = parse_config(
            r#"{"architecture":"amd64","config":{"Entrypoint":["/ep","--x"],"Cmd":["serve"],"Env":["A=1","PATH=/bin"],"WorkingDir":"/app","User":"nobody"}}"#,
        )
        .unwrap();
        assert_eq!(c.workdir, "/app");
        assert_eq!(command_of(&c, None, &[]), ["/ep", "--x", "serve"]);
        assert_eq!(command_of(&c, None, &["run".into()]), ["/ep", "--x", "run"]);
        assert_eq!(command_of(&c, Some("/sh"), &[]), ["/sh"]);
        assert!(parse_config(r#"{"architecture":"arm64"}"#).is_err());
        assert_eq!(parse_config("{}").unwrap(), Config::default());
        assert!(parse_config("nope").is_err());
    }

    #[test]
    fn memory_suggestion_covers_the_unpacked_copy() {
        assert_eq!(suggested_mem_mib(0), 192);
        assert_eq!(suggested_mem_mib(62 << 20), 320);
        assert_eq!(suggested_mem_mib((62 << 20) + 1), 320);
        assert!(suggested_mem_mib(500 << 20) >= 1000 + 192);
    }

    #[test]
    fn the_init_script_quotes_and_reports() {
        let c = Config {
            env: vec!["MSG=it's here".into()],
            workdir: "/app".into(),
            user: "nobody".into(),
            ..Config::default()
        };
        let s = init_script(&c, &["/bin/echo".into(), "a b".into(), "x'y".into()]);
        assert!(s.starts_with("#!/.fv/busybox sh\n"));
        assert!(s.contains("export 'MSG=it'\\''s here'\n"));
        assert!(s.contains("cd '/app'"));
        assert!(s.contains("ln -sf /proc/self/fd/2 /dev/stderr"));
        assert!(s.contains("'/bin/echo' 'a b' 'x'\\''y'\nrc=$?"));
        assert!(s.contains("FV-GUEST-WARN") && s.contains("FV-GUEST-EXIT: status"));
        assert!(init_script(&Config::default(), &[]).contains("no Entrypoint or Cmd"));
    }

    #[test]
    fn both_archive_layouts_are_read() {
        let d = tmp("lay");
        let cfg = r#"{"architecture":"amd64","config":{"Cmd":["/x"]}}"#;
        // docker save
        let dk = d.join("dk");
        fs::create_dir_all(dk.join("abc")).unwrap();
        fs::write(dk.join("cfg.json"), cfg).unwrap();
        fs::write(dk.join("abc/layer.tar"), b"").unwrap();
        fs::write(
            dk.join("manifest.json"),
            r#"[{"Config":"cfg.json","Layers":["abc/layer.tar"]}]"#,
        )
        .unwrap();
        let (l, c) = read_image(&dk).unwrap();
        assert_eq!(
            (l, c.cmd),
            (vec![dk.join("abc/layer.tar")], vec!["/x".to_string()])
        );
        // OCI layout through an index of platforms
        let oci = d.join("oci");
        fs::create_dir_all(oci.join("blobs/sha256")).unwrap();
        fs::write(oci.join("blobs/sha256/c0"), cfg).unwrap();
        fs::write(oci.join("blobs/sha256/l0"), b"").unwrap();
        fs::write(
            oci.join("blobs/sha256/m0"),
            r#"{"config":{"digest":"sha256:c0"},"layers":[{"digest":"sha256:l0"}]}"#,
        )
        .unwrap();
        fs::write(
            oci.join("index.json"),
            r#"{"manifests":[{"digest":"sha256:zz","platform":{"architecture":"arm64","os":"linux"}},{"digest":"sha256:m0","platform":{"architecture":"amd64","os":"linux"}}]}"#,
        )
        .unwrap();
        let (l, c) = read_image(&oci).unwrap();
        assert_eq!(
            (l, c.cmd),
            (vec![oci.join("blobs/sha256/l0")], vec!["/x".to_string()])
        );
        assert!(read_image(&d).is_err());
        let _ = fs::remove_dir_all(&d);
    }
}
