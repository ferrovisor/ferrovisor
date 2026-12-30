//! The first guest (`cargo xtask guest-image`, docs/11-first-guest.md): a small initramfs with busybox and an
//! SSH server (dropbear), for the worker kernel `cargo xtask guest-kernel` builds. Output: `target/guest/out/hello.cpio`.

use crate::build::public_root;
use crate::guest::{guest_dir, out_dir, pack_dir, run, sha256_of};
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Deserialize)]
struct Version {
    version: String,
    url: String,
    sha256: String,
}

/// How root may log in to the guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Login {
    /// Public key(s), one per line as in `authorized_keys`; no password login.
    Keys(String),
    /// A generated password (shown to the user once).
    Password(String),
}

/// The contents of a public key file, if it is one: `authorized_keys` lines. Refuses a private key (a classic
/// mistake: `--ssh-key ~/.ssh/id_ed25519`) and anything that has no key line.
pub fn check_public_keys(text: &str, name: &str) -> Result<String> {
    if text.contains("PRIVATE KEY") {
        bail!("{name} is a private key; give the public key file (the one ending in .pub)");
    }
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    let is_key = |l: &&str| {
        let t = l.split_whitespace().next().unwrap_or("");
        t.starts_with("ssh-") || t.starts_with("ecdsa-") || t.starts_with("sk-")
    };
    if lines.is_empty() || !lines.iter().all(is_key) {
        bail!("{name} has no public key in `authorized_keys` format (ssh-ed25519 AAAA... comment)");
    }
    Ok(lines.join("\n") + "\n")
}

/// 16 characters without look-alikes, from the kernel's random numbers.
pub fn random_password() -> Result<String> {
    const A: &[u8] = b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut b = [0u8; 16];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut b))
        .context("read /dev/urandom")?;
    // 57 letters: reject the top of the byte range so every letter is equally likely
    let mut out = String::new();
    let mut i = 0;
    while out.len() < 16 {
        if i == b.len() {
            return random_password();
        }
        if usize::from(b[i]) < A.len() * 4 {
            out.push(A[usize::from(b[i]) % A.len()] as char);
        }
        i += 1;
    }
    Ok(out)
}

/// `$6$` hash of a password (host `openssl passwd`; the password goes through stdin, never through an argument list).
fn hash_password(pw: &str) -> Result<String> {
    let mut c = Command::new("openssl")
        .args(["passwd", "-6", "-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context(
            "`openssl` is needed to set the root password (apt install openssl), or use --ssh-key",
        )?;
    c.stdin
        .take()
        .context("openssl stdin")?
        .write_all(format!("{pw}\n").as_bytes())?;
    let out = c.wait_with_output()?;
    let h = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() || !h.starts_with("$6$") {
        bail!("openssl passwd failed");
    }
    Ok(h)
}

/// `/etc/passwd` of the guest: root only; with a password login its hash, otherwise a locked account (keys still work).
pub fn passwd_file(hash: Option<&str>) -> String {
    format!("root:{}:0:0:root:/root:/bin/sh\n", hash.unwrap_or("*"))
}

/// Arguments of dropbear: host keys are made on the first connection (`-R`), log to the console (`-E`), and
/// with keys only no password login (`-s`).
pub fn dropbear_args(login: &Login) -> &'static str {
    match login {
        Login::Keys(_) => "-R -E -s",
        Login::Password(_) => "-R -E",
    }
}

/// Download, verify and build dropbear (static, against musl or else the host's C library, only the server); cached in `target/guest/`.
fn build_dropbear() -> Result<PathBuf> {
    let v: Version = toml::from_str(&fs::read_to_string(
        public_root().join("guest/dropbear/version.toml"),
    )?)?;
    let gd = guest_dir();
    fs::create_dir_all(&gd)?;
    let bin = gd.join(format!("dropbear-{}.bin", v.version));
    if bin.exists() {
        return Ok(bin);
    }
    for (tool, pkg) in [("make", "make"), ("curl", "curl"), ("bzip2", "bzip2")] {
        if Command::new("which")
            .arg(tool)
            .output()
            .map(|o| !o.status.success())
            .unwrap_or(true)
        {
            bail!("`{tool}` is needed to build dropbear (apt install {pkg})");
        }
    }
    let tar = gd.join(format!("dropbear-{}.tar.bz2", v.version));
    if !tar.exists() || sha256_of(&tar)? != v.sha256 {
        println!("downloading {}", v.url);
        run(Command::new("curl")
            .args(["-fL", "--retry", "3", "-o"])
            .arg(&tar)
            .arg(&v.url))?;
        let got = sha256_of(&tar)?;
        if got != v.sha256 {
            let _ = fs::remove_file(&tar);
            bail!("dropbear download has sha256 {got}, expected {}", v.sha256);
        }
    }
    let src = gd.join(format!("dropbear-{}", v.version));
    // musl first (a small static binary); where its crypt() is not found, the host's C library with its static libcrypt
    let compilers: Vec<String> = match std::env::var("FV_DROPBEAR_CC") {
        Ok(c) => vec![c],
        Err(_) => vec!["musl-gcc".into(), "gcc".into()],
    };
    let mut why = Vec::new();
    for cc in &compilers {
        if Command::new("which")
            .arg(cc)
            .output()
            .map(|o| !o.status.success())
            .unwrap_or(true)
        {
            why.push(format!("{cc}: not installed"));
            continue;
        }
        let _ = fs::remove_dir_all(&src);
        run(Command::new("tar").arg("xjf").arg(&tar).arg("-C").arg(&gd))?;
        run(Command::new("./configure")
            .current_dir(&src)
            .env("CC", cc)
            .args(DROPBEAR_CONFIGURE))?;
        // configure only warns when crypt() is missing, and the build then stops on an #error: look first
        let cfg = fs::read_to_string(src.join("config.h")).unwrap_or_default();
        if !cfg.contains("#define HAVE_CRYPT 1") {
            why.push(format!(
                "{cc}: no crypt() (see {})",
                src.join("config.log").display()
            ));
            continue;
        }
        run(Command::new("make")
            .current_dir(&src)
            .args(["-j4", "PROGRAMS=dropbear", "STATIC=1"]))?;
        run(Command::new("strip")
            .arg("-o")
            .arg(&bin)
            .arg(src.join("dropbear")))?;
        let _ = fs::remove_dir_all(&src);
        return Ok(bin);
    }
    bail!(
        "dropbear needs crypt() for password login and no compiler had it: {}. \
         Install `libcrypt-dev` (apt install libcrypt-dev musl-tools) and try again.",
        why.join("; ")
    )
}

/// `./configure` options of the SSH server: static, only what a guest needs.
const DROPBEAR_CONFIGURE: [&str; 11] = [
    "--enable-static",
    "--disable-zlib",
    "--disable-pam",
    "--disable-lastlog",
    "--disable-utmp",
    "--disable-utmpx",
    "--disable-wtmp",
    "--disable-wtmpx",
    "--disable-pututline",
    "--disable-pututxline",
    "--host=x86_64-linux",
];

/// Stage the guest's file tree in `root` (an empty directory).
pub fn stage(root: &Path, busybox: &[u8], dropbear: &[u8], login: &Login) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    for d in [
        "bin",
        "dev",
        "proc",
        "sys",
        "tmp",
        "run",
        "root/.ssh",
        "etc/dropbear",
    ] {
        fs::create_dir_all(root.join(d))?;
    }
    let put = |rel: &str, data: &[u8], mode: u32| -> Result<()> {
        let p = root.join(rel);
        fs::write(&p, data)?;
        fs::set_permissions(&p, fs::Permissions::from_mode(mode))?;
        Ok(())
    };
    put("bin/busybox", busybox, 0o755)?;
    put("bin/dropbear", dropbear, 0o755)?;
    put(
        "init",
        include_str!("../../guest/hello/init.sh").as_bytes(),
        0o755,
    )?;
    let hash = match login {
        Login::Password(pw) => Some(hash_password(pw)?),
        Login::Keys(_) => None,
    };
    put("etc/passwd", passwd_file(hash.as_deref()).as_bytes(), 0o644)?;
    put("etc/group", b"root:x:0:\n", 0o644)?;
    put("etc/shells", b"/bin/sh\n", 0o644)?;
    put("etc/dropbear.args", dropbear_args(login).as_bytes(), 0o644)?;
    if let Login::Keys(k) = login {
        put("root/.ssh/authorized_keys", k.as_bytes(), 0o644)?;
    }
    Ok(())
}

/// `cargo xtask guest-image`: build `out/hello.cpio`. Returns the generated password, if there is one.
pub fn guest_image(ssh_key: Option<&Path>) -> Result<Option<String>> {
    let busybox = fs::read("/usr/bin/busybox").context(
        "busybox-static is needed (apt install busybox-static): /usr/bin/busybox must be the static build",
    )?;
    let login = match ssh_key {
        Some(p) => {
            let t = fs::read_to_string(p).with_context(|| format!("read {}", p.display()))?;
            Login::Keys(check_public_keys(&t, &p.display().to_string())?)
        }
        None => Login::Password(random_password()?),
    };
    let dropbear = fs::read(build_dropbear()?)?;
    let root = guest_dir().join("hello-root");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root)?;
    stage(&root, &busybox, &dropbear, &login)?;
    fs::create_dir_all(out_dir())?;
    let out = out_dir().join("hello.cpio");
    fs::write(&out, pack_dir(&root)?)?;
    let _ = fs::remove_dir_all(&root);
    println!("first guest initramfs: {}", out.display());
    Ok(match login {
        Login::Password(p) => Some(p),
        Login::Keys(_) => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_keys_are_checked() {
        let k = "ssh-ed25519 AAAAC3Nza me@host\n";
        assert_eq!(check_public_keys(k, "k").unwrap(), k);
        assert_eq!(
            check_public_keys("# c\n\nssh-rsa AAAA x\necdsa-sha2-nistp256 BBBB y\n", "k").unwrap(),
            "ssh-rsa AAAA x\necdsa-sha2-nistp256 BBBB y\n"
        );
        for bad in [
            "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n",
            "",
            "hello world\n",
            "ssh-ed25519 AAAA\nnonsense\n",
        ] {
            assert!(check_public_keys(bad, "k").is_err(), "{bad:?}");
        }
        assert!(
            check_public_keys("-----BEGIN OPENSSH PRIVATE KEY-----", "k")
                .unwrap_err()
                .to_string()
                .contains("private key")
        );
    }

    #[test]
    fn passwords_are_random_and_readable() {
        let (a, b) = (random_password().unwrap(), random_password().unwrap());
        assert_eq!((a.len(), b.len()), (16, 16));
        assert_ne!(a, b);
        assert!(a
            .chars()
            .all(|c| c.is_ascii_alphanumeric() && !"0O1lI".contains(c)));
    }

    #[test]
    fn login_decides_passwd_and_dropbear_flags() {
        assert_eq!(passwd_file(None), "root:*:0:0:root:/root:/bin/sh\n");
        assert_eq!(
            passwd_file(Some("$6$x$y")),
            "root:$6$x$y:0:0:root:/root:/bin/sh\n"
        );
        assert_eq!(dropbear_args(&Login::Keys("k".into())), "-R -E -s");
        assert_eq!(dropbear_args(&Login::Password("p".into())), "-R -E");
    }

    #[test]
    fn the_staged_tree_has_what_init_needs() {
        let d = std::env::temp_dir().join(format!("fv-hello-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let login = Login::Keys("ssh-ed25519 AAAA me\n".into());
        stage(&d, b"bb", b"db", &login).unwrap();
        for f in [
            "init",
            "bin/busybox",
            "bin/dropbear",
            "etc/passwd",
            "etc/shells",
            "etc/dropbear.args",
            "root/.ssh/authorized_keys",
        ] {
            assert!(d.join(f).is_file(), "{f}");
        }
        assert!(d.join("etc/dropbear").is_dir() && d.join("dev").is_dir());
        assert_eq!(
            fs::read_to_string(d.join("etc/dropbear.args")).unwrap(),
            "-R -E -s"
        );
        let cpio = pack_dir(&d).unwrap();
        assert!(cpio.starts_with(b"070701") && cpio.windows(5).any(|w| w == b"init\0"));
        let _ = fs::remove_dir_all(&d);
    }
}
