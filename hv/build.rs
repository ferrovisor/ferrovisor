use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    // The revision in the boot banner. `cargo xtask` passes it as FV_GIT_SHA (with `-dirty` for uncommitted
    // changes), so cargo rebuilds exactly when it changes; watching `.git/HEAD` missed new commits on the
    // same branch and never fired in a submodule. Without the variable (plain `cargo build`): ask git once,
    // then the tracked file `REVISION` of a tree that was exported without its git directory, then "unknown".
    println!("cargo:rerun-if-env-changed=FV_GIT_SHA");
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    // only when it exists: cargo treats a watched file that is missing as always changed
    if manifest_dir.join("../REVISION").exists() {
        println!("cargo:rerun-if-changed=../REVISION");
    }
    let sha = std::env::var("FV_GIT_SHA")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            Command::new("git")
                .args(["rev-parse", "--short=10", "HEAD"])
                .current_dir(&manifest_dir)
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        })
        .or_else(|| std::fs::read_to_string(manifest_dir.join("../REVISION")).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
        .unwrap_or_else(|| "unknown".into());
    println!("cargo:rustc-env=FV_GIT_SHA={sha}");

    // Guest payloads (kernel, initramfs) built by `cargo xtask guest-kernel` are embedded
    // into the hypervisor image (ADR-004). Missing files become empty slices.
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let dir = std::env::var("FV_GUEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| manifest.join("../target/guest/out"));
    println!("cargo:rerun-if-env-changed=FV_GUEST_DIR");
    // FV_PAYLOADS=file1,file2,...: embed only these files (hardware images carry what their scenario
    // needs; empty = none). Unset = everything (QEMU tests, development).
    println!("cargo:rerun-if-env-changed=FV_PAYLOADS");
    let only: Option<Vec<String>> = std::env::var("FV_PAYLOADS").ok().map(|v| {
        v.split(',')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect()
    });
    let mut src = String::new();
    for (name, file) in [
        ("WORKER_KERNEL", "worker-bzImage"),
        ("TEST_INITRAMFS", "test-initramfs.cpio"),
        ("WORKER_VMLINUX", "worker-vmlinux"),
        ("MGMT_VMLINUX", "mgmt-vmlinux"),
        ("MGMT_KERNEL", "mgmt-bzImage"),
        ("MGMT_INITRAMFS", "mgmt-initramfs.cpio"),
        ("TEST_EROFS", "test-disk.erofs"),
        ("TEST_EXT4", "test-ext4.img"),
    ] {
        let p = dir.join(file);
        println!("cargo:rerun-if-changed={}", p.display());
        if p.exists() && only.as_ref().is_none_or(|o| o.iter().any(|f| f == file)) {
            let abs = std::fs::canonicalize(&p).unwrap();
            src += &format!(
                "pub static {name}: &[u8] = include_bytes!({:?});\n",
                abs.display().to_string()
            );
        } else {
            src += &format!("pub static {name}: &[u8] = &[];\n");
        }
    }
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    std::fs::write(Path::new(&out).join("payloads.rs"), src).unwrap();
}
