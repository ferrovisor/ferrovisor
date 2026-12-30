//! Speculation audit of the hypervisor image (ADR-039): the release PE (what
//! goes on hardware) must not contain jump tables, i.e. register-indirect `jmp` built from a
//! table load indexed by a (possibly guest-chosen) value. Indirect calls through vtables remain
//! and are covered by IBRS in the host's IA32_SPEC_CTRL; they are reported, not limited.
use crate::build;
use anyhow::{bail, Context, Result};
use std::process::Command;

/// Register-indirect jumps that are not jump tables (hand-written asm, a few compiler tail
/// calls). A jump-table regression adds ~100.
const MAX_REG_JMP: usize = 16;

pub fn run() -> Result<()> {
    // the configuration cargo applies is the work root's (it runs there); this tree's must have it too
    for root in [build::root(), build::public_root()] {
        let cfg = std::fs::read_to_string(root.join(".cargo/config.toml"))?;
        if !cfg.contains("min-jump-table-entries") {
            bail!(
                "{}/.cargo/config.toml lost the jump-table setting for x86_64-unknown-uefi",
                root.display()
            );
        }
    }
    // the production image's build (`-p hv`, no test code, no debug info, its payloads), so the
    // cache is shared with `build --production`
    let st = build::cargo_public(&[
        "build",
        "-p",
        "hv",
        "--target",
        "x86_64-unknown-uefi",
        "--release",
    ])
    .env("CARGO_PROFILE_RELEASE_DEBUG", "0")
    .env("FV_PAYLOADS", build::PROD_PAYLOADS)
    .status()?;
    if !st.success() {
        bail!("release build failed: {st}");
    }
    audit(&build::target_dir().join("x86_64-unknown-uefi/release/hv.efi"))
}

/// Disassemble `efi` and count register-indirect jumps (the production image is audited too).
pub fn audit(efi: &std::path::Path) -> Result<()> {
    let sysroot = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()?;
    let sysroot = String::from_utf8(sysroot.stdout)?.trim().to_string();
    let objdump = std::path::Path::new(&sysroot)
        .join("lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-objdump");
    let out = Command::new(&objdump)
        .args(["-d", "--no-show-raw-insn"])
        .arg(efi)
        .output()
        .with_context(|| format!("{} (rustup component llvm-tools)", objdump.display()))?;
    if !out.status.success() {
        bail!("llvm-objdump failed");
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let (mut reg_jmp, mut mem_jmp, mut calls) = (0usize, 0usize, 0usize);
    for l in text.lines() {
        let l = l.trim_start();
        let Some(ins) = l.split_once(':').map(|(_, r)| r.trim()) else {
            continue;
        };
        if let Some(t) = ins.strip_prefix("jmpq").or_else(|| ins.strip_prefix("jmp")) {
            match t.trim().strip_prefix('*') {
                Some(op) if op.starts_with('%') => reg_jmp += 1,
                Some(_) => mem_jmp += 1,
                None => {}
            }
        } else if let Some(t) = ins
            .strip_prefix("callq")
            .or_else(|| ins.strip_prefix("call"))
        {
            calls += t.trim().starts_with('*') as usize;
        }
    }
    println!(
        "spec-audit: register-indirect jmp {reg_jmp} (limit {MAX_REG_JMP}), memory-indirect jmp {mem_jmp}, indirect call {calls}"
    );
    if reg_jmp > MAX_REG_JMP {
        bail!("{reg_jmp} register-indirect jumps: jump tables are back (see ADR-039)");
    }
    Ok(())
}
