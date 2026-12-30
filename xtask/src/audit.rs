//! `cargo xtask unsafe-audit`: list every `unsafe` block / fn / impl in the workspace, check that
//! each has a `SAFETY:` justification, that the crates that must stay unsafe-free are, and
//! (re)generate `docs/unsafe-audit.md`.

use crate::{build, Extras};
use anyhow::{bail, Result};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Block,
    Fn,
    Impl,
    Trait,
}

#[derive(Debug, Clone)]
pub struct Site {
    pub file: String,
    pub line: usize,
    pub kind: Kind,
    pub justified: bool,
}

/// Crates whose code must contain no `unsafe` at all (device models, parsers, pure logic).
pub const UNSAFE_FREE: &[&str] = &[
    "ferrovisor/",
    "crates/fv-devices",
    "crates/fv-net",
    "crates/fv-exec",
    "crates/fv-boot",
    "crates/fv-block",
    "crates/fv-drivers",
    "crates/fv-vmx",
    "crates/fv-mm",
    "fvctl/",
    "mgmt/fvctl-daemon/src/api.rs",
    "mgmt/fvctl-daemon/src/http.rs",
];

/// Documented exceptions inside otherwise unsafe-free areas.
const ALLOWED: &[&str] = &[];

#[derive(Clone, Copy, PartialEq)]
enum Tok {
    Ident,
    Punct(u8),
}

/// A crude Rust lexer: yields `(token, text, line)` for identifiers and punctuation, skipping
/// comments, strings, chars and lifetimes. Also returns, per line, whether it carries a comment
/// and the comment text.
type Lexed = (Vec<(Tok, String, usize)>, BTreeMap<usize, String>);

fn lex(src: &str) -> Lexed {
    let b = src.as_bytes();
    let (mut i, mut line) = (0usize, 1usize);
    let mut toks = vec![];
    let mut comments: BTreeMap<usize, String> = BTreeMap::new();
    while i < b.len() {
        let c = b[i];
        if c == b'\n' {
            line += 1;
            i += 1;
        } else if c.is_ascii_whitespace() {
            i += 1;
        } else if c == b'/' && b.get(i + 1) == Some(&b'/') {
            let s = i;
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            comments.entry(line).or_default().push_str(&src[s..i]);
        } else if c == b'/' && b.get(i + 1) == Some(&b'*') {
            let mut depth = 1;
            let start_line = line;
            let s = i;
            i += 2;
            while i < b.len() && depth > 0 {
                if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if b[i] == b'*' && b.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    if b[i] == b'\n' {
                        line += 1;
                    }
                    i += 1;
                }
            }
            comments
                .entry(start_line)
                .or_default()
                .push_str(&src[s..i.min(b.len())]);
        } else if c == b'"' || (c == b'r' && matches!(b.get(i + 1), Some(b'"') | Some(b'#'))) {
            // string or raw string
            let mut j = i;
            let mut hashes = 0;
            let raw = c == b'r';
            if raw {
                j += 1;
                while b.get(j) == Some(&b'#') {
                    hashes += 1;
                    j += 1;
                }
                if b.get(j) != Some(&b'"') {
                    // just an identifier starting with r
                    let s = i;
                    while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                        i += 1;
                    }
                    toks.push((Tok::Ident, src[s..i].to_string(), line));
                    continue;
                }
            }
            j += 1;
            loop {
                if j >= b.len() {
                    break;
                }
                if b[j] == b'\n' {
                    line += 1;
                }
                if !raw && b[j] == b'\\' {
                    j += 2;
                    continue;
                }
                if b[j] == b'"' {
                    let mut k = 0;
                    while k < hashes && b.get(j + 1 + k) == Some(&b'#') {
                        k += 1;
                    }
                    if k == hashes {
                        j += 1 + hashes;
                        break;
                    }
                }
                j += 1;
            }
            i = j;
        } else if c == b'\'' {
            // char literal or lifetime
            if b.get(i + 1) == Some(&b'\\') {
                let mut j = i + 2;
                while j < b.len() && b[j] != b'\'' {
                    j += 1;
                }
                i = j + 1;
            } else if b.get(i + 2) == Some(&b'\'') {
                i += 3;
            } else {
                i += 1; // lifetime tick
            }
        } else if c.is_ascii_alphabetic() || c == b'_' {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            toks.push((Tok::Ident, src[s..i].to_string(), line));
        } else if c.is_ascii_digit() {
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
        } else {
            toks.push((Tok::Punct(c), (c as char).to_string(), line));
            i += 1;
        }
    }
    (toks, comments)
}

/// Find all unsafe sites of one source file.
pub fn scan_source(file: &str, src: &str) -> Vec<Site> {
    let (toks, comments) = lex(src);
    let lines: Vec<&str> = src.lines().collect();
    let mut out = vec![];
    for (n, (t, text, line)) in toks.iter().enumerate() {
        if *t != Tok::Ident || text != "unsafe" {
            continue;
        }
        let next = toks.get(n + 1);
        let kind = match next {
            Some((Tok::Punct(b'{'), ..)) => Kind::Block,
            Some((Tok::Ident, k, _)) if k == "fn" => Kind::Fn,
            Some((Tok::Ident, k, _)) if k == "impl" => Kind::Impl,
            Some((Tok::Ident, k, _)) if k == "trait" => Kind::Trait,
            Some((Tok::Ident, k, _)) if k == "extern" => Kind::Fn,
            _ => continue,
        };
        let has = |l: usize| comments.get(&l).is_some_and(|c| c.contains("SAFETY"));
        let doc_safety = |l: usize| {
            comments
                .get(&l)
                .is_some_and(|c| c.contains("# Safety") || c.contains("SAFETY"))
        };
        let mut justified = false;
        match kind {
            Kind::Block | Kind::Impl => {
                // same line, or the contiguous comment lines right above, or the first lines inside
                justified |= has(*line);
                let mut l = line - 1;
                while l >= 1
                    && (comments.contains_key(&l)
                        || lines
                            .get(l - 1)
                            .is_some_and(|s| s.trim().is_empty() && false))
                {
                    justified |= has(l);
                    l -= 1;
                }
                // statements like `let x = unsafe { .. }` spanning lines: look two lines up as well
                for d in 1..=3usize {
                    if *line > d {
                        justified |= has(line - d);
                    }
                }
                // first comment inside the block
                for d in 1..=2usize {
                    justified |= has(line + d);
                }
            }
            Kind::Fn | Kind::Trait => {
                let mut l = line - 1;
                while l >= 1
                    && (comments.contains_key(&l)
                        || lines
                            .get(l - 1)
                            .is_some_and(|s| s.trim_start().starts_with("#[")))
                {
                    justified |= doc_safety(l);
                    l -= 1;
                }
                justified |= doc_safety(*line);
            }
        }
        out.push(Site {
            file: file.to_string(),
            line: *line,
            kind,
            justified,
        });
    }
    out
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().to_string();
        if p.is_dir() {
            if matches!(name.as_str(), "target" | ".git" | "guest" | "node_modules") {
                continue;
            }
            walk(&p, out);
        } else if name.ends_with(".rs") && name != "build.rs" {
            out.push(p);
        }
    }
}

/// Scan the directories of this tree plus `x.audit_dirs` (relative to the work root); `x.audit_why` adds
/// lines to the generated "where the unsafe code lives" list. Files are named relative to their root.
/// `write` regenerates `docs/unsafe-audit.md` of this tree; only this tree's own binary may do that
/// (the document lists this tree's code only), so it is refused when the work root is elsewhere.
pub fn run(write: bool, x: &Extras) -> Result<()> {
    let public = build::public_root();
    if write && build::roots().is_split() {
        bail!("docs/unsafe-audit.md belongs to the public tree: run `cargo xtask unsafe-audit --write` there");
    }
    let mut files = vec![];
    for d in [
        "ferrovisor",
        "fvctl",
        "hv",
        "crates",
        "mgmt",
        "guest",
        "xtask",
        "fuzz",
    ] {
        walk(&public.join(d), &mut files);
    }
    let mut extra = vec![];
    for d in x.audit_dirs {
        walk(&build::root().join(d), &mut extra);
    }
    files.sort();
    extra.sort();
    let mut sites = vec![];
    for (base, list) in [(public.clone(), &files), (build::root(), &extra)] {
        for f in list {
            let rel = f.strip_prefix(&base)?.to_string_lossy().to_string();
            let src = std::fs::read_to_string(f)?;
            sites.extend(scan_source(&rel, &src));
        }
    }
    let missing: Vec<&Site> = sites.iter().filter(|s| !s.justified).collect();
    let forbidden: Vec<&Site> = sites
        .iter()
        .filter(|s| {
            UNSAFE_FREE.iter().any(|p| s.file.starts_with(p))
                && !ALLOWED.iter().any(|a| s.file == *a)
        })
        .collect();

    // per-file summary
    let mut per: BTreeMap<&str, (usize, usize, usize)> = BTreeMap::new();
    for s in &sites {
        let e = per.entry(s.file.as_str()).or_default();
        match s.kind {
            Kind::Block => e.0 += 1,
            Kind::Fn | Kind::Trait => e.1 += 1,
            Kind::Impl => e.2 += 1,
        }
    }
    let total: usize = sites.len();
    println!("unsafe sites: {total} in {} files", per.len());
    for (f, (b, n, i)) in &per {
        println!("  {f}: {b} blocks, {n} fns, {i} impls");
    }
    if write {
        let mut md = String::from("# Unsafe audit\n\nGenerated by `cargo xtask unsafe-audit --write`; the check (without `--write`) fails if a site\nlacks a `SAFETY:` comment (or a `# Safety` doc section for `unsafe fn`) or if a crate that must stay\nunsafe-free contains any.\n\n");
        md += &format!(
            "**{} unsafe sites** in {} files; {} without justification; {} in unsafe-free areas.\n\n",
            total,
            per.len(),
            missing.len(),
            forbidden.len()
        );
        md += "## Policy\n- `#![no_std]` hypervisor; `unsafe` only in small named functions with a `// SAFETY:` comment.\n- No `unsafe` in device models, parsers, page-table builders and the API layer. Unsafe-free areas:\n";
        for p in UNSAFE_FREE {
            md += &format!("  - `{p}`\n");
        }
        md += "\n## Where the unsafe code lives (and why)\n";
        let why = [
            ("crates/fv-arch", "CPU instructions: MSRs, control registers, port I/O, CPUID, TSC, atomics-based locks, APIC registers"),
            ("crates/fv-log", "port-I/O backed UART sink"),
            ("crates/fv-hypercall", "the `VMCALL` wrapper for userspace (feature `std`), nothing else"),
            ("hv/src/virt/vm/", "VMCS access, guest MSR bitmap, per-vCPU state; every site calls a hardware primitive"),
            ("hv/src/virt/vmx.rs", "VMXON/VMCLEAR/VMPTRLD/INVEPT, the VM-entry assembly"),
            ("hv/src/platform/vtd.rs", "volatile VT-d register and table access"),
            ("hv/src/platform/nvme.rs", "volatile NVMe register / queue access, DMA buffers"),
            ("hv/src/mm/mem.rs", "page-table root, identity-mapped table memory, heap claim"),
            ("hv/src/mm/guestmem.rs", "copies to/from guest RAM blocks and copy-on-write frames"),
            ("hv/src/arch/xstate.rs", "XSAVE/XRSTOR, XSETBV, MSR switching"),
            ("hv/src/platform/passthrough.rs", "interrupt masking helper, MSI-X table writes"),
            ("hv/src/arch/{smp,traps,apic,time,percpu}.rs", "AP bring-up, IDT/ISR assembly, APIC and timer registers, per-CPU data"),
            ("hv/src/platform/pci.rs, hv/src/arch/acpi.rs", "ECAM and firmware table reads"),
            ("mgmt/*", "raw Linux syscalls and VMCALL in the guest-side tools"),
        ];
        for (p, w) in why.iter().chain(x.audit_why) {
            md += &format!("- `{p}` — {w}\n");
        }
        md += "\n## Per-file counts\n\n| file | blocks | fns | impls |\n|---|---:|---:|---:|\n";
        for (f, (b, n, i)) in &per {
            md += &format!("| `{f}` | {b} | {n} | {i} |\n");
        }
        std::fs::write(public.join("docs/unsafe-audit.md"), md)?;
        println!("wrote docs/unsafe-audit.md");
    }
    for s in &missing {
        println!("MISSING SAFETY: {}:{} ({:?})", s.file, s.line, s.kind);
    }
    for s in &forbidden {
        println!("UNSAFE IN SAFE AREA: {}:{} ({:?})", s.file, s.line, s.kind);
    }
    if !missing.is_empty() || !forbidden.is_empty() {
        bail!(
            "{} unjustified unsafe site(s), {} in unsafe-free areas",
            missing.len(),
            forbidden.len()
        );
    }
    println!("OK: every unsafe site is justified, unsafe-free crates are free of unsafe");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_and_classifies_sites() {
        let src = r#"
// SAFETY: fine
unsafe { x() }
let s = "unsafe { not code }"; // unsafe { also not }
/* unsafe { nope } */
fn a() {
    unsafe { y() } // no justification
}
/// # Safety
/// caller checks
pub unsafe fn f() {}
pub unsafe fn g() {}
unsafe impl Send for T {}
let c = 'u'; let l: &'static str = r"unsafe { raw }";
#![forbid(unsafe_code)]
"#;
        let v = scan_source("t.rs", src);
        let kinds: Vec<_> = v
            .iter()
            .map(|s| (s.line, s.kind.clone(), s.justified))
            .collect();
        assert_eq!(
            kinds,
            vec![
                (3, Kind::Block, true),
                (7, Kind::Block, false),
                (11, Kind::Fn, true),
                (12, Kind::Fn, false),
                (13, Kind::Impl, false),
            ]
        );
    }
}
