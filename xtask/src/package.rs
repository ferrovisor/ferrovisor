//! `cargo xtask package-check`: what `cargo package` would put into the two published crates (ADR-058).
//!
//! For `ferrovisor` and `fvctl` it runs `cargo package --list --offline --allow-dirty` and checks that
//! - every listed file is matched by the manifest's `include` list (or is one of the files cargo always adds),
//! - `README.md` and `LICENSE` are in the package, and `LICENSE` is identical to the repository's,
//! - the manifest has the fields crates.io wants (`description`, `license`, `readme`, `keywords` (at most five),
//!   `categories`, `rust-version`, `include`), and a path dependency on the other published crate has a `version`.
//!
//! If `cargo package --list` fails (for `fvctl` while `ferrovisor` is not on crates.io, cargo may need the index) the
//! message is printed and the file list is made from the `include` patterns and the files on disk instead; the
//! manifest checks run either way. `repository`, `homepage` and `documentation` are reported as still to be set.
use crate::build;
use anyhow::{bail, Context, Result};
use std::path::Path;
use std::process::Command;

/// The published packages.
pub const PACKAGES: &[&str] = &["ferrovisor", "fvctl"];

/// Files `cargo package` adds whatever `include` says.
const ALWAYS: &[&str] = &[
    "Cargo.toml",
    "Cargo.toml.orig",
    "Cargo.lock",
    ".cargo_vcs_info.json",
];

/// Does `pattern` (`a/b/**/*.rs`, `*.md`, or a plain path) match `path`? Supports the forms the manifests use: a
/// literal path, `dir/**/*.ext`, `dir/*.ext`.
pub fn matches(pattern: &str, path: &str) -> bool {
    if let Some((dir, rest)) = pattern.split_once("/**/") {
        let Some(ext) = rest.strip_prefix('*') else {
            return false;
        };
        return path.starts_with(&format!("{dir}/")) && path.ends_with(ext);
    }
    if let Some((dir, file)) = pattern.rsplit_once('/') {
        if let Some(ext) = file.strip_prefix('*') {
            return path
                .strip_prefix(&format!("{dir}/"))
                .is_some_and(|r| !r.contains('/') && r.ends_with(ext));
        }
        return pattern == path;
    }
    if let Some(ext) = pattern.strip_prefix('*') {
        return !path.contains('/') && path.ends_with(ext);
    }
    pattern == path
}

/// Listed files that no `include` pattern covers and cargo does not add itself.
pub fn stray(files: &[String], include: &[String]) -> Vec<String> {
    files
        .iter()
        .filter(|f| !ALWAYS.contains(&f.as_str()) && !include.iter().any(|p| matches(p, f)))
        .cloned()
        .collect()
}

/// The files of `dir` that the `include` patterns select (what cargo would list, without cargo's own additions).
pub fn walk(dir: &Path, include: &[String]) -> Result<Vec<String>> {
    fn rec(base: &Path, d: &Path, out: &mut Vec<String>) -> Result<()> {
        for e in std::fs::read_dir(d)? {
            let p = e?.path();
            if p.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            if p.is_dir() {
                rec(base, &p, out)?;
            } else {
                out.push(p.strip_prefix(base)?.to_string_lossy().replace('\\', "/"));
            }
        }
        Ok(())
    }
    let mut all = vec![];
    rec(dir, dir, &mut all)?;
    let mut v: Vec<String> = all
        .into_iter()
        .filter(|f| include.iter().any(|p| matches(p, f)))
        .collect();
    v.sort();
    Ok(v)
}

/// Problems of a manifest (the text of `Cargo.toml`) for crates.io; `others` are the published crates it may name.
pub fn manifest_problems(toml_text: &str, others: &[&str]) -> Vec<String> {
    let mut p = vec![];
    let Ok(doc) = toml_text.parse::<toml::Table>() else {
        return vec!["Cargo.toml does not parse".into()];
    };
    let pkg = doc.get("package").and_then(|v| v.as_table());
    let Some(pkg) = pkg else {
        return vec!["no [package]".into()];
    };
    for f in ["description", "license", "readme", "rust-version"] {
        if pkg
            .get(f)
            .and_then(|v| v.as_str())
            .is_none_or(str::is_empty)
        {
            p.push(format!("package.{f} is missing"));
        }
    }
    match pkg.get("keywords").and_then(|v| v.as_array()) {
        Some(k) if !k.is_empty() && k.len() <= 5 => {}
        _ => p.push("package.keywords must have 1 to 5 entries".into()),
    }
    if pkg
        .get("categories")
        .and_then(|v| v.as_array())
        .is_none_or(|c| c.is_empty() || c.len() > 5)
    {
        p.push("package.categories must have 1 to 5 entries".into());
    }
    if pkg
        .get("include")
        .and_then(|v| v.as_array())
        .is_none_or(|c| c.is_empty())
    {
        p.push("package.include is missing".into());
    }
    if pkg.get("publish").and_then(|v| v.as_bool()) == Some(false) {
        p.push("package.publish = false on a published crate".into());
    }
    for sect in ["dependencies", "build-dependencies", "dev-dependencies"] {
        let Some(deps) = doc.get(sect).and_then(|v| v.as_table()) else {
            continue;
        };
        for (name, d) in deps {
            let Some(t) = d.as_table() else { continue };
            if t.contains_key("path") && !t.contains_key("version") {
                p.push(format!(
                    "{sect}.{name}: a path dependency needs a `version` for crates.io"
                ));
            }
            if t.contains_key("path") && !others.contains(&name.as_str()) {
                p.push(format!(
                    "{sect}.{name}: a path dependency on a crate that is not published"
                ));
            }
        }
    }
    p
}

/// Fields the user must still set once the public repository exists.
pub fn missing_links(toml_text: &str) -> Vec<&'static str> {
    let Ok(doc) = toml_text.parse::<toml::Table>() else {
        return vec![];
    };
    let pkg = doc.get("package").and_then(|v| v.as_table());
    ["repository", "homepage", "documentation"]
        .into_iter()
        .filter(|f| pkg.is_none_or(|p| !p.contains_key(*f)))
        .collect()
}

fn include_list(toml_text: &str) -> Vec<String> {
    toml_text
        .parse::<toml::Table>()
        .ok()
        .and_then(|d| {
            d.get("package")?.get("include")?.as_array().map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
        })
        .unwrap_or_default()
}

/// Run the check; prints the file lists.
pub fn run() -> Result<()> {
    let root = build::public_root();
    let licence = std::fs::read(root.join("LICENSE")).context("LICENSE of the repository")?;
    let mut problems: Vec<String> = vec![];
    let mut links: Vec<String> = vec![];
    for name in PACKAGES {
        let dir = root.join(name);
        let text = std::fs::read_to_string(dir.join("Cargo.toml"))
            .with_context(|| format!("{name}/Cargo.toml"))?;
        let include = include_list(&text);
        for m in manifest_problems(&text, PACKAGES) {
            problems.push(format!("{name}: {m}"));
        }
        for f in missing_links(&text) {
            links.push(format!("{name}: {f}"));
        }
        let out = Command::new("cargo")
            .args([
                "package",
                "--list",
                "--offline",
                "--allow-dirty",
                "--manifest-path",
            ])
            .arg(root.join("Cargo.toml"))
            .args(["-p", name])
            .output()
            .context("run cargo")?;
        let files: Vec<String> = if out.status.success() {
            let mut v: Vec<String> = String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(String::from)
                .collect();
            v.sort();
            println!(
                "package-check: {name}: `cargo package --list` ({} files)",
                v.len()
            );
            v
        } else {
            println!(
                "package-check: {name}: `cargo package --list --offline` failed, checking against the include list instead.\ncargo said: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
            let mut v = walk(&dir, &include)?;
            v.extend(["Cargo.toml".to_string()]);
            v.sort();
            println!(
                "package-check: {name}: files selected by `include` ({} files)",
                v.len()
            );
            v
        };
        for f in &files {
            println!("  {name}/{f}");
        }
        for f in stray(&files, &include) {
            problems.push(format!(
                "{name}: `{f}` is in the package but not in the include list"
            ));
        }
        for must in ["README.md", "LICENSE"] {
            if !files.iter().any(|f| f == must) {
                problems.push(format!("{name}: {must} is not in the package"));
            }
        }
        match std::fs::read(dir.join("LICENSE")) {
            Ok(l) if l == licence => {}
            Ok(_) => problems.push(format!(
                "{name}: LICENSE differs from the repository's LICENSE"
            )),
            Err(_) => problems.push(format!("{name}: LICENSE is missing")),
        }
        if !files.iter().any(|f| f.starts_with("src/")) {
            problems.push(format!("{name}: no sources in the package"));
        }
    }
    if !links.is_empty() {
        println!(
            "package-check: still to set once the public repository exists: {}",
            links.join(", ")
        );
    }
    if !problems.is_empty() {
        for p in &problems {
            eprintln!("package-check: {p}");
        }
        bail!("{} packaging problem(s)", problems.len());
    }
    println!("package-check: OK ({})", PACKAGES.join(", "));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns() {
        assert!(matches("src/**/*.rs", "src/lib.rs"));
        assert!(matches("src/**/*.rs", "src/install/mod.rs"));
        assert!(!matches("src/**/*.rs", "src/data.txt"));
        assert!(!matches("src/**/*.rs", "tests/src/a.rs"));
        assert!(matches("README.md", "README.md") && !matches("README.md", "docs/README.md"));
        assert!(matches("*.md", "README.md") && !matches("*.md", "a/README.md"));
        assert!(matches("docs/*.md", "docs/a.md") && !matches("docs/*.md", "docs/x/a.md"));
    }

    #[test]
    fn stray_files_are_found() {
        let inc: Vec<String> = ["src/**/*.rs", "README.md", "LICENSE"]
            .map(String::from)
            .to_vec();
        let files: Vec<String> = [
            "Cargo.toml",
            "Cargo.lock",
            "LICENSE",
            "README.md",
            "src/lib.rs",
            "tests/data/x.txt",
            "notes.txt",
        ]
        .map(String::from)
        .to_vec();
        assert_eq!(stray(&files, &inc), ["tests/data/x.txt", "notes.txt"]);
    }

    #[test]
    fn manifest_rules() {
        let good = r#"
[package]
name = "a"
description = "d"
license = "AGPL-3.0-only"
readme = "README.md"
rust-version = "1.99.1"
keywords = ["a", "b"]
categories = ["command-line-utilities"]
include = ["src/**/*.rs"]
[dependencies]
b = { path = "../b", version = "0.1.0" }
serde = "1"
"#;
        assert!(manifest_problems(good, &["a", "b"]).is_empty());
        assert_eq!(
            missing_links(good),
            ["repository", "homepage", "documentation"]
        );
        let bad = good
            .replace(
                "keywords = [\"a\", \"b\"]",
                "keywords = [\"1\",\"2\",\"3\",\"4\",\"5\",\"6\"]",
            )
            .replace(", version = \"0.1.0\"", "")
            .replace("rust-version = \"1.99.1\"\n", "");
        let p = manifest_problems(&bad, &["a"]);
        assert_eq!(p.len(), 4, "{p:?}");
        assert!(p.iter().any(|m| m.contains("not published")));
    }

    #[test]
    fn walk_follows_the_include_list() {
        let d = std::env::temp_dir().join(format!("fv-walk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("src/x")).unwrap();
        std::fs::create_dir_all(d.join("tests")).unwrap();
        for f in [
            "src/lib.rs",
            "src/x/a.rs",
            "src/notes.txt",
            "tests/t.rs",
            "README.md",
            "LICENSE",
            "Cargo.toml",
        ] {
            std::fs::write(d.join(f), "x").unwrap();
        }
        let inc: Vec<String> = ["src/**/*.rs", "README.md", "LICENSE"]
            .map(String::from)
            .to_vec();
        assert_eq!(
            walk(&d, &inc).unwrap(),
            ["LICENSE", "README.md", "src/lib.rs", "src/x/a.rs"]
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
