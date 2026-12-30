//! `cargo xtask layering`: crates may only depend on crates of a strictly lower layer
//! (docs/04-architecture.md § 14). New crates must be added to `LAYERS`.
use crate::{build, Extras};
use anyhow::{bail, Result};

/// (crate directory name, layer). A dependency must have a lower layer than its dependent.
const LAYERS: &[(&str, u8)] = &[
    ("ferrovisor", 0),
    ("fv-arch", 0),
    ("fv-mm", 0),
    ("fv-block", 0),
    ("fv-net", 0),
    ("fv-hypercall", 0),
    ("fv-exec", 0),
    ("fv-logring", 0),
    ("fv-fbcon", 0),
    ("fv-drivers", 0),
    ("fv-log", 1),
    ("fv-vmx", 1),
    ("fv-boot", 1),
    ("fv-devices", 1),
    ("fv-agent", 1),
    ("fvctl", 1),
    ("fv-agent-linux", 2),
    ("hv", 2),
    ("fv-guest-agent", 3),
    // above the agent: its tests talk to the real one
    ("fvctl-daemon", 4),
];

/// Crates published on crates.io (ADR-056, ADR-057). Everything they use must be on crates.io too: a path dependency
/// (dev-dependencies included) may only name another published crate, and must carry a `version` for crates.io.
const PUBLISHED: &[&str] = &["ferrovisor", "fvctl"];

/// Packages that may be published: every other manifest needs `publish = false` (ADR-058).
pub fn publish_errors(manifests: &[(String, String)]) -> Vec<String> {
    let mut errs = vec![];
    for (name, toml) in manifests {
        let closed = toml.lines().any(|l| {
            let l = l.split('#').next().unwrap_or("").replace(' ', "");
            l == "publish=false"
        });
        let published = PUBLISHED.contains(&name.as_str());
        if !published && !closed {
            errs.push(format!(
                "`{name}` is publishable: only {} may be published, add `publish = false` to its Cargo.toml",
                PUBLISHED.join(" and ")
            ));
        }
        if published && closed {
            errs.push(format!(
                "`{name}` is a published crate but has `publish = false`"
            ));
        }
    }
    errs
}

/// `extra` are the layers of crates outside the public tree (the test crates of a monorepo checkout).
fn layer(name: &str, extra: &[(&str, u8)]) -> Option<u8> {
    LAYERS
        .iter()
        .chain(extra)
        .find(|(n, _)| *n == name)
        .map(|&(_, l)| l)
}

/// Names of path dependencies (`name = { path = ... }`) declared in a Cargo.toml.
pub fn path_deps(toml: &str) -> Vec<String> {
    path_dep_lines(toml).into_iter().map(|(n, _)| n).collect()
}

/// Path dependencies with their whole line.
fn path_dep_lines(toml: &str) -> Vec<(String, &str)> {
    toml.lines()
        .filter(|l| l.contains("path") && l.contains('{'))
        .filter_map(|l| Some((l.split('=').next()?.trim().to_string(), l)))
        .filter(|(n, _)| !n.is_empty() && !n.starts_with('#') && !n.starts_with('['))
        .collect()
}

pub fn check(manifests: &[(String, String)], extra: &[(&str, u8)]) -> Vec<String> {
    let mut errs = vec![];
    for (name, toml) in manifests {
        let Some(l) = layer(name, extra) else {
            errs.push(format!(
                "crate `{name}` is not in xtask/src/layering.rs LAYERS"
            ));
            continue;
        };
        if PUBLISHED.contains(&name.as_str()) {
            for (d, line) in path_dep_lines(toml) {
                if !PUBLISHED.contains(&d.as_str()) {
                    errs.push(format!(
                        "`{name}` is published on crates.io and must not depend on the unpublished `{d}`"
                    ));
                } else if !line.contains("version") {
                    errs.push(format!(
                        "`{name}` is published on crates.io: its path dependency on `{d}` needs a `version`"
                    ));
                }
            }
            continue;
        }
        for d in path_deps(toml) {
            match layer(&d, extra) {
                None => errs.push(format!("`{name}` depends on unknown crate `{d}`")),
                Some(dl) if dl >= l => errs.push(format!(
                    "`{name}` (layer {l}) must not depend on `{d}` (layer {dl}): dependencies point downwards only"
                )),
                _ => {}
            }
        }
    }
    errs
}

/// Check the crates of this tree plus the crates in `x.layer_dirs` (relative to the work root), whose
/// layers are given in `x.layers`.
pub fn run(x: &Extras) -> Result<()> {
    let public = build::public_root();
    let mut dirs = vec![
        public.join("ferrovisor"),
        public.join("fvctl"),
        public.join("hv"),
        public.join("mgmt/fvctl-daemon"),
        public.join("guest/fv-guest-agent"),
    ];
    dirs.extend(x.layer_dirs.iter().map(|d| build::root().join(d)));
    for e in std::fs::read_dir(public.join("crates"))? {
        let p = e?.path();
        if p.join("Cargo.toml").exists() {
            dirs.push(p);
        }
    }
    let mut manifests = vec![];
    for d in dirs {
        let name = d.file_name().unwrap().to_string_lossy().to_string();
        manifests.push((name, std::fs::read_to_string(d.join("Cargo.toml"))?));
    }
    let mut errs = check(&manifests, x.layers);
    // the workspace's other packages of this tree (not layered) must not be publishable either
    for d in ["xtask", "fuzz"] {
        if let Ok(t) = std::fs::read_to_string(public.join(d).join("Cargo.toml")) {
            manifests.push((d.to_string(), t));
        }
    }
    errs.extend(publish_errors(&manifests));
    if !errs.is_empty() {
        for e in &errs {
            eprintln!("layering: {e}");
        }
        bail!("{} layering violation(s)", errs.len());
    }
    println!("layering: OK ({} crates)", manifests.len());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_upward_dependency() {
        let m = vec![(
            "fv-mm".to_string(),
            "[dependencies]\nfv-vmx = { path = \"../fv-vmx\" }\nspin = \"0.10\"\n".to_string(),
        )];
        let e = check(&m, &[]);
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("downwards"));
    }

    #[test]
    fn published_crates_depend_on_published_crates_only() {
        let m = vec![(
            "ferrovisor".to_string(),
            "[dev-dependencies]\nfvctl-daemon = { path = \"../mgmt/fvctl-daemon\" }\n".to_string(),
        )];
        let e = check(&m, &[]);
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("unpublished"));
        let m = vec![(
            "fvctl".to_string(),
            "ferrovisor = { path = \"../ferrovisor\", version = \"0.1.0\" }\nfv-hypercall = { path = \"../crates/fv-hypercall\", version = \"0.1.0\" }\n".to_string(),
        )];
        let e = check(&m, &[]);
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("unpublished `fv-hypercall`"), "{e:?}");
        let no_version = vec![(
            "fvctl".to_string(),
            "ferrovisor = { path = \"../ferrovisor\" }".to_string(),
        )];
        let e = check(&no_version, &[]);
        assert!(e.len() == 1 && e[0].contains("needs a `version`"), "{e:?}");
        let ok = vec![(
            "fvctl".to_string(),
            "ferrovisor = { path = \"../ferrovisor\", version = \"0.1.0\" }".to_string(),
        )];
        assert!(check(&ok, &[]).is_empty());
        // the unpublished daemon may depend on both and on the hypervisor's crates
        let daemon = vec![(
            "fvctl-daemon".to_string(),
            "fv-hypercall = { path = \"../../crates/fv-hypercall\" }\nferrovisor = { path = \"../../ferrovisor\" }\nfvctl = { path = \"../../fvctl\" }\n".to_string(),
        )];
        assert!(check(&daemon, &[]).is_empty());
    }

    #[test]
    fn only_the_two_published_crates_may_be_publishable() {
        let closed = "[package]\nname = \"x\"\npublish = false\n".to_string();
        let open = "[package]\nname = \"x\"\nlicense = \"AGPL-3.0-only\"\n".to_string();
        let m = vec![
            ("fv-mm".to_string(), closed.clone()),
            ("ferrovisor".to_string(), open.clone()),
            ("fvctl".to_string(), open.clone()),
        ];
        assert!(publish_errors(&m).is_empty());
        let m = vec![
            ("fv-new".to_string(), open.clone()),
            ("fvctl".to_string(), closed.clone()),
        ];
        let e = publish_errors(&m);
        assert_eq!(e.len(), 2, "{e:?}");
        assert!(e[0].contains("`fv-new` is publishable") && e[1].contains("has `publish = false`"));
        // `publish = false` in a comment does not count
        let m = vec![("fv-x".to_string(), "# publish = false\n".to_string())];
        assert_eq!(publish_errors(&m).len(), 1);
    }

    #[test]
    fn accepts_downward_and_flags_unknown() {
        let ok = vec![(
            "fv-vmx".to_string(),
            "fv-mm = { path = \"../fv-mm\" }".to_string(),
        )];
        assert!(check(&ok, &[]).is_empty());
        let unk = vec![("fv-new".to_string(), String::new())];
        assert_eq!(check(&unk, &[]).len(), 1);
    }
}
