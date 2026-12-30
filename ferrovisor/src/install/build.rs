//! `ferrovisor build`: clone the public repository at a tag and build the production image there. The command
//! prints the steps and runs them only with `--run`: a clone and a kernel build are not something to start by accident.

use std::path::{Path, PathBuf};

/// One command of the plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    /// program
    pub program: String,
    /// arguments
    pub args: Vec<String>,
    /// working directory (`None`: the current one)
    pub cwd: Option<PathBuf>,
}

impl Step {
    /// The step as a shell line a user can read and paste.
    pub fn shell_line(&self) -> String {
        let mut s = String::new();
        if let Some(c) = &self.cwd {
            s.push_str(&format!("(cd {} && ", quote(&c.to_string_lossy())));
        }
        s.push_str(&quote(&self.program));
        for a in &self.args {
            s.push(' ');
            s.push_str(&quote(a));
        }
        if self.cwd.is_some() {
            s.push(')');
        }
        s
    }
}

fn quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./:@=+,%".contains(&b))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// A tag name git would accept and that cannot be taken for an option or a path trick.
pub fn check_tag(tag: &str) -> Result<(), String> {
    let ok = !tag.is_empty()
        && tag.len() <= 100
        && !tag.starts_with(['-', '.', '/'])
        && !tag.ends_with(['.', '/'])
        && !tag.contains("..")
        && !tag.contains("//")
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-/+".contains(&b));
    if ok {
        Ok(())
    } else {
        Err(format!(
            "`{tag}` is not a tag name: use letters, digits and . _ - + / only (for example v0.1.0)"
        ))
    }
}

/// A repository URL or path that `git clone` takes as a repository and not as something else.
pub fn check_repo(repo: &str) -> Result<(), String> {
    if repo.is_empty() || repo.starts_with('-') {
        return Err("the repository must be a URL or a path, not an option".into());
    }
    if repo.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("the repository has white space or control characters".into());
    }
    if repo.contains("::") {
        return Err("remote helpers (`transport::address`) are not accepted: give an https:// or ssh:// URL or a path".into());
    }
    Ok(())
}

/// The directory name used when `--dir` is absent.
pub fn default_dir(tag: &str) -> PathBuf {
    PathBuf::from(format!("ferrovisor-{}", tag.replace('/', "-")))
}

/// The steps for a tag: a shallow clone of exactly that tag, then the production build in the clone.
pub fn plan(tag: &str, repo: &str, dir: &Path) -> Result<Vec<Step>, String> {
    check_tag(tag)?;
    check_repo(repo)?;
    Ok(vec![
        Step {
            program: "git".into(),
            args: vec![
                "clone".into(),
                "--depth".into(),
                "1".into(),
                "--branch".into(),
                tag.into(),
                "--".into(),
                repo.into(),
                dir.to_string_lossy().into(),
            ],
            cwd: None,
        },
        Step {
            program: "cargo".into(),
            args: vec!["xtask".into(), "build".into(), "--production".into()],
            cwd: Some(dir.to_path_buf()),
        },
    ])
}

/// Where the build puts the image and the ready-made ESP directory (`xtask build --production`).
pub fn outputs(dir: &Path) -> (PathBuf, PathBuf) {
    (dir.join("target/prod/hv.efi"), dir.join("target/esp-prod"))
}

/// The explanation when `--repo` is missing.
pub const NO_REPO: &str = "ferrovisor build: no repository given. The public source repository of Ferrovisor has no address yet, so\n\
this tool has no default; pass the address of your copy with --repo URL (the tag must exist there).";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_is_clone_then_build() {
        let dir = PathBuf::from("ferrovisor-v0.1.0");
        let p = plan("v0.1.0", "https://example.org/ferrovisor.git", &dir).unwrap();
        assert_eq!(
            p[0].shell_line(),
            "git clone --depth 1 --branch v0.1.0 -- https://example.org/ferrovisor.git ferrovisor-v0.1.0"
        );
        assert_eq!(
            p[1].shell_line(),
            "(cd ferrovisor-v0.1.0 && cargo xtask build --production)"
        );
        let (img, esp) = outputs(&dir);
        assert_eq!(img, PathBuf::from("ferrovisor-v0.1.0/target/prod/hv.efi"));
        assert_eq!(esp, PathBuf::from("ferrovisor-v0.1.0/target/esp-prod"));
    }

    #[test]
    fn odd_arguments_are_quoted_or_refused() {
        assert_eq!(quote("a b"), "'a b'");
        assert_eq!(quote("it's"), "'it'\\''s'");
        assert_eq!(quote(""), "''");
        for t in [
            "",
            "-x",
            "--upload-pack=x",
            "a..b",
            ".hidden",
            "a b",
            "v1;rm",
            "a/",
            "$(x)",
        ] {
            assert!(check_tag(t).is_err(), "{t}");
        }
        for t in ["v0.1.0", "release/1.2", "v1.0.0-rc.1", "build+7"] {
            assert!(check_tag(t).is_ok(), "{t}");
        }
        for r in ["", "-u", "ext::sh -c x", "ext::x", "a b", "x\ny"] {
            assert!(check_repo(r).is_err(), "{r:?}");
        }
        for r in [
            "https://example.org/f.git",
            "ssh://git@example.org/f.git",
            "git@example.org:f.git",
            "/srv/git/f.git",
        ] {
            assert!(check_repo(r).is_ok(), "{r}");
        }
        assert_eq!(
            default_dir("release/1.2"),
            PathBuf::from("ferrovisor-release-1.2")
        );
    }
}
