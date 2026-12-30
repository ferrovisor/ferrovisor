//! `release-export`: publish the tracked files of this repository's `HEAD` as one commit in a checkout of the
//! public repository (ADR-059). The public repository has no history of this one; it has one commit per export.
//! Pushing is left to the user.
//!
//! The logic takes both roots as parameters, so the tests run it against temporary repositories.
use anyhow::{anyhow, bail, Context, Result};
use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Tracked here but no part of the public tree: the workflows of the development server.
const NOT_EXPORTED: &[&str] = &[".forgejo/"];

/// How the deny check runs: the script and list of the private lab repository, or explicitly not.
#[derive(Clone, Debug)]
pub enum DenyCheck {
    Script { script: PathBuf, list: PathBuf },
    Skip,
}

/// Turn the command-line options into a [`DenyCheck`]; without a script and list the check is required.
pub fn deny_from_args(
    script: Option<PathBuf>,
    list: Option<PathBuf>,
    skip: bool,
) -> Result<DenyCheck> {
    match (script, list, skip) {
        (Some(_), _, true) | (_, Some(_), true) => {
            bail!("--no-denycheck cannot be combined with --denycheck or --denylist")
        }
        (Some(script), Some(list), false) => Ok(DenyCheck::Script { script, list }),
        (None, None, true) => Ok(DenyCheck::Skip),
        (Some(_), None, _) | (None, Some(_), _) => {
            bail!("--denycheck and --denylist go together: give both")
        }
        (None, None, false) => bail!(
            "the deny check is required: pass --denycheck <script> --denylist <file> \
             (or --no-denycheck, for tests only)"
        ),
    }
}

pub struct Options {
    /// root of this repository (the tree to export)
    pub source: PathBuf,
    /// checkout of the public repository
    pub public: PathBuf,
    /// section of `CHANGELOG.md`; default the first versioned one
    pub version: Option<String>,
    pub deny: DenyCheck,
    /// branch `HEAD` must be on; default `main`
    pub allow_branch: Option<String>,
    pub dry_run: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    DryRun,
    NothingToCommit,
    /// the id of the new commit in the public checkout
    Committed(String),
}

/// One versioned section of `CHANGELOG.md`.
#[derive(Debug, PartialEq, Eq)]
pub struct Section {
    pub version: String,
    pub date: String,
    /// the text under the header, without leading and trailing blank lines
    pub body: String,
}

fn valid_version(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit()))
}

fn valid_date(d: &str) -> bool {
    let b = d.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let num = |s: &str| s.parse::<u32>().ok();
    match (num(&d[..4]), num(&d[5..7]), num(&d[8..])) {
        (Some(_), Some(m), Some(day)) => (1..=12).contains(&m) && (1..=31).contains(&day),
        _ => false,
    }
}

/// The section for `want` (or the first versioned one) of a "Keep a Changelog"-like file: headers
/// `## [X.Y.Z] - YYYY-MM-DD`, newest first, `## [Unreleased]` allowed and skipped. A `## ` line that is
/// neither is an error, so a typo in a header cannot silently hide a section.
pub fn parse_changelog(text: &str, want: Option<&str>) -> Result<Section> {
    if let Some(w) = want {
        if !valid_version(w) {
            bail!("version {w:?} is not of the form X.Y.Z");
        }
    }
    let lines: Vec<&str> = text.lines().collect();
    // (version, date, index of the header line)
    let mut headers: Vec<Option<(String, String)>> = Vec::new();
    let mut at: Vec<usize> = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if !line.starts_with("## ") {
            continue;
        }
        let bad = || {
            anyhow!(
                "CHANGELOG.md line {}: header {:?} is not `## [X.Y.Z] - YYYY-MM-DD` or `## [Unreleased]`",
                i + 1,
                line
            )
        };
        let rest = line[3..].trim();
        let inner = rest.strip_prefix('[').ok_or_else(bad)?;
        let (name, after) = inner.split_once(']').ok_or_else(bad)?;
        if name.eq_ignore_ascii_case("unreleased") {
            headers.push(None);
        } else {
            let date = after.trim().strip_prefix("- ").ok_or_else(bad)?.trim();
            if !valid_version(name) || !valid_date(date) {
                return Err(bad());
            }
            headers.push(Some((name.to_string(), date.to_string())));
        }
        at.push(i);
    }
    for (k, h) in headers.iter().enumerate() {
        let Some((version, date)) = h else { continue };
        if want.is_some_and(|w| w != version) {
            continue;
        }
        let end = at.get(k + 1).copied().unwrap_or(lines.len());
        let body = lines[at[k] + 1..end].join("\n").trim().to_string();
        if body.is_empty() {
            bail!("CHANGELOG.md: the section for {version} is empty");
        }
        return Ok(Section {
            version: version.clone(),
            date: date.clone(),
            body,
        });
    }
    match want {
        Some(w) => bail!("CHANGELOG.md has no section `## [{w}] - YYYY-MM-DD`"),
        None => bail!("CHANGELOG.md has no versioned section (`## [X.Y.Z] - YYYY-MM-DD`)"),
    }
}

/// The message of an export commit.
pub fn commit_message(version: &str, body: &str, source_rev: &str) -> String {
    format!("Ferrovisor {version}\n\n{body}\n\nSource-Revision: {source_rev}\n")
}

// ---- git helpers -------------------------------------------------------------------------------

fn git(dir: &Path) -> Command {
    let mut c = Command::new("git");
    c.arg("-C").arg(dir);
    for v in ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"] {
        c.env_remove(v);
    }
    c
}

fn run_out(mut c: Command, what: &str) -> Result<Vec<u8>> {
    let o = c.output().with_context(|| format!("starting {what}"))?;
    if !o.status.success() {
        bail!(
            "{what} failed ({}): {}",
            o.status,
            String::from_utf8_lossy(&o.stderr).trim()
        );
    }
    Ok(o.stdout)
}

fn git_out(dir: &Path, args: &[&str]) -> Result<String> {
    let mut c = git(dir);
    c.args(args);
    let out = run_out(c, &format!("git {}", args.join(" ")))?;
    Ok(String::from_utf8_lossy(&out).trim_end().to_string())
}

/// NUL-separated path list of a git command.
fn git_paths(dir: &Path, args: &[&str]) -> Result<Vec<String>> {
    let mut c = git(dir);
    c.args(args);
    let out = run_out(c, &format!("git {}", args.join(" ")))?;
    Ok(out
        .split(|b| *b == 0)
        .filter(|p| !p.is_empty())
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect())
}

fn show_status(dir: &Path, untracked: &str) -> Result<Vec<String>> {
    let s = git_out(dir, &["status", "--porcelain", untracked])?;
    Ok(s.lines().map(str::to_string).collect())
}

fn list_some(lines: &[String]) -> String {
    let mut s = lines
        .iter()
        .take(5)
        .cloned()
        .collect::<Vec<_>>()
        .join("\n  ");
    if lines.len() > 5 {
        s.push_str(&format!("\n  ... and {} more", lines.len() - 5));
    }
    s
}

/// `git archive HEAD` of `source`, extracted into the existing directory `dest`.
fn extract_head(source: &Path, dest: &Path) -> Result<()> {
    let mut arch = git(source)
        .args(["archive", "--format=tar", "HEAD", "--", "."])
        .args(NOT_EXPORTED.iter().map(|d| format!(":(exclude){d}")))
        .stdout(Stdio::piped())
        .spawn()
        .context("starting git archive")?;
    let tar = Command::new("tar")
        .args(["-x", "-f", "-", "-C"])
        .arg(dest)
        .stdin(arch.stdout.take().expect("piped"))
        .output()
        .context("starting tar")?;
    let a = arch.wait()?;
    if !a.success() {
        bail!("git archive HEAD failed ({a})");
    }
    if !tar.status.success() {
        bail!(
            "tar failed ({}): {}",
            tar.status,
            String::from_utf8_lossy(&tar.stderr).trim()
        );
    }
    Ok(())
}

/// A scratch directory under the system temp directory, removed on drop.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Result<TempDir> {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let p = std::env::temp_dir().join(format!(
            "fv-{tag}-{}-{nanos}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&p).with_context(|| format!("creating {}", p.display()))?;
        Ok(TempDir(p))
    }
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Same type, same link target or same content and executable bit.
fn same_entry(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let (Ok(ma), Ok(mb)) = (a.symlink_metadata(), b.symlink_metadata()) else {
        return false;
    };
    if ma.file_type() != mb.file_type() {
        return false;
    }
    if ma.file_type().is_symlink() {
        return std::fs::read_link(a).ok() == std::fs::read_link(b).ok();
    }
    if ma.is_file() {
        return (ma.permissions().mode() & 0o111 != 0) == (mb.permissions().mode() & 0o111 != 0)
            && std::fs::read(a).ok() == std::fs::read(b).ok();
    }
    true
}

fn remove_tracked(public: &Path, files: &[String]) -> Result<()> {
    let mut dirs = BTreeSet::new();
    for f in files {
        let p = public.join(f);
        match std::fs::remove_file(&p) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("removing {}", p.display())),
        }
        let mut d = Path::new(f).parent();
        while let Some(x) = d.filter(|x| !x.as_os_str().is_empty()) {
            dirs.insert(x.to_path_buf());
            d = x.parent();
        }
    }
    // deepest first; a directory that still has content stays
    for d in dirs.iter().rev() {
        let _ = std::fs::remove_dir(public.join(d));
    }
    Ok(())
}

fn print_kind(kind: &str, names: &[String]) {
    println!("{kind}: {}", names.len());
    for n in names.iter().take(20) {
        println!("  {n}");
    }
    if names.len() > 20 {
        println!("  ... and {} more", names.len() - 20);
    }
}

// ---- the command -------------------------------------------------------------------------------

pub fn run(o: &Options) -> Result<Outcome> {
    // 1. the source tree
    let source = o
        .source
        .canonicalize()
        .with_context(|| format!("source {}", o.source.display()))?;
    let src_top = git_out(&source, &["rev-parse", "--show-toplevel"])
        .context("the source is not a git work tree")?;
    let src_top = Path::new(&src_top).canonicalize()?;
    if src_top != source {
        bail!(
            "the source root {} is not the top of its repository ({})",
            source.display(),
            src_top.display()
        );
    }
    let dirty = show_status(&source, "--untracked-files=normal")?;
    if !dirty.is_empty() {
        bail!(
            "the source tree has uncommitted changes or untracked files that are not ignored:\n  {}",
            list_some(&dirty)
        );
    }
    let want_branch = o.allow_branch.as_deref().unwrap_or("main");
    let branch = git_out(&source, &["symbolic-ref", "--short", "-q", "HEAD"])
        .map_err(|_| anyhow!("HEAD of the source is detached; export from branch {want_branch}"))?;
    if branch != want_branch {
        bail!("HEAD of the source is on branch {branch:?}, not {want_branch:?} (--allow-branch is for tests)");
    }
    let head = git_out(&source, &["rev-parse", "HEAD"])?;
    let tip = git_out(
        &source,
        &["rev-parse", &format!("refs/heads/{want_branch}")],
    )?;
    if head != tip {
        bail!("HEAD is not the head of branch {want_branch}");
    }
    let rev = git_out(&source, &["rev-parse", "--short=10", "HEAD"])?;
    let mut src_files = git_paths(&source, &["ls-tree", "-r", "-z", "--name-only", "HEAD"])?;
    src_files.retain(|f| !NOT_EXPORTED.iter().any(|d| f.starts_with(d)));
    if src_files.iter().any(|f| f == "REVISION") {
        bail!("the source tracks a file REVISION; the export writes it, so it must not be tracked (it is in .gitignore)");
    }

    // 2. the public checkout
    let public = o
        .public
        .canonicalize()
        .with_context(|| format!("public checkout {} does not exist", o.public.display()))?;
    let pub_top = git_out(&public, &["rev-parse", "--show-toplevel"]).map_err(|_| {
        anyhow!(
            "{} is not a git work tree (create it with `git init` or clone the public repository)",
            public.display()
        )
    })?;
    let pub_top = Path::new(&pub_top).canonicalize()?;
    if pub_top != public {
        bail!(
            "{} is inside the work tree {}; give the top of the public checkout",
            public.display(),
            pub_top.display()
        );
    }
    if public.starts_with(&source) {
        bail!(
            "the public checkout {} is this repository or inside it ({})",
            public.display(),
            source.display()
        );
    }
    let pdirty = show_status(&public, "--untracked-files=all")?;
    if !pdirty.is_empty() {
        bail!(
            "the public checkout has uncommitted changes or untracked files; clean it first:\n  {}",
            list_some(&pdirty)
        );
    }
    let ident = |key: &str| {
        git_out(&public, &["config", "--local", "--get", key])
            .ok()
            .filter(|v| !v.trim().is_empty())
    };
    let (name, email) = match (ident("user.name"), ident("user.email")) {
        (Some(n), Some(e)) => (n, e),
        _ => bail!(
            "the public checkout has no local user.name and user.email; set the identity of export commits \
             there on purpose (`git -C {} config user.name ...`); the global configuration is not used",
            public.display()
        ),
    };

    // 3. changelog and message
    let cl = source.join("CHANGELOG.md");
    if !src_files.iter().any(|f| f == "CHANGELOG.md") || !cl.is_file() {
        bail!("CHANGELOG.md is missing in the source tree (it must be tracked)");
    }
    let text = std::fs::read_to_string(&cl).context("reading CHANGELOG.md")?;
    let section = parse_changelog(&text, o.version.as_deref())?;
    let message = commit_message(&section.version, &section.body, &rev);

    // 4. deny check, on the tracked files
    match &o.deny {
        DenyCheck::Skip => println!("WARNING: the deny check is skipped (--no-denycheck)"),
        DenyCheck::Script { script, list } => {
            let mut child = Command::new("python3")
                .arg(script)
                .arg("--list")
                .arg(list)
                .arg("--root")
                .arg(&source)
                .args(["--numbers", "--files-from", "-"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .context("starting python3 for the deny check")?;
            let mut input = src_files.join("\n");
            input.push('\n');
            child
                .stdin
                .take()
                .expect("piped")
                .write_all(input.as_bytes())?;
            let out = child.wait_with_output()?;
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            if !out.status.success() {
                print!("{text}");
                bail!(
                    "the deny check failed ({}); nothing was exported",
                    out.status
                );
            }
            println!("deny check: passed");
        }
    }

    // 5. what would change: the source tree extracted aside and compared with the public checkout
    let scratch = TempDir::new("export")?;
    extract_head(&source, scratch.path())?;
    std::fs::write(scratch.path().join("REVISION"), format!("{rev}\n"))?;
    let mut want: Vec<String> = src_files.clone();
    want.push("REVISION".into());
    want.sort();
    let pub_files = git_paths(&public, &["ls-files", "-z"])?;
    let want_set: BTreeSet<&String> = want.iter().collect();
    let (mut added, mut changed, mut removed) = (vec![], vec![], vec![]);
    for f in &want {
        let p = public.join(f);
        if p.symlink_metadata().is_err() {
            added.push(f.clone());
        } else if !same_entry(&scratch.path().join(f), &p) {
            changed.push(f.clone());
        }
    }
    for f in &pub_files {
        if !want_set.contains(f) {
            removed.push(f.clone());
        }
    }
    removed.sort();
    drop(scratch);

    if o.dry_run {
        println!("dry run: nothing is changed");
        print_kind("added", &added);
        print_kind("changed", &changed);
        print_kind("removed", &removed);
        println!("commit message:\n---\n{message}---");
        return Ok(Outcome::DryRun);
    }
    if added.is_empty() && changed.is_empty() && removed.is_empty() {
        println!("nothing to commit: the public checkout already has this tree (source {rev})");
        return Ok(Outcome::NothingToCommit);
    }

    // 6. replace the content, then commit
    remove_tracked(&public, &pub_files)?;
    extract_head(&source, &public)?;
    std::fs::write(public.join("REVISION"), format!("{rev}\n"))?;
    let mut add = git(&public);
    add.args(["add", "-A"]);
    run_out(add, "git add -A")?;
    // the source's .gitignore lists REVISION (it must not be tracked there), the public tree tracks it
    let mut add = git(&public);
    add.args(["add", "-f", "REVISION"]);
    run_out(add, "git add -f REVISION")?;
    let mut commit = git(&public);
    commit
        .args(["commit", "-q", "--cleanup=verbatim", "-F", "-"])
        .env("GIT_AUTHOR_NAME", &name)
        .env("GIT_AUTHOR_EMAIL", &email)
        .env("GIT_COMMITTER_NAME", &name)
        .env("GIT_COMMITTER_EMAIL", &email)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = commit.spawn().context("starting git commit")?;
    child
        .stdin
        .take()
        .expect("piped")
        .write_all(message.as_bytes())?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!(
            "git commit failed ({}): {}{}",
            out.status,
            String::from_utf8_lossy(&out.stdout).trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let id = git_out(&public, &["rev-parse", "HEAD"])?;
    println!(
        "exported source {rev} as Ferrovisor {} in {}",
        section.version,
        public.display()
    );
    println!(
        "added {}, changed {}, removed {}",
        added.len(),
        changed.len(),
        removed.len()
    );
    println!("public commit: {id}");
    println!(
        "next: review it, then push it yourself: git -C {} push",
        public.display()
    );
    Ok(Outcome::Committed(id))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &str = "# Changelog\n\nintro\n\n## [Unreleased]\n\n- later\n\n## [0.2.0] - 2026-12-01\n\nSecond.\n\n### Added\n\n- x\n\n## [0.1.0] - 2026-11-18\n\nFirst.\n";

    #[test]
    fn section_found() {
        let s = parse_changelog(LOG, Some("0.1.0")).unwrap();
        assert_eq!(s.version, "0.1.0");
        assert_eq!(s.date, "2026-11-18");
        assert_eq!(s.body, "First.");
        let s = parse_changelog(LOG, Some("0.2.0")).unwrap();
        assert_eq!(s.body, "Second.\n\n### Added\n\n- x");
    }

    #[test]
    fn default_is_first_versioned_and_unreleased_is_skipped() {
        let s = parse_changelog(LOG, None).unwrap();
        assert_eq!(s.version, "0.2.0");
        assert!(parse_changelog(LOG, Some("Unreleased")).is_err());
        let only = "## [Unreleased]\n\n- a\n";
        let e = parse_changelog(only, None).unwrap_err().to_string();
        assert!(e.contains("no versioned section"), "{e}");
    }

    #[test]
    fn missing_section() {
        let e = parse_changelog(LOG, Some("0.3.0")).unwrap_err().to_string();
        assert!(e.contains("0.3.0"), "{e}");
        assert!(parse_changelog(LOG, Some("0.3")).is_err());
        assert!(parse_changelog("## [0.1.0] - 2026-11-18\n\n\n", None).is_err());
    }

    #[test]
    fn malformed_header() {
        for bad in [
            "## [0.1.0]\n\ntext\n",
            "## [0.1] - 2026-11-18\n\ntext\n",
            "## [0.1.0] - 2026-13-18\n\ntext\n",
            "## [0.1.0] 2026-11-18\n\ntext\n",
            "## 0.1.0 - 2026-11-18\n\ntext\n",
            "## [0.1.0 - 2026-11-18\n\ntext\n",
        ] {
            let e = parse_changelog(bad, None).unwrap_err().to_string();
            assert!(e.contains("line 1"), "{bad:?}: {e}");
        }
        // a malformed header hides nothing: it is an error even when another section is wanted
        let two = "## [0.2.0] - 2026-12-01\n\na\n\n## [0.1.x] - 2026-11-18\n\nb\n";
        assert!(parse_changelog(two, Some("0.2.0")).is_err());
    }

    #[test]
    fn message() {
        assert_eq!(
            commit_message("0.1.0", "Text.", "0123456789"),
            "Ferrovisor 0.1.0\n\nText.\n\nSource-Revision: 0123456789\n"
        );
    }

    #[test]
    fn deny_options() {
        let p = || Some(PathBuf::from("x"));
        assert!(deny_from_args(None, None, false).is_err());
        assert!(deny_from_args(p(), None, false).is_err());
        assert!(deny_from_args(p(), p(), true).is_err());
        assert!(matches!(
            deny_from_args(None, None, true),
            Ok(DenyCheck::Skip)
        ));
        assert!(matches!(
            deny_from_args(p(), p(), false),
            Ok(DenyCheck::Script { .. })
        ));
    }

    // ---- against temporary repositories -------------------------------------------------------

    fn git_ok(dir: &Path, args: &[&str]) -> bool {
        git(dir)
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    fn isolate_git() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            std::env::set_var("GIT_CONFIG_GLOBAL", "/dev/null");
            std::env::set_var("GIT_CONFIG_NOSYSTEM", "1");
        });
    }

    fn g(dir: &Path, args: &[&str]) -> String {
        isolate_git();
        git_out(dir, args).unwrap()
    }

    fn write(dir: &Path, name: &str, text: &str) {
        let p = dir.join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    fn commit_all(dir: &Path, msg: &str) {
        g(dir, &["add", "-A"]);
        g(
            dir,
            &[
                "-c",
                "user.name=Src",
                "-c",
                "user.email=src@example.invalid",
                "commit",
                "-q",
                "-m",
                msg,
            ],
        );
    }

    struct Env {
        _t: TempDir,
        src: PathBuf,
        public: PathBuf,
    }

    fn setup(identity: bool) -> Env {
        isolate_git();
        let t = TempDir::new("export-test").unwrap();
        let src = t.path().join("src");
        let public = t.path().join("public");
        for d in [&src, &public] {
            std::fs::create_dir_all(d).unwrap();
            g(d, &["init", "-q", "-b", "main"]);
        }
        if identity {
            g(&public, &["config", "user.name", "Export Bot"]);
            g(&public, &["config", "user.email", "export@example.invalid"]);
        }
        write(&src, ".gitignore", "/REVISION\nignored.txt\ninner/\n");
        write(&src, "a.txt", "a\n");
        write(&src, "dir/b.txt", "b\n");
        write(&src, "dir/sub/c.txt", "c\n");
        write(&src, "ignored.txt", "secret\n");
        write(&src, "CHANGELOG.md", LOG);
        commit_all(&src, "first");
        Env { src, public, _t: t }
    }

    fn opts(e: &Env) -> Options {
        Options {
            source: e.src.clone(),
            public: e.public.clone(),
            version: None,
            deny: DenyCheck::Skip,
            allow_branch: None,
            dry_run: false,
        }
    }

    fn err(o: &Options) -> String {
        format!("{:#}", run(o).unwrap_err())
    }

    #[test]
    fn first_export_then_change_and_deletion() {
        let e = setup(true);
        let rev = g(&e.src, &["rev-parse", "--short=10", "HEAD"]);
        let Outcome::Committed(id) = run(&opts(&e)).unwrap() else {
            panic!("no commit")
        };
        let p = &e.public;
        assert_eq!(std::fs::read_to_string(p.join("a.txt")).unwrap(), "a\n");
        assert!(p.join("dir/sub/c.txt").is_file());
        assert!(!p.join("ignored.txt").exists());
        assert_eq!(
            std::fs::read_to_string(p.join("REVISION")).unwrap(),
            format!("{rev}\n")
        );
        let mut files = g(p, &["ls-files"])
            .lines()
            .map(String::from)
            .collect::<Vec<_>>();
        files.sort();
        assert_eq!(
            files,
            [
                ".gitignore",
                "CHANGELOG.md",
                "REVISION",
                "a.txt",
                "dir/b.txt",
                "dir/sub/c.txt"
            ]
        );
        assert_eq!(g(p, &["rev-parse", "HEAD"]), id);
        assert_eq!(
            g(p, &["log", "-1", "--format=%an <%ae>"]),
            "Export Bot <export@example.invalid>"
        );
        assert_eq!(
            g(p, &["log", "-1", "--format=%cn <%ce>"]),
            "Export Bot <export@example.invalid>"
        );
        assert_eq!(
            g(p, &["log", "-1", "--format=%B"]),
            format!("Ferrovisor 0.2.0\n\nSecond.\n\n### Added\n\n- x\n\nSource-Revision: {rev}")
        );

        // change one file, delete a directory's content, add one
        write(&e.src, "a.txt", "a2\n");
        g(&e.src, &["rm", "-q", "dir/sub/c.txt"]);
        write(&e.src, "new.txt", "n\n");
        commit_all(&e.src, "second");
        let rev2 = g(&e.src, &["rev-parse", "--short=10", "HEAD"]);
        assert!(matches!(run(&opts(&e)).unwrap(), Outcome::Committed(_)));
        assert_eq!(std::fs::read_to_string(p.join("a.txt")).unwrap(), "a2\n");
        assert!(!p.join("dir/sub/c.txt").exists());
        assert!(!p.join("dir/sub").exists(), "empty directory left behind");
        assert!(p.join("new.txt").is_file());
        assert_eq!(
            std::fs::read_to_string(p.join("REVISION")).unwrap(),
            format!("{rev2}\n")
        );
        assert_eq!(g(p, &["rev-list", "--count", "HEAD"]), "2");
        assert!(g(p, &["status", "--porcelain"]).is_empty());
    }

    #[test]
    fn the_development_servers_workflows_stay_out() {
        let e = setup(true);
        let src = &opts(&e).source;
        write(src, ".forgejo/workflows/ci.yml", "secret runner");
        write(src, ".github/workflows/ci.yml", "public");
        commit_all(src, "workflows");
        assert!(matches!(run(&opts(&e)).unwrap(), Outcome::Committed(_)));
        let public = &opts(&e).public;
        assert!(!public.join(".forgejo").exists());
        assert!(public.join(".github/workflows/ci.yml").exists());
        // and it is no difference that a second export would see
        assert_eq!(run(&opts(&e)).unwrap(), Outcome::NothingToCommit);
    }

    #[test]
    fn nothing_to_commit() {
        let e = setup(true);
        run(&opts(&e)).unwrap();
        assert_eq!(run(&opts(&e)).unwrap(), Outcome::NothingToCommit);
        assert_eq!(g(&e.public, &["rev-list", "--count", "HEAD"]), "1");
    }

    #[test]
    fn dry_run_changes_nothing() {
        let e = setup(true);
        let mut o = opts(&e);
        o.dry_run = true;
        assert_eq!(run(&o).unwrap(), Outcome::DryRun);
        assert!(std::fs::read_dir(&e.public)
            .unwrap()
            .all(|d| d.unwrap().file_name() == ".git"));
        assert!(!git_ok(&e.public, &["rev-parse", "--verify", "-q", "HEAD"]));
        // after a real export a dry run also leaves everything as it is
        run(&opts(&e)).unwrap();
        write(&e.src, "a.txt", "changed\n");
        commit_all(&e.src, "again");
        let before = g(&e.public, &["rev-parse", "HEAD"]);
        assert_eq!(run(&o).unwrap(), Outcome::DryRun);
        assert_eq!(g(&e.public, &["rev-parse", "HEAD"]), before);
        assert_eq!(
            std::fs::read_to_string(e.public.join("a.txt")).unwrap(),
            "a\n"
        );
        assert!(g(&e.public, &["status", "--porcelain"]).is_empty());
    }

    #[test]
    fn dirty_source_is_refused() {
        let e = setup(true);
        write(&e.src, "a.txt", "edited\n");
        assert!(err(&opts(&e)).contains("uncommitted"));
        g(&e.src, &["checkout", "-q", "a.txt"]);
        write(&e.src, "untracked.txt", "u\n");
        assert!(err(&opts(&e)).contains("untracked"));
        std::fs::remove_file(e.src.join("untracked.txt")).unwrap();
        run(&opts(&e)).unwrap();
    }

    #[test]
    fn wrong_branch_is_refused() {
        let e = setup(true);
        let mut o = opts(&e);
        o.allow_branch = Some("release".into());
        assert!(err(&o).contains("not \"release\""));
        g(&e.src, &["checkout", "-q", "-b", "topic"]);
        assert!(err(&opts(&e)).contains("\"topic\""));
        o.allow_branch = Some("topic".into());
        run(&o).unwrap();
    }

    #[test]
    fn public_inside_source_is_refused() {
        let e = setup(true);
        let inner = e.src.join("inner");
        std::fs::create_dir_all(&inner).unwrap();
        g(&inner, &["init", "-q", "-b", "main"]);
        g(&inner, &["config", "user.name", "x"]);
        g(&inner, &["config", "user.email", "x@example.invalid"]);
        let mut o = opts(&e);
        o.public = inner;
        assert!(err(&o).contains("inside it"), "{}", err(&o));
        o.public = e.src.clone();
        assert!(err(&o).contains("inside it") || err(&o).contains("uncommitted"));
        // a symbolic link to the source is the same place
        let link = e._t.path().join("link");
        std::os::unix::fs::symlink(&e.src, &link).unwrap();
        o.public = link;
        assert!(err(&o).contains("inside it"));
    }

    #[test]
    fn bad_public_checkouts_are_refused() {
        let e = setup(true);
        let mut o = opts(&e);
        o.public = e._t.path().join("missing");
        assert!(err(&o).contains("does not exist"));
        let plain = e._t.path().join("plain");
        std::fs::create_dir_all(&plain).unwrap();
        o.public = plain.clone();
        assert!(err(&o).contains("not a git work tree"));
        o.public = e.public.clone();
        write(&e.public, "stray.txt", "s\n");
        assert!(err(&o).contains("untracked"));
        assert!(
            !e.public.join("a.txt").exists(),
            "stopped before changing anything"
        );
    }

    #[test]
    fn missing_identity_is_refused() {
        let e = setup(false);
        let m = err(&opts(&e));
        assert!(m.contains("user.name"), "{m}");
        assert!(!e.public.join("a.txt").exists());
    }

    #[test]
    fn missing_changelog_section_is_refused() {
        let e = setup(true);
        let mut o = opts(&e);
        o.version = Some("9.9.9".into());
        assert!(err(&o).contains("9.9.9"));
        o.version = Some("0.1.0".into());
        run(&o).unwrap();
        assert!(g(&e.public, &["log", "-1", "--format=%s"]).ends_with("0.1.0"));
        // no CHANGELOG.md at all
        let e = setup(true);
        g(&e.src, &["rm", "-q", "CHANGELOG.md"]);
        commit_all(&e.src, "no changelog");
        assert!(err(&opts(&e)).contains("CHANGELOG.md is missing"));
    }

    #[test]
    fn tracked_revision_is_refused() {
        let e = setup(true);
        write(&e.src, "REVISION", "abc\n");
        g(&e.src, &["add", "-f", "REVISION"]);
        commit_all(&e.src, "oops");
        assert!(err(&opts(&e)).contains("REVISION"));
        assert!(!e.public.join("a.txt").exists());
    }

    #[test]
    fn failing_deny_check_stops_before_any_change() {
        let e = setup(true);
        write(
            &e._t.path().join("tools"),
            "deny.py",
            "import sys\nsys.stdin.read()\nprint('a.txt:1: 3')\nsys.exit(1)\n",
        );
        let mut o = opts(&e);
        o.deny = DenyCheck::Script {
            script: e._t.path().join("tools/deny.py"),
            list: e._t.path().join("tools/list.txt"),
        };
        assert!(err(&o).contains("deny check failed"));
        assert!(!e.public.join("a.txt").exists());
        write(
            &e._t.path().join("tools"),
            "deny.py",
            "import sys\nsys.stdin.read()\nsys.exit(0)\n",
        );
        run(&o).unwrap();
        assert!(e.public.join("a.txt").exists());
    }
}
