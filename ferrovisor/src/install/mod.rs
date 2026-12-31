//! The installation tool `ferrovisor` (ADR-058): the way from "nothing" to "a machine that boots Ferrovisor".
//!
//! | command | what it does |
//! |---|---|
//! | `token` | a new API token and the `mgmt_token=` line for `fv.cfg` |
//! | `config check`, `config new` | validate, or write, the boot arguments file `fv.cfg` |
//! | `write` | put the image and `fv.cfg` on a mounted EFI system partition or stick |
//! | `try` | Ferrovisor in QEMU on this PC, with a first template for sandboxes |
//! | `check` | can this machine run Ferrovisor? (read-only, run under Linux on the target) |
//! | `build` | the commands that fetch the source at a tag and build the image (a dry run unless `--run`) |
//!
//! The tool never partitions, formats or mounts anything. Everything it decides is a pure function of its inputs
//! ([`token`], [`bootcfg`], [`write::check_pe`], [`check::evaluate`], [`build::plan`]), tested on the host; this
//! module only reads arguments and files and prints.
//!
//! Exit status: 0 success, 1 the command found a problem or failed, 2 wrong usage.

pub mod bootcfg;
pub mod build;
pub mod check;
pub mod qemu;
mod sha256;
pub mod token;
pub mod trial;
pub mod write;

pub use sha256::{hex, sha256};

use std::io::{Read, Write};
use std::path::PathBuf;

/// The three streams of a run, so that tests can capture them.
pub struct Io<'a> {
    /// standard output
    pub out: &'a mut dyn Write,
    /// standard error
    pub err: &'a mut dyn Write,
    /// standard input
    pub input: &'a mut dyn Read,
}

const USAGE: &str = "\
ferrovisor: installation tool for the Ferrovisor hypervisor

Usage: ferrovisor <command> [options]

Commands:
  try [--addr HOST]              run Ferrovisor in QEMU on this PC and make a first sandbox template
  token [--hash]                 make an API token and the mgmt_token= line for fv.cfg
  config check <file>            validate an fv.cfg the way the hypervisor reads it
  config new [options] [k=v ..]  write a commented fv.cfg to standard output
  write <image.efi> <dir>        put the image (and fv.cfg) on a mounted ESP or stick
  check                          can this machine run Ferrovisor? (run it on the target, under Linux)
  build --tag <tag>              print (or with --run, execute) the steps that build the image from source

Options: -h, --help  this text (also after a command)   -V, --version";

const USAGE_TRY: &str = "\
Usage: ferrovisor try [--port PORT] [--mem MIB] [--dir DIR]
       ferrovisor try --addr HOST[:PORT] [--dir DIR]

Starts Ferrovisor in QEMU on this PC, waits until it runs, makes the sandbox template `hello` and prints the command
for the first sandbox. Needs an Intel processor with nested virtualization, QEMU and the OVMF firmware; what is missing
is named. The management API is reachable on this PC only (127.0.0.1). Ctrl-C stops it; nothing is kept.

  --addr HOST  no QEMU: make the template on the machine that already runs Ferrovisor there (the address on its
               screen). A token is read from FVCTL_TOKEN.
  --port PORT  port of the API on this PC (default 8080)
  --mem MIB    memory of the machine in QEMU (default 2560; with much more the first minutes are slow)
  --dir DIR    where hv.efi and hello-sandbox.cpio are (default: next to this program)";

const USAGE_TOKEN: &str = "\
Usage: ferrovisor token [--hash]

Prints a new random API token (256 bits from /dev/urandom, as `fvt_` and 64 hex digits) on the first line of
standard output, and the line for fv.cfg that makes the hypervisor ask for it (`mgmt_token=` and the SHA-256 of the
token) on the second. Clients send the token as `Authorization: Bearer <token>`; `fvctl` and the library read it
from the environment variable FVCTL_TOKEN. The token is printed once and stored nowhere.

  --hash   read a token of your own from standard input and print only its mgmt_token= line. Refused: fewer than
           32 characters, fewer than 10 different characters, anything but printable ASCII without spaces.";

const USAGE_CONFIG: &str = "\
Usage: ferrovisor config check <file|->
       ferrovisor config new [--open | --mgmt-token-hash HEX] [key=value ...]

check  reads fv.cfg with the rules of the hypervisor and prints one line per problem, `file:LINE: error: key: ...`.
       The hypervisor ignores an unknown key or an invalid value and replaces an out-of-range number by its default;
       this tool calls each of them an error and exits with status 1. Warnings (a key given twice, a test-image key,
       an API network without a token) do not change the status. `-` reads standard input.
new    writes a commented fv.cfg to standard output: the values given as key=value (checked), every other key as a
       commented line with its default. --mgmt-token-hash is the 64 digits of `ferrovisor token`'s second line.
       --open is for a quick try: the log on the screen, and the API open without a token to all private addresses
       (10.x, 172.16-31.x, 192.168.x). Everyone in the same network can then control the machine.

Keys:";

const USAGE_WRITE: &str = "\
Usage: ferrovisor write <image.efi> <directory> [--config fv.cfg] [--force]

Copies the image to <directory>/EFI/BOOT/BOOTX64.EFI and the configuration to <directory>/fv.cfg, where the
hypervisor reads it. <directory> is the mount point of an EFI system partition or a FAT32 stick that already
exists: the tool never partitions, formats or mounts, and refuses a block device.

Before it writes anything it checks that the image is a PE32+ EFI application for x86-64 and that the
configuration has no errors (see `config check`). Files are written through a temporary file and a rename. A
different existing BOOTX64.EFI or fv.cfg is replaced only with --force; identical files are left alone.";

const USAGE_CHECK: &str = "\
Usage: ferrovisor check [--root DIR]

Run on the target machine under Linux, as an ordinary user. Reads /proc and /sys (no MSR access) and prints, for
each requirement, what it found and OK, WARN, FAIL, INFO or SKIP (could not read: needs root). Exit status 1 if a
hard requirement fails: Intel VT-x with EPT, VPID and unrestricted guest, x2APIC, TSC-deadline timer, invariant TSC,
VT-d (a DMAR table), enough memory. Also reports UEFI boot, Secure Boot, SMT, the microcode revision (without a
verdict) and the Ethernet controllers with their drivers and reset methods.

  --root DIR  read DIR/proc and DIR/sys instead of /proc and /sys (a saved copy of a machine)";

const USAGE_BUILD: &str = "\
Usage: ferrovisor build --tag <tag> [--repo <url>] [--dir <dir>] [--run]

Fetches the source of Ferrovisor at <tag> (`git clone --depth 1 --branch <tag>`) and builds the production image
there with `cargo xtask build --production` (needs git, a Rust toolchain, a C compiler and the kernel build
packages; the first build downloads and builds a Linux kernel, about ten minutes). The image is then at
<dir>/target/prod/hv.efi and a ready ESP directory at <dir>/target/esp-prod.

Without --run it only prints the commands. --repo has no default: the address of the repository is yours to give.
--dir defaults to ferrovisor-<tag>.";

/// `ferrovisor` with the process's own streams; returns the exit status.
pub fn main(args: &[String]) -> i32 {
    let (mut out, mut err, mut input) = (
        std::io::stdout().lock(),
        std::io::stderr().lock(),
        std::io::stdin().lock(),
    );
    let mut io = Io {
        out: &mut out,
        err: &mut err,
        input: &mut input,
    };
    let code = run(args, &mut io);
    let _ = io.out.flush();
    code
}

/// A command line problem; printed with the command's usage, exit status 2.
struct Usage(String);

type Outcome = Result<i32, Usage>;

fn usage<T>(msg: impl Into<String>) -> Result<T, Usage> {
    Err(Usage(msg.into()))
}

/// Run one command line (without the program name).
pub fn run(args: &[String], io: &mut Io) -> i32 {
    let Some(cmd) = args.first().map(String::as_str) else {
        let _ = writeln!(io.err, "{USAGE}");
        return 2;
    };
    let rest = &args[1..];
    let help = rest.iter().any(|a| a == "-h" || a == "--help");
    let (res, text) = match cmd {
        "-h" | "--help" | "help" => {
            let _ = writeln!(io.out, "{USAGE}");
            return 0;
        }
        "-V" | "--version" | "version" => {
            let _ = writeln!(io.out, "ferrovisor {}", env!("CARGO_PKG_VERSION"));
            return 0;
        }
        "try" => (
            if help {
                Ok(0)
            } else {
                match trial::Options::parse(rest) {
                    Err(e) => usage(e),
                    Ok(o) => Ok(trial::run(&o, io).map_or_else(
                        |e| {
                            let _ = writeln!(io.err, "ferrovisor try: {e}");
                            1
                        },
                        |()| 0,
                    )),
                }
            },
            USAGE_TRY.to_string(),
        ),
        "token" => (
            if help { Ok(0) } else { cmd_token(rest, io) },
            USAGE_TOKEN.to_string(),
        ),
        "config" => (
            if help { Ok(0) } else { cmd_config(rest, io) },
            config_usage(),
        ),
        "write" => (
            if help { Ok(0) } else { cmd_write(rest, io) },
            USAGE_WRITE.to_string(),
        ),
        "check" => (
            if help { Ok(0) } else { cmd_check(rest, io) },
            USAGE_CHECK.to_string(),
        ),
        "build" => (
            if help { Ok(0) } else { cmd_build(rest, io) },
            USAGE_BUILD.to_string(),
        ),
        other => {
            let _ = writeln!(io.err, "ferrovisor: unknown command `{other}`\n\n{USAGE}");
            return 2;
        }
    };
    if help {
        let _ = writeln!(io.out, "{text}");
        return 0;
    }
    match res {
        Ok(code) => code,
        Err(Usage(m)) => {
            let _ = writeln!(io.err, "ferrovisor {cmd}: {m}\n\n{text}");
            2
        }
    }
}

fn config_usage() -> String {
    let mut s = USAGE_CONFIG.to_string();
    for k in bootcfg::KEYS
        .iter()
        .filter(|k| k.tier == bootcfg::Tier::Production)
    {
        s.push_str(&format!(
            "\n  {:<12} {}; {}",
            k.name,
            bootcfg::describe(&k.rule),
            k.help
        ));
    }
    s.push_str("\n(the test image of the tests repository also reads scenario, gate, hold, soak, reset, expect_cpus, nvme_serial, guest_seg_max, pool_scrub, vm_create_stall_s, mgmt_pause_s and pci=noquirks)");
    s
}

fn cmd_token(args: &[String], io: &mut Io) -> Outcome {
    let hash_only = match args {
        [] => false,
        [a] if a == "--hash" => true,
        [a, ..] => return usage(format!("unexpected argument `{a}`")),
    };
    if hash_only {
        let mut raw = String::new();
        if let Err(e) = io.input.take(4096).read_to_string(&mut raw) {
            let _ = writeln!(io.err, "ferrovisor token: cannot read standard input: {e}");
            return Ok(1);
        }
        return Ok(match token::check_token(&raw) {
            Ok(t) => {
                let _ = writeln!(io.out, "{}", token::mgmt_token_line(t));
                0
            }
            Err(e) => {
                let _ = writeln!(io.err, "ferrovisor token: {e}");
                1
            }
        });
    }
    let bytes = match token::random_bytes(token::TOKEN_BYTES) {
        Ok(b) => b,
        Err(e) => {
            let _ = writeln!(io.err, "ferrovisor token: {e}");
            return Ok(1);
        }
    };
    let arr: [u8; token::TOKEN_BYTES] = bytes.try_into().expect("32 bytes were asked for");
    let t = token::token_from_bytes(&arr);
    let _ = writeln!(io.out, "{t}");
    let _ = writeln!(io.out, "{}", token::mgmt_token_line(&t));
    let _ = writeln!(
        io.err,
        "line 1: the API token (shown once; give it to clients as FVCTL_TOKEN or `Authorization: Bearer`)\n\
         line 2: put this line into fv.cfg, together with mgmt_admin=<your network>"
    );
    Ok(0)
}

fn cmd_config(args: &[String], io: &mut Io) -> Outcome {
    match args.first().map(String::as_str) {
        Some("check") => {
            let [_, file] = args else {
                return usage("`config check` takes exactly one file (or `-` for standard input)");
            };
            let (name, bytes) = if file == "-" {
                let mut b = vec![];
                if let Err(e) = io.input.read_to_end(&mut b) {
                    let _ = writeln!(io.err, "ferrovisor: standard input: {e}");
                    return Ok(1);
                }
                ("<stdin>".to_string(), b)
            } else {
                match std::fs::read(file) {
                    Ok(b) => (file.clone(), b),
                    Err(e) => {
                        let _ = writeln!(io.err, "ferrovisor: {file}: {e}");
                        return Ok(1);
                    }
                }
            };
            let r = bootcfg::check_bytes(&bytes);
            let _ = write!(io.err, "{}", r.render(&name));
            if r.errors() > 0 {
                let _ = writeln!(
                    io.err,
                    "{name}: {} error(s), {} warning(s)",
                    r.errors(),
                    r.warnings()
                );
                Ok(1)
            } else {
                let _ = writeln!(
                    io.out,
                    "{name}: ok ({} setting(s), {} warning(s))",
                    r.settings.len(),
                    r.warnings()
                );
                Ok(0)
            }
        }
        Some("new") => {
            let mut settings: Vec<(String, String)> = vec![];
            let mut open = false;
            let mut it = args[1..].iter();
            while let Some(a) = it.next() {
                if a == "--open" {
                    open = true;
                } else if a == "--mgmt-token-hash" {
                    let Some(h) = it.next() else {
                        return usage("--mgmt-token-hash needs the 64 hex digits");
                    };
                    settings.push(("mgmt_token".into(), h.clone()));
                } else if let Some(h) = a.strip_prefix("--mgmt-token-hash=") {
                    settings.push(("mgmt_token".into(), h.into()));
                } else if a.starts_with("--") {
                    return usage(format!("unknown option `{a}`"));
                } else if let Some((k, v)) = a.split_once('=') {
                    settings.push((k.into(), v.into()));
                } else {
                    return usage(format!("`{a}` is not key=value"));
                }
            }
            if open {
                if settings.iter().any(|(k, _)| k == "mgmt_token") {
                    return usage("--open is for a file without a token");
                }
                // what the user names replaces the default
                for (k, v) in bootcfg::OPEN {
                    if !settings.iter().any(|(s, _)| s == k) {
                        settings.push((k.into(), v.into()));
                    }
                }
            }
            match bootcfg::render_new(&settings) {
                Ok((text, report)) => {
                    let _ = write!(io.err, "{}", report.render("<arguments>"));
                    let warning = if open { bootcfg::OPEN_WARNING } else { "" };
                    let _ = write!(io.out, "{warning}{text}");
                    Ok(0)
                }
                Err(report) => {
                    let _ = write!(io.err, "{}", report.render("<arguments>"));
                    let _ = writeln!(
                        io.err,
                        "ferrovisor config new: nothing written, {} error(s)",
                        report.errors()
                    );
                    Ok(1)
                }
            }
        }
        Some(other) => usage(format!("unknown subcommand `{other}` (check or new)")),
        None => usage("`check <file>` or `new`"),
    }
}

fn cmd_write(args: &[String], io: &mut Io) -> Outcome {
    let mut pos: Vec<&String> = vec![];
    let mut config = None;
    let mut force = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--force" => force = true,
            "--config" => match it.next() {
                Some(c) => config = Some(PathBuf::from(c)),
                None => return usage("--config needs a file"),
            },
            s if s.starts_with("--config=") => {
                config = Some(PathBuf::from(&s["--config=".len()..]))
            }
            s if s.starts_with("--") => return usage(format!("unknown option `{s}`")),
            _ => pos.push(a),
        }
    }
    let [image, dir] = pos[..] else {
        return usage("needs an image file and a directory");
    };
    let plan = write::Plan {
        image: image.into(),
        dir: dir.into(),
        config,
        force,
    };
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").ok();
    match write::run(&plan, mountinfo.as_deref()) {
        Ok((done, checked)) => {
            let _ = write!(io.err, "{}", checked.config_report);
            for d in &done {
                let what = if d.unchanged {
                    "unchanged"
                } else if d.replaced {
                    "replaced"
                } else {
                    "wrote"
                };
                let _ = writeln!(io.out, "{what} {} ({} bytes)", d.path.display(), d.bytes);
            }
            for n in checked.notes {
                let _ = writeln!(io.err, "note: {n}");
            }
            Ok(0)
        }
        Err(e) => {
            let _ = writeln!(io.err, "ferrovisor write: {e}");
            Ok(1)
        }
    }
}

fn cmd_check(args: &[String], io: &mut Io) -> Outcome {
    let root = match args {
        [] => PathBuf::from("/"),
        [a, d] if a == "--root" => PathBuf::from(d),
        [a, ..] => return usage(format!("unexpected argument `{a}`")),
    };
    let lines = check::evaluate(&check::gather(&root));
    let (text, failed) = check::render(&lines);
    let _ = write!(io.out, "{text}");
    Ok(i32::from(failed))
}

fn cmd_build(args: &[String], io: &mut Io) -> Outcome {
    let (mut tag, mut repo, mut dir, mut run_it) = (None, None, None, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = |name: &str| {
            it.next()
                .cloned()
                .ok_or_else(|| Usage(format!("{name} needs a value")))
        };
        match a.as_str() {
            "--tag" => tag = Some(value("--tag")?),
            "--repo" => repo = Some(value("--repo")?),
            "--dir" => dir = Some(PathBuf::from(value("--dir")?)),
            "--run" => run_it = true,
            other => return usage(format!("unexpected argument `{other}`")),
        }
    }
    let Some(tag) = tag else {
        return usage("--tag is required (for example --tag v0.1.0)");
    };
    if let Err(e) = build::check_tag(&tag) {
        return usage(e);
    }
    let Some(repo) = repo else {
        let _ = writeln!(io.err, "{}", build::NO_REPO);
        return Ok(2);
    };
    let dir = dir.unwrap_or_else(|| build::default_dir(&tag));
    let steps = match build::plan(&tag, &repo, &dir) {
        Ok(s) => s,
        Err(e) => return usage(e),
    };
    let (image, esp) = build::outputs(&dir);
    if !run_it {
        let _ = writeln!(
            io.out,
            "# dry run: these commands would run (add --run to run them)"
        );
        for s in &steps {
            let _ = writeln!(io.out, "{}", s.shell_line());
        }
        let _ = writeln!(
            io.out,
            "# result: {} and the ESP directory {}",
            image.display(),
            esp.display()
        );
        return Ok(0);
    }
    if dir.exists()
        && dir
            .read_dir()
            .map(|mut d| d.next().is_some())
            .unwrap_or(true)
    {
        let _ = writeln!(
            io.err,
            "ferrovisor build: {} exists and is not empty; give another --dir",
            dir.display()
        );
        return Ok(1);
    }
    for s in &steps {
        let _ = writeln!(io.out, "+ {}", s.shell_line());
        let _ = io.out.flush();
        let mut c = std::process::Command::new(&s.program);
        c.args(&s.args);
        if let Some(d) = &s.cwd {
            c.current_dir(d);
        }
        match c.status() {
            Ok(st) if st.success() => {}
            Ok(st) => {
                let _ = writeln!(
                    io.err,
                    "ferrovisor build: `{}` failed ({st})",
                    s.shell_line()
                );
                return Ok(1);
            }
            Err(e) => {
                let _ = writeln!(io.err, "ferrovisor build: cannot run {}: {e}", s.program);
                return Ok(1);
            }
        }
    }
    if !image.is_file() {
        let _ = writeln!(
            io.err,
            "ferrovisor build: the build ended without {}",
            image.display()
        );
        return Ok(1);
    }
    let _ = writeln!(
        io.out,
        "image: {}\nESP directory: {} (copy to a stick with `ferrovisor write`)",
        image.display(),
        esp.display()
    );
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_args(args: &[&str], stdin: &str) -> (i32, String, String) {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut input = stdin.as_bytes();
        let code = run(
            &args,
            &mut Io {
                out: &mut out,
                err: &mut err,
                input: &mut input,
            },
        );
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    #[test]
    fn help_version_and_usage_errors() {
        let (c, o, _) = run_args(&["--help"], "");
        assert_eq!((c, o.contains("Commands:")), (0, true));
        for cmd in ["try", "token", "config", "write", "check", "build"] {
            let (c, o, e) = run_args(&[cmd, "--help"], "");
            assert!(
                c == 0 && o.contains("Usage: ferrovisor") && e.is_empty(),
                "{cmd}"
            );
        }
        let (c, o, _) = run_args(&["--version"], "");
        assert_eq!(
            (c, o.as_str()),
            (0, concat!("ferrovisor ", env!("CARGO_PKG_VERSION"), "\n"))
        );
        for bad in [
            &[][..],
            &["frobnicate"],
            &["token", "--bogus"],
            &["config"],
            &["config", "frob"],
            &["config", "check"],
            &["write", "a"],
            &["build"],
            &["build", "--tag"],
            &["check", "x"],
        ] {
            let (c, _, e) = run_args(bad, "");
            assert_eq!(c, 2, "{bad:?}: {e}");
            assert!(
                e.contains("Usage") || e.contains("Commands"),
                "{bad:?}: {e}"
            );
        }
    }

    #[test]
    fn token_prints_token_then_line_and_hash_mode_matches() {
        let (c, o, e) = run_args(&["token"], "");
        assert_eq!(c, 0, "{e}");
        let lines: Vec<&str> = o.lines().collect();
        assert_eq!(lines.len(), 2, "{o}");
        assert!(lines[0].starts_with("fvt_") && lines[0].len() == 68);
        assert!(!e.contains(lines[0]), "the token goes to stdout only");
        let (c, o2, _) = run_args(&["token", "--hash"], &format!("{}\n", lines[0]));
        assert_eq!((c, o2.trim_end()), (0, lines[1]));
        // two tokens differ
        let (_, o3, _) = run_args(&["token"], "");
        assert_ne!(o3.lines().next(), Some(lines[0]));
        // weak token: nothing on stdout, a message on stderr
        let (c, o, e) = run_args(&["token", "--hash"], "password\n");
        assert_eq!((c, o.as_str()), (1, ""));
        assert!(e.contains("too weak"), "{e}");
        assert_eq!(run_args(&["token", "--hash"], "").0, 1);
    }

    #[test]
    fn an_open_file_warns_and_passes_the_check() {
        let (c, o, e) = run_args(&["config", "new", "--open", "mgmt_mem=768"], "");
        assert_eq!(c, 0, "{e}");
        assert!(o.starts_with("# ---") && o.contains("WARNING"));
        assert!(o.contains("\nmgmt_admin=10.0.0.0/8,172.16.0.0/12,192.168.0.0/16\n"));
        assert!(o.contains("\ndisplay=fb\n") && o.contains("\nmgmt_mem=768\n"));
        assert!(e.contains("no mgmt_token"), "{e}");
        assert_eq!(run_args(&["config", "check", "-"], &o).0, 0);
        let (_, o, _) = run_args(&["config", "new", "--open", "mgmt_admin=192.0.2.0/24"], "");
        assert!(o.contains("\nmgmt_admin=192.0.2.0/24\n") && !o.contains("192.168.0.0/16"));
        let h = "a".repeat(64);
        let both = ["config", "new", "--open", "--mgmt-token-hash", &h];
        assert_eq!(run_args(&both, "").0, 2);
    }

    #[test]
    fn config_new_then_check_and_errors() {
        let (c, text, e) = run_args(
            &[
                "config",
                "new",
                "mgmt_admin=192.0.2.0/24",
                "display=fb",
                "--mgmt-token-hash",
                &"ab".repeat(32),
            ],
            "",
        );
        assert_eq!(c, 0, "{e}");
        let (c, o, e) = run_args(&["config", "check", "-"], &text);
        assert_eq!(c, 0, "{e}");
        assert!(o.contains("3 setting(s)"), "{o}");
        let (c, o, e) = run_args(&["config", "new", "mgmt_mem=7"], "");
        assert_eq!((c, o.as_str()), (1, ""));
        assert!(
            e.contains("<arguments>:1: error: mgmt_mem: mgmt_mem=7: 7 is out of range"),
            "{e}"
        );
        let (c, _, e) = run_args(&["config", "check", "-"], "log=loud\nsmt\n");
        assert_eq!(c, 1);
        assert!(
            e.contains("<stdin>:1: error: log:")
                && e.contains("<stdin>:2: error: smt:")
                && e.contains("2 error(s)"),
            "{e}"
        );
        let (c, _, e) = run_args(&["config", "check", "/nonexistent/fv.cfg"], "");
        assert_eq!(c, 1);
        assert!(e.contains("/nonexistent/fv.cfg"));
    }

    #[test]
    fn build_is_a_dry_run_unless_asked() {
        let (c, o, e) = run_args(&["build", "--tag", "v0.1.0"], "");
        assert_eq!((c, o.as_str()), (2, ""));
        assert!(
            e.contains("no repository given") && e.contains("--repo"),
            "{e}"
        );
        let (c, o, _) = run_args(
            &[
                "build",
                "--tag",
                "v0.1.0",
                "--repo",
                "https://example.org/ferrovisor.git",
                "--dir",
                "work dir",
            ],
            "",
        );
        assert_eq!(c, 0);
        assert!(o.starts_with("# dry run") && o.contains("git clone --depth 1 --branch v0.1.0 -- https://example.org/ferrovisor.git 'work dir'"), "{o}");
        assert!(
            o.contains("(cd 'work dir' && cargo xtask build --production)")
                && o.contains("target/prod/hv.efi"),
            "{o}"
        );
        assert_eq!(run_args(&["build", "--tag", "--evil"], "").0, 2);
        assert_eq!(run_args(&["build", "--tag", "v1", "--repo", "-u"], "").0, 2);
    }
}
