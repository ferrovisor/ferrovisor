//! The `fvctl` command line against the daemon's real `Server` on a loopback socket, with a fake hypervisor: every
//! subcommand's standard output, standard error and exit status are recorded in `tests/data/cli.txt`. Scripts in the
//! management VM, the scenarios and the drivers read that output, so it must not change unnoticed. `FVCTL_BLESS=1`
//! writes the file anew.

mod common;

use common::{daemon, FakeHv, TOKEN};
use std::path::{Path, PathBuf};
use std::process::Command;

/// The binary under test.
const FVCTL: &str = env!("CARGO_BIN_EXE_fvctl-daemon");

/// How a case sends its token.
#[derive(Clone, Copy)]
enum Tok {
    Good,
    None,
    Wrong,
    /// not a valid header value
    Spaces,
}

/// `"expires_in_s":<n>` -> `"expires_in_s":T` (the value counts down with the clock).
fn normalize_ttl(s: &str) -> String {
    let key = "\"expires_in_s\":";
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find(key) {
        out.push_str(&rest[..i + key.len()]);
        rest = &rest[i + key.len()..];
        if rest.starts_with(|c: char| c.is_ascii_digit()) {
            out.push('T');
            rest = rest.trim_start_matches(|c: char| c.is_ascii_digit());
        }
    }
    out.push_str(rest);
    out
}

/// Run one invocation and append it to the transcript: the command, each line of stdout (`>`) and stderr (`!`),
/// then the exit status. `ADDR` and `DIR` in `args` stand for the daemon's address and the scratch directory.
fn run(out: &mut String, addr: &str, dir: &Path, tok: Tok, args: &[&str]) {
    let d = dir.to_string_lossy();
    let real: Vec<String> = args
        .iter()
        .map(|a| a.replace("ADDR", addr).replace("DIR", &d))
        .collect();
    let mut c = Command::new(FVCTL);
    c.args(&real).env_remove("FVCTL_TOKEN");
    let note = match tok {
        Tok::Good => {
            c.env("FVCTL_TOKEN", TOKEN);
            ""
        }
        Tok::None => "  (no token)",
        Tok::Wrong => {
            c.env("FVCTL_TOKEN", "wrong-token");
            "  (wrong token)"
        }
        Tok::Spaces => {
            c.env("FVCTL_TOKEN", "a token with spaces");
            "  (token with spaces)"
        }
    };
    let o = c.output().unwrap();
    let clean = |b: &[u8]| {
        normalize_ttl(
            &String::from_utf8_lossy(b)
                .replace(addr, "ADDR")
                .replace(&*d, "DIR"),
        )
    };
    out.push_str(&format!("$ fvctl {}{note}\n", args.join(" ")));
    for l in clean(&o.stdout).lines() {
        out.push_str(&format!("> {l}\n"));
    }
    for l in clean(&o.stderr).lines() {
        out.push_str(&format!("! {l}\n"));
    }
    out.push_str(&format!("= exit {:?}\n\n", o.status.code()));
}

fn scratch() -> PathBuf {
    let d = std::env::temp_dir().join(format!("fvctl-cli-test-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("k"), vec![1u8; 100_000]).unwrap();
    std::fs::write(d.join("i"), b"cpio").unwrap();
    d
}

#[test]
fn the_command_line_output_matches_the_transcript() {
    let (url, _srv) = daemon(FakeHv::default());
    let addr = url.trim_start_matches("http://").to_string();
    let dir = scratch();
    let mut out = String::new();
    use Tok::*;
    let cases: &[(Tok, &[&str])] = &[
        // arguments
        (Good, &[]),
        (Good, &["--addr"]),
        (Good, &["--addr", "ADDR"]),
        (Good, &["--addr", "ADDR", "bogus"]),
        (Good, &["--addr", "ADDR", "vm"]),
        (Good, &["--addr", "ADDR", "vm", "list", "extra"]),
        // hypervisor
        (Good, &["--addr", "ADDR", "version"]),
        (Good, &["--addr", "ADDR", "stats"]),
        (Good, &["--addr", "ADDR", "logs"]),
        (Good, &["--addr", "ADDR", "hvlog"]),
        (Good, &["--addr", "ADDR", "hvlog", "12"]),
        (Good, &["--addr", "ADDR", "hvlog", "prev"]),
        (Good, &["--addr", "ADDR", "hvlog", "prev", "12"]),
        (Good, &["--addr", "ADDR", "hvlog", "prev", "12", "x"]),
        (Good, &["--addr", "ADDR", "volumes"]),
        (Good, &["--addr", "ADDR", "vm", "list"]),
        (Good, &["--addr", "ADDR", "template", "list"]),
        // images
        (Good, &["--addr", "ADDR", "image", "list"]),
        (Good, &["--addr", "ADDR", "image", "put", "DIR/k", "k"]),
        (Good, &["--addr", "ADDR", "image", "put", "DIR/i", "i"]),
        (Good, &["--addr", "ADDR", "image", "put", "DIR/i", "i"]),
        (Good, &["--addr", "ADDR", "image", "put", "DIR/i", "i2"]),
        (
            Good,
            &["--addr", "ADDR", "image", "put", "DIR/missing", "x"],
        ),
        (Good, &["--addr", "ADDR", "image", "put", "DIR/k"]),
        (Good, &["--addr", "ADDR", "image", "list"]),
        (Good, &["--addr", "ADDR", "image", "rm", "i2"]),
        (Good, &["--addr", "ADDR", "image", "rm", "i2"]),
        // VMs
        (
            Good,
            &[
                "--addr",
                "ADDR",
                "vm",
                "create",
                "--kernel",
                "k",
                "--initramfs",
                "i",
                "--mem",
                "64",
                "--vcpus",
                "1",
                "--cmdline",
                "console=hvc0 quiet",
                "--name",
                "w",
                "--hostname",
                "h1",
                "--data",
                "a=b c",
                "--uart",
            ],
        ),
        (
            Good,
            &[
                "--addr",
                "ADDR",
                "vm",
                "create",
                "--kernel",
                "k",
                "--initramfs",
                "i",
                "--net",
                "--egress",
                "192.0.2.1,198.51.100.0/24",
            ],
        ),
        (
            Good,
            &[
                "--addr",
                "ADDR",
                "vm",
                "create",
                "--kernel",
                "k",
                "--initramfs",
                "i",
                "--net",
                "--egress",
                "deny",
                "--snapshot",
            ],
        ),
        (
            Good,
            &[
                "--addr",
                "ADDR",
                "vm",
                "create",
                "--kernel",
                "k",
                "--initramfs",
                "nope",
            ],
        ),
        (Good, &["--addr", "ADDR", "vm", "create"]),
        (Good, &["--addr", "ADDR", "vm", "create", "--mem", "x"]),
        (Good, &["--addr", "ADDR", "vm", "create", "--kernel"]),
        (Good, &["--addr", "ADDR", "vm", "create", "--bogus"]),
        (
            Good,
            &[
                "--addr",
                "ADDR",
                "template",
                "create",
                "--kernel",
                "k",
                "--initramfs",
                "i",
                "--name",
                "tpl",
                "--net",
                "--egress",
                "allow",
            ],
        ),
        (Good, &["--addr", "ADDR", "template", "list"]),
        (Good, &["--addr", "ADDR", "vm", "list"]),
        (Good, &["--addr", "ADDR", "vm", "status", "2"]),
        (Good, &["--addr", "ADDR", "vm", "status", "999"]),
        (Good, &["--addr", "ADDR", "vm", "status", "abc"]),
        (Good, &["--addr", "ADDR", "vm", "status", "\u{e4}"]),
        (Good, &["--addr", "ADDR", "vm", "status", "2 x"]),
        (Good, &["--addr", "ADDR", "vm", "console", "2"]),
        (Good, &["--addr", "ADDR", "vm", "console", "2", "8"]),
        (Good, &["--addr", "ADDR", "vm", "console", "999"]),
        // forks
        (
            Good,
            &[
                "--addr",
                "ADDR",
                "vm",
                "fork",
                "5",
                "--net",
                "--egress",
                "deny",
                "--publish",
                "5432,8080",
                "--allow",
                "192.0.2.0/24",
                "--ttl",
                "600",
                "--name",
                "f1",
                "--hostname",
                "f1",
                "--data",
                "x=1",
                "--wait",
            ],
        ),
        (Good, &["--addr", "ADDR", "vm", "fork", "5"]),
        (Good, &["--addr", "ADDR", "vm", "fork", "4", "--wait"]),
        (
            Good,
            &["--addr", "ADDR", "vm", "fork", "5", "--egress", "192.0.2.7"],
        ),
        (
            Good,
            &["--addr", "ADDR", "vm", "fork", "5", "--publish", "80"],
        ),
        (Good, &["--addr", "ADDR", "vm", "fork", "2"]),
        (Good, &["--addr", "ADDR", "vm", "fork", "5", "--ttl", "x"]),
        (
            Good,
            &["--addr", "ADDR", "vm", "fork", "5", "--publish", "a"],
        ),
        (Good, &["--addr", "ADDR", "vm", "fork", "5", "--name"]),
        (Good, &["--addr", "ADDR", "vm", "fork"]),
        (Good, &["--addr", "ADDR", "vm", "list"]),
        (Good, &["--addr", "ADDR", "vm", "destroy", "7"]),
        (Good, &["--addr", "ADDR", "vm", "destroy", "7"]),
        (Good, &["--addr", "ADDR", "template", "rm", "2"]),
        (Good, &["--addr", "ADDR", "template", "rm", "5"]),
        (Good, &["--addr", "ADDR", "template", "list"]),
        (Good, &["--addr", "ADDR", "logs"]),
        (Good, &["--addr", "ADDR", "stats"]),
        // tokens
        (None, &["--addr", "ADDR", "vm", "list"]),
        (Wrong, &["--addr", "ADDR", "vm", "list"]),
        (Wrong, &["--addr", "ADDR", "image", "put", "DIR/k", "k9"]),
        (Spaces, &["--addr", "ADDR", "vm", "list"]),
        // the machine
        (Good, &["--addr", "ADDR", "restart"]),
        (Good, &["--addr", "ADDR", "reset"]),
        (Good, &["--addr", "ADDR", "vm", "list"]),
        // the daemon's arguments (checked before anything runs)
        (Good, &["daemon", "--admin", "nobody"]),
        (Good, &["daemon", "--token-hash", "abc"]),
        (Good, &["daemon", "--bogus"]),
        // nobody listening
        (Good, &["--addr", "127.0.0.1:1", "vm", "list"]),
    ];
    for (tok, args) in cases {
        run(&mut out, &addr, &dir, *tok, args);
    }
    let _ = std::fs::remove_dir_all(&dir);

    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/cli.txt");
    if std::env::var_os("FVCTL_BLESS").is_some() {
        std::fs::write(path, &out).unwrap();
    }
    let want = std::fs::read_to_string(path).unwrap();
    for (g, w) in out.lines().zip(want.lines()) {
        assert_eq!(g, w);
    }
    assert_eq!(out.lines().count(), want.lines().count());
}
