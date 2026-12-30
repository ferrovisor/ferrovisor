//! The published binary: the client commands without `daemon`. (Every client command's output is pinned against the
//! real daemon in the source tree: `mgmt/fvctl-daemon/tests/cli.rs`.)

use std::process::Command;

fn fvctl(args: &[&str]) -> (Option<i32>, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_fvctl"))
        .args(args)
        .env_remove("FVCTL_TOKEN")
        .output()
        .unwrap();
    (
        o.status.code(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn daemon_is_not_part_of_this_build() {
    let (code, out, err) = fvctl(&["daemon", "--listen", "0.0.0.0:8080"]);
    assert_eq!(code, Some(1));
    assert!(out.is_empty());
    assert!(err.contains("not part of this build"), "{err}");
}

#[test]
fn usage_has_the_client_commands_only() {
    let (code, out, err) = fvctl(&[]);
    assert_eq!(code, Some(2));
    assert!(out.is_empty());
    assert!(
        err.starts_with("usage: fvctl [--addr HOST:PORT] <command>\n  version | stats"),
        "{err}"
    );
    assert!(!err.contains("daemon"), "{err}");
}

#[test]
fn nobody_listening() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    drop(l);
    let (code, out, err) = fvctl(&["--addr", &addr, "vm", "list"]);
    assert_eq!(code, Some(1));
    assert!(out.is_empty());
    assert_eq!(
        err,
        format!("fvctl: connect {addr}: Connection refused (os error 111)\n")
    );
}
