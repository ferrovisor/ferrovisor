//! `fvctl sandbox run`, `fvctl mcp` and the client library against the daemon's real server and the real guest agent, with a
//! fake hypervisor: everything of ADR-061 but the virtual machine.

mod common;

use common::{sandboxes, FakeHv, FakeNet, TOKEN};
use ferrovisor::api::{Base64, CreateVm, Exec, ExecEvent, Fork};
use ferrovisor::{Client, Error};
use fvctl_daemon::serve::Server;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

type Srv = Arc<Server<FakeHv, FakeNet>>;

/// A daemon with the template `box`.
fn start() -> (String, Srv, Client, u32) {
    let (url, srv) = sandboxes();
    let c = Client::new(&url).unwrap().with_token(TOKEN).unwrap();
    for n in ["k", "i"] {
        c.upload_image(n, &mut &b"x"[..], 1).unwrap();
    }
    let mut t = CreateVm::new("k", "i");
    (t.net, t.name) = (true, Some("box".into()));
    let id = c.create_template(&t, Duration::from_secs(5)).unwrap().id;
    (url, srv, c, id)
}

/// The daemon package's binary has the whole command line of `fvctl`.
fn fvctl(url: &str) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_fvctl-daemon"));
    c.args(["--addr", url.trim_start_matches("http://")])
        .env("FVCTL_TOKEN", TOKEN);
    c
}

/// VMs besides the template.
fn others(c: &Client, template: u32) -> usize {
    c.vms().unwrap().iter().filter(|v| v.id != template).count()
}

fn eventually(f: impl Fn() -> bool) -> bool {
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(8) {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

#[test]
fn the_client_library_runs_commands_and_moves_files() {
    let (_url, _srv, c, t) = start();
    let spec = Fork {
        net: true,
        ..Fork::default()
    };
    let id = c
        .fork_template(t, &spec, Duration::from_secs(5))
        .unwrap()
        .id;
    let cmd = |s: &str| Exec {
        argv: vec!["sh".into(), "-c".into(), s.into()],
        ..Exec::default()
    };
    let r = c.exec(id, &cmd("echo a; exit 2")).unwrap();
    assert_eq!(
        (r.end.exit_code, &r.stdout_b64.0[..]),
        (Some(2), &b"a\n"[..])
    );
    let ev: Vec<ExecEvent> = c
        .exec_stream(id, &cmd("echo a"), false)
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(ev[0], ExecEvent::Stdout(Base64(b"a\n".to_vec())));
    assert!(matches!(ev[1], ExecEvent::Exit(_)) && ev.len() == 2);
    // cancelled from another thread: the stream ends with an error, at once
    let mut s = c.exec_stream(id, &cmd("echo a; sleep 60"), false).unwrap();
    assert!(s.next().unwrap().is_ok());
    let stop = s.canceller();
    let t0 = Instant::now();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        stop.cancel();
    });
    assert!(s.next().unwrap().is_err() && s.next().is_none());
    assert!(t0.elapsed() < Duration::from_secs(3));
    // also one that has said nothing yet
    let mut s = c.exec_stream(id, &cmd("sleep 60"), false).unwrap();
    let stop = s.canceller();
    let t0 = Instant::now();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        stop.cancel();
    });
    assert!(s.next().unwrap().is_err() && t0.elapsed() < Duration::from_secs(3));
    // a name that has to be encoded
    let d = std::env::temp_dir().join(format!("fv-lib {}%+ü", std::process::id()));
    let p = d.join("f").to_str().unwrap().to_string();
    assert_eq!(c.write_file(id, &p, b"data", 0o600).unwrap().size, 4);
    assert_eq!(c.read_file(id, &p).unwrap(), b"data");
    std::fs::remove_dir_all(d).unwrap();
    assert!(matches!(
        c.read_file(id, &p),
        Err(Error::Api { status: 404, .. })
    ));
    assert!(matches!(c.read_file(id, "etc"), Err(Error::Invalid(_))));
}

#[test]
fn sandbox_run_behaves_like_the_command() {
    let (url, _srv, c, t) = start();
    let run = |args: &[&str], input: &[u8]| -> Output {
        let mut p = fvctl(&url)
            .args(["sandbox", "run"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = p.stdin.take().unwrap().write_all(input);
        p.wait_with_output().unwrap()
    };
    let o = run(
        &[
            "box",
            "-i",
            "--env",
            "A=b",
            "--",
            "sh",
            "-c",
            "cat; echo $A >&2; exit 7",
        ],
        b"in",
    );
    assert_eq!(
        (o.status.code(), &o.stdout[..], &o.stderr[..]),
        (Some(7), &b"in"[..], &b"b\n"[..])
    );
    assert_eq!(
        run(&[&t.to_string(), "--", "true"], b"").status.code(),
        Some(0)
    );
    assert_eq!(
        run(&["box", "--", "sh", "-c", "kill -9 $$"], b"")
            .status
            .code(),
        Some(137)
    );
    let o = run(&["box", "--timeout", "1", "--", "sleep", "60"], b"");
    assert!(o.status.code() == Some(124) && !o.stderr.is_empty());
    for bad in [&["nobox", "--", "true"][..], &["box", "--", "/no/such"]] {
        let o = run(bad, b"");
        assert!(
            o.status.code() == Some(125) && !o.stderr.is_empty(),
            "{o:?}"
        );
    }
    assert_eq!(run(&["box"], b"").status.code(), Some(2));
    assert!(
        eventually(|| others(&c, t) == 0),
        "a sandbox was left behind"
    );
    // interrupted: the sandbox goes too
    let mut p = fvctl(&url)
        .args(["sandbox", "run", "box", "--", "sleep", "60"])
        .spawn()
        .unwrap();
    assert!(eventually(|| others(&c, t) == 1));
    std::thread::sleep(Duration::from_millis(500));
    p.kill().unwrap();
    p.wait().unwrap();
    assert!(
        eventually(|| others(&c, t) == 0),
        "a sandbox was left behind"
    );
}

/// An MCP client with a server process.
struct Mcp {
    p: Child,
    to: Option<ChildStdin>,
    from: BufReader<ChildStdout>,
    id: u32,
}

impl Mcp {
    fn start(url: &str, args: &[&str]) -> Mcp {
        let mut p = fvctl(url)
            .args(["mcp", "--template", "box"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let (to, from) = (p.stdin.take(), BufReader::new(p.stdout.take().unwrap()));
        Mcp { p, to, from, id: 0 }
    }
    fn send(&mut self, v: Value) {
        writeln!(self.to.as_mut().unwrap(), "{v}").unwrap();
    }
    fn read(&mut self) -> Value {
        let mut l = String::new();
        self.from.read_line(&mut l).unwrap();
        serde_json::from_str(&l).unwrap()
    }
    fn begin(&mut self, tool: &str, args: Value) -> u32 {
        self.id += 1;
        let (id, params) = (self.id, json!({"name": tool, "arguments": args}));
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params}));
        id
    }
    /// The text of a tool's result and whether it failed.
    fn call(&mut self, tool: &str, args: Value) -> (String, bool) {
        let id = self.begin(tool, args);
        let r = self.read();
        assert_eq!(r["id"], id, "{r}");
        let r = &r["result"];
        let text = r["content"][0]["text"].as_str().unwrap().to_string();
        (text, r["isError"].as_bool().unwrap())
    }
    fn create(&mut self) -> u64 {
        let (t, failed) = self.call("sandbox_create", json!({}));
        assert!(!failed, "{t}");
        serde_json::from_str::<Value>(&t).unwrap()["sandbox"]
            .as_u64()
            .unwrap()
    }
}

#[test]
fn an_mcp_client_uses_sandboxes() {
    let (url, _srv, c, t) = start();
    let mut m = Mcp::start(&url, &["--max", "2", "--timeout", "30"]);
    let a = m.create();
    let (r, failed) = m.call(
        "sandbox_exec",
        json!({"sandbox": a, "command": "cat; echo e >&2; exit 5", "stdin": "in"}),
    );
    assert_eq!(
        (r.as_str(), failed),
        (
            "exit code 5\n--- stdout ---\nin\n--- stderr ---\ne\n",
            false
        )
    );
    let d = std::env::temp_dir().join(format!("fv-mcp-{}", std::process::id()));
    let f = d.join("x y").to_str().unwrap().to_string();
    let put = |v: &str, enc: &str| json!({"sandbox": a, "path": f, "content": v, "encoding": enc, "executable": true});
    assert_eq!(
        m.call("sandbox_write_file", put("hé", "utf-8")),
        ("3 bytes written".into(), false)
    );
    assert_eq!(
        m.call("sandbox_read_file", json!({"sandbox": a, "path": f})),
        ("hé".into(), false)
    );
    assert!(!m.call("sandbox_write_file", put("/w==", "base64")).1);
    assert_eq!(
        m.call("sandbox_read_file", json!({"sandbox": a, "path": f}))
            .0,
        "base64: /w=="
    );
    std::fs::remove_dir_all(d).unwrap();
    // the limits of the person who started it
    assert!(
        m.call(
            "sandbox_exec",
            json!({"sandbox": a, "command": "id", "timeout_s": 31})
        )
        .1
    );
    let b = m.create();
    assert!(a != b && m.call("sandbox_create", json!({})).1);
    // VMs it did not make: the template, one of somebody else, and one that took the id of a sandbox
    let spec = Fork {
        net: true,
        name: Some("mcp-other".into()),
        ..Fork::default()
    };
    let other = c
        .fork_template(t, &spec, Duration::from_secs(5))
        .unwrap()
        .id;
    for id in [t, other, 1, 0] {
        for tool in ["sandbox_destroy", "sandbox_exec"] {
            let (text, failed) = m.call(tool, json!({"sandbox": id, "command": "id"}));
            assert!(failed && text.contains("no sandbox"), "{text}");
        }
    }
    // one that is gone makes room
    c.destroy(b as u32).unwrap();
    assert!(m
        .call("sandbox_exec", json!({"sandbox": b, "command": "id"}))
        .0
        .contains("is gone"));
    let b = m.create();
    // a cancelled call ends the command, gets no answer, and does not keep others waiting
    let slow = m.begin("sandbox_exec", json!({"sandbox": a, "command": "sleep 60"}));
    std::thread::sleep(Duration::from_millis(500));
    m.send(json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": slow}}));
    assert_eq!(
        m.call("sandbox_destroy", json!({"sandbox": b})),
        ("destroyed".into(), false)
    );
    // the end of the input destroys what is left, also with a command running
    m.begin("sandbox_exec", json!({"sandbox": a, "command": "sleep 60"}));
    std::thread::sleep(Duration::from_millis(500));
    let t0 = Instant::now();
    m.to = None;
    assert!(m.p.wait().unwrap().success() && t0.elapsed() < Duration::from_secs(5));
    let left: Vec<u32> = c.vms().unwrap().iter().map(|v| v.id).collect();
    assert_eq!(left, [t, other]);
}
