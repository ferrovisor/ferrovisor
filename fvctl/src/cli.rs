//! The command line: argument parsing, one request per invocation, the server's reply printed as it came.
//!
//! Every client command sends one request to the management API (`--addr HOST:PORT`, default
//! [`DEFAULT_ADDR`]) with the bearer token from `FVCTL_TOKEN`, writes the reply's body to standard output followed by
//! a line end, and exits with 0, or with 1 if the server answered with an error status (`fvctl: HTTP <status>` on
//! standard error) or could not be reached. Bad arguments print the usage and exit with 2.
//!
//! Before the command's request the command line asks the server for its API version once (`GET /version`) and
//! stops with a clear message if the server speaks another one; on success nothing of that shows. `fvctl version`
//! prints the server's version reply and then makes the same check.
//!
//! `fvctl sandbox run` and `fvctl mcp` are the exceptions: they make several requests (ADR-061).
//!
//! An [`Extension`] adds a subcommand that this crate does not know (the management VM's `fvctl daemon`).

use ferrovisor::api::{self, API_VERSION};
use ferrovisor::{Client, Error};
use serde_json::{Map, Value};
use std::io::Write;

/// The API's address unless `--addr` says otherwise (the daemon inside the management VM).
pub const DEFAULT_ADDR: &str = "127.0.0.1:8080";

/// Bad arguments: the front end prints the usage and exits with 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Usage;

/// A subcommand that another binary adds to this command line.
///
/// ```no_run
/// use fvctl::cli::{self, Extension, Usage};
///
/// let hello = |args: &[String]| -> Result<i32, Usage> {
///     match args {
///         [] => {
///             println!("hello");
///             Ok(0)
///         }
///         _ => Err(Usage),
///     }
/// };
/// let ext = [Extension { command: "hello", usage: "hello", run: &hello }];
/// std::process::exit(cli::run(std::env::args().skip(1), &ext));
/// ```
pub struct Extension<'a> {
    /// The first argument that selects it.
    pub command: &'a str,
    /// Its line in the usage text (without indentation).
    pub usage: &'a str,
    /// Runs it with the arguments after `command` and returns the exit status; `Err(Usage)` for bad arguments (print
    /// your own message first if the usage alone does not say what is wrong).
    pub run: &'a dyn Fn(&[String]) -> Result<i32, Usage>,
}

/// The usage text of the client commands.
const CLIENT_USAGE: &str = "  version | stats | logs | hvlog [prev] [OFFSET] | reset | restart | volumes
  vm list | vm status ID | vm console ID [OFFSET] | vm destroy ID | vm fork ID [--net] [--egress allow|deny|ADDR,ADDR] [--ttl SECONDS] [--name NAME] [--wait]
            [--publish PORT,PORT --allow CIDR,CIDR]
  template create (same flags as vm create) | template list | template rm ID
            [--hostname H] [--data TEXT]
  image put FILE NAME | image list | image rm NAME
  vm create --kernel IMAGE --initramfs IMAGE [--mem MIB] [--vcpus N] [--net] [--uart]
            [--cmdline STR] [--egress allow|deny|ADDR,ADDR] [--name NAME] [--snapshot]
            [--hostname H] [--data TEXT] [--publish PORT,PORT --allow CIDR,CIDR]";

/// The usage text with the extensions' lines.
pub fn usage_text(extensions: &[Extension<'_>]) -> String {
    let mut u = String::from("usage: fvctl [--addr HOST:PORT] <command>\n");
    for e in extensions {
        u += &format!("  {}\n", e.usage);
    }
    u + CLIENT_USAGE + "\n" + crate::sandbox::USAGE + "\n" + crate::mcp::USAGE
}

/// What a client command sends.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Command {
    /// `GET /version`: printed, then checked
    Version,
    /// one request with an optional JSON body
    Request {
        method: &'static str,
        path: String,
        body: Option<String>,
    },
    /// `PUT /images/NAME` with the file as the body
    Upload { file: String, name: String },
}

/// Run the command line `args` (without the program name) and return the exit status. `extensions` add
/// subcommands; `fvctl daemon` without an extension for it says where the daemon is and fails.
pub fn run<I: IntoIterator<Item = String>>(args: I, extensions: &[Extension<'_>]) -> i32 {
    let mut args: Vec<String> = args.into_iter().collect();
    let mut addr = DEFAULT_ADDR.to_string();
    if args.first().map(String::as_str) == Some("--addr") {
        if args.len() < 2 {
            return usage(extensions);
        }
        addr = args[1].clone();
        args.drain(..2);
    }
    if let Some(first) = args.first() {
        if let Some(e) = extensions.iter().find(|e| e.command == first) {
            return match (e.run)(&args[1..]) {
                Ok(code) => code,
                Err(Usage) => usage(extensions),
            };
        }
        if first == "check" {
            // the placeholder release 0.0.1 had it
            eprintln!("fvctl: whether a machine can run Ferrovisor is checked by `ferrovisor check` (`cargo install ferrovisor`)");
            return 1;
        }
        if first == "daemon" {
            eprintln!(
                "fvctl: `fvctl daemon` is not part of this build: the daemon runs inside Ferrovisor's management VM and \
                 is built with the hypervisor from its source tree; this fvctl is the client of its API"
            );
            return 1;
        }
    }
    // the commands that are more than one request
    let more = match args.first().map(String::as_str) {
        Some("sandbox") => {
            Some(crate::sandbox::parse(&args[1..]).map(|r| crate::sandbox::run(&addr, r)))
        }
        Some("mcp") => Some(crate::mcp::parse(&args[1..]).map(|o| crate::mcp::run(&addr, o))),
        _ => None,
    };
    if let Some(r) = more {
        return r.unwrap_or_else(|Usage| usage(extensions));
    }
    match parse(&args) {
        Ok(c) => execute(&addr, c),
        Err(Usage) => usage(extensions),
    }
}

fn usage(extensions: &[Extension<'_>]) -> i32 {
    eprintln!("{}", usage_text(extensions));
    2
}

/// `allow`, `deny` or a list of addresses.
pub(crate) fn egress(v: &str) -> Value {
    match v {
        "allow" | "deny" => v.into(),
        l => l.split(',').map(str::to_string).collect::<Vec<_>>().into(),
    }
}

fn number(v: &str) -> Result<Value, Usage> {
    v.parse::<u64>().map(Value::from).map_err(|_| Usage)
}

/// `PORT,PORT` of `--publish`.
fn ports(v: &str) -> Result<Value, Usage> {
    v.split(',')
        .map(number)
        .collect::<Result<Vec<_>, _>>()
        .map(Value::from)
}

/// `CIDR,CIDR` of `--allow`.
fn allow(v: &str) -> Value {
    v.split(',').map(str::to_string).collect::<Vec<_>>().into()
}

/// The arguments of a client command (after `--addr`).
fn parse(args: &[String]) -> Result<Command, Usage> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let get = |path: String| Command::Request {
        method: "GET",
        path,
        body: None,
    };
    let bare = |method, path: String| Command::Request {
        method,
        path,
        body: None,
    };
    Ok(match a.as_slice() {
        ["version"] => Command::Version,
        ["stats"] => get("/stats".into()),
        ["logs"] => get("/logs".into()),
        ["reset"] => bare("POST", "/reset".into()),
        ["restart"] => bare("POST", "/restart".into()),
        ["hvlog"] => get("/hvlog".into()),
        ["hvlog", "prev"] => get("/hvlog/prev".into()),
        ["hvlog", "prev", off] => get(format!("/hvlog/prev?offset={off}")),
        ["hvlog", off] => get(format!("/hvlog?offset={off}")),
        ["volumes"] => get("/volumes".into()),
        ["vm", "list"] => get("/vms".into()),
        ["vm", "status", id] => get(format!("/vms/{id}")),
        ["vm", "console", id] => get(format!("/vms/{id}/console")),
        ["vm", "console", id, off] => get(format!("/vms/{id}/console?offset={off}")),
        ["template", "list"] => get("/templates".into()),
        ["template", "rm", id] => bare("DELETE", format!("/templates/{id}")),
        ["image", "list"] => get("/images".into()),
        ["image", "rm", name] => bare("DELETE", format!("/images/{name}")),
        ["image", "put", file, name] => Command::Upload {
            file: file.to_string(),
            name: name.to_string(),
        },
        ["vm", "destroy", id] => bare("DELETE", format!("/vms/{id}")),
        ["vm", "fork", id, rest @ ..] => {
            let mut o = Map::new();
            let mut wait = false;
            let mut i = 0;
            while i < rest.len() {
                let val = |i: usize| rest.get(i + 1).copied().ok_or(Usage);
                match rest[i] {
                    "--hostname" => {
                        o.insert("hostname".into(), val(i)?.into());
                        i += 1
                    }
                    "--data" => {
                        o.insert("user_data".into(), val(i)?.into());
                        i += 1
                    }
                    "--name" => {
                        o.insert("name".into(), val(i)?.into());
                        i += 1
                    }
                    "--ttl" => {
                        o.insert("ttl_s".into(), number(val(i)?)?);
                        i += 1
                    }
                    "--egress" => {
                        o.insert("egress".into(), egress(val(i)?));
                        i += 1
                    }
                    "--net" => {
                        o.insert("net".into(), true.into());
                    }
                    "--publish" => {
                        o.insert("publish".into(), ports(val(i)?)?);
                        i += 1
                    }
                    "--allow" => {
                        o.insert("allow".into(), allow(val(i)?));
                        i += 1
                    }
                    "--wait" => wait = true,
                    _ => return Err(Usage),
                };
                i += 1;
            }
            let body = (!o.is_empty()).then(|| Value::Object(o).to_string());
            let q = if wait { "?wait=ready" } else { "" };
            Command::Request {
                method: "POST",
                path: format!("/vms/{id}/fork{q}"),
                body,
            }
        }
        [kind @ ("vm" | "template"), "create", rest @ ..] => {
            let mut o = Map::new();
            let mut i = 0;
            while i < rest.len() {
                let val = |i: usize| rest.get(i + 1).copied().ok_or(Usage);
                let key = match rest[i] {
                    "--kernel" => "kernel",
                    "--initramfs" => "initramfs",
                    "--mem" => "mem_mib",
                    "--vcpus" => "vcpus",
                    "--cmdline" => "cmdline",
                    "--name" => "name",
                    "--hostname" => "hostname",
                    "--data" => "user_data",
                    "--egress" => "egress",
                    "--publish" => "publish",
                    "--allow" => "allow",
                    flag @ ("--snapshot" | "--net" | "--uart") => {
                        o.insert(flag[2..].into(), true.into());
                        i += 1;
                        continue;
                    }
                    _ => return Err(Usage),
                };
                let v = val(i)?;
                let v = match key {
                    "mem_mib" | "vcpus" => number(v)?,
                    "egress" => egress(v),
                    "publish" => ports(v)?,
                    "allow" => allow(v),
                    _ => v.into(),
                };
                o.insert(key.into(), v);
                i += 2;
            }
            Command::Request {
                method: "POST",
                path: if *kind == "template" {
                    "/templates"
                } else {
                    "/vms"
                }
                .into(),
                body: Some(Value::Object(o).to_string()),
            }
        }
        _ => return Err(Usage),
    })
}

/// Send the command and print the reply; the exit status.
fn execute(addr: &str, c: Command) -> i32 {
    match send(addr, c) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("fvctl: {e}");
            1
        }
    }
}

fn send(addr: &str, c: Command) -> Result<i32, Error> {
    let client = Client::new(addr)?;
    let reply = match c {
        Command::Version => {
            let r = client.request("GET", "/version", None)?;
            let code = print(&r)?;
            if r.status == 200 {
                compatible(&r.body)?;
            }
            return Ok(code);
        }
        Command::Upload { file, name } => {
            // the file first: a missing one is reported without asking the server anything
            let mut f = std::fs::File::open(&file).map_err(|e| io_error(&file, e))?;
            let len = f.metadata().map_err(|e| io_error(&file, e))?.len();
            check_version(&client)?;
            client.request_stream("PUT", &format!("/images/{name}"), &mut f, len)?
        }
        Command::Request { method, path, body } => {
            check_version(&client)?;
            client.request(method, &path, body.as_deref().map(str::as_bytes))?
        }
    };
    print(&reply)
}

fn io_error(file: &str, e: std::io::Error) -> Error {
    Error::Io(std::io::Error::new(e.kind(), format!("{file}: {e}")))
}

/// The version check before a command: a server of another API version stops it. Any other answer (an error status
/// such as 401, or a reply that is not the API's) lets the command go on, so that its own request shows what the
/// server says, as it always did; a connection that fails stops it with that error.
fn check_version(client: &Client) -> Result<(), Error> {
    match client.check_version_now() {
        Ok(_) => Ok(()),
        Err(e @ (Error::Version { .. } | Error::Io(_))) => Err(e),
        Err(_) => Ok(()),
    }
}

/// Does the reply of `GET /version` name this API version?
fn compatible(body: &[u8]) -> Result<(), Error> {
    match serde_json::from_slice::<api::Version>(body) {
        Ok(v) if v.api == Some(API_VERSION) => Ok(()),
        Ok(v) => Err(Error::Version {
            server: v.api,
            client: API_VERSION,
        }),
        // not the API's version reply: printed above, nothing to compare
        Err(_) => Ok(()),
    }
}

/// The body and a line end on standard output; an error status on standard error. The exit status.
fn print(r: &ferrovisor::Reply) -> Result<i32, Error> {
    let mut out = std::io::stdout().lock();
    out.write_all(&r.body)
        .and_then(|()| out.write_all(b"\n"))
        .and_then(|()| out.flush())
        .map_err(|e| Error::Io(std::io::Error::new(e.kind(), format!("stdout: {e}"))))?;
    if r.status >= 400 {
        eprintln!("fvctl: HTTP {}", r.status);
        return Ok(1);
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn args(s: &[&str]) -> Vec<String> {
        s.iter().map(|a| a.to_string()).collect()
    }

    fn req(method: &'static str, path: &str, body: Option<&str>) -> Command {
        Command::Request {
            method,
            path: path.into(),
            body: body.map(str::to_string),
        }
    }

    #[test]
    fn commands_become_requests() {
        for (a, want) in [
            (&["version"][..], Command::Version),
            (
                &["hvlog", "prev", "12"],
                req("GET", "/hvlog/prev?offset=12", None),
            ),
            (
                &["vm", "console", "3", "8"],
                req("GET", "/vms/3/console?offset=8", None),
            ),
            (
                &["template", "rm", "4"],
                req("DELETE", "/templates/4", None),
            ),
            (&["reset"], req("POST", "/reset", None)),
            (&["vm", "fork", "4"], req("POST", "/vms/4/fork", None)),
            (
                &[
                    "vm",
                    "fork",
                    "4",
                    "--net",
                    "--publish",
                    "80,443",
                    "--allow",
                    "192.0.2.0/24",
                    "--wait",
                ],
                req(
                    "POST",
                    "/vms/4/fork?wait=ready",
                    Some(r#"{"allow":["192.0.2.0/24"],"net":true,"publish":[80,443]}"#),
                ),
            ),
            (&["vm", "create"], req("POST", "/vms", Some("{}"))),
            (
                &[
                    "vm",
                    "create",
                    "--net",
                    "--publish",
                    "22,80",
                    "--allow",
                    "192.0.2.0/24",
                ],
                req(
                    "POST",
                    "/vms",
                    Some(r#"{"allow":["192.0.2.0/24"],"net":true,"publish":[22,80]}"#),
                ),
            ),
            (
                &[
                    "template",
                    "create",
                    "--kernel",
                    "k",
                    "--initramfs",
                    "i",
                    "--mem",
                    "64",
                    "--egress",
                    "192.0.2.1,192.0.2.2",
                    "--uart",
                ],
                req(
                    "POST",
                    "/templates",
                    Some(
                        r#"{"egress":["192.0.2.1","192.0.2.2"],"initramfs":"i","kernel":"k","mem_mib":64,"uart":true}"#,
                    ),
                ),
            ),
            (
                &["image", "put", "f", "n"],
                Command::Upload {
                    file: "f".into(),
                    name: "n".into(),
                },
            ),
        ] {
            assert_eq!(parse(&args(a)), Ok(want), "{a:?}");
        }
        for bad in [
            &[][..],
            &["vm"],
            &["vm", "list", "x"],
            &["vm", "create", "--mem", "x"],
            &["vm", "create", "--kernel"],
            &["vm", "fork", "4", "--ttl", "-1"],
            &["vm", "fork", "4", "--publish", "80,x"],
            &["vm", "create", "--publish", "80,x"],
            &["image", "put", "f"],
            &["daemon"],
        ] {
            assert_eq!(parse(&args(bad)), Err(Usage), "{bad:?}");
        }
    }

    #[test]
    fn extensions_get_their_command_and_its_arguments() {
        let seen = std::cell::RefCell::new(Vec::new());
        let f = |a: &[String]| -> Result<i32, Usage> {
            seen.borrow_mut().push(a.to_vec());
            if a.is_empty() {
                Err(Usage)
            } else {
                Ok(7)
            }
        };
        let ext = [Extension {
            command: "daemon",
            usage: "daemon [--listen ADDR]",
            run: &f,
        }];
        assert_eq!(
            run(args(&["--addr", "192.0.2.1:1", "daemon", "--x"]), &ext),
            7
        );
        assert_eq!(run(args(&["daemon"]), &ext), 2);
        assert_eq!(*seen.borrow(), [args(&["--x"]), args(&[])]);
        assert!(usage_text(&ext).contains("\n  daemon [--listen ADDR]\n  version | stats"));
        assert!(!usage_text(&[]).contains("daemon"));
        // without the extension `daemon` fails with a message, not the usage
        assert_eq!(run(args(&["daemon", "--listen", "0.0.0.0:8080"]), &[]), 1);
        assert_eq!(run(args(&["--addr"]), &[]), 2);
    }

    /// A server that answers every connection with `reply` and counts them.
    fn server(reply: &'static str) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = n.clone();
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = c.read(&mut buf);
                let _ = write!(
                    c,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{reply}",
                    reply.len()
                );
            }
        });
        (addr, n)
    }

    #[test]
    fn a_server_of_another_api_version_is_refused() {
        for body in [r#"{"abi":"0x60000","api":2}"#, r#"{"abi":"0x40000"}"#] {
            let body: &'static str = Box::leak(body.to_string().into_boxed_str());
            let (addr, n) = server(body);
            // the command's own request is not sent
            let e = send(&addr, req("GET", "/vms", None)).unwrap_err();
            assert!(matches!(e, Error::Version { client: 1, .. }), "{e:?}");
            assert!(e.to_string().contains("API version"), "{e}");
            assert_eq!(n.load(std::sync::atomic::Ordering::SeqCst), 1);
            // `version` shows the reply, then refuses
            assert!(matches!(
                send(&addr, Command::Version),
                Err(Error::Version { .. })
            ));
            assert_eq!(n.load(std::sync::atomic::Ordering::SeqCst), 2);
        }
        let (addr, n) = server(r#"{"abi":"0x50000","api":1}"#);
        assert_eq!(send(&addr, req("GET", "/vms", None)).unwrap(), 0);
        assert_eq!(send(&addr, Command::Version).unwrap(), 0);
        assert_eq!(
            n.load(std::sync::atomic::Ordering::SeqCst),
            3,
            "one version request per command"
        );
    }
}
