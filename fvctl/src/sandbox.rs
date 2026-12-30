//! `fvctl sandbox run`: one command in a VM of its own (ADR-061).

use crate::cli::Usage;
use ferrovisor::api::{self, Base64, ExecEvent};
use ferrovisor::{Client, Error};
use std::io::{Read, Write};
use std::time::Duration;

/// Exit status when the command did not get to run or its end is unknown (as `docker run` has it).
const OWN_FAILURE: i32 = 125;
/// Exit status when the time was over (as `timeout` has it).
const TIMED_OUT: i32 = 124;
/// Most standard input: the request is limited to 1 MiB, in base64.
const STDIN_MAX: u64 = 700 << 10;
/// How long a fork may take until its agent is ready.
pub(crate) const READY: Duration = Duration::from_secs(60);

pub(crate) const USAGE: &str =
    "  sandbox run TEMPLATE [--egress allow|deny|ADDR,ADDR] [--timeout SECONDS] [--env NAME=VALUE]... [--cwd DIR] [-i] -- COMMAND [ARG]...";

#[derive(Debug, PartialEq)]
pub(crate) struct Run {
    template: String,
    egress: Option<api::Egress>,
    stdin: bool,
    cmd: api::Exec,
}

/// `allow`, `deny` or addresses, with the server's rules.
pub(crate) fn egress(v: &str) -> Result<api::Egress, Usage> {
    serde_json::from_value(crate::cli::egress(v)).map_err(|e| {
        eprintln!("fvctl: {e}");
        Usage
    })
}

pub(crate) fn parse(args: &[String]) -> Result<Run, Usage> {
    let (["run", template], rest) = args
        .split_at_checked(2)
        .map(|(a, b)| ([a[0].as_str(), a[1].as_str()], b))
        .ok_or(Usage)?
    else {
        return Err(Usage);
    };
    let split = rest.iter().position(|a| a == "--").ok_or(Usage)?;
    let (opts, argv) = (&rest[..split], &rest[split + 1..]);
    if argv.is_empty() || template.starts_with('-') {
        return Err(Usage);
    }
    let mut r = Run {
        template: template.to_string(),
        egress: None,
        stdin: false,
        cmd: api::Exec {
            argv: argv.to_vec(),
            ..api::Exec::default()
        },
    };
    let mut it = opts.iter();
    while let Some(o) = it.next() {
        if o == "-i" {
            r.stdin = true;
            continue;
        }
        let v = it.next().ok_or(Usage)?;
        match o.as_str() {
            "--egress" => r.egress = Some(egress(v)?),
            "--timeout" => {
                r.cmd.timeout_s = Some(v.parse().map_err(|_| Usage)?);
            }
            "--cwd" => r.cmd.cwd = v.clone(),
            "--env" => {
                let (k, v) = v.split_once('=').ok_or(Usage)?;
                r.cmd.env.insert(k.into(), v.into());
            }
            _ => return Err(Usage),
        }
    }
    Ok(r)
}

/// The template with this name, or this id.
pub(crate) fn template(c: &Client, name: &str) -> Result<u32, Error> {
    let l = c.templates()?;
    let named: Vec<u32> = l.iter().filter(|t| t.name == name).map(|t| t.id).collect();
    match named[..] {
        [id] => Ok(id),
        [] => name
            .parse()
            .ok()
            .filter(|id| l.iter().any(|t| t.id == *id))
            .ok_or_else(|| {
                Error::Invalid(format!(
                    "no template {name:?} (make one: `fvctl template create ... --net --name {name}`)"
                ))
            }),
        _ => Err(Error::Invalid(format!(
            "several templates are named {name:?}: use one of the ids {named:?}"
        ))),
    }
}

/// Fork a sandbox and wait until its agent is ready. One that does not get ready is destroyed.
pub(crate) fn fork(c: &Client, template: u32, spec: &api::Fork) -> Result<u32, Error> {
    match c.fork_template(template, spec, READY) {
        Ok(f) => Ok(f.id),
        Err(e) => {
            if let Error::NotReady { id } = e {
                let _ = c.destroy(id);
            }
            Err(e)
        }
    }
}

pub(crate) fn run(addr: &str, r: Run) -> i32 {
    match Client::new(addr).and_then(|c| execute(&c, r)) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("fvctl: {e}");
            OWN_FAILURE
        }
    }
}

fn execute(c: &Client, mut r: Run) -> Result<i32, Error> {
    if r.stdin {
        let mut b = Vec::new();
        let n = std::io::stdin()
            .take(STDIN_MAX + 1)
            .read_to_end(&mut b)
            .map_err(Error::Io)?;
        if n as u64 > STDIN_MAX {
            let kib = STDIN_MAX >> 10;
            return Err(Error::Invalid(format!("standard input: at most {kib} KiB")));
        }
        r.cmd.stdin_b64 = Base64(b);
    }
    let time = r.cmd.timeout_s.unwrap_or(api::EXEC_TIMEOUT_S);
    let spec = api::Fork {
        name: Some("sandbox-run".into()),
        net: true,
        egress: r.egress,
        // a net below the one of `destroy`: this process may die before the command starts
        ttl_s: Some(time.min(api::EXEC_TIMEOUT_MAX_S) + READY.as_secs() + 60),
        ..api::Fork::default()
    };
    let id = fork(c, template(c, &r.template)?, &spec)?;
    // the server destroys the VM after the command, and when this process is interrupted
    let end = c
        .exec_stream(id, &r.cmd, true)
        .and_then(|s| pass_on(s, &mut std::io::stdout(), &mut std::io::stderr()));
    if end.is_err() {
        // perhaps the command never got there; mostly this finds nothing
        let _ = c.destroy(id);
    }
    let end = end?;
    if end.timed_out {
        eprintln!("fvctl: killed after {time} s (--timeout)");
        return Ok(TIMED_OUT);
    }
    Ok(match (end.exit_code, end.signal) {
        (Some(c), _) => c & 0xff,
        (None, s) => 128 + (s.unwrap_or(0) & 0x7f),
    })
}

/// Copy the output of a command as it comes; its end.
fn pass_on(
    events: impl Iterator<Item = Result<ExecEvent, Error>>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> Result<api::ExecEnd, Error> {
    let put = |w: &mut dyn Write, b: Base64| {
        w.write_all(&b.0)
            .and_then(|()| w.flush())
            .map_err(Error::Io)
    };
    for e in events {
        match e? {
            ExecEvent::Stdout(b) => put(out, b)?,
            ExecEvent::Stderr(b) => put(err, b)?,
            ExecEvent::Exit(end) => return Ok(end),
            ExecEvent::Error(m) => return Err(Error::Protocol(m)),
        }
    }
    Err(Error::Protocol("the output ended without a result".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Result<Run, Usage> {
        parse(&s.split(' ').map(str::to_string).collect::<Vec<_>>())
    }

    #[test]
    fn arguments() {
        let r = p(
            "run py --timeout 5 --env A=b=c --env X= --cwd /w -i --egress 192.0.2.1 -- sh -c -- x",
        )
        .unwrap();
        assert_eq!((r.template.as_str(), r.stdin), ("py", true));
        assert_eq!(r.egress, Some(api::Egress::Only(vec!["192.0.2.1".into()])));
        assert_eq!((r.cmd.timeout_s, r.cmd.cwd.as_str()), (Some(5), "/w"));
        assert_eq!(r.cmd.argv, ["sh", "-c", "--", "x"]);
        assert_eq!(r.cmd.env["A"], "b=c");
        assert_eq!(p("run 3 -- id").unwrap().egress, None);
        for bad in [
            "run",
            "run py",
            "run py id",
            "run py --",
            "run -- id",
            "stop py -- id",
            "run py --timeout -- id",
            "run py --timeout x -- id",
            "run py --env A -- id",
            "run py --egress lan -- id",
            "run py --what 1 -- id",
        ] {
            assert_eq!(p(bad), Err(Usage), "{bad}");
        }
    }

    #[test]
    fn output_is_passed_on_until_the_result() {
        let b = |s: &str| Base64(s.as_bytes().to_vec());
        let end = api::ExecEnd {
            exit_code: Some(3),
            ..Default::default()
        };
        let (mut o, mut e) = (vec![], vec![]);
        let ev = vec![
            Ok(ExecEvent::Stdout(b("a"))),
            Ok(ExecEvent::Stderr(b("b"))),
            Ok(ExecEvent::Stdout(b("c"))),
            Ok(ExecEvent::Exit(end)),
        ];
        assert_eq!(pass_on(ev.into_iter(), &mut o, &mut e).unwrap(), end);
        assert_eq!((&o[..], &e[..]), (&b"ac"[..], &b"b"[..]));
        let lost = vec![
            Ok(ExecEvent::Stdout(b("a"))),
            Ok(ExecEvent::Error("x".into())),
        ];
        assert!(pass_on(lost.into_iter(), &mut o, &mut e).is_err());
        assert!(pass_on([].into_iter(), &mut o, &mut e).is_err());
    }
}
