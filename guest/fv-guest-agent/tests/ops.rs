//! The agent over a real socket: what the daemon sees for each kind of end.
use fv_exec::*;
use fv_guest_agent::{handle, serve, Defaults};
use std::io::{BufReader, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::time::{Duration, Instant};

fn defaults() -> Defaults {
    Defaults {
        env: vec![b"FROM=image".to_vec(), b"BOTH=image".to_vec()],
        cwd: b"/usr".to_vec(),
    }
}

/// A connection to an agent of its own, greeting read.
fn connect(busy: bool) -> TcpStream {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let _ = handle(&s, 7, &defaults(), busy);
    });
    c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let hello = Message::Hello {
        version: VERSION,
        vm_id: 7,
    };
    assert_eq!(read_message(&mut &c, &mut vec![]).unwrap(), hello);
    c
}

#[derive(Debug, Default)]
struct End {
    out: Vec<u8>,
    err: Vec<u8>,
    data: Vec<u8>,
    exit: Option<(Status, bool)>,
    done: Option<u64>,
    error: Option<ErrorKind>,
}

/// Everything up to the end of the connection; nothing may follow the result.
fn collect(c: &TcpStream) -> End {
    let (mut e, mut buf) = (End::default(), vec![]);
    let mut rd = BufReader::new(c);
    while let Ok(m) = read_message(&mut rd, &mut buf) {
        assert!(
            e.exit.is_none() && e.done.is_none() && e.error.is_none(),
            "{m:?} after the result"
        );
        match m {
            Message::Stdout(d) => e.out.extend_from_slice(d),
            Message::Stderr(d) => e.err.extend_from_slice(d),
            Message::Data(d) => e.data.extend_from_slice(d),
            Message::Exit { status, timed_out } => e.exit = Some((status, timed_out)),
            Message::Done { size } => e.done = Some(size),
            Message::Error { kind, .. } => e.error = Some(kind),
            m => panic!("{m:?}"),
        }
    }
    e
}

fn start(argv: &[&str], env: &[&str], cwd: &str, timeout_ms: u32) -> TcpStream {
    let c = connect(false);
    let m = Message::Exec(Exec {
        timeout_ms,
        cwd: cwd.as_bytes(),
        argv: argv.iter().map(|s| s.as_bytes()).collect(),
        env: env.iter().map(|s| s.as_bytes()).collect(),
    });
    write_message(&mut &c, &m).unwrap();
    c
}

fn sh(script: &str, timeout_ms: u32) -> End {
    collect(&start(&["sh", "-c", script], &[], "", timeout_ms))
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("fv-agent-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn code(c: i32) -> Option<(Status, bool)> {
    Some((Status::Code(c), false))
}

/// Wait for `f` for up to 5 s.
fn eventually(f: impl Fn() -> bool) -> bool {
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(5) {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

/// Is the process alive (not a zombie)?
fn alive(pid: &str) -> bool {
    std::fs::read_to_string(format!("/proc/{}/stat", pid.trim()))
        .is_ok_and(|s| !s.rsplit(") ").next().unwrap_or("Z").starts_with('Z'))
}

#[test]
fn output_status_environment_and_directory() {
    let e = sh("echo out; echo err >&2; exit 3", 0);
    assert_eq!((&e.out[..], &e.err[..]), (&b"out\n"[..], &b"err\n"[..]));
    assert_eq!(e.exit, code(3));
    let c = start(
        &["sh", "-c", "echo $FROM $BOTH $MINE; pwd"],
        &["BOTH=request", "MINE=a b"],
        "",
        0,
    );
    assert_eq!(collect(&c).out, b"image request a b\n/usr\n");
    assert_eq!(collect(&start(&["pwd"], &[], "/etc", 0)).out, b"/etc\n");
    assert_eq!(
        sh("kill -TERM $$", 0).exit,
        Some((Status::Signal(15), false))
    );
}

#[test]
fn what_cannot_start_says_why() {
    let err = |argv: &[&str], cwd| collect(&start(argv, &[], cwd, 0)).error;
    assert_eq!(err(&["/no/such/program"], ""), Some(ErrorKind::NotFound));
    assert_eq!(err(&["/etc/passwd"], ""), Some(ErrorKind::Denied));
    assert_eq!(err(&["true"], "/no/such/dir"), Some(ErrorKind::NotFound));
    assert_eq!(err(&[], ""), Some(ErrorKind::Invalid));
    let c = connect(true);
    write_message(
        &mut &c,
        &Message::Get {
            path: b"/x",
            max: 1,
        },
    )
    .unwrap();
    assert_eq!(collect(&c).error, Some(ErrorKind::Busy));
    for junk in [&b"GET / HTTP/1.0\r\n\r\n"[..], &[6, 0, 0, 0, 0]] {
        let c = connect(false);
        (&c).write_all(junk).unwrap();
        assert_eq!(collect(&c).error, Some(ErrorKind::Invalid));
    }
}

#[test]
fn standard_input_reaches_the_command() {
    let c = start(&["cat"], &[], "", 0);
    let big = vec![b'x'; 300_000];
    let mut w = c.try_clone().unwrap();
    let sent = big.clone();
    let t = std::thread::spawn(move || {
        for d in sent.chunks(MAX_PAYLOAD) {
            write_message(&mut w, &Message::Data(d)).unwrap();
        }
        write_message(&mut w, &Message::DataEnd).unwrap();
    });
    let e = collect(&c);
    t.join().unwrap();
    assert!(e.out == big && e.exit == code(0));
    // a command that does not read it is not disturbed
    let c = start(&["true"], &[], "", 0);
    let _ = write_message(&mut &c, &Message::Data(&big[..MAX_PAYLOAD]));
    assert_eq!(collect(&c).exit, code(0));
}

#[test]
fn large_output_arrives_complete_at_a_slow_reader() {
    let c = start(&["head", "-c", "20000000", "/dev/zero"], &[], "", 0);
    // longer than the wait for background output: a pump that is blocked in sending is not quiet
    std::thread::sleep(Duration::from_millis(700));
    let e = collect(&c);
    assert_eq!((e.out.len(), e.exit), (20_000_000, code(0)));
}

#[test]
fn a_timeout_kills_the_whole_group() {
    let t = Instant::now();
    let e = sh("sleep 100 & echo $!; sleep 100", 300);
    assert_eq!(e.exit, Some((Status::Signal(9), true)));
    assert!(t.elapsed() < Duration::from_secs(5));
    let pid = String::from_utf8(e.out).unwrap();
    assert!(eventually(|| !alive(&pid)), "{pid} survived");
}

#[test]
fn a_client_that_goes_away_ends_the_command() {
    let d = tmp("gone");
    let f = d.join("pid");
    let c = start(
        &["sh", "-c", &format!("echo $$ > {}; sleep 100", f.display())],
        &[],
        "",
        0,
    );
    assert!(eventually(
        || std::fs::read_to_string(&f).is_ok_and(|s| s.ends_with('\n'))
    ));
    let pid = std::fs::read_to_string(&f).unwrap();
    assert!(alive(&pid));
    drop(c);
    assert!(eventually(|| !alive(&pid)), "{pid} survived");
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn a_background_process_outlives_its_command() {
    // it holds the output open: the result comes anyway, and the process goes on
    let t = Instant::now();
    let e = sh("sleep 30 & echo $!", 0);
    assert_eq!(e.exit, code(0));
    assert!(t.elapsed() < Duration::from_secs(5));
    let pid = String::from_utf8(e.out).unwrap();
    assert!(alive(&pid));
    fv_guest_agent::sys::kill_group(1); // refused: would be every process
    assert!(std::process::Command::new("kill")
        .arg(pid.trim())
        .status()
        .unwrap()
        .success());
}

#[test]
fn files_in_and_out() {
    use std::os::unix::fs::PermissionsExt;
    let d = tmp("files");
    let f = d.join("new/dir/f.bin");
    let path = f.to_str().unwrap().as_bytes();
    let data: Vec<u8> = (0..200_000u32).map(|i| i as u8).collect();
    let put = |size: u64, chunks: &[&[u8]]| {
        let c = connect(false);
        let mode = 0o750;
        write_message(&mut &c, &Message::Put { path, mode, size }).unwrap();
        for d in chunks {
            write_message(&mut &c, &Message::Data(d)).unwrap();
        }
        c.shutdown(std::net::Shutdown::Write).unwrap();
        collect(&c)
    };
    let get = |path: &[u8], max| {
        let c = connect(false);
        write_message(&mut &c, &Message::Get { path, max }).unwrap();
        collect(&c)
    };
    let chunks: Vec<&[u8]> = data.chunks(MAX_PAYLOAD).collect();
    assert_eq!(put(200_000, &chunks).done, Some(200_000));
    let mode = std::fs::metadata(&f).unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o750);
    let e = get(path, 200_000);
    assert!(e.data == data && e.done == Some(200_000));
    assert_eq!(get(path, 199_999).error, Some(ErrorKind::TooBig));
    // a cut or an overlong transfer leaves the old file and nothing else
    assert!(put(10, &[b"short"]).error.is_some());
    assert_eq!(put(3, &[b"longer"]).error, Some(ErrorKind::Invalid));
    assert!(std::fs::read(&f).unwrap() == data);
    assert_eq!(f.parent().unwrap().read_dir().unwrap().count(), 1);
    assert_eq!(put(0, &[]).done, Some(0));
    assert!(std::fs::read(&f).unwrap().is_empty());
    // a file without a size, a directory, a device, nothing
    assert!(!get(b"/proc/version", 4096).data.is_empty());
    assert_eq!(get(b"/etc", 1 << 20).error, Some(ErrorKind::Invalid));
    assert_eq!(get(b"/dev/zero", 1 << 20).error, Some(ErrorKind::Invalid));
    assert_eq!(get(b"/no/such", 1).error, Some(ErrorKind::NotFound));
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn only_the_management_vm_is_served() {
    let server = |peer: Ipv4Addr| {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap();
        std::thread::spawn(move || serve(&l, peer.into(), || 9, Defaults::default()));
        TcpStream::connect(a).unwrap()
    };
    let c = server(Ipv4Addr::LOCALHOST);
    assert!(matches!(
        read_message(&mut &c, &mut vec![]).unwrap(),
        Message::Hello { vm_id: 9, .. }
    ));
    let c = server(Ipv4Addr::new(10, 200, 0, 1));
    assert!(read_message(&mut &c, &mut vec![]).is_err());
}

#[test]
fn the_defaults_file_is_an_encoded_command() {
    let mut f = vec![];
    Message::Exec(Exec {
        cwd: b"/app",
        env: vec![b"A=1"],
        ..Exec::default()
    })
    .encode(&mut f)
    .unwrap();
    let d = Defaults::parse(&f).unwrap();
    assert_eq!((&d.cwd[..], &d.env[0][..]), (&b"/app"[..], &b"A=1"[..]));
    assert!(Defaults::parse(b"").is_err());
    assert!(Defaults::parse(&[6, 0, 0, 0, 0]).is_err());
}
