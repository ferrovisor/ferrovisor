//! `ferrovisor::Client` against the daemon's real `Server` on a loopback socket, with a fake hypervisor: the client
//! library and the daemon agree on the API (ADR-056). The pilot flow is the acceptance test of the client.

mod common;

use common::{daemon, FakeHv, TOKEN};
use ferrovisor::api::{self, CreateVm, Fork};
use ferrovisor::{Client, Error};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

fn client(url: &str) -> Client {
    Client::new(url).unwrap().with_token(TOKEN).unwrap()
}

/// Pilot 3 in Rust: images, a template, a fork with a published port and `wait=ready`, its port, destroy.
#[test]
fn pilot_flow_template_fork_publish_destroy() {
    let (url, srv) = daemon(FakeHv::default());
    let fv = client(&url);
    let k = vec![1u8; 200_000];
    fv.upload_image("vmlinux", &mut &k[..], k.len() as u64)
        .unwrap();
    fv.upload_image("db.cpio", &mut &b"cpio"[..], 4).unwrap();

    let mut spec = CreateVm::new("vmlinux", "db.cpio");
    spec.net = true;
    spec.mem_mib = Some(256);
    spec.name = Some("pg".into());
    spec.cmdline = Some("console=hvc0".into());
    let t = fv.create_template(&spec, Duration::from_secs(10)).unwrap();
    assert_eq!(t.snapshot, Some(true));
    assert!(fv
        .templates()
        .unwrap()
        .iter()
        .any(|v| v.id == t.id && v.snapshot));

    let fork = Fork {
        net: true,
        publish: vec![5432],
        allow: vec!["192.0.2.0/24".into()],
        ttl_s: Some(600),
        name: Some("db-1".into()),
        hostname: Some("db-1".into()),
        user_data: Some("PGPASSWORD=x".into()),
        ..Fork::default()
    };
    let f = fv
        .fork_template(t.id, &fork, Duration::from_secs(10))
        .unwrap();
    assert_eq!((f.forked_from, f.ready), (t.id, Some(true)));
    assert!(f.ip.is_some());
    let ep = &f.published[0];
    assert_eq!(
        (ep.host.as_deref(), ep.port, ep.guest_port),
        (Some("192.0.2.10"), 20000, 5432)
    );
    let vm = fv.vm(f.id).unwrap();
    assert_eq!(vm.name, "db-1");
    assert_eq!(
        vm.published,
        [api::PublishedPort {
            port: 20000,
            guest_port: 5432
        }]
    );
    assert!(vm.expires_in_s.is_some_and(|s| s <= 600));

    fv.destroy(f.id).unwrap();
    assert_eq!(fv.vm(f.id).unwrap_err().status(), Some(404));
    fv.delete_template(t.id).unwrap();
    assert!(fv.vms().unwrap().is_empty());
    drop(srv);
}

#[test]
fn the_token_is_accepted_and_refused() {
    let (url, _srv) = daemon(FakeHv::default());
    assert_eq!(client(&url).stats().unwrap().cpus, 4);
    let wrong = Client::new(&url).unwrap().with_token("wrong").unwrap();
    let e = wrong.stats().unwrap_err();
    assert_eq!(e.status(), Some(401), "{e}");
    assert!(matches!(&e, Error::Api { message, .. } if message.starts_with("unauthorized")));
    let none = Client::new(&url).unwrap().without_token();
    assert_eq!(none.vms().unwrap_err().status(), Some(401));
    // an upload with a bad token is refused before its body: the client still gets the 401
    let big = vec![0u8; 4 << 20];
    let e = wrong
        .skip_version_check()
        .upload_image("big", &mut &big[..], big.len() as u64)
        .unwrap_err();
    assert_eq!(e.status(), Some(401), "{e:?}");
}

#[test]
fn the_version_is_checked() {
    let (url, _srv) = daemon(FakeHv::default());
    let v = client(&url).check_version_now().unwrap();
    assert_eq!(v.api, Some(api::API_VERSION));
    assert!(v.abi.starts_with("0x"));
    // a daemon before API version 1 (no `api`), and one of a later version
    for (body, want) in [
        (r#"{"abi":"0x40000"}"#, None),
        (r#"{"abi":"0x60000","api":2}"#, Some(2)),
    ] {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let body = body.to_string();
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let mut buf = [0u8; 4096];
                let _ = c.read(&mut buf);
                let _ = write!(
                    c,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        let e = client(&url).vms().unwrap_err();
        assert!(
            matches!(e, Error::Version { server, client: 1 } if server == want),
            "{e:?}"
        );
        let msg = e.to_string();
        assert!(msg.contains("API version"), "{msg}");
    }
}

#[test]
fn images_upload_list_and_delete() {
    let (url, srv) = daemon(FakeHv::default());
    let fv = client(&url);
    let data = vec![7u8; 3 * 64 * 1024 + 5];
    let s = fv
        .upload_image("base", &mut &data[..], data.len() as u64)
        .unwrap();
    assert_eq!((s.name.as_str(), s.size), ("base", data.len() as u64));
    let l = fv.images().unwrap();
    assert_eq!(l.len(), 1);
    assert!(l[0].sealed && l[0].written == data.len() as u64);
    // the same name again is a conflict; ensure_image keeps what is there
    let e = fv.upload_image("base", &mut &b"x"[..], 1).unwrap_err();
    assert_eq!(e.status(), Some(409));
    let dir = std::env::temp_dir().join(format!("fv-client-test-{}", std::process::id()));
    std::fs::write(&dir, &data).unwrap();
    assert_eq!(fv.ensure_image("base", &dir).unwrap().id, l[0].id);
    assert_eq!(
        fv.ensure_image("other", &dir).unwrap().size,
        data.len() as u64
    );
    let _ = std::fs::remove_file(&dir);
    fv.delete_image("base").unwrap();
    fv.delete_image("other").unwrap();
    assert_eq!(fv.delete_image("base").unwrap_err().status(), Some(404));
    assert!(fv.images().unwrap().is_empty());
    assert!(srv.api.lock().unwrap().hv.imgs.is_empty());
}

#[test]
fn errors_and_the_rest_of_the_api() {
    let mut hv = FakeHv {
        forks_never_ready: true,
        ..FakeHv::default()
    };
    hv.imgs.push((1, "k".into(), 1, 1, true));
    let (url, _srv) = daemon(hv);
    let fv = client(&url);
    // a refused request: status and the daemon's message
    let e = fv.create_vm(&CreateVm::new("k", "missing")).unwrap_err();
    assert!(
        matches!(&e, Error::Api { status: 400, message } if message.starts_with("no sealed image")),
        "{e:?}"
    );
    let bad = Fork {
        publish: vec![80],
        ..Fork::default()
    };
    let c = fv.create_vm(&CreateVm::new("k", "k")).unwrap();
    assert_eq!(c.snapshot, None);
    let e = fv.fork(c.id, &bad).unwrap_err();
    assert_eq!(
        e.to_string(),
        "HTTP 400: publish needs `net` and a non-empty `allow` list (who may connect)"
    );
    // a fork that never gets ready: NotReady with the fork's id, the fork exists
    let mut spec = CreateVm::new("k", "k");
    spec.snapshot = true;
    let t = fv.create_vm(&spec).unwrap();
    let e = fv
        .fork_ready(t.id, &Fork::default(), Duration::from_secs(1))
        .unwrap_err();
    let Error::NotReady { id } = e else {
        panic!("{e:?}")
    };
    assert!(!fv.vm(id).unwrap().ready);
    let f = fv.fork(t.id, &Fork::default()).unwrap();
    assert_eq!((f.forked_from, f.ready), (t.id, None));
    // console, stats, logs, volumes, hvlog
    let con = fv.console(c.id, 8).unwrap();
    assert_eq!((con.text.as_str(), con.next), ("text", 12));
    assert!(fv.stats().unwrap().vms >= 4);
    assert!(fv.logs().unwrap().iter().any(|l| l.contains("forked")));
    assert!(fv.volumes().unwrap().volumes.is_empty());
    assert_eq!(fv.hvlog(0).unwrap_err().status(), Some(404));
    assert_eq!(fv.hvlog_prev(0).unwrap_err().status(), Some(404));
    fv.reset().unwrap();
    fv.restart(Some(api::RestartMode::Reboot)).unwrap();
    assert_eq!(fv.vm(999).unwrap_err().status(), Some(404));
}
