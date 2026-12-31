//! `ferrovisor try`: Ferrovisor in QEMU on this PC, or on a machine that already runs it (`--addr`), with a first template
//! for sandboxes in it.

use super::{qemu, write, Io};
use crate::{api, Client, Error};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The production image, next to the program.
pub const IMAGE: &str = "hv.efi";
/// The guest image of the first template, next to the program.
pub const GUEST: &str = "hello-sandbox.cpio";
/// Name of the template.
pub const TEMPLATE: &str = "hello";
/// Memory of the machine in QEMU. More makes the first minutes slow: idle CPUs clear all free guest memory after the start, which is
/// expensive under nested virtualization (4 GiB: sandboxes took 4 to 19 s for two minutes, then 0.7 s; 2.5 GiB: 0.7 s at once).
const MEM_MIB: u32 = 2560;
/// How long the hypervisor may take until its API answers.
const BOOT: Duration = Duration::from_secs(240);

/// What the command line said.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// use this machine instead of QEMU
    pub addr: Option<String>,
    /// where [`IMAGE`] and [`GUEST`] are; default: the directory of the program
    pub dir: Option<PathBuf>,
    /// port on 127.0.0.1
    pub port: u16,
    /// memory of the machine in QEMU, MiB
    pub mem_mib: u32,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            addr: None,
            dir: None,
            port: qemu::API_PORT,
            mem_mib: MEM_MIB,
        }
    }
}

impl Options {
    /// Parse the arguments after `try`.
    pub fn parse(args: &[String]) -> Result<Options, String> {
        let mut o = Options::default();
        let mut it = args.iter();
        while let Some(a) = it.next() {
            let (key, mut inline) = match a.split_once('=') {
                Some((k, v)) => (k, Some(v.to_string())),
                None => (a.as_str(), None),
            };
            let mut value = || {
                inline
                    .take()
                    .or_else(|| it.next().cloned())
                    .ok_or(format!("{key} needs a value"))
            };
            match key {
                "--addr" => o.addr = Some(value()?),
                "--dir" => o.dir = Some(value()?.into()),
                "--port" => {
                    let v = value()?;
                    o.port = v
                        .parse()
                        .ok()
                        .filter(|p| *p >= 1024)
                        .ok_or(format!("--port {v}: not a port from 1024 to 65535"))?;
                }
                "--mem" => {
                    let v = value()?;
                    o.mem_mib = v
                        .parse()
                        .ok()
                        .filter(|m| *m >= 2048)
                        .ok_or(format!("--mem {v}: MiB, at least 2048"))?;
                }
                _ => return Err(format!("unknown option `{a}`")),
            }
        }
        if let Some(a) = &mut o.addr {
            if a.is_empty() {
                return Err("--addr needs the address on the machine's screen".into());
            }
            // the address as the screen shows it, or only the host
            if !a.contains("://") && !a.contains(':') {
                a.push_str(&format!(":{}", qemu::API_PORT));
            }
        }
        Ok(o)
    }
}

fn file(dir: &Path, name: &str) -> Result<PathBuf, String> {
    let p = dir.join(name);
    match p.is_file() {
        true => Ok(p),
        false => Err(format!(
            "{} is missing. It is in the release archive, next to this program: https://github.com/ferrovisor/ferrovisor/releases \
             (or say where with --dir)",
            p.display()
        )),
    }
}

/// Directory for the files of a run; the same one every time, so nothing piles up.
fn work_dir(port: u16) -> Result<PathBuf, String> {
    let env = |k: &str| {
        std::env::var_os(k)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    let base = env("XDG_CACHE_HOME")
        .or_else(|| env("HOME").map(|h| h.join(".cache")))
        .ok_or("neither HOME nor XDG_CACHE_HOME is set")?;
    Ok(base.join("ferrovisor").join(format!("try-{port}")))
}

/// Stops QEMU when the program ends early.
struct Qemu(Child);

impl Drop for Qemu {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_qemu(o: &Options, image: &Path, dir: &Path) -> Result<Qemu, String> {
    let ovmf = qemu::preflight([o.port])?;
    let io = |what: &Path, e: std::io::Error| format!("{}: {e}", what.display());
    let _ = fs::remove_dir_all(dir);
    let (esp, vars, log) = (
        dir.join("esp"),
        dir.join("vars.fd"),
        dir.join("hypervisor.log"),
    );
    let boot = esp.join(write::IMAGE_PATH);
    let parent = boot.parent().unwrap_or(&esp);
    fs::create_dir_all(parent).map_err(|e| io(parent, e))?;
    fs::copy(image, &boot).map_err(|e| io(&boot, e))?;
    // 10.0.2.2 is this PC as QEMU's network shows it; nothing else reaches the API
    let cfg = esp.join(write::CONFIG_PATH);
    fs::write(&cfg, "boot_wait=0\nmgmt_admin=10.0.2.2/32\n").map_err(|e| io(&cfg, e))?;
    fs::write(&vars, fs::read(&ovmf.vars).map_err(|e| io(&ovmf.vars, e))?)
        .map_err(|e| io(&vars, e))?;
    let out = fs::File::create(&log).map_err(|e| io(&log, e))?;
    let err = out.try_clone().map_err(|e| io(&log, e))?;
    let cpus = std::thread::available_parallelism()
        .map_or(2, |n| n.get())
        .clamp(2, 4) as u32;
    Command::new("qemu-system-x86_64")
        .args(qemu::machine_args(
            cpus,
            &format!("{}M", o.mem_mib),
            &ovmf.code,
            &vars,
            &esp,
            true,
        ))
        .args(qemu::net_args(o.port, []))
        .args([
            "-serial",
            "stdio",
            "-display",
            "none",
            "-monitor",
            "none",
            "-no-reboot",
        ])
        .stdin(Stdio::null())
        .stdout(out)
        .stderr(err)
        .spawn()
        .map(Qemu)
        .map_err(|e| format!("QEMU does not start: {e}"))
}

/// Wait until the API answers; `alive` says why there is no point in waiting any longer.
fn wait_up(
    c: &Client,
    limit: Duration,
    mut alive: impl FnMut() -> Result<(), String>,
) -> Result<(), String> {
    let end = Instant::now() + limit;
    loop {
        match c.wait_until_up(Duration::from_secs(1)) {
            Ok(_) => return Ok(()),
            Err(e) => {
                alive()?;
                if matches!(e, Error::Api { .. }) || Instant::now() >= end {
                    return Err(e.to_string());
                }
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Why a machine did not answer, without the system's error numbers.
fn no_answer(e: &str) -> &str {
    match e {
        e if e.contains("refused") => "something is there, but no API on this port",
        e if e.contains("os error") || e.contains("timed out") => "no answer",
        e => e,
    }
}

/// Upload the guest image and make the template, unless it is there already.
fn template(c: &Client, guest: &Path) -> Result<(), Error> {
    if c.templates()?.iter().any(|t| t.name == TEMPLATE) {
        return Ok(());
    }
    c.ensure_image(TEMPLATE, guest)?;
    let spec = api::CreateVm {
        kernel: Some("worker-vmlinux".into()),
        initramfs: Some(TEMPLATE.into()),
        mem_mib: Some(128),
        net: true,
        name: Some(TEMPLATE.into()),
        ..api::CreateVm::default()
    };
    c.create_template(&spec, Duration::from_secs(60)).map(drop)
}

/// The line to type next.
fn next_step(dir: &Path, addr: Option<&str>) -> String {
    // the program as the user started this one: next to it, or installed
    let fvctl = if dir.join("fvctl").is_file() {
        "./fvctl"
    } else {
        "fvctl"
    };
    let addr = addr.map(|a| format!(" --addr {a}")).unwrap_or_default();
    format!("{fvctl}{addr} sandbox run {TEMPLATE} -- echo \"hello from a VM\"")
}

/// Run the command; the error is one sentence for the user.
pub fn run(o: &Options, io: &mut Io) -> Result<(), String> {
    let dir = match &o.dir {
        Some(d) => d.clone(),
        None => std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .unwrap_or_else(|| ".".into()),
    };
    let guest = file(&dir, GUEST)?;
    let mut say = |t: &str| {
        let _ = writeln!(io.out, "{t}");
        let _ = io.out.flush();
    };
    let t = Instant::now();
    if let Some(addr) = &o.addr {
        let c = Client::new(addr).map_err(|e| e.to_string())?;
        wait_up(&c, Duration::from_secs(20), || Ok(())).map_err(|e| {
            let why = no_answer(&e);
            format!("{addr}: {why}. Is it the address on the machine's screen, has the machine finished starting, and is this PC in the same network?")
        })?;
        say("The machine answers. Making the first template ...");
        template(&c, &guest).map_err(|e| format!("no template: {e}"))?;
        say(&format!(
            "Ready. Run your first command in a VM of its own:\n\n  {}\n",
            next_step(&dir, Some(addr))
        ));
        return Ok(());
    }
    let image = file(&dir, IMAGE)?;
    let work = work_dir(o.port)?;
    let log = work.join("hypervisor.log");
    let mut q = start_qemu(o, &image, &work)?;
    say(&format!(
        "Ferrovisor starts in QEMU; this takes up to a minute. Its log: {}",
        log.display()
    ));
    let local = format!("127.0.0.1:{}", o.port);
    let c = Client::new(&local).map_err(|e| e.to_string())?;
    let see = format!("the log has the reason: {}", log.display());
    wait_up(&c, BOOT, || match q.0.try_wait() {
        Ok(Some(st)) => Err(format!("QEMU ended ({st})")),
        _ => Ok(()),
    })
    .map_err(|e| format!("Ferrovisor did not come up: {e}; {see}"))?;
    say("Ferrovisor runs. Making the first template ...");
    template(&c, &guest).map_err(|e| format!("no template: {e}; {see}"))?;
    let addr = (o.port != qemu::API_PORT).then_some(local.as_str());
    say(&format!(
        "Ready after {} s. Open a second terminal here and run your first command in a VM of its own:\n\n  {}\n\n\
         Stop with Ctrl-C; the VMs and templates are gone then.",
        t.elapsed().as_secs(),
        next_step(&dir, addr)
    ));
    let st = q.0.wait().map_err(|e| e.to_string())?;
    Err(format!("QEMU ended ({st}); {see}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(a: &[&str]) -> Result<Options, String> {
        Options::parse(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn options() {
        assert_eq!(parse(&[]), Ok(Options::default()));
        let o = parse(&["--port=9000", "--mem", "3000", "--dir", "/x"]).unwrap();
        assert_eq!((o.port, o.mem_mib, o.dir), (9000, 3000, Some("/x".into())));
        for (given, used) in [
            ("192.0.2.1", "192.0.2.1:8080"),
            ("192.0.2.1:81", "192.0.2.1:81"),
            ("http://192.0.2.1:8080", "http://192.0.2.1:8080"),
        ] {
            assert_eq!(
                parse(&["--addr", given]).unwrap().addr.as_deref(),
                Some(used)
            );
        }
        for bad in [
            &["--port", "80"][..],
            &["--port"],
            &["--mem", "512"],
            &["--addr", ""],
            &["x"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn no_error_numbers_for_the_user() {
        assert_eq!(
            no_answer("Resource temporarily unavailable (os error 11)"),
            "no answer"
        );
        assert!(no_answer("Connection refused (os error 111)").contains("no API"));
        assert_eq!(no_answer("HTTP 401: token"), "HTTP 401: token");
    }

    #[test]
    fn a_missing_file_says_where_to_get_it() {
        let e = file(Path::new("/nonexistent"), IMAGE).unwrap_err();
        assert!(e.contains("releases") && e.contains("--dir"), "{e}");
    }

    #[test]
    fn the_next_step_names_the_machine() {
        let d = Path::new("/nonexistent");
        assert_eq!(
            next_step(d, None),
            "fvctl sandbox run hello -- echo \"hello from a VM\""
        );
        assert!(
            next_step(d, Some("192.0.2.1:8080")).starts_with("fvctl --addr 192.0.2.1:8080 sandbox")
        );
    }
}
