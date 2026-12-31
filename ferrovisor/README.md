# ferrovisor

Client library of the Ferrovisor management API.

Ferrovisor is a bare-metal hypervisor for Linux micro-VMs. Its management VM serves an HTTP API (`fvctl daemon`,
port 8080): upload kernel and initramfs images, create VMs, make templates and fork them, publish ports of a fork,
read counters and logs. This crate has:

- `ferrovisor::api`: the request and reply records of that API as `serde` types, and the API version
  (`API_VERSION`). The daemon builds its replies from the same types.
- `ferrovisor::Client`: a blocking client over `std::net` (HTTP/1.1, no TLS yet, no async runtime). Dependencies:
  `serde` and `serde_json`, nothing else.

The hypervisor itself is not on crates.io; it is built from its source repository. The binary `ferrovisor`, the
installation tool, is part of this crate (below).

## Example

Create a template from two uploaded images, fork it with a published port, connect, destroy the fork:

```rust,no_run
use ferrovisor::{api, Client};
use std::time::Duration;

fn main() -> Result<(), ferrovisor::Error> {
    let fv = Client::new("http://192.0.2.10:8080")?; // bearer token from FVCTL_TOKEN
    let tpl = fv.create_template(&api::CreateVm::new("vmlinux", "db.cpio"), Duration::from_secs(120))?;
    let spec = api::Fork { net: true, publish: vec![5432], allow: vec!["192.0.2.0/24".into()], ..Default::default() };
    let fork = fv.fork_template(tpl.id, &spec, Duration::from_secs(30))?;
    let ep = &fork.published[0];
    println!("PostgreSQL at {}:{}", ep.host.as_deref().unwrap_or("?"), ep.port);
    fv.destroy(fork.id)
}
```

## Token

The API asks callers outside the management VM for a bearer token (`Authorization: Bearer <token>`). `Client::new`
takes it from the environment variable `FVCTL_TOKEN`; `with_token` sets it explicitly. The token never appears in
`Debug` output or in error messages.

## Replies as they came

`Client::request` and `Client::request_stream` send one request and return the status and the body bytes unchanged,
without the version check and without turning an error status into an `Error`. They are for tools that pass the
server's reply on, such as the `fvctl` command line; programs should use the typed methods.

## Versions

The first call of a `Client` asks the server for its API version (`GET /version`, field `api`) and refuses a server
that reports another one, or none (a daemon from before API version 1). The API version changes only with an
incompatible change of the API; added fields and routes do not change it. Crate versions and API versions are
separate:

| `ferrovisor` crate | API version |
|---|---|
| 0.1 | 1 |

## The installation tool

`cargo install ferrovisor` installs the command `ferrovisor`, which gets a machine from "nothing" to "boots
Ferrovisor". It needs no dependency beyond the standard library. A library user who does not want the tool writes
`ferrovisor = { version = "0.1", default-features = false }`. The tool never partitions, formats or mounts anything.
`ferrovisor --help` and `ferrovisor <command> --help` describe every option; exit status 0 is success, 1 a problem
found, 2 wrong usage.

**`try`** starts Ferrovisor in QEMU on this PC, waits until it runs, makes the sandbox template `hello` and prints the command for the first
sandbox. It says what is missing if the PC cannot run it, and offers the API on 127.0.0.1 only. The files `hv.efi` and `hello-sandbox.cpio` have to
be next to the program, or in `--dir`. With `--addr` it makes the template on a machine that already runs Ferrovisor.

```sh
$ ferrovisor try
$ ferrovisor try --addr 192.0.2.10
```

**`token`** makes an API token (256 bits from `/dev/urandom`) and the line for `fv.cfg` that makes the hypervisor ask
for it. The first line is the token, the second the line; the token is printed once and stored nowhere.

```sh
$ ferrovisor token
fvt_3c1f...e9a7
mgmt_token=0b8a...5d41
$ printf '%s' "$MY_OWN_LONG_TOKEN" | ferrovisor token --hash   # only the mgmt_token= line; weak tokens are refused
```

**`config check <file>`** reads an `fv.cfg` with the hypervisor's rules and prints one line per problem, with the line
and the key. The hypervisor ignores an unknown key or a malformed value and replaces an out-of-range number by its
default, and only logs a note; this command calls each of them an error and exits with status 1.
**`config new`** writes a commented `fv.cfg` to standard output.

```sh
$ ferrovisor config new mgmt_admin=192.0.2.0/24 display=fb --mgmt-token-hash 0b8a...5d41 > fv.cfg
$ ferrovisor config check fv.cfg
fv.cfg: ok (3 setting(s), 0 warning(s))
$ printf 'mgmt_mem=100\nbogus=1\n' | ferrovisor config check -
<stdin>:1: error: mgmt_mem: mgmt_mem=100: 100 is out of range: a whole number from 256 to 57344, even; the hypervisor would use the default instead
<stdin>:2: error: bogus: unknown key; the hypervisor ignores it
```

**`write <image.efi> <directory> [--config fv.cfg] [--force]`** puts the image at `EFI/BOOT/BOOTX64.EFI` and the
configuration at `fv.cfg` below a directory that already exists, the mount point of an EFI system partition or a
FAT32 stick. It checks the configuration and that the image is a PE32+ EFI application for x86-64 first, writes
through a temporary file and a rename, replaces a different existing file only with `--force`, and refuses a block
device (mount it first).

```sh
$ ferrovisor write hv.efi /mnt/stick --config fv.cfg
wrote /mnt/stick/EFI/BOOT/BOOTX64.EFI (14609920 bytes)
wrote /mnt/stick/fv.cfg (412 bytes)
```

**`check`** runs on the target machine under Linux, as an ordinary user, and reads `/proc` and `/sys`: Intel CPU,
VT-x, EPT, VPID, unrestricted guest, x2APIC, TSC-deadline timer, invariant TSC, XSAVE, SMT, the DMAR table (VT-d),
UEFI boot, Secure Boot, memory, the microcode revision (without a verdict) and the Ethernet controllers with their
drivers and whether Linux knows a reset method. Each line is OK, WARN, FAIL, INFO or SKIP (not readable without
root) with a sentence why; status 1 if a hard requirement fails. It does not read MSRs: the hypervisor checks the
VMX capabilities itself at boot.

```sh
$ ferrovisor check
[OK  ] VT-x (vmx)  yes
       hardware virtualization is available
...
```

**`build --tag <tag> --repo <url> [--dir <dir>] [--run]`** prints the commands that clone the source at a tag and run
`cargo xtask build --production` in it, and runs them only with `--run`. There is no default repository.
Releases of Ferrovisor are source only; there is no image to download.

## Licence

AGPL-3.0-only.
