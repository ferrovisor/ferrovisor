# fvctl

Command-line client of the Ferrovisor management API.

Ferrovisor is a bare-metal hypervisor for Linux micro-VMs. Its management VM serves an HTTP API on port 8080. `fvctl`
sends one request per invocation to that API and prints the server's JSON reply as it came, so its output can be read
by scripts. It is built on the client library [`ferrovisor`](https://crates.io/crates/ferrovisor).

The daemon that serves the API (`fvctl daemon`) is not part of this package: it runs inside the management VM and is
built with the hypervisor from its source tree. `fvctl daemon` in this build says so and exits with status 1.

## Install

```sh
cargo install fvctl
```

## Use

```sh
export FVCTL_TOKEN=...            # the bearer token; never printed
fvctl --addr 192.0.2.10:8080 version
fvctl --addr 192.0.2.10:8080 image put vmlinux worker-vmlinux
fvctl --addr 192.0.2.10:8080 template create --kernel worker-vmlinux --initramfs db.cpio --mem 256 --net
fvctl --addr 192.0.2.10:8080 vm fork 4 --net --publish 5432 --allow 192.0.2.0/24 --ttl 600 --wait
fvctl --addr 192.0.2.10:8080 vm create --kernel worker-vmlinux --initramfs hello.cpio --net --publish 22 --allow 192.0.2.0/24
fvctl --addr 192.0.2.10:8080 vm destroy 5
```

`--addr HOST:PORT` comes first; without it `fvctl` talks to `127.0.0.1:8080` (inside the management VM). The
commands:

```text
version | stats | logs | hvlog [prev] [OFFSET] | reset | restart | volumes
vm list | vm status ID | vm console ID [OFFSET] | vm destroy ID
vm create --kernel IMAGE --initramfs IMAGE [--mem MIB] [--vcpus N] [--net] [--uart]
          [--cmdline STR] [--egress allow|deny|ADDR,ADDR] [--name NAME] [--snapshot]
          [--hostname H] [--data TEXT] [--publish PORT,PORT --allow CIDR,CIDR]
vm fork ID [--net] [--egress allow|deny|ADDR,ADDR] [--ttl SECONDS] [--name NAME] [--wait]
          [--publish PORT,PORT --allow CIDR,CIDR] [--hostname H] [--data TEXT]
template create (same flags as vm create) | template list | template rm ID
image put FILE NAME | image list | image rm NAME
sandbox run TEMPLATE [--egress allow|deny|ADDR,ADDR] [--timeout SECONDS] [--env NAME=VALUE]...
          [--cwd DIR] [-i] -- COMMAND [ARG]...
mcp --template TEMPLATE [--egress allow|deny|ADDR,ADDR] [--max SANDBOXES] [--ttl SECONDS]
          [--timeout SECONDS]
```

`--egress allow` is the internet without private address ranges; name an address of your LAN explicitly.

`sandbox run` forks a template made from a sandbox image, runs one command in it, passes its output on, and exits with its
status (124: time over, 125: it did not run). The VM is destroyed afterwards. `mcp` is a Model Context Protocol server on standard input and output
that gives an AI agent such sandboxes as tools, within the limits of its options.

Exit status of the other commands: 0 on success; 1 if the server answered with an error status (the reply is still printed, and
`fvctl: HTTP <status>` goes to standard error) or could not be reached; 2 for bad arguments.

## Token

Outside the management VM the API wants a bearer token. `fvctl` takes it from the environment variable `FVCTL_TOKEN`
(printable ASCII without spaces) and sends it as `Authorization: Bearer <token>`; it never prints it.

## Versions

Before a command `fvctl` asks the server for its API version (`GET /version`) and stops with a message that names
both versions if the server speaks another one. `fvctl version` prints the server's reply and then makes the same
check. The versions of the API that each release speaks are listed in the README of the `ferrovisor` crate.

## Licence

AGPL-3.0-only.
