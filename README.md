# Ferrovisor

A small, opinionated **bare-metal type-1 hypervisor written in Rust** for running
**Linux micro-VMs with very fast boot times** on x86-64 (Intel VT-x). Website: <https://ferrovisor.org>.

- Runs directly on hardware (UEFI application), no Linux host underneath.
- Guests: Linux only, booted directly (no guest firmware), devices via virtio-mmio.
- Provides console, network and disk to guests.
- Control plane runs in a privileged Linux **management VM** that owns the physical NIC and serves an HTTP API;
  the hypervisor itself stays small (no TCP/IP, no config files, no image handling).
- Snapshots and fast forks of a running VM (templates), with their own identity, address and published ports.

## Status

Ferrovisor is a working prototype, not a product. What works today:

- The production image boots on QEMU (nested KVM) and on real Intel machines: boot menu, the management VM with the
  NIC passed through (VT-d), the HTTP API for allow-listed hosts with a bearer token, restart of the management VM
  after a crash, reset after a hypervisor panic and safe mode after repeated crashes.
- Linux guests with several vCPUs, virtio console/blk/net, a virtual switch with NAT for workers, NVMe volumes,
  snapshot and fork (copy-on-write, forks with their own NIC, address, published TCP ports and a time to live),
  guest images uploaded through the API, a guest memory pool sized from the machine with VM RAM above 4 GiB.
- Sandboxes: container images as templates, a command in a fresh VM with `fvctl sandbox run`, and an MCP server for AI agents (`fvctl mcp`).
- Isolation work: per-VM memory accounting and caps, a CPU state isolation contract (`docs/08-isolation.md`), the guest
  CPU model as allow-lists, speculation hardening (`docs/09-speculation.md`), fuzzed device models.

The decisions and their reasons are in `docs/02-decisions.md`.

## Known limitations

- **Experimental.** Do not rely on it alone to hold a determined attacker, and do not keep the only copy of anything on it.
- The API has no TLS: the token and everything else cross the network unencrypted. Use the machine's own network or an ssh tunnel. A token
  can do everything; there are no users or roles.
- Intel only. Tested on a few desktop PCs with up to 8 GiB of RAM, in QEMU and on Proxmox VE. Larger machines should work; nobody has tried.
- A fork has one vCPU and no disk. Images and templates live in memory and are gone after a reset. The NVMe driver is used by tests only.
- Secure Boot has to be off: the image is not signed.
- A new connection to a published port can reach the next VM that gets the port, if that VM allows the client: services need their own
  authentication.
- Guest kernels run without address-space randomisation; all forks of a template share its memory layout.
- Hyper-threads are not used unless you say `smt=on` (`docs/08-isolation.md`).

This repository has the code, the host unit tests and the fuzz targets. The QEMU scenario suite that tests the images
end to end and the hardware lab are kept in separate, non-public repositories.

## Documentation

Guides:

| File | Content |
|---|---|
| [docs/quick-start-qemu.md](docs/quick-start-qemu.md) | **Start here:** download, one command, first sandbox, also for your AI agent; on your Linux PC in QEMU |
| [docs/quick-start-usb.md](docs/quick-start-usb.md) | The same on a PC of its own, from a USB stick |
| [docs/10-try-it-in-a-vm.md](docs/10-try-it-in-a-vm.md) | Built from source, in QEMU or Proxmox VE |
| [docs/11-first-guest.md](docs/11-first-guest.md) | A first guest with ssh, and container images as guests |
| [docs/12-sandbox.md](docs/12-sandbox.md) | Run untrusted code in throw-away VMs, also from an AI agent (MCP) |
| [docs/07-real-hardware.md](docs/07-real-hardware.md) | On a real machine: USB stick or ESP, and what to expect |
| [docs/06-boot-arguments.md](docs/06-boot-arguments.md) | Boot arguments (`fv.cfg`) |
| [fvctl/README.md](fvctl/README.md) | The command line `fvctl` (`cargo install fvctl`) |
| [ferrovisor/README.md](ferrovisor/README.md) | The Rust client library of the API, and the installation tool (`cargo install ferrovisor`) |

How it works and why:

| File | Content |
|---|---|
| [docs/01-goals.md](docs/01-goals.md) | Vision, goals, non-goals, target use cases |
| [docs/04-architecture.md](docs/04-architecture.md) | Components, boot flow, memory maps, devices, interfaces |
| [docs/02-decisions.md](docs/02-decisions.md) | Architecture decision records: what we decided and why, mistakes included |
| [docs/08-isolation.md](docs/08-isolation.md) | Isolation contract: every piece of guest-reachable state, how it is isolated, which test catches a leak |
| [docs/09-speculation.md](docs/09-speculation.md) | Speculation hardening |
| [docs/unsafe-audit.md](docs/unsafe-audit.md) | Every `unsafe` site (generated) |
| [docs/scaling-locks.md](docs/scaling-locks.md) | Review of global locks and a plan for scaling |
| [docs/fork-design-notes.md](docs/fork-design-notes.md) | Early design notes for forks with network card and disk |
| [crates/README.md](crates/README.md) | The crates and their layers |

The project:

| File | Content |
|---|---|
| [CHANGELOG.md](CHANGELOG.md) | What changed in each release |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Bug reports and ideas are welcome, code is not accepted at the moment; how to build and check |
| [SECURITY.md](SECURITY.md) | How to report a vulnerability |
| [CLAUDE.md](CLAUDE.md) | Working and code rules (also for Claude Code) |

## Build and check

Requirements: the Rust toolchain of `rust-toolchain.toml` (rustup installs it), and for the guest kernels and the
management initramfs `build-essential flex bison bc libelf-dev libssl-dev musl-tools curl bzip2 xz-utils`. The first build
downloads the pinned sources of Linux, busybox and nftables (`guest/kernel/version.toml`, `guest/thirdparty.toml`, checksums
verified) and builds two kernels (about 10 minutes); later builds use the cache in `target/guest`.

```sh
cargo xtask build --production   # target/prod/hv.efi (about 14 MiB: hypervisor + management kernel + initramfs)
cargo xtask test                 # host unit tests
cargo xtask fmt-check && cargo xtask clippy
cargo xtask layering && cargo xtask unsafe-audit && cargo xtask check-production && cargo xtask spec-audit
cargo xtask fuzz all --time 60   # fuzz targets of fuzz/
```

## Try it in a VM

On an Intel Linux machine with KVM and nested virtualization, `cargo xtask qemu` builds the production image, boots it under
QEMU and forwards the management API to `127.0.0.1:8080`, so `fvctl vm list` works from a second terminal. The same image runs
on Proxmox VE. Requirements (a vIOMMU is one of them) and the Proxmox steps: [docs/10-try-it-in-a-vm.md](docs/10-try-it-in-a-vm.md).
Then start a first guest and log in over ssh: [docs/11-first-guest.md](docs/11-first-guest.md), or run untrusted code in throw-away VMs, also
from an AI agent: [docs/12-sandbox.md](docs/12-sandbox.md).

## Running the production image

Copy `target/esp-prod/` (written by the build: `EFI/BOOT/BOOTX64.EFI` and `fv.cfg`) to a FAT32 stick and put the boot
arguments into `fv.cfg` (all keys: [docs/06-boot-arguments.md](docs/06-boot-arguments.md); the machine:
[docs/07-real-hardware.md](docs/07-real-hardware.md)), for example:
```
display=fb                # log on the screen (no serial port)
mgmt_admin=192.0.2.0/24   # who may use the API (closed by default)
mgmt_token=<sha256 of the API token, 64 hex digits>   # remote clients send `Authorization: Bearer <token>`
boot_wait=3               # seconds of "press any key"
```
The installation tool `ferrovisor` ([`ferrovisor/`](ferrovisor/README.md), `cargo install ferrovisor`) does the manual
steps: `ferrovisor token` makes the API token and its `mgmt_token=` line, `ferrovisor config new` and
`ferrovisor config check fv.cfg` write and validate the file with the hypervisor's rules, `ferrovisor write hv.efi
/mnt/stick --config fv.cfg` puts both on a mounted stick, and `ferrovisor check` (run on the target machine under
Linux) reports whether the machine can run Ferrovisor.
The API listens on the management NIC's address (port 8080): the command-line client [`fvctl`](fvctl/README.md)
(`fvctl --addr 192.0.2.10:8080 vm list` with `FVCTL_TOKEN` set), `curl`, or the Rust client library in
[`ferrovisor/`](ferrovisor/README.md) (the API's records and a blocking client).

## License

AGPL-3.0-only ([LICENSE](LICENSE)). The Linux kernel driver `guest/kernel/fvhv` is GPL-2.0, as a kernel module has to be.
For a commercial licence write to hello@ferrovisor.org.
