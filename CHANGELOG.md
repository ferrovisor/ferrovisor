# Changelog

All notable changes of what this repository publishes, newest first. Each export to the public repository takes the
text of one section as its commit message (ADR-059). Format: `## [X.Y.Z] - YYYY-MM-DD`.

## [0.1.1] - 2026-12-31

Try it without building it: download, one command, first sandbox (`docs/quick-start-qemu.md`), or start a PC from a USB stick (`docs/quick-start-usb.md`).

- A release has files to try it: an archive with the image and the programs, an image for a USB stick, and the sources of the GPL parts
  (`cargo xtask release-bundle`, ADR-064).
- The programs in the management VM and in guests (busybox, nftables) are built from pinned sources and no longer copied from the build machine; the
  packages `busybox-static` and `nftables` are not needed any more to build, `musl-tools`, `curl` and `bzip2` are.
- With `display=fb` a bar at the bottom of the screen shows the address of the API and whether it is open, asks for a token or is closed. It stays while the
  log goes on above it.
- `ferrovisor config new --open` writes an `fv.cfg` for a quick try: the API is open without a token to private addresses, with a warning.
- `ferrovisor try` starts Ferrovisor in QEMU on this PC, says what is missing if it cannot, and makes a first sandbox template; with `--addr` it makes the
  template on a machine that already runs Ferrovisor. `cargo xtask sandbox-image` builds the guest image it uses.
- Clearing free memory in the background no longer slows down the VMs under nested virtualization (QEMU, Proxmox VE): a command in a sandbox took up to
  19 s in the first minutes, now under a second.

## [0.1.0] - 2026-12-30

First public version of Ferrovisor. Experimental: see "Known limitations" in `README.md`.

- A bare-metal type-1 hypervisor in Rust for x86-64 (Intel VT-x), started as a UEFI application, that boots Linux
  micro-VMs directly, with virtio-mmio console, block and network devices.
- A privileged Linux management VM owns the physical network card and serves the HTTP API (bearer token, allow-listed hosts);
  the hypervisor itself has no TCP/IP, no config files and no image handling. A management VM that stops or hangs is
  restarted while the other VMs keep running.
- Snapshots and fast forks of a running VM (templates), each fork with its own identity, address, published ports and time to live.
- Sandboxes: `cargo xtask oci-image --agent` turns a container image into one, `fvctl sandbox run` runs a command in a VM of its own, and
  `fvctl mcp` gives them to AI agents as tools (Model Context Protocol). Guide: `docs/12-sandbox.md`.
- Isolation: VMs reach neither each other nor the network unless allowed; `egress: "allow"` is the internet without private addresses;
  a connection belongs to one VM, and no VM can use up the connections of the others; per-VM memory accounting and caps, a CPU state isolation contract (`docs/08-isolation.md`), the guest CPU
  model as allow-lists, speculation hardening (`docs/09-speculation.md`), fuzzed device models and protocols.
- `cargo xtask qemu` and guides to try it in a virtual machine (QEMU, Proxmox VE) and on a real one.
- On crates.io: `ferrovisor` (client library, and the installation tool with `ferrovisor check`) and `fvctl` (command line). They replace the
  placeholders 0.0.1; `fvctl check` is `ferrovisor check` now. Guest kernel: Linux 6.12.123.
