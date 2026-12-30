# Changelog

All notable changes of what this repository publishes, newest first. Each export to the public repository takes the
text of one section as its commit message (ADR-059). Format: `## [X.Y.Z] - YYYY-MM-DD`.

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
