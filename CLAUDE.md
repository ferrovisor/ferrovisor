# CLAUDE.md — working rules for Claude Code

## What this is
Ferrovisor: a bare-metal type-1 hypervisor in Rust (x86-64, Intel VT-x only) that boots
Linux micro-VMs fast. Read `README.md`, then `docs/02-decisions.md` and
`docs/04-architecture.md` before writing code.

This repository holds the hypervisor, its libraries, the crates `ferrovisor` (the API's records and client library,
ADR-056) and `fvctl` (the command-line client, ADR-057), both published on crates.io and depending on published crates
only, the management daemon `mgmt/fvctl-daemon` (not published), the guest kernel configuration, the
management VM's initramfs recipe and the host-side checks. The QEMU scenario suite,
its harness and the hardware lab are kept in separate repositories that use this one; they are not
needed to build or check anything here.

## How to work
- Small steps; every change keeps the checks below green. A change ends with an **automated**
  test (a host unit test, a fuzz target, or a check of `xtask`). If there is none, write it first.
- Keep `docs/` truthful: when an implementation deviates from a decision, update
  `docs/02-decisions.md` (new ADR or amend the old one) in the same commit.
- `docs/unsafe-audit.md` is generated: run `cargo xtask unsafe-audit --write` after changing `unsafe` code.

## Commands
```sh
cargo xtask build --production    # production image target/prod/hv.efi (+ ESP at target/esp-prod): guest kernels,
                                  # management initramfs, release build, size budget, speculation audit, no-test-code check
cargo xtask qemu [--no-build] [--image FILE]  # production image under QEMU/KVM, API on 127.0.0.1:8080 (docs/10-try-it-in-a-vm.md)
cargo xtask guest-image [--ssh-key FILE.pub]  # first guest: initramfs with busybox + dropbear (docs/11-first-guest.md)
cargo xtask oci-image IMAGE.tar [-- CMD...]  # a local docker-save/OCI image as a guest initramfs (docs/11-first-guest.md)
cargo xtask guest-kernel [--force]  # build (cached) the worker and management kernels and the management initramfs
cargo xtask test                  # host unit tests of the workspace (no QEMU)
cargo test -p <crate>             # host unit tests of one crate
cargo doc -p ferrovisor --no-deps # the published crate's docs (no warnings)
cargo package -p ferrovisor --list --allow-dirty  # what would be published
cargo xtask fmt-check && cargo xtask clippy
cargo xtask layering              # crates only depend on lower layers (crates/README.md); only ferrovisor and fvctl are publishable
cargo xtask package-check         # what `cargo package` would publish of ferrovisor and fvctl (include lists, licence, manifest fields)
cargo xtask unsafe-audit [--write]   # every unsafe site needs SAFETY:; device models stay unsafe-free
cargo xtask check-production      # the production binary builds without `test-hooks` and has no scenario code
cargo xtask spec-audit            # release image has no jump tables (docs/09-speculation.md)
cargo xtask release-export <public checkout> [--version X.Y.Z] [--denycheck S --denylist F | --no-denycheck] [--allow-branch B] [--dry-run]  # one commit in the public repository (ADR-059)
cargo xtask fuzz <target|all> --time N  # virtqueue, mmio_decode, bootparams, hypercall, vswitch, ramlayout, exec
```
Boot arguments of the production image: `docs/06-boot-arguments.md`; running it on a machine:
`docs/07-real-hardware.md`.

## Environment requirements
- Rust toolchain from `rust-toolchain.toml` (targets `x86_64-unknown-uefi`, `x86_64-unknown-linux-musl`;
  `llvm-tools` for the speculation audit).
- Packages for the guest kernels and the management initramfs: `build-essential flex bison bc libelf-dev
  libssl-dev`, `musl-tools`, `curl`, `bzip2`, `xz-utils`.
- The first build downloads the pinned sources of Linux (`guest/kernel/version.toml`), busybox and nftables
  (`guest/thirdparty.toml`, ADR-063), checksums verified.

## Code rules
- `#![no_std]` everywhere except `xtask/`, `mgmt/*`, `guest/fv-guest-agent`, `fuzz/` and host tests.
- **Pure logic in libraries, hardware access at the edges.** Parsers, device models,
  virtqueue handling, boot-param builders, page-table builders must be testable with
  `cargo test` on the host (via traits such as `GuestMemory`, `PortIo`, `Mmio`).
- `unsafe`: only in small, named functions; every `unsafe` block gets a
  `// SAFETY:` comment. No `unsafe` in device models.
- Guest-reachable CPU state (CPUID/CR4 bits, pass-through MSRs, XSAVE components) is listed in
  `docs/08-isolation.md` with how it is isolated and the test that catches a leak; new state
  needs a row and a test in the same change.
- Guest-chosen array indices are masked with `fv_arch::nospec` after the bounds check and listed
  in `docs/09-speculation.md`.
- No panics on guest-controlled input. A misbehaving guest may only kill its own VM.
  Use `Result` and a `VmFault` path.
- No heap allocation in exit handlers' hot path (pre-allocate).
- Use the `log` facade; prefix markers that tests match on with `FV-` (e.g. `FV-TEST: PASS`).
  Markers and log lines are an interface of the test harness: change them only on purpose.
- Constants from specs (VMCS encodings, MSR numbers, virtio, NVMe) go in typed
  modules with a reference comment (`// SDM Vol 3C, App. B` / `// virtio 1.2 §2.7`).
- Dependencies: prefer small, `no_std`, well-known crates (`uefi`, `x86`, `acpi`, `log`,
  `spin`, `bitflags`, `zerocopy`, `talc`). Ask before adding anything large.
- `xtask` names no path or crate outside this tree; what another checkout adds comes in through
  `xtask::Extras` and `xtask::Roots` (ADR-055).

## Debugging habits
- On VM-entry failure always print: VM-instruction error, exit reason, exit
  qualification, guest RIP/CR0/CR3/CR4/EFER, and the "fixed bits" checks.
- On unexpected exit: dump the exit info and the last 64 log lines of that vCPU.
- Prefer log-based diagnosis.
- When stuck for more than ~3 attempts on the same failure: stop, write down the
  hypothesis list, and ask the user.

## Stop and ask the user before
- adding a new external dependency with >5k LoC or a C build step,
- anything touching real hardware in a destructive way (disks, firmware),
- downloading anything other than crates and the pinned Linux kernel tarball (with checksum verification).

## Git
- Conventional, small commits: `vmx: add EPT builder`, `docs: boot arguments`.
- Never commit build outputs, kernels, disk images (see `.gitignore`).
