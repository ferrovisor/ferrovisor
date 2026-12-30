# crates/

Host-testable libraries (`cargo test -p <crate>` on the host). Hardware access lives in `hv/`, not here.

| layer | crates |
|---|---|
| 0 | `ferrovisor` (the published API library, `ferrovisor/`: no path dependencies at all, ADR-056), `fv-arch` (CPU primitives, ACPI tables), `fv-mm` (frames, page tables), `fv-block`, `fv-net`, `fv-hypercall`, `fv-exec` (protocol between the management daemon and the agent in a sandbox, ADR-061), `fv-logring`, `fv-fbcon`, `fv-drivers` (pure driver logic: nvme, vtd, pci) |
| 1 | `fv-log`, `fv-vmx` (VMCS/EPT/exit decode), `fv-boot` (bzImage, boot args, campaign), `fv-devices` (guest-visible device models), `fv-agent` (what a guest does after a fork: configuration blob, reseed, host name), `fvctl` (the published command line, `fvctl/`: path dependencies on published crates only, ADR-057) |
| 2 | `hv` (library + production UEFI binary), `fv-agent-linux` (the agent's effects on a Linux guest: ioctls, syscalls) |
| 3 | `guest/fv-guest-agent` (`/init` of a sandbox guest: runs commands and moves files for the management daemon); test crates, in the tests repository: `guest-init`, `db-init` (guest `/init` programs), `fv-scenarios` (scenario bodies, uses `hv`) |
| 4 | `hv-test`, in the tests repository (test UEFI binary: `hv` + `fv-scenarios`); `mgmt/fvctl-daemon` (the management daemon, not published; uses `fvctl`, `ferrovisor`, `fv-hypercall`, `fv-exec`; above the guest agent because its tests talk to the real one) |

A crate may depend only on crates of a lower layer; `cargo xtask layering` enforces it (also in CI). The crates
published on crates.io (`ferrovisor`, `fvctl`) may have path dependencies only on each other, each with a `version`; every other package has `publish = false`, which
`cargo xtask layering` checks (`cargo xtask package-check` checks what the two published crates ship). A published crate
may be a dev-dependency of an unpublished one: `fv-boot` has `ferrovisor` as one for the test that compares the
installation tool's copy of the `fv.cfg` grammar with the hypervisor's parser (ADR-058).
New crates must be added to `xtask/src/layering.rs` (test crates to the table of the tests repository). Do not split crates further until a second consumer exists.
Rules for adding drivers and device models: `docs/04-architecture.md` § 14.
