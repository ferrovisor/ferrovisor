# mgmt/

Production code that runs inside the management VM:

- `fvctl-daemon/` — the management daemon (`fvctl daemon`: REST API, hypercall client, nftables), not published. Its
  binary `fvctl-daemon` is the command line of the published crate `fvctl` (`../fvctl/`) with `daemon` added as an
  extension; the management initramfs installs it as `/bin/fvctl` (ADR-057). The API's request and reply records are
  in the crate `ferrovisor` (`../ferrovisor/`, ADR-056). Split `src/api.rs` per resource when the next endpoint is
  added. `tests/data/cli.txt` pins the output of every client command against this daemon.

The management VM's kernel and initramfs are built from `guest/` (kernel configs `guest/kernel/*.config`, initramfs
recipes `guest/initramfs/`) by `cargo xtask guest-kernel`; these are build inputs, not code. Test-only guest code
(`/init` of the test guests) is in the test repository.
