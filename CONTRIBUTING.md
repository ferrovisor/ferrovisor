# Contributing

Bug reports, questions and ideas are welcome as issues.

**Code is not accepted at the moment.** Ferrovisor may also be offered under a commercial licence, and that needs an agreement with everyone
whose code is in it, which does not exist yet. Please describe the problem or the idea in an issue, in words and without a patch. Pull requests are
closed without being merged. What you change in your own copy is up to you, under the terms of the licence.

A good bug report has the version (the boot log shows it), the machine or the QEMU command, what you did, and the log.

Security problems: do not open a public issue; see `SECURITY.md`.

## Build and check

For work on your own copy: you need a Rust toolchain (`rust-toolchain.toml` pins it). The public checks are:

```sh
cargo xtask fmt-check && cargo xtask clippy
cargo xtask test                  # host unit tests of the workspace (no QEMU)
cargo xtask layering              # crates only depend on lower layers
cargo xtask unsafe-audit          # every unsafe site needs a SAFETY: comment
cargo xtask check-production      # the production binary has no scenario code
cargo xtask build --production    # production image (needs the guest kernel build dependencies)
```

Read `docs/02-decisions.md` and `docs/04-architecture.md` before a larger change. Code rules are in `CLAUDE.md`
(small `unsafe` functions with `SAFETY:` comments, no `unsafe` in device models, no panics on guest-controlled
input). A new piece of guest-reachable CPU state needs a row in `docs/08-isolation.md` and a test.

## This repository

It is an export of the development repository: every release is one commit, and `CHANGELOG.md` says what it contains.
The suite of QEMU and hardware tests is not public.

## Licence

AGPL-3.0-only (`LICENSE`), and GPL-2.0 for the Linux kernel driver under `guest/kernel/fvhv`.
