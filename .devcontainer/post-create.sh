#!/usr/bin/env bash
set -euo pipefail

# Rust toolchain pinned in rust-toolchain.toml (rustfmt + clippy)
rustup show active-toolchain || rustup toolchain install

#cargo install --locked bacon
