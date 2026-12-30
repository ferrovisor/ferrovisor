//! `fvctl`: the command-line client of the Ferrovisor management API.
//!
//! The binary `fvctl` runs [`cli::run`]. Another binary can add subcommands to the same command line with
//! [`cli::Extension`]; the management VM's `fvctl` adds `daemon` that way, from a package that is not published.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod cli;
mod mcp;
mod sandbox;
