//! Client library of the Ferrovisor management API.
//!
//! Ferrovisor is a bare-metal hypervisor for Linux micro-VMs. Its management VM serves an HTTP API (`fvctl daemon`,
//! port 8080) to create VMs from uploaded images, to make templates and fork them, to publish ports of a fork, and
//! to read counters and logs. This crate has
//!
//! - [`api`]: the request and reply records of that API (`serde` types) and its version, [`api::API_VERSION`];
//! - [`Client`]: a blocking client over `std::net` (HTTP/1.1, no TLS yet), with the bearer token from a parameter or
//!   the environment variable `FVCTL_TOKEN`.
//!
//! The binary `ferrovisor` (feature `cli`, on by default) is the installation tool: it makes API tokens, checks and
//! writes the boot arguments file `fv.cfg`, puts an image on an EFI system partition or stick, checks a machine, and
//! prints the commands that build the hypervisor from its source repository ([`install`]).
//!
//! The hypervisor itself is built from its source repository; see the README for the versions of the API that each
//! release of this crate speaks.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod api;
mod client;
mod http;
#[cfg(feature = "cli")]
pub mod install;

/// Version of this crate, and of the release it belongs to.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub use client::{
    Canceller, Client, Error, ExecStream, Reply, Result, DEFAULT_TIMEOUT, TOKEN_ENV, UPLOAD_TIMEOUT,
};

/// The README's example is compiled as a doctest.
#[doc = include_str!("../README.md")]
#[cfg(doctest)]
pub struct ReadmeDoctests;
