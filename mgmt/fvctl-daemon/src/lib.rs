//! fvctl-daemon: the management daemon of Ferrovisor (`fvctl daemon`), running inside the management VM.
//!
//! `access` decides who may use the API, `api` is the transport-independent JSON API layer (unit-tested against a fake
//! hypervisor), `http` a minimal HTTP/1.1 server, `serve` the server's connections, `auth` the bearer token, `owner`
//! the per-VM owner blob, `hv` the real hypercall backend. The command line's client commands are the crate `fvctl`;
//! this package's binary adds `daemon` to them (ADR-057).

pub mod access;
pub mod api;
pub mod auth;
pub mod http;
pub mod hv;
pub mod owner;
pub mod sandbox;
pub mod serve;
