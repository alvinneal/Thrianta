//! BPF programs and their loader.
//!
//! Phase 0 contains the feasibility probe and the developer kill switch
//! (DOC-05). Nothing here is loaded unless a root user asks for it.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

pub mod probe;
pub mod unload;

/// Where the daemon pins its objects (DMN-03).
pub const PIN_ROOT: &str = "/sys/fs/bpf/thrianta";

/// Every program the daemon loads starts with this, so leftovers can be found.
/// The kernel keeps 15 characters of a program name.
pub const PROG_PREFIX: &str = "thr_";

#[derive(Debug, thiserror::Error)]
pub enum BpfError {
    #[error("libbpf: {0}")]
    Libbpf(#[from] libbpf_rs::Error),
    #[error("{0}: {1}")]
    Io(&'static str, std::io::Error),
    #[error("{0}")]
    Other(&'static str),
}
