//! BPF programs and their loader.
//!
//! `observe` holds the programs that watch sandboxes and decide what they may do.
//! `probe` tests what a kernel supports, `unload` is the developer kill switch
//! (DOC-05). Nothing is loaded unless a root user starts it.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

pub mod observe;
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
    #[error("cannot {0} {1}: {2}")]
    Step(&'static str, String, libbpf_rs::Error),
    #[error("{0}: {1}")]
    Io(&'static str, std::io::Error),
    #[error(
        "sandboxes are running with rules that this version cannot read ({0}). Put the version from before back, end the sandboxes, and then change to this one"
    )]
    Layout(String),
    #[error("{0}")]
    Other(&'static str),
}
