//! Intent-based access control (`/docs/IBAC_ENGINE_SPEC.md` in the repository).
//!
//! A deterministic layer decides. A model may be asked as well, and can only make
//! the result stricter (INV-1): see [`combine`].

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

pub mod class;
pub mod classify;
#[cfg(feature = "host")]
pub mod cli;
pub mod combine;
mod command;
pub mod content;
#[cfg(feature = "policy")]
pub mod decide;
pub mod decision;
pub mod deps;
pub mod digest;
#[cfg(feature = "policy")]
pub mod eval;
pub mod evidence;
#[cfg(feature = "policy")]
pub mod explain;
pub mod facts;
#[cfg(feature = "host")]
pub mod files;
pub mod intent;
pub mod judge;
pub mod npmrc;
pub mod own;
pub mod profile;
#[cfg(feature = "policy")]
pub mod replay;
pub mod request;
pub mod rules;
#[cfg(feature = "policy")]
pub mod run;
pub mod session;
pub mod shell;
pub mod summary;
pub mod synth;
pub mod trace;
pub mod verdict;
