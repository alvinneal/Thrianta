//! Intent-based access control (`/docs/IBAC_ENGINE_SPEC.md` in the repository).
//!
//! A deterministic layer decides. A model may be asked as well, and can only make
//! the result stricter (INV-1): see [`combine`].

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

pub mod classify;
pub mod combine;
#[cfg(feature = "policy")]
pub mod decide;
pub mod decision;
pub mod digest;
pub mod evidence;
pub mod facts;
pub mod intent;
pub mod judge;
pub mod profile;
pub mod request;
pub mod verdict;
