//! Changeset extraction, validation and apply for the Thrianta sandbox
//!
//! Phase 5 (spec §11). So far: reading the changes, refusing what must not
//! reach the project, and finding what the user has to look at (CMT-01 to
//! CMT-08). Nothing is applied yet.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

mod git;
mod read;
mod review;
mod secrets;

pub use read::{Change, Kind, Limits, Reason, Refused, read};
pub use review::{Review, Sandbox, review};
