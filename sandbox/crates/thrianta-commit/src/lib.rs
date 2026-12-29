//! Changeset extraction, validation and apply for the Thrianta sandbox
//!
//! Phase 5 (spec §11). So far: reading the changes, refusing what must not
//! reach the project, finding what the user has to look at, and asking (CMT-01
//! to CMT-08, CMT-10). Nothing is applied yet.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

mod ask;
mod git;
mod read;
mod review;
mod secrets;

pub use ask::{Ask, Terminal, confirm};
pub use read::{Change, Kind, Limits, Reason, Refused, read};
pub use review::{Review, Sandbox, Topic, Warning, review};
