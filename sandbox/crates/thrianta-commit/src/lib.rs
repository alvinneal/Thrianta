//! Changeset extraction, validation and apply for the Thrianta sandbox
//!
//! Phase 5 (spec §11). So far: reading the changes, refusing what must not
//! reach the project, finding what the user has to look at, asking, and applying
//! (CMT-01 to CMT-10).

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

mod apply;
mod ask;
mod git;
mod read;
mod review;
mod secrets;

pub use apply::{Failed, apply};
pub use ask::{Ask, Terminal, confirm};
pub use read::{Change, Kind, Limits, Reason, Refused, changeset, read};
pub use review::{Review, Sandbox, Topic, Warning, list, review};
