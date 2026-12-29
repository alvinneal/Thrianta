//! Changeset extraction, validation and apply for the Thrianta sandbox
//!
//! Phase 5 (spec §11). So far: reading the changes and refusing what must not
//! reach the project (CMT-01 to CMT-05). Nothing is applied yet.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

mod read;

pub use read::{Change, Kind, Limits, Reason, Refused, read};
