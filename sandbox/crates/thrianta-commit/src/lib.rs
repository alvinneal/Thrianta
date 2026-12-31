//! The commit gate: takes what an agent changed in its copy, and applies it to the project,
//! as a whole or not at all (spec §5.10).
//!
//! Runs with the user's rights, and only when the sandbox has ended. Everything in the copy
//! is the agent's: names, types, sizes, links and contents can be anything. Nothing in here
//! decides whether a change is allowed. That is up to the grant and the user.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

pub mod apply;
pub mod content;
pub mod diff;
pub mod hooks;
pub mod moves;
pub mod project;
pub mod set;
pub mod text;
pub mod tree;

/// How the names begin that files have for a moment while changes are applied. No name of
/// the agent's may begin like that.
pub const TEMPORARY: &str = ".thrianta-";
