//! Types shared by every sandbox component. Nothing here does I/O on paths,
//! runs programs or needs privileges.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

pub mod bytes;
pub mod escape;
pub mod event;
pub mod grant;
pub mod id;
pub mod intent;
pub mod ipc;
pub mod kernel;
pub mod proxy;
pub mod redact;
pub mod refused;
pub mod request;
pub mod rules;
pub mod sensitive;
pub mod terminal;
