//! One `node.toml`, one supervised server process per `[[service]]`.
//!
//! The desktop app and the `bpir-node` command line are two front ends over
//! this crate: they read and write the same file and start the same
//! processes.

pub mod bundle;
pub mod config;
pub mod fetch;
pub mod health;
pub mod prepare;
pub mod process;
