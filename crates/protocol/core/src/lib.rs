//! Core PIR library: hash functions, table parameters, codec, and cuckoo utilities.
//!
//! This crate provides the shared, parameterized building blocks used by both
//! the build pipeline and runtime server/clients. All functions accept explicit
//! parameters rather than reading global constants, enabling reuse across
//! INDEX, CHUNK, MERKLE, and DELTA sub-tables with different configurations.

#![forbid(unsafe_code)]

pub mod attest;
pub mod codec;
pub mod cuckoo;
pub mod hash;
pub mod merkle;
pub mod onion_merkle_v3;
pub mod onion_unpack;
pub mod params;
pub mod pbc;
pub mod seeds;
