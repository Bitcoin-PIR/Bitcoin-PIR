//! What every BitcoinPIR server binary shares: the connection loop, the
//! secure channel, the access policy with credits and API keys, and the
//! requests no engine owns. A binary supplies its engines through
//! [`front::Engines`] and calls [`serve::serve_connections`].

/// Per-connection/per-query logs expose request identity, shape, database,
/// byte counts and timing, so they exist only in builds with the
/// `test-only-unsafe-query-logging` feature. Normal builds compile the call
/// sites for type checking but contain no output path.
#[cfg(feature = "test-only-unsafe-query-logging")]
#[macro_export]
macro_rules! unsafe_debug_log {
    ($($arg:tt)*) => {
        eprintln!($($arg)*);
    };
}

#[cfg(not(feature = "test-only-unsafe-query-logging"))]
#[macro_export]
macro_rules! unsafe_debug_log {
    ($($arg:tt)*) => {
        if false {
            let _ = format_args!($($arg)*);
        }
    };
}

pub mod access_gate;
pub mod api_keys;
pub mod cli;
pub mod credit_gate;
pub mod credit_issuer;
pub mod credit_meter;
pub mod front;
pub mod io;
pub mod memory_pressure;
pub mod serve;
