//! Query logging macros. `unsafe_debug_log!` comes from pir-server-common;
//! the ORAM detail macro is defined here so sibling modules can import it.

/// A query-derived ORAM diagnostic (bin/chunk identifiers, backend error
/// text), built only in `test-only-unsafe-query-logging` builds.
#[cfg(all(feature = "cuckoo-oram", feature = "test-only-unsafe-query-logging"))]
macro_rules! unsafe_oram_detail {
    ($($arg:tt)*) => {{
        Some(format!($($arg)*))
    }};
}

#[cfg(all(
    feature = "cuckoo-oram",
    not(feature = "test-only-unsafe-query-logging")
))]
macro_rules! unsafe_oram_detail {
    ($($arg:tt)*) => {{
        None::<String>
    }};
}

pub(crate) use pir_server_common::unsafe_debug_log;
#[cfg(feature = "cuckoo-oram")]
pub(crate) use unsafe_oram_detail;
