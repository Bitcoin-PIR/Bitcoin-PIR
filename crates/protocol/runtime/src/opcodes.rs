//! Authoritative wire opcode registry for BitcoinPIR v1.
//!
//! Retired opcodes and framing markers stay reserved so old clients receive
//! `unsupported request` / decode errors rather than silently invoking a new
//! meaning on a reused byte.

use crate::onionpir::{
    REQ_ONIONPIR_CHUNK_QUERY, REQ_ONIONPIR_INDEX_QUERY, REQ_ONIONPIR_MERKLE_DATA_SIBLING,
    REQ_ONIONPIR_MERKLE_DATA_TREE_TOP, REQ_ONIONPIR_MERKLE_INDEX_SIBLING,
    REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP, REQ_REGISTER_KEYS,
};
use crate::protocol::{
    REQ_ANNOUNCE, REQ_API_KEY, REQ_ATTEST, REQ_ATTEST_V3, REQ_BUCKET_MERKLE_SIB_BATCH,
    REQ_BUCKET_MERKLE_TREE_TOPS, REQ_CHUNK_BATCH, REQ_CREDIT_PRESENT, REQ_GET_DB_CATALOG,
    REQ_GET_DB_CATALOG_V2, REQ_GET_DB_PROOF, REQ_GET_DB_PROOF_V2, REQ_GET_INFO, REQ_HANDSHAKE,
    REQ_HANDSHAKE_V2, REQ_HARMONY_BATCH_QUERY, REQ_HARMONY_GET_INFO, REQ_HARMONY_HINTS,
    REQ_HARMONY_HINTS_256, REQ_HARMONY_HINTS_V2, REQ_HARMONY_HINTS_V2_HALF, REQ_HARMONY_HINTS_V3,
    REQ_HARMONY_HINTS_V3_HALF, REQ_INDEX_BATCH, REQ_ORAM_LOOKUP, REQ_ORAM_LOOKUP_V2, REQ_PING,
    RESP_ERROR,
};
use pir_channel::ENCRYPTED_FRAME_MAGIC;

/// `REQ_GET_INFO_JSON`, handled by `pir-server-common::front`.
pub const REQ_GET_INFO_JSON: u8 = 0x03;

/// Transport chunk frame marker (`[len][0xc7][seq u16][total u16][piece]`).
pub const CHUNK_FRAME_MAGIC: u8 = 0xc7;

/// All currently active BitcoinPIR v1 request/response opcodes.
pub const LIVE_OPCODES: &[u8] = &[
    REQ_PING,
    REQ_GET_INFO,
    REQ_GET_DB_CATALOG,
    REQ_GET_DB_CATALOG_V2,
    REQ_GET_INFO_JSON,
    REQ_ATTEST,
    REQ_ATTEST_V3,
    REQ_HANDSHAKE,
    REQ_HANDSHAKE_V2,
    REQ_ANNOUNCE,
    REQ_GET_DB_PROOF,
    REQ_GET_DB_PROOF_V2,
    REQ_INDEX_BATCH,
    REQ_CREDIT_PRESENT,
    REQ_API_KEY,
    REQ_CHUNK_BATCH,
    REQ_BUCKET_MERKLE_SIB_BATCH,
    REQ_BUCKET_MERKLE_TREE_TOPS,
    REQ_HARMONY_GET_INFO,
    REQ_HARMONY_HINTS,
    REQ_HARMONY_BATCH_QUERY,
    REQ_HARMONY_HINTS_V2,
    REQ_HARMONY_HINTS_V2_HALF,
    REQ_HARMONY_HINTS_V3,
    REQ_HARMONY_HINTS_V3_HALF,
    REQ_HARMONY_HINTS_256,
    REQ_REGISTER_KEYS,
    REQ_ONIONPIR_INDEX_QUERY,
    REQ_ONIONPIR_CHUNK_QUERY,
    REQ_ONIONPIR_MERKLE_INDEX_SIBLING,
    REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP,
    REQ_ONIONPIR_MERKLE_DATA_SIBLING,
    REQ_ONIONPIR_MERKLE_DATA_TREE_TOP,
    REQ_ORAM_LOOKUP,
    REQ_ORAM_LOOKUP_V2,
];

/// Retired opcodes permanently reserved against reassignment:
/// - `0x04`: mmap residency diagnostic (#42)
/// - `0x08`: ARC credential (#286)
/// - `0x09`: Cashu blind auth token (#286)
/// - `0x0b`: v1 session grant (#345, #346)
/// - `0x0d`..=`0x10`: Payment V1 policy/auth/PoW/attach (#270, #272, #273)
/// - `0x30`: legacy OnionPIR RegisterKeys (moved to `0x50`)
/// - `0x31`..=`0x32`: legacy global N-ary Merkle / early OnionPIR
/// - `0x42`: single HarmonyPIR query (superseded by `0x43`, #405)
/// - `0x70`: pir2 sealed-identity receipt (#397)
/// - `0x80`..=`0x85`: admin database upload (#413, #414)
pub const RETIRED_OPCODES: &[u8] = &[
    0x04, 0x08, 0x09, 0x0b, 0x0d, 0x0e, 0x0f, 0x10, 0x30, 0x31, 0x32, 0x42, 0x70, 0x80, 0x81, 0x82,
    0x83, 0x84, 0x85,
];

/// Framing/channel/error markers that must never be assigned as normal opcodes.
pub const RESERVED_ENVELOPE_MARKERS: &[u8] =
    &[CHUNK_FRAME_MAGIC, ENCRYPTED_FRAME_MAGIC, RESP_ERROR];

/// Retired `REQ_CREDIT_PRESENT` payload kinds (kind `2` was ARC presentations, #424).
pub const RETIRED_CREDIT_PRESENT_KINDS: &[u8] = &[2];

const fn slice_contains(slice: &[u8], value: u8) -> bool {
    let mut i = 0;
    while i < slice.len() {
        if slice[i] == value {
            return true;
        }
        i += 1;
    }
    false
}

/// Returns `true` if `op` is a retired opcode or a framing/error marker.
pub const fn is_reserved_or_retired_opcode(op: u8) -> bool {
    slice_contains(RETIRED_OPCODES, op) || slice_contains(RESERVED_ENVELOPE_MARKERS, op)
}
