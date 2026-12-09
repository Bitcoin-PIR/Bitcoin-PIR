use pir_runtime_core::onionpir::{
    REQ_ONIONPIR_CHUNK_QUERY, REQ_ONIONPIR_INDEX_QUERY, REQ_ONIONPIR_MERKLE_DATA_SIBLING,
    REQ_ONIONPIR_MERKLE_DATA_TREE_TOP, REQ_ONIONPIR_MERKLE_INDEX_SIBLING,
    REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP, REQ_REGISTER_KEYS,
};
use pir_runtime_core::opcodes::{RETIRED_CREDIT_PRESENT_KINDS, RETIRED_OPCODES};
use pir_runtime_core::protocol::{
    REQ_BUCKET_MERKLE_SIB_BATCH, REQ_BUCKET_MERKLE_TREE_TOPS, REQ_CHUNK_BATCH,
    REQ_HARMONY_BATCH_QUERY, REQ_HARMONY_HINTS, REQ_HARMONY_HINTS_256, REQ_HARMONY_HINTS_V2,
    REQ_HARMONY_HINTS_V2_HALF, REQ_HARMONY_HINTS_V3, REQ_HARMONY_HINTS_V3_HALF, REQ_INDEX_BATCH,
    REQ_ORAM_LOOKUP, REQ_ORAM_LOOKUP_V2,
};
use pir_server_common::credit_issuer::validate_presentation;
use pir_server_common::serve::is_query_bearing_variant;

const QUERY_VARIANTS: &[u8] = &[
    REQ_INDEX_BATCH,
    REQ_CHUNK_BATCH,
    REQ_BUCKET_MERKLE_SIB_BATCH,
    REQ_BUCKET_MERKLE_TREE_TOPS,
    REQ_HARMONY_BATCH_QUERY,
    REQ_ORAM_LOOKUP,
    REQ_ORAM_LOOKUP_V2,
    REQ_REGISTER_KEYS,
    REQ_ONIONPIR_INDEX_QUERY,
    REQ_ONIONPIR_CHUNK_QUERY,
    REQ_ONIONPIR_MERKLE_INDEX_SIBLING,
    REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP,
    REQ_ONIONPIR_MERKLE_DATA_SIBLING,
    REQ_ONIONPIR_MERKLE_DATA_TREE_TOP,
];

#[test]
fn serve_queries_gate_covers_exact_query_opcodes() {
    for op in 0u8..=u8::MAX {
        let expected = QUERY_VARIANTS.contains(&op);
        assert_eq!(
            is_query_bearing_variant(op),
            expected,
            "is_query_bearing_variant(0x{op:02x}) mismatch"
        );
    }

    for &hint_op in &[
        REQ_HARMONY_HINTS,
        REQ_HARMONY_HINTS_V2,
        REQ_HARMONY_HINTS_V2_HALF,
        REQ_HARMONY_HINTS_V3,
        REQ_HARMONY_HINTS_V3_HALF,
        REQ_HARMONY_HINTS_256,
    ] {
        assert!(!is_query_bearing_variant(hint_op));
    }

    for &retired in RETIRED_OPCODES {
        assert!(
            !is_query_bearing_variant(retired),
            "retired opcode 0x{retired:02x} must never pass query gate"
        );
    }
}

#[test]
fn credit_presentation_rejects_zero_and_retired_kinds() {
    assert!(validate_presentation(0, b"cashuBfoo").is_err());
    for &kind in RETIRED_CREDIT_PRESENT_KINDS {
        assert!(
            validate_presentation(kind, b"retired-payload").is_err(),
            "retired credit presentation kind {kind} must be rejected"
        );
    }
}
