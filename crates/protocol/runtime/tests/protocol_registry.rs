use pir_runtime_core::opcodes::{
    is_reserved_or_retired_opcode, LIVE_OPCODES, RESERVED_ENVELOPE_MARKERS, RETIRED_OPCODES,
};
use pir_runtime_core::protocol::Request;

#[test]
fn opcode_tables_are_disjoint_and_unique() {
    let mut seen = [false; 256];
    for &(label, table) in &[
        ("LIVE_OPCODES", LIVE_OPCODES),
        ("RETIRED_OPCODES", RETIRED_OPCODES),
        ("RESERVED_ENVELOPE_MARKERS", RESERVED_ENVELOPE_MARKERS),
    ] {
        for &op in table {
            assert!(
                !seen[usize::from(op)],
                "duplicate or overlapping opcode 0x{op:02x} involving {label}"
            );
            seen[usize::from(op)] = true;
        }
    }

    for &op in LIVE_OPCODES {
        assert!(
            !is_reserved_or_retired_opcode(op),
            "live opcode 0x{op:02x} flagged as retired/reserved"
        );
    }
    for &op in RETIRED_OPCODES
        .iter()
        .chain(RESERVED_ENVELOPE_MARKERS.iter())
    {
        assert!(
            is_reserved_or_retired_opcode(op),
            "retired/reserved byte 0x{op:02x} missing from is_reserved_or_retired_opcode"
        );
    }
}

#[test]
fn retired_opcodes_and_markers_do_not_decode_as_requests() {
    for &op in RETIRED_OPCODES
        .iter()
        .chain(RESERVED_ENVELOPE_MARKERS.iter())
    {
        let single = [op];
        assert!(
            Request::decode(&single).is_err(),
            "retired/reserved byte 0x{op:02x} unexpectedly decoded from 1-byte frame"
        );
        let with_byte = [op, 0];
        assert!(
            Request::decode(&with_byte).is_err(),
            "retired/reserved byte 0x{op:02x} unexpectedly decoded from 2-byte frame"
        );
        let mut padded = [0u8; 32];
        padded[0] = op;
        assert!(
            Request::decode(&padded).is_err(),
            "retired/reserved byte 0x{op:02x} unexpectedly decoded from 32-byte frame"
        );
    }
}
