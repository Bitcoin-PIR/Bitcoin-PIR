use super::*;

#[test]
fn test_varint_roundtrip() {
    for &val in &[
        0u64,
        1,
        127,
        128,
        255,
        300,
        16383,
        16384,
        u32::MAX as u64,
        u64::MAX,
    ] {
        let mut buf = Vec::new();
        write_varint(val, &mut buf);
        let (decoded, consumed) = read_varint(&buf);
        assert_eq!(decoded, val);
        assert_eq!(consumed, buf.len());
        assert_eq!(consumed, varint_len(val));
        // The fallible reader agrees with the panicking one on valid input.
        assert_eq!(try_read_varint(&buf), Ok((val, consumed)));
    }
}

#[test]
fn test_try_read_varint_truncated_is_error_not_panic() {
    assert_eq!(try_read_varint(&[]), Err(VarintError::Truncated));
    // Continuation bit set on every byte — data ends mid-varint.
    assert_eq!(try_read_varint(&[0x80]), Err(VarintError::Truncated));
    assert_eq!(
        try_read_varint(&[0xFF, 0xFF, 0x80]),
        Err(VarintError::Truncated)
    );
}

#[test]
fn test_try_read_varint_overflow_is_error_not_panic() {
    // A 10th continuation byte pushes the shift past 64 bits.
    assert_eq!(try_read_varint(&[0xFF; 10]), Err(VarintError::TooLarge));
    assert_eq!(try_read_varint(&[0xFF; 64]), Err(VarintError::TooLarge));
}

#[test]
fn test_parse_utxo_data_malformed_input_is_lenient_not_panic() {
    // Count varint overflows 64 bits (previously panicked).
    assert!(parse_utxo_data(&[0xFF; 16]).is_empty());
    // Data ends mid-count-varint (previously panicked).
    assert!(parse_utxo_data(&[0x80]).is_empty());

    // A valid first entry followed by an entry whose amount varint is
    // cut mid-stream: keep the complete entry, drop the torn one.
    let entries = vec![
        UtxoEntry {
            txid: [0xAA; 32],
            vout: 0,
            amount: 50000,
        },
        UtxoEntry {
            txid: [0xBB; 32],
            vout: 1,
            amount: 100000,
        },
    ];
    let mut serialized = serialize_utxo_data(&entries);
    // Drop the amount's final byte, leaving a dangling continuation bit.
    serialized.pop();
    assert_eq!(parse_utxo_data(&serialized), &entries[..1]);
}

#[test]
fn test_parse_utxo_data_huge_declared_count_does_not_allocate() {
    // count = u64::MAX with no entry bytes behind it — the capacity
    // hint must be capped by the buffer, not the declared count.
    let mut buf = Vec::new();
    write_varint(u64::MAX, &mut buf);
    assert!(parse_utxo_data(&buf).is_empty());
}

#[test]
fn test_utxo_roundtrip() {
    let entries = vec![
        UtxoEntry {
            txid: [0xAA; 32],
            vout: 0,
            amount: 50000,
        },
        UtxoEntry {
            txid: [0xBB; 32],
            vout: 1,
            amount: 100000,
        },
    ];
    let serialized = serialize_utxo_data(&entries);
    let parsed = parse_utxo_data(&serialized);
    assert_eq!(entries, parsed);
}
