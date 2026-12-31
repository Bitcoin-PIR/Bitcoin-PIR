use super::*;

fn checkpoint_948454() -> DatabaseGeometry {
    DatabaseGeometry {
        onion: Some(OnionGeometry {
            index_ntt_bytes: 12_580_000_000,
            chunk_ntt_bytes: 15_510_000_000,
        }),
        oram: None,
    }
}

fn meter() -> CreditMeterV1 {
    let mut databases = BTreeMap::new();
    databases.insert(0, checkpoint_948454());
    databases.insert(
        1,
        DatabaseGeometry {
            onion: None,
            oram: Some(OramGeometry {
                slots_per_lookup: 256,
            }),
        },
    );
    CreditMeterV1::new(GasParams::PRODUCTION_2026_09, databases)
}

#[test]
fn classifies_retired_dpf_and_unmetered_frames_as_none() {
    for retired in [0x11u8, 0x21, 0x33, 0x34] {
        assert_eq!(metered_op_for_frame(retired, &[retired, 0, 1]), None);
    }
    assert_eq!(metered_op_for_frame(REQ_PING, &[REQ_PING]), None);
}

#[test]
fn classifies_oram_and_onion_frames() {
    let oram = Request::OramLookupV3(OramLookupRequestV3 {
        db_id: 1,
        script_hashes: vec![[0u8; 32]],
        slot_present: vec![true],
    })
    .encode();
    assert_eq!(
        metered_op_for_frame(REQ_ORAM_LOOKUP_V2, &oram[4..]),
        Some((MeteredOp::OramLookup, 1))
    );
    let keys = RegisterKeysMsg {
        galois_keys: vec![1, 2, 3],
        gsw_keys: vec![4],
        db_id: 1,
    }
    .encode();
    assert_eq!(
        metered_op_for_frame(REQ_REGISTER_KEYS, &keys[4..]),
        Some((MeteredOp::OnionRegisterKeys, 1))
    );
    let onion_query = OnionPirBatchQuery {
        round_id: 0,
        queries: vec![vec![9u8; 4]],
        db_id: 0,
    }
    .encode(REQ_ONIONPIR_CHUNK_QUERY);
    assert_eq!(
        metered_op_for_frame(REQ_ONIONPIR_CHUNK_QUERY, &onion_query[4..]),
        Some((MeteredOp::OnionChunkQuery, 0))
    );
    // The variants of removed requests are unmetered, like any byte no
    // request has: an OnionPIR Merkle sibling query (0x53, 0x55), a Direct
    // ORAM lookup of 20-byte keys (0x60).
    for removed in [0x53u8, 0x55] {
        let sibling = OnionPirBatchQuery {
            round_id: 0,
            queries: vec![vec![9u8; 4]],
            db_id: 0,
        }
        .encode(removed);
        assert_eq!(metered_op_for_frame(removed, &sibling[4..]), None);
    }
    let mut old_oram = oram[4..].to_vec();
    old_oram[0] = 0x60;
    assert_eq!(metered_op_for_frame(0x60, &old_oram), None);
    assert_eq!(metered_op_for_frame(0x60, &[0x60, 1, 1, 0, 7]), None);
    assert_eq!(
        metered_op_for_frame(
            REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP,
            &[REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP]
        ),
        Some((MeteredOp::OnionTreeTops, 0))
    );
}

#[test]
fn frame_gas_adds_base_fee_and_egress_and_ignores_unserved_backends() {
    let m = meter();
    let index = m.frame_gas(Some((MeteredOp::OnionIndexQuery, 0)), 8_109);
    let work = m.table().work_gas(0, MeteredOp::OnionIndexQuery).unwrap();
    assert_eq!(index, work + 20 + 8);
    assert_eq!(m.frame_gas(None, 1_000_000), 0);
    assert_eq!(m.frame_gas(Some((MeteredOp::OnionIndexQuery, 1)), 0), 0);
    assert_eq!(
        m.frame_gas(Some((MeteredOp::OramLookup, 1)), 0),
        256 * 2 + 20
    );
    assert_eq!(m.frame_gas(Some((MeteredOp::OramLookup, 0)), 0), 0);
}

#[test]
fn startup_lines_and_info_json_list_only_served_backends() {
    let m = meter();
    let lines = m.startup_lines();
    assert_eq!(lines.len(), 3);
    assert!(lines[0].starts_with("Gas meter: unit=cpu_ms_pir1 credit_sat=10 gas_per_credit=72000"));
    assert!(lines[1].starts_with("[gas db=0] onion_register_keys="));
    assert!(lines[1].contains("onion_index_query="));
    assert!(lines[1].contains("onion_chunk_query="));
    assert!(lines[1].contains("onion_tree_tops=5"));
    assert!(!lines[1].contains("dpf_"));
    assert!(!lines[1].contains("onion_sibling_query="));
    assert!(!lines[1].contains("oram_lookup="));
    assert!(lines[2].contains("oram_lookup=512"));
    assert!(!lines[2].contains("onion_"));
    let json = m.info_json_fragment();
    assert!(json.starts_with(r#","gas":{"unit":"cpu_ms_pir1","params":{"credit_sat":10,"gas_per_credit":72000,"base_gas_per_frame":20,"egress_gas_per_mb":1000},"databases":{"0":{"onion_register_keys":"#));
    assert!(!json.contains("dpf_"));
    assert!(json.contains(r#""1":{"oram_lookup":512}"#));
    assert!(!json.contains("onion_sibling_query"));
    assert!(json.ends_with("}}"));
    let opens = json.matches('{').count();
    let closes = json.matches('}').count();
    assert_eq!(opens, closes);
}

#[test]
fn meter_records_frames_and_reports_hourly() {
    let m = meter();
    let request = m.begin();
    assert_eq!(request.in_flight, 1);
    m.finish(
        request,
        REQ_ONIONPIR_INDEX_QUERY,
        Some((MeteredOp::OnionIndexQuery, 0)),
        8_109,
    );
    assert_eq!(m.in_flight.load(Ordering::Relaxed), 0);
    assert!(m.due_lines(Instant::now()).is_none());
    let lines = m.due_lines(Instant::now() + METER_REPORT_INTERVAL).unwrap();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].starts_with("[meter op=0x51 db=0] last 3600s: n=1 gas_mean="));
    assert!(lines[1].starts_with("[meter] last 3600s: frames=1 gas_total="));
}

/// The SDK's client-side classifier must price every frame the way this
/// server does: encode each request kind with the real encoders and
/// compare both classifiers (docs/CREDITS.md "Metering on the server").
#[test]
fn client_classifier_agrees_with_the_server_for_every_metered_request() {
    use pir_sdk_client::credit_frames::classify_frame;
    let mut frames: Vec<Vec<u8>> = vec![
        Request::OramLookupV3(OramLookupRequestV3 {
            db_id: 1,
            script_hashes: vec![[1u8; 32], [2u8; 32]],
            slot_present: vec![true, false],
        })
        .encode(),
        RegisterKeysMsg {
            galois_keys: vec![1, 2, 3],
            gsw_keys: vec![4, 5],
            db_id: 1,
        }
        .encode(),
    ];
    // 0x53 and 0x55 carry the body of an OnionPIR query and are requests
    // of neither side.
    for variant in [
        REQ_ONIONPIR_INDEX_QUERY,
        REQ_ONIONPIR_CHUNK_QUERY,
        0x53,
        0x55,
    ] {
        frames.push(
            OnionPirBatchQuery {
                round_id: 1,
                queries: vec![vec![8u8; 3], vec![]],
                db_id: 2,
            }
            .encode(variant),
        );
    }
    // Tree-top requests carry an optional db_id byte after the variant.
    for variant in [
        REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP,
        REQ_ONIONPIR_MERKLE_DATA_TREE_TOP,
    ] {
        frames.push(vec![1, 0, 0, 0, variant]);
        frames.push(vec![2, 0, 0, 0, variant, 1]);
    }
    // Retired DPF variants are unmetered on both sides.
    for variant in [0x11u8, 0x21, 0x33, 0x34] {
        frames.push(vec![2, 0, 0, 0, variant, 0]);
    }
    // Unmetered requests must be unmetered on both sides.
    frames.push(Request::Ping.encode());
    frames.push(Request::GetInfo.encode());
    frames.push(Request::Announce.encode());
    frames.push(Request::GetDbCatalogV2.encode());
    frames.push(Request::GetDbProofV2 { db_id: 0 }.encode());
    frames.push(vec![1, 0, 0, 0, 0x02]);
    frames.push(vec![2, 0, 0, 0, 0x0a, 0]);
    frames.push(vec![5, 0, 0, 0, 0x60, 1, 1, 0, 7]);
    frames.push(
        Request::CreditPresent {
            kind: 2,
            payload: vec![1, 2, 3],
        }
        .encode(),
    );
    for frame in &frames {
        let variant = frame[4];
        let server = metered_op_for_frame(variant, &frame[4..]);
        let client = classify_frame(frame);
        assert_eq!(client, server, "variant 0x{variant:02x}");
    }
    assert_eq!(
        frames
            .iter()
            .filter(|frame| classify_frame(frame).is_some())
            .count(),
        8
    );
}

#[test]
fn process_cpu_clock_is_monotonic() {
    let a = process_cpu_time();
    let mut x = 0u64;
    for i in 0..200_000u64 {
        x = x.wrapping_mul(31).wrapping_add(i);
    }
    assert!(x != 1);
    let b = process_cpu_time();
    assert!(b >= a);
}
