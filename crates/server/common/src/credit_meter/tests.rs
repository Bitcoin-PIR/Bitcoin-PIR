use super::*;

fn sub(bins: u64, groups: u64, bin_bytes: u64) -> SubTableGeometry {
    SubTableGeometry {
        bins_per_group: bins,
        groups,
        bytes: bins * groups * bin_bytes,
    }
}

fn checkpoint_948454() -> DatabaseGeometry {
    DatabaseGeometry {
        cuckoo: Some(CuckooGeometry {
            index: sub(567_558, 75, 52),
            chunk: sub(1_066_928, 80, 132),
            index_siblings: vec![
                sub(70_945, 75, 256),
                sub(8_869, 75, 256),
                sub(1_109, 75, 256),
            ],
            chunk_siblings: vec![
                sub(133_366, 80, 256),
                sub(16_671, 80, 256),
                sub(2_084, 80, 256),
            ],
        }),
        onion: Some(OnionGeometry {
            index_ntt_bytes: 12_580_000_000,
            chunk_ntt_bytes: 15_510_000_000,
            sibling_tables: true,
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
            cuckoo: Some(CuckooGeometry {
                index: sub(10_000, 75, 52),
                chunk: sub(20_000, 80, 132),
                index_siblings: vec![sub(1_250, 75, 256)],
                chunk_siblings: vec![sub(2_500, 80, 256)],
            }),
            onion: None,
            oram: Some(OramGeometry {
                slots_per_lookup: 256,
            }),
        },
    );
    CreditMeterV1::new(GasParams::PRODUCTION_2026_09, databases)
}

fn batch(level: u8, round_id: u16, db_id: u8) -> BatchQuery {
    // The decoder parses every DPF key, so the keys must be real ones.
    let key = libdpf::Dpf::with_default_key().gen(1, 8).0.to_bytes();
    BatchQuery {
        level,
        round_id,
        db_id,
        keys: vec![vec![key.clone(), key]; 3],
    }
}

#[test]
fn classifies_dpf_frames_by_opcode_round_and_database() {
    let index = Request::IndexBatch(batch(0, 0, 1)).encode();
    assert_eq!(
        metered_op_for_frame(REQ_INDEX_BATCH, &index[4..]),
        Some((MeteredOp::DpfIndexRound, 1))
    );
    let chunk = Request::ChunkBatch(batch(1, 3, 0)).encode();
    assert_eq!(
        metered_op_for_frame(REQ_CHUNK_BATCH, &chunk[4..]),
        Some((MeteredOp::DpfChunkRound, 0))
    );
    let sib = Request::BucketMerkleSibBatch(batch(0, 102, 0)).encode();
    assert_eq!(
        metered_op_for_frame(REQ_BUCKET_MERKLE_SIB_BATCH, &sib[4..]),
        Some((
            MeteredOp::DpfSiblingPass {
                table: TableKind::Chunk,
                level: 2
            },
            0
        ))
    );
    assert_eq!(
        metered_op_for_frame(
            REQ_BUCKET_MERKLE_TREE_TOPS,
            &[REQ_BUCKET_MERKLE_TREE_TOPS, 1]
        ),
        Some((MeteredOp::TreeTops, 1))
    );
    assert_eq!(
        metered_op_for_frame(REQ_BUCKET_MERKLE_TREE_TOPS, &[REQ_BUCKET_MERKLE_TREE_TOPS]),
        Some((MeteredOp::TreeTops, 0))
    );
    // Undecodable frames are unmetered here; dispatch reports the error.
    assert_eq!(
        metered_op_for_frame(REQ_INDEX_BATCH, &[REQ_INDEX_BATCH, 0]),
        None
    );
    assert_eq!(metered_op_for_frame(REQ_PING, &[REQ_PING]), None);
}

#[test]
fn classifies_harmony_oram_and_onion_frames() {
    let hints = Request::HarmonyHints(HarmonyHintRequest {
        prp_key: [1u8; 16],
        prp_backend: 1,
        level: 21,
        group_ids: vec![0, 1],
        db_id: 0,
    })
    .encode();
    assert_eq!(
        metered_op_for_frame(REQ_HARMONY_HINTS, &hints[4..]),
        Some((MeteredOp::HarmonyHintSet { level: 21 }, 0))
    );
    let hints_256 = Request::HarmonyHints256(HarmonyHintRequest256 {
        prp_key: [2u8; 32],
        prp_backend: 3,
        level: 10,
        group_ids: vec![0, 1],
        db_id: 2,
    })
    .encode();
    assert_eq!(
        metered_op_for_frame(REQ_HARMONY_HINTS_256, &hints_256[4..]),
        Some((MeteredOp::HarmonyHintSet { level: 10 }, 2))
    );
    let hints_v3 = Request::HarmonyHintsV3(HarmonyHintRequestV3 {
        level: 0xFF,
        reserved: 0x00,
        db_id: 1,
    })
    .encode();
    assert_eq!(
        metered_op_for_frame(REQ_HARMONY_HINTS_V3, &hints_v3[4..]),
        Some((MeteredOp::HarmonyPoolEntry, 1))
    );
    let hints_v3_half = Request::HarmonyHintsV3Half(HarmonyHintRequestV3Half {
        side: 0,
        reserved: 0,
        session_token: [4u8; 16],
        db_id: 0,
    })
    .encode();
    assert_eq!(
        metered_op_for_frame(REQ_HARMONY_HINTS_V3_HALF, &hints_v3_half[4..]),
        Some((MeteredOp::HarmonyContinuation, 0))
    );
    let oram = Request::OramLookup(OramLookupRequest {
        db_id: 1,
        script_hashes: vec![[0u8; 20]],
        slot_present: vec![true],
    })
    .encode();
    assert_eq!(
        metered_op_for_frame(REQ_ORAM_LOOKUP, &oram[4..]),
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
    let sibling = OnionPirBatchQuery {
        round_id: 0,
        queries: vec![vec![9u8; 4]],
        db_id: 0,
    }
    .encode(REQ_ONIONPIR_MERKLE_DATA_SIBLING);
    assert_eq!(
        metered_op_for_frame(REQ_ONIONPIR_MERKLE_DATA_SIBLING, &sibling[4..]),
        Some((
            MeteredOp::OnionSiblingQuery {
                table: TableKind::Chunk
            },
            0
        ))
    );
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
    let index = m.frame_gas(Some((MeteredOp::DpfIndexRound, 0)), 8_109);
    let work = m.table().work_gas(0, MeteredOp::DpfIndexRound).unwrap();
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
    assert!(lines[1].starts_with("[gas db=0] dpf_index_round="));
    assert!(lines[1].contains("onion_index_query="));
    assert!(lines[1].contains("onion_sibling_query="));
    assert!(!lines[1].contains("oram_lookup="));
    assert!(lines[2].contains("oram_lookup=512"));
    assert!(!lines[2].contains("onion_"));
    let json = m.info_json_fragment();
    assert!(json.starts_with(r#","gas":{"unit":"cpu_ms_pir1","params":{"credit_sat":10,"gas_per_credit":72000,"base_gas_per_frame":20,"egress_gas_per_mb":1000},"databases":{"0":{"dpf_index_round":"#));
    assert!(json.contains(r#""dpf_index_sibling_pass":["#));
    assert!(json.contains(r#""1":{"#));
    assert!(json.ends_with("}}"));
    // The fragment must splice into an object: balanced braces overall.
    let opens = json.matches('{').count();
    let closes = json.matches('}').count();
    assert_eq!(opens, closes);
}

#[test]
fn a_db_v3_onion_database_lists_no_sibling_query() {
    let mut v3 = checkpoint_948454();
    v3.onion.as_mut().unwrap().sibling_tables = false;
    let mut databases = BTreeMap::new();
    databases.insert(0, v3);
    let m = CreditMeterV1::new(GasParams::PRODUCTION_2026_09, databases);
    let lines = m.startup_lines();
    assert!(lines[1].contains("onion_index_query="));
    assert!(lines[1].contains("onion_chunk_query="));
    assert!(!lines[1].contains("onion_sibling_query="));
    assert!(!m.info_json_fragment().contains("onion_sibling_query"));
    let sibling = MeteredOp::OnionSiblingQuery {
        table: TableKind::Index,
    };
    assert_eq!(m.admission_gas(Some((sibling, 0))), None);
    assert_eq!(m.frame_gas(Some((sibling, 0)), 1_000_000), 0);
}

#[test]
fn meter_records_frames_and_reports_hourly() {
    let m = meter();
    let request = m.begin();
    assert_eq!(request.in_flight, 1);
    m.finish(
        request,
        REQ_INDEX_BATCH,
        Some((MeteredOp::DpfIndexRound, 0)),
        8_109,
    );
    assert_eq!(m.in_flight.load(Ordering::Relaxed), 0);
    assert!(m.due_lines(Instant::now()).is_none());
    let lines = m.due_lines(Instant::now() + METER_REPORT_INTERVAL).unwrap();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].starts_with("[meter op=0x11 db=0] last 3600s: n=1 gas_mean="));
    assert!(lines[1].starts_with("[meter] last 3600s: frames=1 gas_total="));
}

/// The SDK's client-side classifier must price every frame the way this
/// server does: encode each request kind with the real encoders and
/// compare both classifiers (docs/CREDITS.md "Metering on the server").
#[test]
fn client_classifier_agrees_with_the_server_for_every_metered_request() {
    use pir_sdk_client::credit_frames::classify_frame;
    let key = libdpf::Dpf::with_default_key().gen(1, 8).0.to_bytes();
    let mut frames: Vec<Vec<u8>> = vec![
        Request::IndexBatch(BatchQuery {
            level: 0,
            round_id: 0,
            db_id: 0,
            keys: vec![vec![key.clone(), key.clone()]; 2],
        })
        .encode(),
        Request::ChunkBatch(BatchQuery {
            level: 1,
            round_id: 7,
            db_id: 2,
            keys: vec![vec![key.clone(), key.clone(), key.clone()]; 3],
        })
        .encode(),
        Request::BucketMerkleSibBatch(BatchQuery {
            level: 0,
            round_id: 101,
            db_id: 1,
            keys: vec![vec![key.clone()]; 4],
        })
        .encode(),
        Request::HarmonyHints(HarmonyHintRequest {
            prp_key: [3u8; 16],
            prp_backend: 1,
            level: 22,
            group_ids: vec![0, 5, 9],
            db_id: 0,
        })
        .encode(),
        Request::HarmonyHintsV2(HarmonyHintRequestV2 { db_id: 1 }).encode(),
        Request::HarmonyHintsV2Half(HarmonyHintRequestV2Half {
            session_token: [9u8; 16],
            side: 1,
            db_id: 0,
        })
        .encode(),
        Request::HarmonyHints256(HarmonyHintRequest256 {
            prp_key: [5u8; 32],
            prp_backend: 3,
            level: 10,
            group_ids: vec![0, 2],
            db_id: 1,
        })
        .encode(),
        Request::HarmonyHintsV3(HarmonyHintRequestV3 {
            level: 0xFF,
            reserved: 0x00,
            db_id: 0,
        })
        .encode(),
        Request::HarmonyHintsV3Half(HarmonyHintRequestV3Half {
            side: 0,
            reserved: 0,
            session_token: [8u8; 16],
            db_id: 1,
        })
        .encode(),
        Request::HarmonyBatchQuery(HarmonyBatchQuery {
            level: 11,
            round_id: 0,
            sub_queries_per_group: 2,
            items: vec![
                HarmonyBatchItem {
                    group_id: 0,
                    sub_queries: vec![vec![1, 2], vec![3]],
                },
                HarmonyBatchItem {
                    group_id: 4,
                    sub_queries: vec![vec![], vec![7, 8, 9]],
                },
            ],
            db_id: 0,
        })
        .encode(),
        Request::OramLookup(OramLookupRequest {
            db_id: 1,
            script_hashes: vec![[1u8; 20], [2u8; 20]],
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
    for variant in [
        REQ_ONIONPIR_INDEX_QUERY,
        REQ_ONIONPIR_CHUNK_QUERY,
        REQ_ONIONPIR_MERKLE_INDEX_SIBLING,
        REQ_ONIONPIR_MERKLE_DATA_SIBLING,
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
        REQ_BUCKET_MERKLE_TREE_TOPS,
        REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP,
        REQ_ONIONPIR_MERKLE_DATA_TREE_TOP,
    ] {
        frames.push(vec![1, 0, 0, 0, variant]);
        frames.push(vec![2, 0, 0, 0, variant, 1]);
    }
    // Unmetered requests must be unmetered on both sides.
    frames.push(Request::Ping.encode());
    frames.push(Request::GetInfo.encode());
    frames.push(Request::HarmonyGetInfo.encode());
    frames.push(Request::Announce.encode());
    frames.push(
        Request::CreditPresent {
            kind: 2,
            payload: vec![1, 2, 3],
        }
        .encode(),
    );
    assert!(frames.len() >= 19);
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
        22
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
