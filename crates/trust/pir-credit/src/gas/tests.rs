use super::fixtures::production_table;
use super::*;

fn within(actual: u64, expected: u64, tolerance: f64) {
    let diff = (actual as f64 - expected as f64).abs() / expected as f64;
    assert!(
        diff <= tolerance,
        "expected about {expected}, got {actual} (off by {:.1}%)",
        diff * 100.0
    );
}

#[test]
fn dpf_rounds_reproduce_the_2026_09_measurements() {
    let t = production_table();
    within(
        t.work_gas(0, MeteredOp::DpfIndexRound).unwrap(),
        1_380,
        0.02,
    );
    within(
        t.work_gas(0, MeteredOp::DpfChunkRound).unwrap(),
        4_550,
        0.02,
    );
    let siblings: u64 = [
        (TableKind::Index, 0),
        (TableKind::Index, 0),
        (TableKind::Index, 1),
        (TableKind::Index, 1),
        (TableKind::Index, 2),
        (TableKind::Index, 2),
        (TableKind::Chunk, 0),
        (TableKind::Chunk, 1),
        (TableKind::Chunk, 2),
    ]
    .into_iter()
    .map(|(table, level)| {
        t.work_gas(0, MeteredOp::DpfSiblingPass { table, level })
            .unwrap()
    })
    .sum();
    // Measured 1,770 ms for the nine sibling passes of one lookup; the
    // per-cell + per-byte fit lands 18% above it (docs/CREDITS.md).
    within(siblings, 1_770, 0.2);
    assert_eq!(t.work_gas(0, MeteredOp::TreeTops), Some(5));
}

#[test]
fn onion_queries_reproduce_the_2026_09_measurements() {
    let t = production_table();
    within(
        t.work_gas(0, MeteredOp::OnionIndexQuery).unwrap(),
        197_500,
        0.01,
    );
    within(
        t.work_gas(0, MeteredOp::OnionChunkQuery).unwrap(),
        403_000,
        0.01,
    );
    assert_eq!(
        t.work_gas(
            0,
            MeteredOp::OnionSiblingQuery {
                table: TableKind::Index
            }
        ),
        Some(21_000)
    );
    assert_eq!(t.work_gas(0, MeteredOp::OnionRegisterKeys), Some(200));
    assert_eq!(t.work_gas(0, MeteredOp::OnionTreeTops), Some(5));
}

#[test]
fn onion_queries_reproduce_the_2026_12_d2_measurements() {
    let mut databases = BTreeMap::new();
    databases.insert(
        0,
        DatabaseGeometry {
            cuckoo: None,
            onion: Some(OnionGeometry {
                index_ntt_bytes: 11_206_659_668,
                chunk_ntt_bytes: 13_340_016_640,
                sibling_tables: true,
            }),
            oram: None,
        },
    );
    let t = GasTable::new(Calibration::PIR1_2026_12, databases);
    within(
        t.work_gas(0, MeteredOp::OnionIndexQuery).unwrap(),
        83_863,
        0.01,
    );
    within(
        t.work_gas(0, MeteredOp::OnionChunkQuery).unwrap(),
        214_923,
        0.01,
    );
    let three_siblings = 3 * t
        .work_gas(
            0,
            MeteredOp::OnionSiblingQuery {
                table: TableKind::Index,
            },
        )
        .unwrap();
    within(three_siblings, 19_107, 0.01);
}

#[test]
fn a_database_without_sibling_tables_prices_no_sibling_query() {
    let mut databases = BTreeMap::new();
    databases.insert(
        0,
        DatabaseGeometry {
            cuckoo: None,
            onion: Some(OnionGeometry {
                index_ntt_bytes: 11_206_659_668,
                chunk_ntt_bytes: 13_340_016_640,
                sibling_tables: false,
            }),
            oram: None,
        },
    );
    let t = GasTable::new(Calibration::PIR1_2026_12, databases);
    for table in [TableKind::Index, TableKind::Chunk] {
        assert_eq!(t.work_gas(0, MeteredOp::OnionSiblingQuery { table }), None);
    }
    assert!(t.work_gas(0, MeteredOp::OnionIndexQuery).is_some());
    assert!(t.work_gas(0, MeteredOp::OnionChunkQuery).is_some());
    assert_eq!(t.work_gas(0, MeteredOp::OnionRegisterKeys), Some(200));
    assert_eq!(t.work_gas(0, MeteredOp::OnionTreeTops), Some(5));
}

#[test]
fn harmony_hints_and_queries_follow_the_cell_and_read_models() {
    let t = production_table();
    within(
        t.work_gas(0, MeteredOp::HarmonyPoolEntry).unwrap(),
        130_000,
        0.01,
    );
    let index_set = t
        .work_gas(0, MeteredOp::HarmonyHintSet { level: 0 })
        .unwrap();
    let chunk_set = t
        .work_gas(0, MeteredOp::HarmonyHintSet { level: 1 })
        .unwrap();
    assert_eq!(
        index_set + chunk_set,
        t.work_gas(0, MeteredOp::HarmonyPoolEntry).unwrap()
    );
    let sibling_sets: u64 = [10u8, 11, 12, 20, 21, 22]
        .into_iter()
        .map(|level| t.work_gas(0, MeteredOp::HarmonyHintSet { level }).unwrap())
        .sum();
    within(sibling_sets, 13_000, 0.02);
    assert_eq!(
        t.work_gas(0, MeteredOp::HarmonyContinuation),
        Some(t.work_gas(0, MeteredOp::HarmonyPoolEntry).unwrap() / 2)
    );
    // INDEX: 75 groups × (round(sqrt(2·567558)) − 1) = 79,800 reads × 100 ns.
    assert_eq!(harmony_segment(567_558), 1_065);
    assert_eq!(
        t.work_gas(
            0,
            MeteredOp::HarmonyQuery {
                level: 0,
                sub_queries: 1
            }
        ),
        Some(8)
    );
    assert_eq!(
        t.work_gas(
            0,
            MeteredOp::HarmonyQuery {
                level: 0,
                sub_queries: 4
            }
        ),
        Some(32)
    );
    assert_eq!(t.work_gas(0, MeteredOp::HarmonyHintSet { level: 5 }), None);
    assert_eq!(t.work_gas(0, MeteredOp::HarmonyHintSet { level: 13 }), None);
}

#[test]
fn oram_and_missing_backends() {
    let t = production_table();
    assert_eq!(t.work_gas(0, MeteredOp::OramLookup), Some(2));
    assert_eq!(t.work_gas(1, MeteredOp::OramLookup), None);
    let mut databases = BTreeMap::new();
    databases.insert(
        3,
        DatabaseGeometry {
            cuckoo: None,
            onion: None,
            oram: Some(OramGeometry {
                slots_per_lookup: 256,
            }),
        },
    );
    let t = GasTable::new(Calibration::PIR1_2026_09, databases);
    assert_eq!(t.work_gas(3, MeteredOp::OramLookup), Some(512));
    assert_eq!(t.work_gas(3, MeteredOp::DpfIndexRound), None);
    assert_eq!(t.work_gas(3, MeteredOp::OnionIndexQuery), None);
    assert_eq!(t.work_gas(3, MeteredOp::TreeTops), None);
}

#[test]
fn wire_level_helpers() {
    assert_eq!(harmony_level(0), Some((TableKind::Index, None)));
    assert_eq!(harmony_level(1), Some((TableKind::Chunk, None)));
    assert_eq!(harmony_level(12), Some((TableKind::Index, Some(2))));
    assert_eq!(harmony_level(20), Some((TableKind::Chunk, Some(0))));
    assert_eq!(harmony_level(2), None);
    assert_eq!(harmony_level(30), None);
    assert_eq!(dpf_sibling_round(0), Some((TableKind::Index, 0)));
    assert_eq!(dpf_sibling_round(102), Some((TableKind::Chunk, 2)));
    assert_eq!(dpf_sibling_round(200), None);
}

#[test]
fn rate_card_2026_09_lands_on_ten_five_two_one() {
    use crate::params::GasParams;
    let p = GasParams::PRODUCTION_2026_09;
    let t = production_table();
    let gas = |op| t.work_gas(0, op).unwrap();
    let credits = |work: u64, frames: u64, egress_bytes: u64| {
        p.credits_to_cover(work + frames * p.base_gas_per_frame + p.egress_gas(egress_bytes))
    };
    // OnionPIR single-address lookup on a fresh client: register keys,
    // INDEX, CHUNK, two tree-top fetches, three sibling queries; 6.5 MB down.
    let onion = gas(MeteredOp::OnionRegisterKeys)
        + gas(MeteredOp::OnionIndexQuery)
        + gas(MeteredOp::OnionChunkQuery)
        + 2 * gas(MeteredOp::OnionTreeTops)
        + 3 * gas(MeteredOp::OnionSiblingQuery {
            table: TableKind::Index,
        });
    assert_eq!(credits(onion, 8, 6_500_000), 10);
    // HarmonyPIR fresh client: one pool entry plus six sibling sets on
    // the hint server (131 MB down), thirteen query frames on the query server.
    let hints = gas(MeteredOp::HarmonyPoolEntry)
        + [10u8, 11, 12, 20, 21, 22]
            .into_iter()
            .map(|level| gas(MeteredOp::HarmonyHintSet { level }))
            .sum::<u64>();
    assert_eq!(credits(hints, 8, 131_000_000), 4);
    let queries = 13 * 4 + gas(MeteredOp::TreeTops);
    assert_eq!(credits(queries, 13, 200_000), 1);
    // DPF single-address lookup, per server: INDEX, CHUNK, nine sibling
    // passes, tree tops; 4.8 MB down.
    let dpf = gas(MeteredOp::DpfIndexRound)
        + gas(MeteredOp::DpfChunkRound)
        + [
            (TableKind::Index, 0u8),
            (TableKind::Index, 0),
            (TableKind::Index, 1),
            (TableKind::Index, 1),
            (TableKind::Index, 2),
            (TableKind::Index, 2),
            (TableKind::Chunk, 0),
            (TableKind::Chunk, 1),
            (TableKind::Chunk, 2),
        ]
        .into_iter()
        .map(|(table, level)| gas(MeteredOp::DpfSiblingPass { table, level }))
        .sum::<u64>()
        + gas(MeteredOp::TreeTops);
    assert_eq!(credits(dpf, 11, 4_800_000), 1);
    // ORAM single-address lookup.
    assert_eq!(credits(gas(MeteredOp::OramLookup), 1, 50_000), 1);
}
