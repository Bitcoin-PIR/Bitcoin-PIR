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
    assert_eq!(t.work_gas(0, MeteredOp::OnionRegisterKeys), Some(200));
    assert_eq!(t.work_gas(0, MeteredOp::OnionTreeTops), Some(5));
}

#[test]
fn onion_queries_reproduce_the_2026_12_d2_measurements() {
    let mut databases = BTreeMap::new();
    databases.insert(
        0,
        DatabaseGeometry {
            onion: Some(OnionGeometry {
                index_ntt_bytes: 11_206_659_668,
                chunk_ntt_bytes: 13_340_016_640,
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
    assert_eq!(t.work_gas(0, MeteredOp::OnionIndexQuery), Some(84_050));
    assert_eq!(t.work_gas(0, MeteredOp::OnionChunkQuery), Some(214_774));
    assert_eq!(t.work_gas(0, MeteredOp::OnionRegisterKeys), Some(200));
    assert_eq!(t.work_gas(0, MeteredOp::OnionTreeTops), Some(5));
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
            onion: None,
            oram: Some(OramGeometry {
                slots_per_lookup: 256,
            }),
        },
    );
    let t = GasTable::new(Calibration::PIR1_2026_09, databases);
    assert_eq!(t.work_gas(3, MeteredOp::OramLookup), Some(512));
    assert_eq!(t.work_gas(3, MeteredOp::OnionIndexQuery), None);
}

#[test]
fn rate_card_2026_09() {
    use crate::params::GasParams;
    let p = GasParams::PRODUCTION_2026_09;
    let t = production_table();
    let gas = |op| t.work_gas(0, op).unwrap();
    let credits = |work: u64, frames: u64, egress_bytes: u64| {
        p.credits_to_cover(work + frames * p.base_gas_per_frame + p.egress_gas(egress_bytes))
    };
    let onion = gas(MeteredOp::OnionRegisterKeys)
        + gas(MeteredOp::OnionIndexQuery)
        + gas(MeteredOp::OnionChunkQuery)
        + 2 * gas(MeteredOp::OnionTreeTops);
    assert_eq!(credits(onion, 5, 6_500_000), 9);
    assert_eq!(credits(gas(MeteredOp::OramLookup), 1, 50_000), 1);
}
