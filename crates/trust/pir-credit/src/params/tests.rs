use super::*;

#[test]
fn production_parameters_validate_and_convert() {
    let p = GasParams::PRODUCTION_2026_09;
    p.validate().unwrap();
    assert_eq!(p.frame_gas(1_380), 1_400);
    assert_eq!(p.egress_gas(131_000_000), 131_000);
    assert_eq!(p.egress_gas(999_999), 999);
    assert_eq!(p.credits_to_gas(10), 720_000);
    assert_eq!(p.sats_to_gas(10), 72_000);
    assert_eq!(p.credits_to_cover(0), 0);
    assert_eq!(p.credits_to_cover(1), 1);
    assert_eq!(p.credits_to_cover(72_000), 1);
    assert_eq!(p.credits_to_cover(72_001), 2);
}

#[test]
fn zero_parameters_are_rejected() {
    let mut p = GasParams::PRODUCTION_2026_09;
    p.credit_sat = 0;
    assert!(p.validate().is_err());
    let mut p = GasParams::PRODUCTION_2026_09;
    p.gas_per_credit = 0;
    assert!(p.validate().is_err());
}

#[test]
fn conversions_saturate_instead_of_overflowing() {
    let p = GasParams::PRODUCTION_2026_09;
    assert_eq!(p.credits_to_gas(u64::MAX), u64::MAX);
    assert_eq!(p.frame_gas(u64::MAX), u64::MAX);
    assert_eq!(p.sats_to_gas(u64::MAX), u64::MAX);
    assert_eq!(p.egress_gas(u64::MAX), u64::MAX / 1_000);
}

#[test]
fn serde_round_trip_is_stable() {
    let p = GasParams::PRODUCTION_2026_09;
    let json = serde_json::to_string(&p).unwrap();
    assert_eq!(
        json,
        r#"{"credit_sat":10,"gas_per_credit":72000,"base_gas_per_frame":20,"egress_gas_per_mb":1000}"#
    );
    assert_eq!(serde_json::from_str::<GasParams>(&json).unwrap(), p);
}
