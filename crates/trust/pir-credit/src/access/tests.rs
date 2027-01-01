use super::*;

const BE2: Access = Access::BestEffort {
    free_concurrency: 2,
    free_gas_per_hour: None,
};

#[test]
fn modes_parse_and_print_round_trip() {
    for text in [
        "free",
        "paid",
        "best-effort:1",
        "best-effort:2",
        "best-effort:4:3600000",
    ] {
        assert_eq!(Access::parse(text).unwrap().to_string(), text);
    }
    assert_eq!(
        Access::parse("best-effort").unwrap(),
        Access::BestEffort {
            free_concurrency: 1,
            free_gas_per_hour: None
        }
    );
    for bad in [
        "",
        "cheap",
        "free:1",
        "paid:2",
        "best-effort:0",
        "best-effort:x",
        "best-effort:2:0",
        "best-effort:2:3:4",
    ] {
        assert!(Access::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn every_op_has_a_backend() {
    assert_eq!(MeteredOp::OnionRegisterKeys.backend(), Backend::Onion);
    assert_eq!(MeteredOp::OnionTreeTops.backend(), Backend::Onion);
    assert_eq!(MeteredOp::OramLookup.backend(), Backend::Oram);

    let mut policy = AccessPolicy::uniform(Access::Paid);
    assert_eq!(
        policy.for_op(MeteredOp::OnionTreeTops),
        (Backend::Onion, Access::Paid)
    );
    policy.set(Backend::Onion, BE2);
    assert_eq!(
        policy.for_op(MeteredOp::OnionTreeTops),
        (Backend::Onion, BE2)
    );
}

#[test]
fn production_policy_publishes_and_resolves() {
    let mut policy = AccessPolicy::uniform(Access::Paid);
    policy.set(Backend::Oram, BE2);
    assert!(policy.any_paid());
    assert!(!policy.all_free());
    assert_eq!(policy.to_string(), "onion=paid oram=best-effort:2");
    let json = serde_json::to_string(&policy.published()).unwrap();
    assert_eq!(
        json,
        r#"{"onion":{"mode":"paid"},"oram":{"mode":"best-effort","free_concurrency":2}}"#
    );
    let parsed: PublishedAccess = serde_json::from_str(&json).unwrap();
    assert_eq!(PublishedAccess::resolve(Some(&parsed), true), policy);
}

#[test]
fn a_server_without_the_field_falls_back_to_the_legacy_flag() {
    assert_eq!(
        PublishedAccess::resolve(None, true),
        AccessPolicy::uniform(Access::Paid)
    );
    assert_eq!(
        PublishedAccess::resolve(None, false),
        AccessPolicy::uniform(Access::Free)
    );
    let partial: PublishedAccess = serde_json::from_str(
        r#"{"oram":{"mode":"best-effort","free_concurrency":3,"free_gas_per_hour":7200}}"#,
    )
    .unwrap();
    let resolved = PublishedAccess::resolve(Some(&partial), true);
    assert_eq!(resolved.get(Backend::Onion), Access::Paid);
    assert_eq!(
        resolved.get(Backend::Oram),
        Access::BestEffort {
            free_concurrency: 3,
            free_gas_per_hour: Some(7200)
        }
    );
    assert!(AccessPolicy::uniform(Access::Free).all_free());
    assert!(!AccessPolicy::uniform(BE2).any_paid());
}

#[test]
fn busy_refusals_are_recognised_by_prefix() {
    assert!(is_free_lane_busy(
        "free capacity busy: onion serves 2 free frame(s) at a time"
    ));
    assert!(!is_free_lane_busy("insufficient gas: this frame needs 25"));
}

#[test]
fn overloaded_refusals_are_recognised_by_prefix() {
    assert!(is_server_overloaded(
        "server overloaded: host memory pressure; retry later"
    ));
    assert!(!is_server_overloaded(
        "free capacity busy: onion serves 2 free frame(s) at a time"
    ));
}
