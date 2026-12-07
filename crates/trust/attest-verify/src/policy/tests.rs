use super::*;

fn base_report() -> SnpReport {
    // The sev crate's Default impl gives us a report with all
    // fields zeroed. That happens to satisfy the strict default
    // policy (vmpl 0, all flag bits cleared) — so we use it as a
    // baseline and tamper specific fields per test.
    SnpReport::default()
}

#[test]
fn default_policy_accepts_default_report() {
    // A zero-filled report has VMPL 0, no debug, no migrate, etc.
    // The strict default policy accepts it.
    verify_policy(&base_report(), &PolicyRequirements::default()).unwrap();
}

#[test]
fn vmpl_too_high_rejected() {
    let mut r = base_report();
    r.vmpl = 1;
    let err = verify_policy(&r, &PolicyRequirements::default()).unwrap_err();
    assert!(
        matches!(err, PolicyError::VmplTooHigh { actual: 1, max: 0 }),
        "{:?}",
        err
    );
}

#[test]
fn vmpl_within_allowance_accepted() {
    let mut r = base_report();
    r.vmpl = 2;
    let req = PolicyRequirements {
        max_vmpl: 3,
        ..PolicyRequirements::default()
    };
    verify_policy(&r, &req).unwrap();
}

#[test]
fn debug_bit_rejected_by_default() {
    let mut r = base_report();
    r.policy.set_debug_allowed(true);
    let err = verify_policy(&r, &PolicyRequirements::default()).unwrap_err();
    assert!(matches!(err, PolicyError::DebugNotAllowed), "{:?}", err);
}

#[test]
fn debug_bit_accepted_when_policy_relaxed() {
    let mut r = base_report();
    r.policy.set_debug_allowed(true);
    let req = PolicyRequirements {
        allow_debug: true,
        ..PolicyRequirements::default()
    };
    verify_policy(&r, &req).unwrap();
}

#[test]
fn migrate_ma_bit_rejected_by_default() {
    let mut r = base_report();
    r.policy.set_migrate_ma_allowed(true);
    let err = verify_policy(&r, &PolicyRequirements::default()).unwrap_err();
    assert!(matches!(err, PolicyError::MigrateMaNotAllowed), "{:?}", err);
}

#[test]
fn single_socket_required_when_policy_demands() {
    // Default report has single_socket clear → require=true rejects.
    let req = PolicyRequirements {
        require_single_socket: true,
        ..PolicyRequirements::default()
    };
    let err = verify_policy(&base_report(), &req).unwrap_err();
    assert!(matches!(err, PolicyError::NotSingleSocket), "{:?}", err);
}

#[test]
fn reported_tcb_above_committed_is_rejected() {
    let mut r = base_report();
    r.reported_tcb = TcbVersion {
        fmc: None,
        bootloader: 5,
        tee: 0,
        snp: 0,
        microcode: 0,
    };
    r.committed_tcb = TcbVersion {
        fmc: None,
        bootloader: 3,
        tee: 0,
        snp: 0,
        microcode: 0,
    };
    let err = verify_policy(&r, &PolicyRequirements::default()).unwrap_err();
    assert!(
        matches!(err, PolicyError::ReportedTcbExceedsCommitted { .. }),
        "{:?}",
        err
    );
}

#[test]
fn tcb_below_minimum_is_rejected() {
    let mut r = base_report();
    r.reported_tcb = TcbVersion {
        fmc: None,
        bootloader: 1,
        tee: 0,
        snp: 0,
        microcode: 0,
    };
    r.committed_tcb = r.reported_tcb;
    let req = PolicyRequirements {
        min_tcb: Some(TcbVersion {
            fmc: None,
            bootloader: 5,
            tee: 0,
            snp: 0,
            microcode: 0,
        }),
        ..PolicyRequirements::default()
    };
    let err = verify_policy(&r, &req).unwrap_err();
    assert!(
        matches!(err, PolicyError::TcbBelowMinimum { .. }),
        "{:?}",
        err
    );
}

#[test]
fn tcb_at_minimum_is_accepted() {
    let mut r = base_report();
    r.reported_tcb = TcbVersion {
        fmc: None,
        bootloader: 5,
        tee: 0,
        snp: 0,
        microcode: 0,
    };
    r.committed_tcb = r.reported_tcb;
    let req = PolicyRequirements {
        min_tcb: Some(r.reported_tcb),
        ..PolicyRequirements::default()
    };
    verify_policy(&r, &req).unwrap();
}

#[test]
fn tcb_minimum_is_checked_per_component() {
    // A newer boot loader must not hide an older SNP firmware: the
    // derived lexicographic order would accept this report.
    let min = TcbVersion::new(None, 4, 0, 29, 222);
    let mut r = base_report();
    r.reported_tcb = TcbVersion::new(None, 5, 0, 28, 222);
    r.committed_tcb = r.reported_tcb;
    assert!(r.reported_tcb > min);
    let req = PolicyRequirements {
        min_tcb: Some(min),
        ..PolicyRequirements::default()
    };
    let err = verify_policy(&r, &req).unwrap_err();
    assert!(
        matches!(err, PolicyError::TcbBelowMinimum { .. }),
        "{:?}",
        err
    );

    // A minimum with an FMC SVN needs a report that carries one.
    r.reported_tcb = TcbVersion::new(None, 5, 0, 29, 222);
    r.committed_tcb = r.reported_tcb;
    verify_policy(&r, &req).unwrap();
    let turin_req = PolicyRequirements {
        min_tcb: Some(TcbVersion::new(Some(1), 4, 0, 29, 222)),
        ..PolicyRequirements::default()
    };
    assert!(matches!(
        verify_policy(&r, &turin_req),
        Err(PolicyError::TcbBelowMinimum { .. })
    ));
}

#[test]
fn alias_check_required_when_policy_demands() {
    let req = PolicyRequirements {
        require_alias_check_complete: true,
        ..PolicyRequirements::default()
    };
    let mut r = base_report();
    r.plat_info = 0x05u64.into();
    assert_eq!(
        verify_policy(&r, &req),
        Err(PolicyError::AliasCheckIncomplete)
    );
    r.plat_info = 0x25u64.into();
    verify_policy(&r, &req).unwrap();
}

#[test]
fn mitigation_vector_bits_required_at_launch_and_now() {
    let req = PolicyRequirements {
        required_mit_vector_bits: 0b10,
        ..PolicyRequirements::default()
    };
    let mut r = base_report();
    // A pre-version-5 report has no vector at all.
    assert!(matches!(
        verify_policy(&r, &req),
        Err(PolicyError::MitigationVectorMissing { .. })
    ));
    r.launch_mit_vector = Some(0x9);
    r.current_mit_vector = Some(0xB);
    assert!(matches!(
        verify_policy(&r, &req),
        Err(PolicyError::MitigationVectorMissing { .. })
    ));
    r.launch_mit_vector = Some(0xB);
    verify_policy(&r, &req).unwrap();
}

#[test]
fn measurement_mismatch_rejected() {
    let mut r = base_report();
    r.measurement = [0xAAu8; 48];
    let req = PolicyRequirements {
        expected_measurement: Some([0xBBu8; 48]),
        ..PolicyRequirements::default()
    };
    let err = verify_policy(&r, &req).unwrap_err();
    assert!(
        matches!(err, PolicyError::MeasurementMismatch { .. }),
        "{:?}",
        err
    );
}

#[test]
fn measurement_match_accepted() {
    let mut r = base_report();
    r.measurement = [0xCCu8; 48];
    let req = PolicyRequirements {
        expected_measurement: Some([0xCCu8; 48]),
        ..PolicyRequirements::default()
    };
    verify_policy(&r, &req).unwrap();
}

#[test]
fn family_id_mismatch_rejected() {
    let mut r = base_report();
    r.family_id = [0x11u8; 16];
    let req = PolicyRequirements {
        expected_family_id: Some([0x22u8; 16]),
        ..PolicyRequirements::default()
    };
    let err = verify_policy(&r, &req).unwrap_err();
    assert!(
        matches!(err, PolicyError::FamilyIdMismatch { .. }),
        "{:?}",
        err
    );
}

#[test]
fn image_id_mismatch_rejected() {
    let mut r = base_report();
    r.image_id = [0x33u8; 16];
    let req = PolicyRequirements {
        expected_image_id: Some([0x44u8; 16]),
        ..PolicyRequirements::default()
    };
    let err = verify_policy(&r, &req).unwrap_err();
    assert!(
        matches!(err, PolicyError::ImageIdMismatch { .. }),
        "{:?}",
        err
    );
}
