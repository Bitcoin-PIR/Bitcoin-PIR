use super::*;

#[test]
fn combine_manifest_roots_empty_is_zero() {
    assert_eq!(combine_manifest_roots(&[]), [0u8; 32]);
}

#[test]
fn combine_manifest_roots_single_is_sha256_of_root() {
    let root = [7u8; 32];
    assert_eq!(combine_manifest_roots(&[root]), sha256(&root));
}

#[test]
fn combine_manifest_roots_order_matters() {
    let a = combine_manifest_roots(&[[1u8; 32], [2u8; 32]]);
    let b = combine_manifest_roots(&[[2u8; 32], [1u8; 32]]);
    assert_ne!(a, b);
}

#[test]
fn build_report_data_changes_with_nonce() {
    let h1 = build_report_data([1u8; 32], &[], [2u8; 32], [0u8; 32], "abc");
    let h2 = build_report_data([3u8; 32], &[], [2u8; 32], [0u8; 32], "abc");
    assert_ne!(h1, h2);
}

#[test]
fn build_report_data_changes_with_manifest_roots() {
    let h1 = build_report_data([1u8; 32], &[[7u8; 32]], [2u8; 32], [0u8; 32], "abc");
    let h2 = build_report_data([1u8; 32], &[[8u8; 32]], [2u8; 32], [0u8; 32], "abc");
    assert_ne!(h1, h2);
}

#[test]
fn build_report_data_changes_with_binary_hash() {
    let h1 = build_report_data([1u8; 32], &[], [2u8; 32], [0u8; 32], "abc");
    let h2 = build_report_data([1u8; 32], &[], [3u8; 32], [0u8; 32], "abc");
    assert_ne!(h1, h2);
}

#[test]
fn build_report_data_changes_with_server_static_pub() {
    // The whole point of V2 — substituting a different pubkey
    // (e.g. cloudflared inserting its own key) must produce a
    // different REPORT_DATA so the verifier rejects the binding.
    let h1 = build_report_data([1u8; 32], &[], [2u8; 32], [0xAAu8; 32], "abc");
    let h2 = build_report_data([1u8; 32], &[], [2u8; 32], [0xBBu8; 32], "abc");
    assert_ne!(h1, h2);
}

#[test]
fn build_report_data_changes_with_git_rev() {
    let h1 = build_report_data([1u8; 32], &[], [2u8; 32], [0u8; 32], "abc");
    let h2 = build_report_data([1u8; 32], &[], [2u8; 32], [0u8; 32], "xyz");
    assert_ne!(h1, h2);
}

#[test]
fn build_report_data_high_32_bytes_zero() {
    let h = build_report_data([1u8; 32], &[], [2u8; 32], [0u8; 32], "abc");
    assert_eq!(&h[32..], &[0u8; 32]);
}

#[test]
fn build_report_data_low_32_bytes_match_manual_sha256() {
    // Recompute the preimage by hand and check it matches the V2
    // layout exactly (catches accidental field-order regressions).
    let nonce = [0xAAu8; 32];
    let root = [0xBBu8; 32];
    let binary = [0xCCu8; 32];
    let server_pub = [0xDDu8; 32];
    let git = "deadbeef";
    let combined = combine_manifest_roots(&[root]);

    let mut p = Vec::new();
    p.extend_from_slice(b"BPIR-ATTEST-V2");
    p.extend_from_slice(&nonce);
    p.extend_from_slice(&combined);
    p.extend_from_slice(&binary);
    p.extend_from_slice(&server_pub);
    p.extend_from_slice(git.as_bytes());
    let manual = sha256(&p);

    let out = build_report_data(nonce, &[root], binary, server_pub, git);
    assert_eq!(&out[..32], &manual);
}

#[test]
fn derive_attest_nonce_changes_with_client_eph_pub() {
    let n1 = derive_attest_nonce([0xAAu8; 32], [0x11u8; 32]);
    let n2 = derive_attest_nonce([0xBBu8; 32], [0x11u8; 32]);
    assert_ne!(n1, n2);
}

#[test]
fn derive_attest_nonce_changes_with_random_32() {
    let n1 = derive_attest_nonce([0xAAu8; 32], [0x11u8; 32]);
    let n2 = derive_attest_nonce([0xAAu8; 32], [0x22u8; 32]);
    assert_ne!(n1, n2);
}

#[test]
fn derive_attest_nonce_is_deterministic() {
    let eph = [0xCCu8; 32];
    let rnd = [0xDDu8; 32];
    assert_eq!(derive_attest_nonce(eph, rnd), derive_attest_nonce(eph, rnd));
}

#[test]
fn derive_attest_nonce_domain_tag_distinct_from_report_data_tag() {
    // A nonce preimage and a REPORT_DATA preimage with the same
    // trailing bytes must not collide — distinct domain tags
    // prevent cross-protocol confusion.
    assert_ne!(ATTEST_NONCE_DOMAIN_TAG, REPORT_DATA_DOMAIN_TAG);
}

#[test]
fn derive_attest_nonce_matches_manual_sha256() {
    // Catch accidental field-order or domain-tag regressions.
    let eph = [0x12u8; 32];
    let rnd = [0x34u8; 32];
    let mut p = Vec::new();
    p.extend_from_slice(b"BPIR-ATTEST-NONCE-V1");
    p.extend_from_slice(&eph);
    p.extend_from_slice(&rnd);
    let manual = sha256(&p);
    assert_eq!(derive_attest_nonce(eph, rnd), manual);
}

#[test]
fn extract_report_data_short_returns_none() {
    assert!(extract_report_data(&[0u8; 100]).is_none());
}

#[test]
fn extract_report_data_full_report_returns_64b_at_offset() {
    let mut report = vec![0u8; 1184];
    for (i, b) in report
        .iter_mut()
        .enumerate()
        .skip(SEV_SNP_REPORT_DATA_OFFSET)
        .take(64)
    {
        *b = ((i - SEV_SNP_REPORT_DATA_OFFSET) as u8).wrapping_add(1);
    }
    let extracted = extract_report_data(&report).unwrap();
    assert_eq!(extracted.len(), 64);
    assert_eq!(extracted[0], 1);
    assert_eq!(extracted[63], 64);
}

#[test]
fn oram_only_root_is_domain_separated_from_the_manifest_root() {
    let manifest_root = [0x11u8; 32];
    let root = oram_only_manifest_root(&manifest_root);
    assert_ne!(root, manifest_root);
    // Fixed vector, shared with the TypeScript ORAM client's test.
    assert_eq!(
        root,
        [
            0xa0, 0xdf, 0x7f, 0x2f, 0x77, 0xa5, 0xfe, 0x1e, 0xc7, 0xe5, 0x76, 0x9b, 0x02, 0xd6,
            0x97, 0x74, 0xd6, 0xc5, 0x60, 0x88, 0xb2, 0x4d, 0xf0, 0x91, 0x14, 0x17, 0x26, 0x2f,
            0xa2, 0xce, 0x29, 0xab
        ]
    );
}

#[test]
fn build_report_data_v3_domain_separated_and_commits_to_kem_ek() {
    let nonce = [0x11u8; 32];
    let root = [0x22u8; 32];
    let binary = [0x33u8; 32];
    let server_pub = [0x44u8; 32];
    let ek_a = [0x55u8; MLKEM768_EK_LEN];
    let mut ek_b = ek_a;
    ek_b[MLKEM768_EK_LEN - 1] ^= 0x01;

    let v2 = build_report_data(nonce, &[root], binary, server_pub, "deadbeef");
    let v3_a = build_report_data_v3(nonce, &[root], binary, server_pub, &ek_a, "deadbeef");
    let v3_b = build_report_data_v3(nonce, &[root], binary, server_pub, &ek_b, "deadbeef");

    assert_ne!(v2, v3_a);
    assert_ne!(v3_a, v3_b);
    assert_eq!(&v3_a[32..], &[0u8; 32]);
}

#[test]
fn derive_attest_nonce_v2_is_deterministic_and_sensitive() {
    let x = [0xAAu8; 32];
    let rnd = [0xBBu8; 32];
    let ek_a = [0xCCu8; MLKEM768_EK_LEN];
    let mut ek_b = ek_a;
    ek_b[0] ^= 0x01;

    let n1 = derive_attest_nonce_v2(x, &ek_a, rnd);
    let n2 = derive_attest_nonce_v2(x, &ek_a, rnd);
    let n3 = derive_attest_nonce_v2(x, &ek_b, rnd);
    let n_v1 = derive_attest_nonce(x, rnd);

    assert_eq!(n1, n2);
    assert_ne!(n1, n3);
    assert_ne!(n1, n_v1);
}
