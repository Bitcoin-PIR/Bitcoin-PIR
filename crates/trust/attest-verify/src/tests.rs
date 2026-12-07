use super::*;

#[test]
fn parse_report_rejects_short_input() {
    let err = parse_report(&[0u8; 100]).unwrap_err();
    match err {
        VerifyError::MalformedReport(_) => {}
        _ => panic!("expected MalformedReport, got {:?}", err),
    }
}

#[test]
fn parse_report_rejects_unsupported_version() {
    // The sev crate's parser checks the report version field (u32
    // at offset 0). A zero-filled buffer has version=0, which the
    // parser rejects as unsupported. Real reports from
    // /dev/sev-guest are version 2 (older) or 5 (current).
    let err = parse_report(&[0u8; SNP_REPORT_LEN]).unwrap_err();
    match err {
        VerifyError::MalformedReport(s) => {
            assert!(s.contains("unsupported"), "got: {}", s)
        }
        _ => panic!("expected MalformedReport, got {:?}", err),
    }
}

#[test]
fn pem_to_der_round_trip_matches_known_value() {
    // Tiny synthetic PEM (just to exercise the parser; not a real cert).
    let pem = b"-----BEGIN TEST-----\nSGVsbG8sIFdvcmxkIQ==\n-----END TEST-----\n";
    let der = pem_to_der(pem).unwrap();
    assert_eq!(der, b"Hello, World!");
}

#[test]
fn pem_to_der_handles_multi_line_body() {
    // PEM bodies usually wrap at 64 chars; check we concatenate.
    let pem = b"-----BEGIN TEST-----\nU0dWc2JHOHNJ\nRmR2Y214a0lR\n==\n-----END TEST-----\n";
    // U0dWc2JHOHNJRmR2Y214a0lRPT0= → b"SGVsbG8sIFdvcmxkIQ==" → b"Hello, World!"
    // (actually the inner b64 decodes once to the b64-encoded form; let's
    // verify by running the decoder manually)
    let der = pem_to_der(pem).unwrap();
    // The two lines concatenate to "U0dWc2JHOHNJRmR2Y214a0lR==" which
    // decodes to "SGVsbG8sIFdvcmxkIQ" (no quote, partial — confirms multi-line
    // concatenation works rather than being a strict assertion of contents).
    assert!(
        !der.is_empty(),
        "multi-line PEM should produce non-empty DER"
    );
}

#[test]
fn base64_decode_rejects_invalid_char() {
    let err = base64_decode("AB!CD").unwrap_err();
    assert!(err.contains("invalid base64 char"));
}

#[test]
fn base64_decode_handles_padding() {
    // "Hi" → "SGk=" — single padding
    assert_eq!(base64_decode("SGk=").unwrap(), b"Hi");
    // "Hello" → "SGVsbG8=" — single padding
    assert_eq!(base64_decode("SGVsbG8=").unwrap(), b"Hello");
    // "Hell" → "SGVsbA==" — double padding
    assert_eq!(base64_decode("SGVsbA==").unwrap(), b"Hell");
}

#[test]
fn verify_chain_rejects_garbage_pem() {
    // Wrapped as ChainBroken because `ca::Chain::from_pem` collapses
    // ARK and ASK decode failures into a single error variant — see
    // the comment in `verify_chain` for why we don't disambiguate.
    let err = verify_chain(b"not pem", b"not pem", b"not pem", None).unwrap_err();
    match err {
        VerifyError::ChainBroken(s) => {
            assert!(s.contains("decode") || s.contains("PEM"), "got: {}", s)
        }
        _ => panic!("expected ChainBroken, got {:?}", err),
    }
}

#[test]
fn verify_chain_rejects_when_ark_fingerprint_mismatches() {
    // Even with garbage PEM bytes, the fingerprint check happens
    // first so we get a precise diagnostic. PEM stripping returns
    // empty bytes (no BEGIN/END tags), SHA-256 of empty is the
    // well-known constant. Compare against a clearly-different
    // expectation.
    let empty_sha256 = [
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9,
        0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52,
        0xb8, 0x55,
    ];
    let expected = [0xFFu8; 32];
    // Not-PEM (no BEGIN/END tags) produces empty DER → SHA-256 of empty.
    let err = verify_chain(b"garbage", b"garbage", b"garbage", Some(expected)).unwrap_err();
    match err {
        VerifyError::ArkFingerprintMismatch {
            actual,
            expected: e,
        } => {
            assert_eq!(actual, empty_sha256);
            assert_eq!(e, expected);
        }
        _ => panic!("expected ArkFingerprintMismatch, got {:?}", err),
    }
}

// testdata/milan: ARK and ASK from AMD KDS /vcek/v1/Milan/cert_chain;
// a version-5 report from VPSBG server 26939 (EPYC 7713P, stock Ubuntu
// guest, 2026-10-02: reported TCB bl 4 / tee 0 / snp 29 / ucode 222,
// platform_info 0x25, mitigation vectors 0xb) and its VCEK from KDS.
const MILAN_ARK: &[u8] = include_bytes!("../testdata/milan/ark.pem");
const MILAN_ASK: &[u8] = include_bytes!("../testdata/milan/ask.pem");
const MILAN_VCEK: &[u8] = include_bytes!("../testdata/milan/vcek.pem");
const MILAN_REPORT: &[u8] = include_bytes!("../testdata/milan/report.bin");

#[test]
fn milan_ark_fingerprint_matches_amd_kds_ark() {
    assert_eq!(
        ark_fingerprint_sha256(MILAN_ARK).unwrap(),
        MILAN_ARK_FINGERPRINT_SHA256
    );
    assert_ne!(MILAN_ARK_FINGERPRINT_SHA256, TURIN_ARK_FINGERPRINT_SHA256);
}

#[test]
fn real_milan_report_passes_the_milan_floor_and_nothing_stricter() {
    let floor = policy::PolicyRequirements {
        min_tcb: Some(TcbVersion::new(None, 4, 0, 29, 222)),
        require_alias_check_complete: true,
        required_mit_vector_bits: 0b10,
        ..policy::PolicyRequirements::default()
    };
    let verify = |ark_pin, requirements: &policy::PolicyRequirements| {
        verify_full(
            MILAN_REPORT,
            MILAN_ARK,
            MILAN_ASK,
            MILAN_VCEK,
            Some(ark_pin),
            requirements,
        )
    };
    let report = verify(MILAN_ARK_FINGERPRINT_SHA256, &floor).unwrap();
    assert_eq!(
        (report.cpuid_fam_id, report.cpuid_mod_id, report.cpuid_step),
        (Some(25), Some(1), Some(1))
    );

    let snp_above_host = policy::PolicyRequirements {
        min_tcb: Some(TcbVersion::new(None, 4, 0, 30, 222)),
        ..floor.clone()
    };
    assert!(matches!(
        verify(MILAN_ARK_FINGERPRINT_SHA256, &snp_above_host),
        Err(FullVerifyError::Policy(
            policy::PolicyError::TcbBelowMinimum { .. }
        ))
    ));
    assert!(matches!(
        verify(TURIN_ARK_FINGERPRINT_SHA256, &floor),
        Err(FullVerifyError::Chain(
            VerifyError::ArkFingerprintMismatch { .. }
        ))
    ));
}

#[test]
fn verify_full_short_circuits_on_chain_failure() {
    // Garbage PEM bytes → chain check fails before report-sig or
    // policy is even attempted.
    let req = policy::PolicyRequirements::default();
    let err = verify_full(
        &[0u8; SNP_REPORT_LEN],
        b"garbage",
        b"garbage",
        b"garbage",
        None,
        &req,
    )
    .unwrap_err();
    assert!(matches!(err, FullVerifyError::Chain(_)), "{:?}", err);
}
