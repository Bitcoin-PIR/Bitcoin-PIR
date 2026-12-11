use super::*;

/// Default OnionPIRv2 `CONFIG_N2048_K1` post-port shape.
const N: usize = 2048;
const ENTRY_SIZE: usize = 3328;

#[test]
fn bits_per_coeff_default_config() {
    assert_eq!(bits_per_coeff(ENTRY_SIZE, N), Some(13));
}

#[test]
fn bits_per_coeff_inconsistent_returns_none() {
    // 3329 * 8 = 26632 not divisible by 2048 → None.
    assert_eq!(bits_per_coeff(3329, N), None);
    assert_eq!(bits_per_coeff(ENTRY_SIZE, 0), None);
}

/// Encode `pack(bytes)` as the decrypt_response wire format:
/// `[u32 N (LE)][u64 coeff_i (LE)…]`.
fn synthesize_wire_bytes(coeffs: &[u64]) -> Vec<u8> {
    let mut wire = Vec::with_capacity(4 + 8 * coeffs.len());
    wire.extend_from_slice(&(coeffs.len() as u32).to_le_bytes());
    for c in coeffs {
        wire.extend_from_slice(&c.to_le_bytes());
    }
    wire
}

#[test]
fn roundtrip_default_config_full_entry() {
    // Arbitrary "user data" of exactly `entry_size` bytes.
    let payload: Vec<u8> = (0..ENTRY_SIZE).map(|i| (i % 251) as u8).collect();
    let coeffs = pack_bytes_into_coefficients(&payload, ENTRY_SIZE, N);
    assert_eq!(coeffs.len(), N);
    // Every coefficient fits within 13 bits.
    for &c in &coeffs {
        assert!(c < (1u64 << 13), "coefficient {} exceeds 13 bits", c);
    }
    let wire = synthesize_wire_bytes(&coeffs);
    let recovered = unpack_onion_plaintext(&wire, N, ENTRY_SIZE).unwrap();
    assert_eq!(recovered.len(), ENTRY_SIZE);
    assert_eq!(recovered, payload);
}

#[test]
fn roundtrip_short_payload_pads_with_zero() {
    // 100 bytes of payload, the rest is zero-padded inside the
    // coefficient stream. Unpack returns `entry_size` bytes, with
    // the trailing bytes all zero.
    let payload: Vec<u8> = (0..100u8).collect();
    let coeffs = pack_bytes_into_coefficients(&payload, ENTRY_SIZE, N);
    let wire = synthesize_wire_bytes(&coeffs);
    let recovered = unpack_onion_plaintext(&wire, N, ENTRY_SIZE).unwrap();
    assert_eq!(recovered.len(), ENTRY_SIZE);
    assert_eq!(&recovered[..100], &payload[..]);
    assert!(
        recovered[100..].iter().all(|&b| b == 0),
        "tail bytes should be zero, got {:?}",
        &recovered[100..120]
    );
}

#[test]
fn unpack_rejects_short_input() {
    // 4 + 8*N - 1 bytes is just short.
    let short = vec![0u8; 4 + 8 * N - 1];
    assert!(unpack_onion_plaintext(&short, N, ENTRY_SIZE).is_none());
}

#[test]
fn unpack_rejects_n_mismatch() {
    // u32 prefix says N=4096 but params say N=2048 → reject.
    let mut wire = vec![0u8; 4 + 8 * N];
    wire[0..4].copy_from_slice(&4096u32.to_le_bytes());
    assert!(unpack_onion_plaintext(&wire, N, ENTRY_SIZE).is_none());
}

#[test]
fn pack_truncates_oversize_input() {
    // Input bigger than entry_size: surplus bytes silently dropped.
    // (Caller's responsibility to know entry_size.)
    let oversize: Vec<u8> = vec![0xABu8; ENTRY_SIZE + 100];
    let coeffs = pack_bytes_into_coefficients(&oversize, ENTRY_SIZE, N);
    let wire = synthesize_wire_bytes(&coeffs);
    let recovered = unpack_onion_plaintext(&wire, N, ENTRY_SIZE).unwrap();
    assert_eq!(recovered.len(), ENTRY_SIZE);
    assert!(recovered.iter().all(|&b| b == 0xAB));
}

/// The shape of `CONFIG_N4096_K1_COMP`: N = 4096, 15 bits per coefficient,
/// 7680-byte bins.
#[test]
fn roundtrip_n4096_entry_7680_shape() {
    const N4096: usize = 4096;
    const ENTRY_7680: usize = 7680;
    assert_eq!(bits_per_coeff(ENTRY_7680, N4096), Some(15));

    let payload: Vec<u8> = (0..ENTRY_7680).map(|i| (i % 251) as u8).collect();
    let coeffs = pack_bytes_into_coefficients(&payload, ENTRY_7680, N4096);
    assert_eq!(coeffs.len(), N4096);
    assert!(coeffs.iter().all(|&c| c < (1u64 << 15)));
    let wire = synthesize_wire_bytes(&coeffs);
    let recovered = unpack_onion_plaintext(&wire, N4096, ENTRY_7680).unwrap();
    assert_eq!(recovered, payload);
}

/// A second config to make sure the algorithm isn't accidentally
/// hardcoded to 13-bit coefficients. Use the upstream
/// `CONFIG_N4096_K2_MP` shape: N=4096, entry_size=19968,
/// bits_per_coeff = 19968*8 / 4096 = 39.
#[test]
fn roundtrip_n4096_k2_mp_shape() {
    const N4096: usize = 4096;
    const ENTRY_19968: usize = 19968;
    assert_eq!(bits_per_coeff(ENTRY_19968, N4096), Some(39));

    let payload: Vec<u8> = (0..ENTRY_19968).map(|i| (i & 0xFF) as u8).collect();
    let coeffs = pack_bytes_into_coefficients(&payload, ENTRY_19968, N4096);
    assert_eq!(coeffs.len(), N4096);
    let wire = synthesize_wire_bytes(&coeffs);
    let recovered = unpack_onion_plaintext(&wire, N4096, ENTRY_19968).unwrap();
    assert_eq!(recovered, payload);
}
