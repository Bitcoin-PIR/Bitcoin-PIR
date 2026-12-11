//! Inverse-bit-packing for OnionPIRv2 plaintexts.
//!
//! Upstream OnionPIRv2 (after the SEAL-free port at commit `92fceb01`) ships
//! `Client::decrypt_response` that returns the raw plaintext as
//! `[u32 N (LE)][u64 coeff_0 (LE)]…[u64 coeff_{N-1} (LE)]` — bit-packed into
//! `N` ring coefficients with `bits_per_coeff = entry_size * 8 / poly_degree`
//! bits of payload per coefficient. The previous SEAL-based version returned
//! the inverse-unpacked entry bytes directly; the port moves that
//! responsibility into app code (INTEGRATION.md §1.4 / §1.5).
//!
//! This module implements both directions:
//!
//! * [`pack_bytes_into_coefficients`] — byte stream → `Vec<u64>` of length
//!   `poly_degree`, suitable for feeding into `Server::push_plaintexts`.
//! * [`unpack_onion_plaintext`] — the raw plaintext bytes returned by
//!   `Client::decrypt_response` → recovered byte stream.
//!
//! `pack` then `unpack` is identity on any byte stream of length
//! ≤ `entry_size`. The functions are pure, allocate-only, and have no FFI
//! or compile-time dependencies, so the same code can be used by:
//!
//! * the Rust client (`pir-sdk-client::onion`)
//! * the standalone OnionPIR CLI / bench (`runtime::bin::onionpir_*`)
//! * the build pipeline (`build::gen_*_onion`)
//! * a future `pir-sdk-wasm` `WasmOnionClient` (when the WASM bindings of
//!   the new fork get wired up — `web/src/onionpir_client.ts` is the
//!   current hand-rolled TS twin).
//!
//! ## Encoding details
//!
//! The packing fills a rolling `u128` buffer by shifting each successive
//! byte into the high bits, then drains the buffer one coefficient at a
//! time once it holds at least `bits_per_coeff` bits. Each coefficient
//! gets the low `bits_per_coeff` bits of the buffer (masked) and the
//! remainder shifts down.
//!
//! Because `bits_per_coeff` is always strictly less than `log2(PlainMod)`
//! by construction, the high bit of each coefficient stays zero — the
//! plaintext modulus reserves the top bit for noise-flooding headroom.
//!
//! The unpacker is the literal inverse: it pushes each coefficient into a
//! rolling `u128` buffer, then drains 8 bits at a time once the buffer
//! holds ≥ 8 bits.

/// Derive the bit width packed into each plaintext coefficient.
///
/// For OnionPIRv2 with `CONFIG_N4096_K1_COMP`: `entry_size = 7680`,
/// `poly_degree = 4096` → `bits_per_coeff = 15`, the whole bits of its
/// plaintext modulus 32771. The earlier `CONFIG_N2048_K1` had
/// `entry_size = 3328`, `poly_degree = 2048` → 13 bits.
///
/// Returns `None` if the params are inconsistent (`entry_size * 8` not
/// divisible by `poly_degree` would mean we cannot exactly tile the
/// payload into coefficients — should never happen for a valid OnionPIR
/// config).
pub fn bits_per_coeff(entry_size: usize, poly_degree: usize) -> Option<u32> {
    if poly_degree == 0 {
        return None;
    }
    let total_bits = entry_size.checked_mul(8)?;
    if total_bits % poly_degree != 0 {
        return None;
    }
    Some((total_bits / poly_degree) as u32)
}

/// Pack a byte stream into `poly_degree` `u64` coefficients.
///
/// The output is exactly `poly_degree` long. Bytes are consumed in order;
/// unused high bits of the last coefficient are zero. If `bytes.len() >
/// entry_size` the surplus bytes are silently truncated (caller error —
/// the caller should know `entry_size` from `params_info(0).entry_size`).
///
/// This is the inverse of [`unpack_onion_plaintext`].
pub fn pack_bytes_into_coefficients(
    bytes: &[u8],
    entry_size: usize,
    poly_degree: usize,
) -> Vec<u64> {
    let bpc = bits_per_coeff(entry_size, poly_degree)
        .expect("entry_size * 8 must be a multiple of poly_degree");
    let mut out = vec![0u64; poly_degree];
    let mut buffer: u128 = 0;
    let mut offset: u32 = 0;
    let mut coeff_idx: usize = 0;
    let take = bytes.len().min(entry_size);
    for &b in &bytes[..take] {
        buffer |= (b as u128) << offset;
        offset += 8;
        while offset >= bpc {
            let mask: u128 = (1u128 << bpc) - 1;
            if coeff_idx >= poly_degree {
                // Should be unreachable when bytes.len() <= entry_size
                // and `bits_per_coeff` math checks out, but guard anyway.
                return out;
            }
            out[coeff_idx] = (buffer & mask) as u64;
            coeff_idx += 1;
            buffer >>= bpc;
            offset -= bpc;
        }
    }
    // Flush trailing partial buffer into the next coefficient. If
    // `bytes.len() == entry_size` and the bits align cleanly,
    // `offset` is zero here and this is a no-op.
    if offset > 0 && coeff_idx < poly_degree {
        let mask: u128 = (1u128 << bpc) - 1;
        out[coeff_idx] = (buffer & mask) as u64;
    }
    out
}

/// Decode the raw `decrypt_response` bytes into the original packed payload.
///
/// Input format (verbatim from `onion_ffi.cpp` / upstream Rust binding):
///
/// ```text
/// [u32 N (LE)][u64 coeff_0 (LE)]…[u64 coeff_{N-1} (LE)]
/// ```
///
/// `params_poly_degree` is what `params_info(0).poly_degree` returns
/// (4096 for `CONFIG_N4096_K1_COMP`). `entry_size` is the per-plaintext
/// payload length in bytes (7680 for that config).
///
/// Returns the first `entry_size` payload bytes — i.e. what was originally
/// fed to [`pack_bytes_into_coefficients`].
///
/// Returns `None` on any of:
///
/// * `plaintext_bytes.len() < 4 + 8 * poly_degree` (truncated input)
/// * The leading `u32 N` does not equal `params_poly_degree`
/// * `bits_per_coeff(entry_size, poly_degree)` is None
///
/// The function does **not** validate that the coefficient high bits are
/// zero. A malformed plaintext (e.g. from a buggy server response) will
/// roundtrip lossily; that is the server's bug, not this decoder's.
pub fn unpack_onion_plaintext(
    plaintext_bytes: &[u8],
    params_poly_degree: usize,
    entry_size: usize,
) -> Option<Vec<u8>> {
    let bpc = bits_per_coeff(entry_size, params_poly_degree)?;
    let header_len = 4;
    let body_len = params_poly_degree.checked_mul(8)?;
    if plaintext_bytes.len() < header_len + body_len {
        return None;
    }
    // Header: u32 LE N. Must match the params; the upstream binding
    // emits exactly `poly_degree` coefficients, no fewer.
    let n_in_blob = u32::from_le_bytes(plaintext_bytes[0..4].try_into().ok()?);
    if (n_in_blob as usize) != params_poly_degree {
        return None;
    }

    // Body: N × u64 LE coefficients.
    let mut out = Vec::with_capacity(entry_size);
    let mut buffer: u128 = 0;
    let mut offset: u32 = 0;
    for i in 0..params_poly_degree {
        let off = header_len + i * 8;
        let c = u64::from_le_bytes(plaintext_bytes[off..off + 8].try_into().ok()?);
        // Mask high bits — the high `64 - bpc` bits of the coefficient
        // are not part of the payload. They should be zero for a clean
        // server response, but masking defensively keeps the byte
        // stream unaffected by noise / future encoding changes.
        let mask: u64 = if bpc == 64 {
            u64::MAX
        } else {
            (1u64 << bpc) - 1
        };
        let payload_bits = c & mask;
        buffer |= (payload_bits as u128) << offset;
        offset += bpc;
        while offset >= 8 && out.len() < entry_size {
            out.push((buffer & 0xFF) as u8);
            buffer >>= 8;
            offset -= 8;
        }
        if out.len() == entry_size {
            break;
        }
    }
    // If we exited the loop early but still have residual bits in
    // `buffer`, they're padding from the last coefficient that didn't
    // make it into a full byte — discard.
    Some(out)
}

#[cfg(test)]
mod tests;
