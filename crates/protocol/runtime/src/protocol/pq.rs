//! Post-quantum hybrid channel & attestation wire types (`REQ_HANDSHAKE_V2`,
//! `REQ_ATTEST_V3`) isolated from `protocol/mod.rs` to keep type counts modular.

use std::io;

use pir_channel::{MLKEM768_CT_LEN, MLKEM768_EK_LEN};

use super::wire::{decode_attest_head, decode_attest_tail, encode_attest_head, encode_attest_tail};
use super::{Request, Response, REQ_HANDSHAKE_V2, RESP_HANDSHAKE_V2};

/// Expected payload length after the variant byte for `REQ_HANDSHAKE_V2`:
/// `client_eph_pub (32B) || client_eph_kem_ek (1184B) || ct_static (1088B) || nonce (32B)`.
const HANDSHAKE_V2_REQ_BODY_LEN: usize = 32 + MLKEM768_EK_LEN + MLKEM768_CT_LEN + 32;

/// Expected payload length after the variant byte for `RESP_HANDSHAKE_V2`:
/// `server_eph_pub (32B) || ct_eph (1088B)`.
const HANDSHAKE_V2_RESP_BODY_LEN: usize = 32 + MLKEM768_CT_LEN;

/// Server's reply to `Request::HandshakeV2`.
#[derive(Clone, Debug)]
pub struct HandshakeV2Result {
    pub server_eph_pub: [u8; 32],
    pub ct_eph: Box<[u8; MLKEM768_CT_LEN]>,
}

/// Hybrid V3 attestation result (`RESP_ATTEST_V3`), binding both X25519 and
/// ML-KEM-768 static server keys into `REPORT_DATA`.
#[derive(Clone, Debug)]
pub struct AttestV3Result {
    pub sev_snp_report: Vec<u8>,
    pub manifest_roots: Vec<[u8; 32]>,
    pub binary_sha256: [u8; 32],
    pub server_static_pub: [u8; 32],
    pub server_static_kem_ek: Box<[u8; MLKEM768_EK_LEN]>,
    pub git_rev: String,
    pub ark_pem: Vec<u8>,
    pub ask_pem: Vec<u8>,
    pub vcek_pem: Vec<u8>,
}

fn copy_boxed_array<const N: usize>(slice: &[u8]) -> Box<[u8; N]> {
    let mut arr = [0u8; N];
    arr.copy_from_slice(slice);
    Box::new(arr)
}

pub(super) fn encode_handshake_v2_request(
    buf: &mut Vec<u8>,
    client_eph_pub: &[u8; 32],
    client_eph_kem_ek: &[u8; MLKEM768_EK_LEN],
    ct_static: &[u8; MLKEM768_CT_LEN],
    nonce: &[u8; 32],
) {
    buf.push(REQ_HANDSHAKE_V2);
    buf.extend_from_slice(client_eph_pub);
    buf.extend_from_slice(client_eph_kem_ek);
    buf.extend_from_slice(ct_static);
    buf.extend_from_slice(nonce);
}

pub(super) fn decode_handshake_v2_request(body: &[u8]) -> io::Result<Request> {
    if body.len() != HANDSHAKE_V2_REQ_BODY_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "handshake v2 request has wrong length",
        ));
    }
    let mut pos = 0;
    let mut client_eph_pub = [0u8; 32];
    client_eph_pub.copy_from_slice(&body[pos..pos + 32]);
    pos += 32;
    let client_eph_kem_ek = copy_boxed_array::<MLKEM768_EK_LEN>(&body[pos..pos + MLKEM768_EK_LEN]);
    pos += MLKEM768_EK_LEN;
    let ct_static = copy_boxed_array::<MLKEM768_CT_LEN>(&body[pos..pos + MLKEM768_CT_LEN]);
    pos += MLKEM768_CT_LEN;
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&body[pos..pos + 32]);
    Ok(Request::HandshakeV2 {
        client_eph_pub,
        client_eph_kem_ek,
        ct_static,
        nonce,
    })
}

pub(super) fn encode_handshake_v2_result(buf: &mut Vec<u8>, r: &HandshakeV2Result) {
    buf.push(RESP_HANDSHAKE_V2);
    buf.extend_from_slice(&r.server_eph_pub);
    buf.extend_from_slice(&*r.ct_eph);
}

pub(super) fn decode_handshake_v2_result(body: &[u8]) -> io::Result<Response> {
    if body.len() != HANDSHAKE_V2_RESP_BODY_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "handshake v2 response has wrong length",
        ));
    }
    let mut server_eph_pub = [0u8; 32];
    server_eph_pub.copy_from_slice(&body[..32]);
    let ct_eph = copy_boxed_array::<MLKEM768_CT_LEN>(&body[32..32 + MLKEM768_CT_LEN]);
    Ok(Response::HandshakeV2(HandshakeV2Result {
        server_eph_pub,
        ct_eph,
    }))
}

pub(super) fn encode_attest_v3_result(buf: &mut Vec<u8>, r: &AttestV3Result) {
    encode_attest_head(
        buf,
        &r.sev_snp_report,
        &r.manifest_roots,
        &r.binary_sha256,
        &r.server_static_pub,
    );
    buf.extend_from_slice(&*r.server_static_kem_ek);
    encode_attest_tail(buf, &r.git_rev, &r.ark_pem, &r.ask_pem, &r.vcek_pem);
}

pub(super) fn decode_attest_v3_result(body: &[u8]) -> io::Result<AttestV3Result> {
    let mut pos = 0;
    let (sev_snp_report, manifest_roots, binary_sha256, server_static_pub) =
        decode_attest_head(body, &mut pos)?;
    if pos + MLKEM768_EK_LEN > body.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated server_static_kem_ek (V3 attest)",
        ));
    }
    let server_static_kem_ek =
        copy_boxed_array::<MLKEM768_EK_LEN>(&body[pos..pos + MLKEM768_EK_LEN]);
    pos += MLKEM768_EK_LEN;
    let (git_rev, ark_pem, ask_pem, vcek_pem) = decode_attest_tail(body, &mut pos)?;
    Ok(AttestV3Result {
        sev_snp_report,
        manifest_roots,
        binary_sha256,
        server_static_pub,
        server_static_kem_ek,
        git_rev,
        ark_pem,
        ask_pem,
        vcek_pem,
    })
}
