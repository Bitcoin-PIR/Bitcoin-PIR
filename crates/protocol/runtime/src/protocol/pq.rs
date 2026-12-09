//! Post-quantum hybrid channel & attestation wire types (`REQ_HANDSHAKE_V2`,
//! `REQ_ATTEST_V3`) isolated from `protocol/mod.rs` to keep type counts modular.

use std::io;

use pir_channel::{MLKEM768_CT_LEN, MLKEM768_EK_LEN};

use super::wire::{decode_attest_head, decode_attest_tail, encode_attest_head, encode_attest_tail};
use super::{
    Request, Response, REQ_HANDSHAKE_V2, REQ_HARMONY_HINTS_256, REQ_HARMONY_HINTS_V3,
    REQ_HARMONY_HINTS_V3_HALF, RESP_HANDSHAKE_V2,
};

/// HarmonyPIR 256-bit on-demand hint request (`0x49`).
///
/// Wire: `[32B prp_key][1B prp_backend][1B level][1B num_groups][group_ids...][opt 1B db_id]`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarmonyHintRequest256 {
    pub prp_key: [u8; 32],
    pub prp_backend: u8,
    pub level: u8,
    pub group_ids: Vec<u8>,
    pub db_id: u8,
}

/// HarmonyPIR V3 hint pool request (`0x47`, 256-bit AES-256 PRP key preamble).
///
/// Wire: `[1B level=0xFF][1B reserved=0x00][opt 1B db_id]`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarmonyHintRequestV3 {
    pub level: u8,
    pub reserved: u8,
    pub db_id: u8,
}

/// HarmonyPIR V3 half-stream hint pool request (`0x48`, 256-bit AES-256 key preamble).
///
/// Wire: `[16B session_token][1B side: 0=INDEX, 1=CHUNK][opt 1B db_id]`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarmonyHintRequestV3Half {
    pub side: u8,
    pub reserved: u8,
    pub session_token: [u8; 16],
    pub db_id: u8,
}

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

pub(super) fn encode_harmony_hint_request_256(buf: &mut Vec<u8>, h: &HarmonyHintRequest256) {
    buf.push(REQ_HARMONY_HINTS_256);
    buf.extend_from_slice(&h.prp_key);
    buf.push(h.prp_backend);
    buf.push(h.level);
    buf.push(h.group_ids.len() as u8);
    buf.extend_from_slice(&h.group_ids);
    if h.db_id != 0 {
        buf.push(h.db_id);
    }
}

pub(super) fn decode_harmony_hint_request_256(data: &[u8]) -> io::Result<HarmonyHintRequest256> {
    if data.len() < 35 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "harmony 256-bit hint request too short",
        ));
    }
    let mut prp_key = [0u8; 32];
    prp_key.copy_from_slice(&data[0..32]);
    let prp_backend = data[32];
    let level = data[33];
    let num_groups = data[34] as usize;
    let pos = 35 + num_groups;
    if data.len() < pos {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated group list in 256-bit hint request",
        ));
    }
    if data.len() > pos + 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing bytes in 256-bit hint request",
        ));
    }
    let group_ids = data[35..pos].to_vec();
    let db_id = if pos < data.len() {
        let id = data[pos];
        if id == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "256-bit hint request must omit a zero db_id",
            ));
        }
        id
    } else {
        0
    };
    Ok(HarmonyHintRequest256 {
        prp_key,
        prp_backend,
        level,
        group_ids,
        db_id,
    })
}

pub(super) fn encode_harmony_hint_request_v3(buf: &mut Vec<u8>, h: &HarmonyHintRequestV3) {
    buf.push(REQ_HARMONY_HINTS_V3);
    buf.push(h.level);
    buf.push(h.reserved);
    if h.db_id != 0 {
        buf.push(h.db_id);
    }
}

pub(super) fn decode_harmony_hint_request_v3(data: &[u8]) -> io::Result<HarmonyHintRequestV3> {
    if data.len() != 2 && data.len() != 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("V3 hint request has invalid length {}", data.len()),
        ));
    }
    if data[0] != 0xFF {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("V3 hint request invalid level sentinel 0x{:02x}", data[0]),
        ));
    }
    if data[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("V3 hint request invalid reserved byte 0x{:02x}", data[1]),
        ));
    }
    let db_id = if data.len() == 3 {
        if data[2] == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "V3 hint request must omit a zero db_id",
            ));
        }
        data[2]
    } else {
        0
    };
    Ok(HarmonyHintRequestV3 {
        level: data[0],
        reserved: data[1],
        db_id,
    })
}

pub(super) fn encode_harmony_hint_request_v3_half(buf: &mut Vec<u8>, h: &HarmonyHintRequestV3Half) {
    buf.push(REQ_HARMONY_HINTS_V3_HALF);
    buf.extend_from_slice(&h.session_token);
    buf.push(h.side);
    if h.db_id != 0 {
        buf.push(h.db_id);
    }
}

pub(super) fn decode_harmony_hint_request_v3_half(
    data: &[u8],
) -> io::Result<HarmonyHintRequestV3Half> {
    if data.len() != 17 && data.len() != 18 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("V3 half hint request has invalid length {}", data.len()),
        ));
    }
    let mut session_token = [0u8; 16];
    session_token.copy_from_slice(&data[0..16]);
    let side = data[16];
    if side > 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("V3 half hint request invalid side {side}"),
        ));
    }
    let db_id = if data.len() == 18 {
        if data[17] == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "V3 half hint request must omit a zero db_id",
            ));
        }
        data[17]
    } else {
        0
    };
    Ok(HarmonyHintRequestV3Half {
        side,
        reserved: 0,
        session_token,
        db_id,
    })
}
