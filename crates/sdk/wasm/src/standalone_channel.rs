//! Same-socket secure-channel bridge for browser-native PIR backends.
//!
//! OnionPIR's browser client owns a C++/SEAL WASM instance and therefore
//! cannot use `WasmOnionClient`. This bridge keeps the attestation nonce,
//! X25519 secret, HKDF and AEAD sequence state in Rust/WASM while allowing
//! TypeScript to send the resulting frames over the exact WebSocket used by
//! the SEAL protocol. No channel key or ephemeral secret crosses into JS.

use js_sys::{Array, Uint8Array};
use pir_channel::{
    hybrid_client_eph_pubs_from_seeds, ClientHandshake, ClientHandshakeV2, Direction, Session,
    MLKEM768_CT_LEN, MLKEM768_EK_LEN, MLKEM768_ENCAP_RAND_LEN, MLKEM768_SEED_LEN,
};
use pir_sdk_client::attest::{AttestV3Verification, SevStatus};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::client::WasmAttestVerification;

const REQ_ATTEST: u8 = 0x05;
const REQ_ATTEST_V3: u8 = 0x15;
const REQ_HANDSHAKE: u8 = 0x06;
const REQ_HANDSHAKE_V2: u8 = 0x14;
const RESP_HANDSHAKE: u8 = 0x06;
const RESP_HANDSHAKE_V2: u8 = 0x14;
const RESP_ERROR: u8 = 0xff;

#[wasm_bindgen]
pub struct WasmStandaloneSecureChannelV1 {
    handshake: Option<ClientHandshake>,
    session: Option<Session>,
    attest_nonce: [u8; 32],
}

#[wasm_bindgen]
impl WasmStandaloneSecureChannelV1 {
    /// Create one one-shot, attestation-bound channel attempt.
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<Self, JsError> {
        let mut eph_seed = [0u8; 32];
        let mut attest_random = [0u8; 32];
        let mut handshake_nonce = [0u8; 32];
        getrandom::getrandom(&mut eph_seed)
            .map_err(|error| JsError::new(&format!("channel entropy: {error}")))?;
        getrandom::getrandom(&mut attest_random)
            .map_err(|error| JsError::new(&format!("attestation entropy: {error}")))?;
        getrandom::getrandom(&mut handshake_nonce)
            .map_err(|error| JsError::new(&format!("handshake entropy: {error}")))?;

        let handshake = ClientHandshake::new(eph_seed, handshake_nonce);
        let attest_nonce =
            pir_core::attest::derive_attest_nonce(handshake.client_eph_pub(), attest_random);
        Ok(Self {
            handshake: Some(handshake),
            session: None,
            attest_nonce,
        })
    }

    /// Canonical cleartext `REQ_ATTEST` frame for this channel attempt.
    #[wasm_bindgen(js_name = attestRequest)]
    pub fn attest_request(&self) -> Vec<u8> {
        encode_frame(REQ_ATTEST, &self.attest_nonce)
    }

    /// Verify a same-socket `RESP_ATTEST` with the nonce bound to our hidden
    /// X25519 ephemeral key. The returned handle retains all existing AMD
    /// chain, binary-pin and policy verification methods.
    #[wasm_bindgen(js_name = verifyAttestation)]
    pub fn verify_attestation(
        &self,
        response_frame: &[u8],
    ) -> Result<WasmAttestVerification, JsError> {
        let payload = exact_payload(response_frame, "attestation response")?;
        let verified =
            pir_sdk_client::attest::verify_attest_response(payload, self.attest_nonce)
                .map_err(|error| JsError::new(&format!("attestation verification: {error}")))?;
        Ok(WasmAttestVerification::from_inner(verified))
    }

    /// Canonical cleartext `REQ_HANDSHAKE` using the same hidden ephemeral
    /// key committed by [`Self::attest_request`].
    #[wasm_bindgen(js_name = handshakeRequest)]
    pub fn handshake_request(&self) -> Result<Vec<u8>, JsError> {
        let handshake = self
            .handshake
            .as_ref()
            .ok_or_else(|| JsError::new("secure-channel handshake is no longer available"))?;
        let mut body = Vec::with_capacity(64);
        body.extend_from_slice(&handshake.client_eph_pub());
        body.extend_from_slice(&handshake.nonce());
        Ok(encode_frame(REQ_HANDSHAKE, &body))
    }

    /// Consume the handshake secret and install the AEAD session.
    #[wasm_bindgen(js_name = completeHandshake)]
    pub fn complete_handshake(
        &mut self,
        response_frame: &[u8],
        server_static_pub: &[u8],
    ) -> Result<(), JsError> {
        if self.session.is_some() {
            return Err(JsError::new("secure-channel handshake already completed"));
        }
        let server_static_pub: [u8; 32] = server_static_pub
            .try_into()
            .map_err(|_| JsError::new("server static public key must be exactly 32 bytes"))?;
        if server_static_pub.iter().all(|byte| *byte == 0) {
            return Err(JsError::new("server static public key is all zero"));
        }
        let payload = exact_payload(response_frame, "handshake response")?;
        if payload.first() == Some(&RESP_ERROR) {
            return Err(JsError::new(&format!(
                "server rejected secure-channel handshake: {}",
                String::from_utf8_lossy(&payload[1..])
            )));
        }
        if payload.len() != 33 || payload[0] != RESP_HANDSHAKE {
            return Err(JsError::new(
                "non-canonical secure-channel handshake response",
            ));
        }
        let server_ephemeral_pub: [u8; 32] = payload[1..]
            .try_into()
            .map_err(|_| JsError::new("invalid server ephemeral public key"))?;
        if server_ephemeral_pub.iter().all(|byte| *byte == 0) {
            return Err(JsError::new("server ephemeral public key is all zero"));
        }
        let handshake = self
            .handshake
            .take()
            .ok_or_else(|| JsError::new("secure-channel handshake is no longer available"))?;
        self.session =
            Some(handshake.complete_handshake(&server_static_pub, &server_ephemeral_pub));
        Ok(())
    }

    /// Seal one complete length-prefixed BitcoinPIR frame.
    #[wasm_bindgen(js_name = sealFrame)]
    pub fn seal_frame(&mut self, frame: &[u8]) -> Result<Vec<u8>, JsError> {
        seal_with_session(self.session.as_mut(), frame)
    }

    /// Authenticate and open one complete length-prefixed server frame.
    #[wasm_bindgen(js_name = openFrame)]
    pub fn open_frame(&mut self, frame: &[u8]) -> Result<Vec<u8>, JsError> {
        open_with_session(self.session.as_mut(), frame)
    }
}

/// JS-visible result of a V3 hybrid attestation (`REQ_ATTEST_V3`).
#[wasm_bindgen]
pub struct WasmAttestV3Verification {
    inner: AttestV3Verification,
}

#[wasm_bindgen]
impl WasmAttestV3Verification {
    #[wasm_bindgen(getter, js_name = sevStatus)]
    pub fn sev_status(&self) -> String {
        match self.inner.sev_status {
            SevStatus::NoSevHost => "noSevHost",
            SevStatus::ReportDataMatch => "reportDataMatch",
            SevStatus::ReportDataMismatch => "reportDataMismatch",
            SevStatus::MalformedReport => "malformedReport",
        }
        .to_string()
    }

    #[wasm_bindgen(getter, js_name = serverStaticPub)]
    pub fn server_static_pub(&self) -> Uint8Array {
        Uint8Array::from(&self.inner.response.server_static_pub[..])
    }

    #[wasm_bindgen(getter, js_name = serverStaticKemEk)]
    pub fn server_static_kem_ek(&self) -> Uint8Array {
        Uint8Array::from(&self.inner.response.server_static_kem_ek[..])
    }

    #[wasm_bindgen(getter, js_name = binarySha256Hex)]
    pub fn binary_sha256_hex(&self) -> String {
        hex_lower(&self.inner.response.binary_sha256)
    }

    #[wasm_bindgen(getter, js_name = gitRev)]
    pub fn git_rev(&self) -> String {
        self.inner.response.git_rev.clone()
    }

    #[wasm_bindgen(getter, js_name = manifestRootsHex)]
    pub fn manifest_roots_hex(&self) -> Array {
        let arr = Array::new();
        for r in &self.inner.response.manifest_roots {
            arr.push(&JsValue::from_str(&hex_lower(r)));
        }
        arr
    }

    #[wasm_bindgen(getter, js_name = expectedReportDataHashHex)]
    pub fn expected_report_data_hash_hex(&self) -> String {
        hex_lower(&self.inner.expected_report_data_hash)
    }

    #[wasm_bindgen(getter, js_name = hasVcekChain)]
    pub fn has_vcek_chain(&self) -> bool {
        !self.inner.response.ark_pem.is_empty()
            && !self.inner.response.ask_pem.is_empty()
            && !self.inner.response.vcek_pem.is_empty()
    }

    #[wasm_bindgen(js_name = verifyVcekChain)]
    pub fn verify_vcek_chain(
        &self,
        expected_ark_fingerprint: Option<Box<[u8]>>,
    ) -> Result<(), JsError> {
        if !self.has_vcek_chain() {
            return Err(JsError::new(
                "verifyVcekChain: server didn't bundle a VCEK chain (arkPem/askPem/vcekPem empty)",
            ));
        }
        let pin = match expected_ark_fingerprint {
            None => None,
            Some(bytes) => {
                if bytes.len() != 32 {
                    return Err(JsError::new(&format!(
                        "expectedArkFingerprint must be exactly 32 bytes, got {}",
                        bytes.len()
                    )));
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                Some(arr)
            }
        };
        pir_attest_verify::verify_chain(
            &self.inner.response.ark_pem,
            &self.inner.response.ask_pem,
            &self.inner.response.vcek_pem,
            pin,
        )
        .map_err(|e| JsError::new(&e.to_string()))?;
        pir_attest_verify::verify_report_against_vcek(
            &self.inner.response.sev_snp_report,
            &self.inner.response.vcek_pem,
        )
        .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(())
    }
}

struct HybridSeeds {
    x25519_eph_seed: Zeroizing<[u8; 32]>,
    kem_eph_seed: Zeroizing<[u8; MLKEM768_SEED_LEN]>,
    static_encap_rand: Zeroizing<[u8; MLKEM768_ENCAP_RAND_LEN]>,
    handshake_nonce: [u8; 32],
}

/// Same-socket 1-RTT hybrid X25519 + ML-KEM-768 channel bridge for browser
/// clients.
#[wasm_bindgen]
pub struct WasmStandaloneSecureChannelV2 {
    pending_seeds: Option<HybridSeeds>,
    handshake: Option<ClientHandshakeV2>,
    session: Option<Session>,
    attest_nonce: [u8; 32],
}

#[wasm_bindgen]
impl WasmStandaloneSecureChannelV2 {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<Self, JsError> {
        let mut x25519_eph_seed = Zeroizing::new([0u8; 32]);
        let mut kem_eph_seed = Zeroizing::new([0u8; MLKEM768_SEED_LEN]);
        let mut static_encap_rand = Zeroizing::new([0u8; MLKEM768_ENCAP_RAND_LEN]);
        let mut attest_random = [0u8; 32];
        let mut handshake_nonce = [0u8; 32];
        for buf in [
            &mut x25519_eph_seed[..],
            &mut kem_eph_seed[..],
            &mut static_encap_rand[..],
            &mut attest_random[..],
            &mut handshake_nonce[..],
        ] {
            getrandom::getrandom(buf)
                .map_err(|e| JsError::new(&format!("channel v2 entropy: {e}")))?;
        }
        let (x_pub, kem_ek) = hybrid_client_eph_pubs_from_seeds(*x25519_eph_seed, *kem_eph_seed);
        let attest_nonce = pir_core::attest::derive_attest_nonce_v2(x_pub, &kem_ek, attest_random);
        Ok(Self {
            pending_seeds: Some(HybridSeeds {
                x25519_eph_seed,
                kem_eph_seed,
                static_encap_rand,
                handshake_nonce,
            }),
            handshake: None,
            session: None,
            attest_nonce,
        })
    }

    #[wasm_bindgen(js_name = attestRequest)]
    pub fn attest_request(&self) -> Vec<u8> {
        encode_frame(REQ_ATTEST_V3, &self.attest_nonce)
    }

    #[wasm_bindgen(js_name = verifyAttestation)]
    pub fn verify_attestation(
        &self,
        response_frame: &[u8],
    ) -> Result<WasmAttestV3Verification, JsError> {
        let payload = exact_payload(response_frame, "attestation v3 response")?;
        let verified =
            pir_sdk_client::attest::verify_attest_v3_response(payload, self.attest_nonce)
                .map_err(|error| JsError::new(&format!("attestation v3 verification: {error}")))?;
        Ok(WasmAttestV3Verification { inner: verified })
    }

    #[wasm_bindgen(js_name = handshakeRequest)]
    pub fn handshake_request(
        &mut self,
        server_static_pub: &[u8],
        server_static_kem_ek: &[u8],
    ) -> Result<Vec<u8>, JsError> {
        if self.handshake.is_some() || self.session.is_some() {
            return Err(JsError::new("hybrid handshake request already constructed"));
        }
        let seeds = self
            .pending_seeds
            .take()
            .ok_or_else(|| JsError::new("hybrid handshake seeds unavailable"))?;
        let server_x: [u8; 32] = server_static_pub
            .try_into()
            .map_err(|_| JsError::new("server static X25519 pubkey must be 32 bytes"))?;
        let server_ek: [u8; MLKEM768_EK_LEN] = server_static_kem_ek
            .try_into()
            .map_err(|_| JsError::new("server static ML-KEM-768 ek must be 1184 bytes"))?;

        let hs = ClientHandshakeV2::new(
            *seeds.x25519_eph_seed,
            *seeds.kem_eph_seed,
            *seeds.static_encap_rand,
            seeds.handshake_nonce,
            &server_x,
            &server_ek,
        )
        .map_err(|e| JsError::new(&format!("hybrid handshake setup: {e}")))?;

        let mut body = Vec::with_capacity(32 + MLKEM768_EK_LEN + MLKEM768_CT_LEN + 32);
        body.extend_from_slice(&hs.client_eph_x25519_pub());
        body.extend_from_slice(hs.client_eph_kem_ek());
        body.extend_from_slice(hs.ct_static());
        body.extend_from_slice(&hs.nonce());
        self.handshake = Some(hs);
        Ok(encode_frame(REQ_HANDSHAKE_V2, &body))
    }

    #[wasm_bindgen(js_name = completeHandshake)]
    pub fn complete_handshake(&mut self, response_frame: &[u8]) -> Result<(), JsError> {
        if self.session.is_some() {
            return Err(JsError::new("hybrid secure channel already established"));
        }
        let payload = exact_payload(response_frame, "handshake v2 response")?;
        if payload.first() == Some(&RESP_ERROR) {
            return Err(JsError::new(&format!(
                "server rejected hybrid handshake: {}",
                String::from_utf8_lossy(&payload[1..])
            )));
        }
        if payload.len() != 1 + 32 + MLKEM768_CT_LEN || payload[0] != RESP_HANDSHAKE_V2 {
            return Err(JsError::new("non-canonical handshake v2 response"));
        }
        let server_eph_pub: [u8; 32] = payload[1..33].try_into().expect("checked 32B");
        let ct_eph: [u8; MLKEM768_CT_LEN] = payload[33..33 + MLKEM768_CT_LEN]
            .try_into()
            .expect("checked CT len");
        let handshake = self
            .handshake
            .take()
            .ok_or_else(|| JsError::new("hybrid handshake state unavailable"))?;
        let session = handshake
            .complete_handshake(&server_eph_pub, &ct_eph)
            .map_err(|e| JsError::new(&format!("hybrid handshake finish: {e}")))?;
        self.session = Some(session);
        Ok(())
    }

    #[wasm_bindgen(js_name = sealFrame)]
    pub fn seal_frame(&mut self, frame: &[u8]) -> Result<Vec<u8>, JsError> {
        seal_with_session(self.session.as_mut(), frame)
    }

    #[wasm_bindgen(js_name = openFrame)]
    pub fn open_frame(&mut self, frame: &[u8]) -> Result<Vec<u8>, JsError> {
        open_with_session(self.session.as_mut(), frame)
    }
}

fn seal_with_session(session: Option<&mut Session>, frame: &[u8]) -> Result<Vec<u8>, JsError> {
    let payload = exact_payload(frame, "outgoing frame")?;
    let session = session.ok_or_else(|| JsError::new("secure channel is not established"))?;
    let sealed = session
        .seal(Direction::ClientToServer, payload)
        .map_err(|error| JsError::new(&format!("secure-channel seal: {error}")))?;
    Ok(prefix_payload(&sealed))
}

fn open_with_session(session: Option<&mut Session>, frame: &[u8]) -> Result<Vec<u8>, JsError> {
    let payload = exact_payload(frame, "incoming frame")?;
    let session = session.ok_or_else(|| JsError::new("secure channel is not established"))?;
    let opened = Zeroizing::new(
        session
            .open(Direction::ServerToClient, payload)
            .map_err(|error| JsError::new(&format!("secure-channel open: {error}")))?,
    );
    Ok(prefix_payload(&opened))
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn encode_frame(opcode: u8, body: &[u8]) -> Vec<u8> {
    let payload_len = 1usize
        .checked_add(body.len())
        .and_then(|len| u32::try_from(len).ok())
        .expect("bounded protocol body must fit u32");
    let mut frame = Vec::with_capacity(4 + payload_len as usize);
    frame.extend_from_slice(&payload_len.to_le_bytes());
    frame.push(opcode);
    frame.extend_from_slice(body);
    frame
}

fn prefix_payload(payload: &[u8]) -> Vec<u8> {
    let payload_len = u32::try_from(payload.len()).expect("protocol payload must fit u32");
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&payload_len.to_le_bytes());
    frame.extend_from_slice(payload);
    frame
}

pub(crate) fn exact_payload<'a>(frame: &'a [u8], label: &str) -> Result<&'a [u8], JsError> {
    if frame.len() < 4 {
        return Err(JsError::new(&format!(
            "{label} is shorter than its length prefix"
        )));
    }
    let declared = u32::from_le_bytes(frame[..4].try_into().expect("checked length")) as usize;
    if declared == 0 || declared != frame.len() - 4 {
        return Err(JsError::new(&format!(
            "{label} has a non-canonical length prefix"
        )));
    }
    Ok(&frame[4..])
}
