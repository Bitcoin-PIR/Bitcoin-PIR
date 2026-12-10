//! Simple binary protocol for two-level Batch PIR.
//!
//! All integers are little-endian. Messages are length-prefixed:
//!   [4B total_len][1B variant][payload...]
//!
//! The outer 4-byte length includes the variant byte.

use std::io;

// ─── Request variants ───────────────────────────────────────────────────────

pub const REQ_PING: u8 = 0x00;
pub const REQ_GET_INFO: u8 = 0x01;
pub const REQ_INDEX_BATCH: u8 = 0x11;
pub const REQ_CHUNK_BATCH: u8 = 0x21;
// 0x31 (REQ_MERKLE_SIBLING_BATCH) and 0x32 (REQ_MERKLE_TREE_TOP) are
// RETIRED. They served the legacy global N-ary tree Merkle, superseded by
// the per-bucket bin Merkle (0x33/0x34). Do not reuse these opcode values:
// pre-removal clients may still probe them, and the OnionPIR codes were
// deliberately placed at 0x50+ to avoid this range (see `onionpir.rs`).
pub const REQ_BUCKET_MERKLE_SIB_BATCH: u8 = 0x33;
pub const REQ_BUCKET_MERKLE_TREE_TOPS: u8 = 0x34;

// ─── HarmonyPIR request variants ────────────────────────────────────────────

pub const REQ_HARMONY_GET_INFO: u8 = 0x40;
pub const REQ_HARMONY_HINTS: u8 = 0x41;
pub const REQ_HARMONY_BATCH_QUERY: u8 = 0x43;
/// V2 hint request: server generates the PRP key (client does not send one).
pub const REQ_HARMONY_HINTS_V2: u8 = 0x44;
/// HarmonyPIR V2 half-stream hint request.
///
/// Lets a client split the V2 main hint download across two TCP sockets:
/// one fetches the INDEX half, the other fetches the CHUNK half. Both
/// halves share the same PRP key — the server pairs the two requests
/// by `session_token` and serves both halves from the same pool entry.
/// This breaks the single-stream bandwidth-delay-product cap on the
/// ~20 MB V2 stream without changing per-half wire shape: each half
/// is structurally identical to the corresponding portion of the
/// existing `REQ_HARMONY_HINTS_V2` response.
///
/// Wire: [16B session_token][1B side: 0=INDEX 1=CHUNK]
///       [optional trailing 1B db_id, only when non-zero —
///        backward compatible]
pub const REQ_HARMONY_HINTS_V2_HALF: u8 = 0x46;
/// HarmonyPIR V3 hint request: server generates an AES-256 PRP key (0x47 key preamble).
pub const REQ_HARMONY_HINTS_V3: u8 = 0x47;
/// HarmonyPIR V3 key preamble response discriminator.
pub const RESP_HARMONY_HINTS_KEY_V3: u8 = 0x47;
/// HarmonyPIR V3 half-stream hint request (0x48): AES-256 pool key preamble.
pub const REQ_HARMONY_HINTS_V3_HALF: u8 = 0x48;
/// HarmonyPIR 256-bit on-demand hint request (0x49): 32-byte client PRP key.
pub const REQ_HARMONY_HINTS_256: u8 = 0x49;

// ─── TEE ORAM request variants ─────────────────────────────────────────────

/// Direct ORAM lookup inside the TEE.
///
/// This request carries plaintext scripthashes and therefore must be sent only
/// inside the attested encrypted channel (`REQ_HANDSHAKE` first, then an
/// encrypted frame). The server rejects cleartext ORAM lookup frames.
///
/// Wire: [1B db_id][2B count LE][count × 20B scripthash]
pub const REQ_ORAM_LOOKUP: u8 = 0x60;
/// DB V3 Direct ORAM lookup with 32-byte SHA-256 script keys.
pub const REQ_ORAM_LOOKUP_V2: u8 = 0x61;

// ─── Extended request variants (multi-database) ────────────────────────────

pub const REQ_GET_DB_CATALOG: u8 = 0x02;
/// Schema-aware catalog: every database, DB V3 included. Clients that
/// predate DB V3 validate each `REQ_GET_DB_CATALOG` entry with DB V2 rules and
/// reject the whole catalog on a V3 entry, so that response carries the DB V2
/// entries only and V3 entries are served under this opcode.
pub const REQ_GET_DB_CATALOG_V2: u8 = 0x16;
/// Fetch the attested-builder proof bundle for one database.
///
/// 0x03 is already used by the production `unified_server` JSON info path
/// (`REQ_GET_INFO_JSON`), even though that opcode is not represented in this
/// core enum. Keep DB proof on 0x0a to avoid colliding with OnionPIR clients.
pub const REQ_GET_DB_PROOF: u8 = 0x0a;
pub const REQ_GET_DB_PROOF_V2: u8 = 0x0c;

// 0x04 is retired (former mmap residency diagnostic). Keep it unassigned so
// older clients receive the normal unsupported-request response rather than a
// different operation under the same opcode.

// ─── Attestation ───────────────────────────────────────────────────────────
//
// Slice 2 of the attestation work. Client sends a 32-byte nonce; server
// returns the SEV-SNP attestation report (if available), the per-DB
// manifest roots from MANIFEST.toml verification, the SHA-256 of the
// running binary, and the build's git rev. The client recomputes the
// REPORT_DATA preimage and matches it against the field embedded in the
// signed report.

pub const REQ_ATTEST: u8 = 0x05;
/// V3 hybrid attestation: binds both static X25519 pubkey and static ML-KEM-768
/// encapsulation key into `REPORT_DATA` (`BPIR-ATTEST-V3`).
pub const REQ_ATTEST_V3: u8 = 0x15;

// ─── Credits ───────────────────────────────────────────────────────────────
//
// 0x08 (ARC credential) and 0x09 (Cashu blind auth token) are RETIRED with
// the issuer-key-holding verifiers (2026-09), and 0x0b (session grant
// presentation) with the v1 session grants (2026-09, superseded by
// REQ_CREDIT_PRESENT). Never reassign.

/// Present credits for the issuer to verify: a Cashu token
/// (`pir_credit::issuer::CREDIT_PRESENT_KIND_CASHU`). Body:
/// `[kind u8][len u32 LE][payload]`. The server forwards the payload to its
/// issuer and, on success, adds gas to the presenting connection
/// (docs/CREDITS.md). Sent only inside the encrypted channel.
pub const REQ_CREDIT_PRESENT: u8 = 0x12;
/// `[gas_added u64 LE][gas_balance i64 LE]`: gas the presentation bought and
/// the connection's balance afterwards.
pub const RESP_CREDIT_OK: u8 = 0x12;
/// Largest `REQ_CREDIT_PRESENT` payload a server decodes.
pub const MAX_CREDIT_PRESENT_PAYLOAD_LEN: usize = 256 * 1024;

/// Present an operator-issued API key (docs/CREDITS.md "API keys"). Body:
/// the key's bytes. A server started with `--api-key-file` serves the rest
/// of the connection unmetered when the key's SHA-256 is listed there. Sent
/// only inside the encrypted channel.
pub const REQ_API_KEY: u8 = 0x13;
/// Empty body: the key was accepted for this connection.
pub const RESP_API_KEY_OK: u8 = 0x13;
/// Longest API key a server decodes.
pub const MAX_API_KEY_LEN: usize = 128;

// ─── Encrypted channel handshake (Slice B) ─────────────────────────────────
//
// One-round X25519 handshake before any traffic-bearing requests on a
// connection. After the handshake completes, every subsequent frame is
// AEAD-wrapped per `pir_channel::Session::seal` — the wire layout starts
// with `pir_channel::ENCRYPTED_FRAME_MAGIC` (= 0xfe), a sequence number,
// and a ChaCha20-Poly1305 ciphertext of the inner request/response.
//
// Sequence:
//   client → server:  REQ_HANDSHAKE { client_eph_pub: [u8;32], nonce: [u8;32] }
//   server → client:  RESP_HANDSHAKE { server_eph_pub: [u8;32] }
//
// The client must already know the server's long-lived static pubkey
// (via REQ_ATTEST + verifying REPORT_DATA — the V2 layout binds the
// pubkey to the chip-signed attestation). With both pubkeys + the
// nonce, both sides derive a session key via HKDF-SHA256.
//
// Before the handshake every request but credits, API keys and ORAM
// lookups works in cleartext. After REQ_HANDSHAKE the server still
// accepts cleartext requests but seals every record it sends
// (docs/PROTOCOL.md "Encrypted channel").
pub const REQ_HANDSHAKE: u8 = 0x06;
/// V2 hybrid encrypted-channel handshake (1-RTT X25519 + ML-KEM-768).
pub const REQ_HANDSHAKE_V2: u8 = 0x14;

// ─── Operator-signed identity announce ─────────────────────────────────────
//
// One-shot query: client asks "who are you?" and gets a two-tier
// signed bundle:
//
//   client → server:  REQ_ANNOUNCE   (no payload)
//   server → client:  RESP_ANNOUNCE  { AnnouncementBundle bytes }
//
// where the bundle is `pir_identity::AnnouncementBundle::encode()` —
// `[cert_len:u32 LE][cert][manifest_len:u32 LE][manifest]`.
//
// The two layers it carries:
// * IdentityCert  — operator's offline Ed25519 key signs (server_id,
//                    identity_pubkey, valid_from, valid_until). Operator
//                    key is published out-of-band (eventually Nostr).
// * ChannelManifest — server's on-disk identity key signs the current
//                    boot's channel_pub (X25519, from
//                    `ChannelKeypair::generate`) + binary_sha256 +
//                    git_rev + manifest_roots + issued_at.
//
// Servers that lack the identity-key file or operator-cert file at
// startup serve attest/handshake but reject REQ_ANNOUNCE with
// RESP_ERROR; existing flows are unaffected. Clients use the bundle to
// authenticate `server_static_pub` on hosts that lack SEV-SNP (pir1),
// and as defense-in-depth on hosts that do (pir2).
pub const REQ_ANNOUNCE: u8 = 0x07;

// ─── Response variants ──────────────────────────────────────────────────────

pub const RESP_PONG: u8 = 0x00;
pub const RESP_INFO: u8 = 0x01;
pub const RESP_DB_CATALOG: u8 = 0x02;
pub const RESP_DB_CATALOG_V2: u8 = 0x16;
pub const RESP_DB_PROOF: u8 = 0x0a;
pub const RESP_DB_PROOF_V2: u8 = 0x0c;
pub const RESP_ATTEST: u8 = 0x05;
pub const RESP_HANDSHAKE: u8 = 0x06;
pub const RESP_HANDSHAKE_V2: u8 = 0x14;
pub const RESP_ATTEST_V3: u8 = 0x15;
pub const RESP_ANNOUNCE: u8 = 0x07;
pub const RESP_INDEX_BATCH: u8 = 0x11;
pub const RESP_CHUNK_BATCH: u8 = 0x21;
// 0x31 / 0x32 RETIRED (legacy N-ary tree Merkle) — see REQ section above.
pub const RESP_BUCKET_MERKLE_SIB_BATCH: u8 = 0x33;
pub const RESP_BUCKET_MERKLE_TREE_TOPS: u8 = 0x34;
pub const RESP_ERROR: u8 = 0xFF;

// ─── HarmonyPIR response variants ──────────────────────────────────────────

pub const RESP_HARMONY_INFO: u8 = 0x40;
pub const RESP_HARMONY_HINTS: u8 = 0x41;
pub const RESP_HARMONY_BATCH_QUERY: u8 = 0x43;
/// Key preamble sent before per-group hint frames in V2 protocol.
pub const RESP_HARMONY_HINTS_KEY: u8 = 0x44;
pub const RESP_ORAM_LOOKUP: u8 = 0x60;
pub const RESP_ORAM_LOOKUP_V2: u8 = 0x61;

// ─── Request types ──────────────────────────────────────────────────────────

/// A batch of DPF keys for one level.
/// Each group has N DPF keys (one per cuckoo hash function).
#[derive(Clone, Debug)]
pub struct BatchQuery {
    /// 0 for index, 1 for chunk
    pub level: u8,
    /// Round ID (only meaningful for chunk level; 0 for index)
    pub round_id: u16,
    /// Database ID (0 = main UTXO, 1+ = delta databases).
    /// Defaults to 0 for backward compatibility.
    pub db_id: u8,
    /// Per-group: list of DPF keys. Length = K (75) or K_CHUNK (80).
    /// Inner Vec length = number of cuckoo hash functions (2 for index, 3 for chunks).
    pub keys: Vec<Vec<Vec<u8>>>,
}

/// HarmonyPIR hint request: client asks Hint Server to compute hints.
///
/// Wire: [16B prp_key][1B prp_backend][1B level][1B num_groups][per group: 1B id]
///       [optional trailing 1B db_id, only when non-zero — backward compatible]
#[derive(Clone, Debug)]
pub struct HarmonyHintRequest {
    pub prp_key: [u8; 16],
    pub prp_backend: u8,
    pub level: u8,
    pub group_ids: Vec<u8>,
    /// Database ID (0 = main UTXO, 1+ = delta databases).
    /// Defaults to 0 for backward compatibility.
    pub db_id: u8,
}

/// HarmonyPIR V2 hint request: server generates the PRP key.
///
/// Wire: [1B level_sentinel=0xFF][1B reserved=0x00]
///       [optional trailing 1B db_id, only when non-zero — backward compatible]
///
/// The server always returns ALL groups for both INDEX and CHUNK levels.
/// The level sentinel 0xFF signals "both levels."
#[derive(Clone, Debug)]
pub struct HarmonyHintRequestV2 {
    /// Database ID (0 = main UTXO, 1+ = delta databases).
    pub db_id: u8,
}

/// HarmonyPIR V2 half-stream hint request.
///
/// Pairs with [`HarmonyHintRequestV2`] but only emits one of the two
/// trees (INDEX = side 0, CHUNK = side 1). The server matches two
/// requests carrying the same `session_token` against the same pool
/// entry — both halves therefore expose the same PRP key in their
/// preambles.
///
/// Wire: [16B session_token][1B side: 0=INDEX, 1=CHUNK]
///       [optional trailing 1B db_id, only when non-zero —
///        backward compatible]
///
/// Response wire shape per side is identical to the corresponding
/// portion of a [`HarmonyHintRequestV2`] response:
///   `[KEY_PREAMBLE] + [INDEX or CHUNK frames] + [SENTINEL]`
///
/// The server's pending-pool map keeps a token-to-entry mapping with
/// a short TTL (~30 s). The first arriving half allocates a fresh
/// pool entry; the second matching half consumes its other side
/// from the same entry. Lone tokens (one half arrives, the other
/// never does) expire and release their pool entries to be re-used.
#[derive(Clone, Debug)]
pub struct HarmonyHintRequestV2Half {
    /// 16-byte client-generated random token. Both halves of a logical
    /// session carry the same token; the server uses it as the key
    /// into its pending pool entry map.
    pub session_token: [u8; 16],
    /// Which half this request is for: 0 = INDEX, 1 = CHUNK.
    pub side: u8,
    /// Database ID (0 = main UTXO, 1+ = delta databases).
    pub db_id: u8,
}

/// HarmonyPIR batch query: client sends queries for multiple groups in one message.
///
/// Wire format:
///   [1B level][2B round_id LE][2B num_groups LE][1B sub_queries_per_group]
///   per group:
///     [1B group_id]
///     per sub_query (× sub_queries_per_group):
///       [4B count LE][count × 4B u32 LE indices]
///   [optional trailing 1B db_id, only when non-zero — backward compatible]
#[derive(Clone, Debug)]
pub struct HarmonyBatchQuery {
    pub level: u8,
    pub round_id: u16,
    pub sub_queries_per_group: u8,
    /// Per-group items.  Each item has `sub_queries_per_group` sub-queries.
    pub items: Vec<HarmonyBatchItem>,
    /// Database ID (0 = main UTXO, 1+ = delta databases).
    /// Defaults to 0 for backward compatibility.
    pub db_id: u8,
}

#[derive(Clone, Debug)]
pub struct HarmonyBatchItem {
    pub group_id: u8,
    /// Each sub-query is a Vec of sorted u32 indices.
    pub sub_queries: Vec<Vec<u32>>,
}

/// HarmonyPIR batch result.
///
/// Wire format:
///   [1B level][2B round_id LE][2B num_groups LE][1B sub_results_per_group]
///   per group:
///     [1B group_id]
///     per sub_result (× sub_results_per_group):
///       [4B data_len LE][data_len bytes]
#[derive(Clone, Debug)]
pub struct HarmonyBatchResult {
    pub level: u8,
    pub round_id: u16,
    pub sub_results_per_group: u8,
    pub items: Vec<HarmonyBatchResultItem>,
}

#[derive(Clone, Debug)]
pub struct HarmonyBatchResultItem {
    pub group_id: u8,
    pub sub_results: Vec<Vec<u8>>,
}

/// Maximum scripthashes accepted in one native ORAM lookup request.
///
/// This is a request-memory and response-size guard, not a privacy parameter.
/// New clients should use explicit empty slots to keep request width fixed.
pub const MAX_ORAM_LOOKUP_SCRIPTHASHES: usize = 256;
const ORAM_LOOKUP_PADDED_MARKER: u16 = u16::MAX;

#[derive(Clone, Debug)]
pub struct OramLookupRequestT<const N: usize> {
    pub db_id: u8,
    pub script_hashes: Vec<[u8; N]>,
    /// One presence bit per script-hash slot. Missing entries are treated as
    /// present for compatibility with pre-padding clients.
    pub slot_present: Vec<bool>,
}

pub type OramLookupRequest = OramLookupRequestT<{ pir_core::params::SCRIPT_HASH_SIZE }>;
pub type OramLookupRequestV3 = OramLookupRequestT<{ pir_core::params::SCRIPT_HASH_V3_SIZE }>;

impl<const N: usize> OramLookupRequestT<N> {
    pub fn compact(db_id: u8, script_hashes: Vec<[u8; N]>) -> Self {
        Self {
            db_id,
            slot_present: vec![true; script_hashes.len()],
            script_hashes,
        }
    }

    pub fn slot_present(&self, idx: usize) -> bool {
        self.slot_present.get(idx).copied().unwrap_or(true)
    }

    pub fn all_slots_present(&self) -> bool {
        self.slot_present.len() == self.script_hashes.len()
            && self.slot_present.iter().all(|&present| present)
    }

    pub fn present_count(&self) -> usize {
        (0..self.script_hashes.len())
            .filter(|&idx| self.slot_present(idx))
            .count()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OramLookupItem {
    pub found: bool,
    pub whale: bool,
    pub start_chunk_id: u32,
    pub num_chunks: u8,
    /// Raw concatenated 40-byte chunk payloads in chunk-id order. Empty for
    /// not-found and whale results.
    pub raw_chunk_data: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OramLookupResult {
    pub db_id: u8,
    pub items: Vec<OramLookupItem>,
    /// Zero bytes appended after all item records on the wire. Decoders ignore
    /// these trailing bytes and always report `0` here.
    pub trailing_padding_bytes: usize,
}

/// Small proof sidecar loaded from `proof_dir` and transported verbatim.
///
/// The runtime server does not trust or interpret these bytes. It loads them
/// from `proof_dir` and returns them verbatim so clients/admin tooling can
/// verify the database roots against build evidence and the SEV-SNP report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DatabaseProofBundle {
    pub db_id: u8,
    pub build_evidence: Vec<u8>,
    pub root_bundle_payload: Vec<u8>,
    pub sev_snp_report: Vec<u8>,
    pub database_manifest_sha256: Vec<u8>,
    pub all_artifacts_manifest_sha256: Vec<u8>,
    pub server_db_manifest_toml: Vec<u8>,
}

pub const DATABASE_PROOF_BUNDLE_VERSION: u16 = 1;
pub const DATABASE_PROOF_BUNDLE_VERSION_V2: u16 = 2;

#[derive(Clone, Debug)]
pub enum Request {
    Ping,
    GetInfo,
    GetDbCatalog,
    GetDbCatalogV2,
    GetDbProof {
        db_id: u8,
    },
    GetDbProofV2 {
        db_id: u8,
    },
    /// Attestation request — 32-byte client-supplied nonce gets folded
    /// into REPORT_DATA so the response is anti-replay.
    Attest {
        nonce: [u8; 32],
    },
    /// Hybrid V3 attestation request (binds X25519 + ML-KEM-768 static keys).
    AttestV3 {
        nonce: [u8; 32],
    },
    /// Encrypted-channel handshake — sent in cleartext as the first
    /// channel-establishing message. After the server replies with its
    /// `server_eph_pub`, both sides derive a session key per
    /// `pir_channel`'s ECDH+HKDF construction. Subsequent client→server
    /// frames are AEAD-wrapped with `pir_channel::ENCRYPTED_FRAME_MAGIC`
    /// as the leading byte.
    Handshake {
        /// Client's per-session X25519 ephemeral pubkey.
        client_eph_pub: [u8; 32],
        /// Random 32-byte salt for HKDF-SHA256 session-key derivation.
        nonce: [u8; 32],
    },
    /// 1-RTT hybrid X25519 + ML-KEM-768 handshake (`REQ_HANDSHAKE_V2`).
    HandshakeV2 {
        client_eph_pub: [u8; 32],
        client_eph_kem_ek: Box<[u8; pir_channel::MLKEM768_EK_LEN]>,
        ct_static: Box<[u8; pir_channel::MLKEM768_CT_LEN]>,
        nonce: [u8; 32],
    },
    IndexBatch(BatchQuery),
    ChunkBatch(BatchQuery),
    BucketMerkleSibBatch(BatchQuery),
    HarmonyGetInfo,
    HarmonyHints(HarmonyHintRequest),
    HarmonyHints256(HarmonyHintRequest256),
    HarmonyHintsV2(HarmonyHintRequestV2),
    HarmonyHintsV2Half(HarmonyHintRequestV2Half),
    HarmonyHintsV3(HarmonyHintRequestV3),
    HarmonyHintsV3Half(HarmonyHintRequestV3Half),
    HarmonyBatchQuery(HarmonyBatchQuery),
    OramLookup(OramLookupRequest),
    OramLookupV3(OramLookupRequestV3),
    /// Operator-signed identity announce. Body is empty — the server
    /// returns its cached, pre-encoded `pir_identity::AnnouncementBundle`
    /// in `Response::Announce`. Servers that lack the on-disk identity
    /// material reply with `Response::Error`.
    Announce,
    /// Present credits (docs/CREDITS.md): `kind` names the payload's
    /// format, `payload` is forwarded verbatim to the issuer.
    CreditPresent {
        kind: u8,
        payload: Vec<u8>,
    },
    /// Present an operator-issued API key (docs/CREDITS.md "API keys").
    ApiKey {
        key: Vec<u8>,
    },
}

// ─── Response types ─────────────────────────────────────────────────────────

#[derive(Clone, Debug)]
pub struct ServerInfo {
    pub index_bins_per_table: u32,
    pub chunk_bins_per_table: u32,
    pub index_k: u8,
    pub chunk_k: u8,
    pub tag_seed: u64,
    /// INDEX/CHUNK cuckoo master seeds (read from the main DB header).
    /// Appended after `tag_seed` in the v2 RESP_INFO; older clients that
    /// stop after `tag_seed` ignore them.
    pub index_master_seed: u64,
    pub chunk_master_seed: u64,
    /// Chain anchor of the main DB, if it carries a v2 header.
    pub anchor: Option<pir_core::cuckoo::HeaderAnchor>,
}

/// Info about a single database in the server's catalog.
#[derive(Clone, Debug)]
pub struct DatabaseCatalogEntry {
    /// Database ID (index into the server's database list).
    pub db_id: u8,
    /// 0 = full UTXO snapshot, 1 = delta between two heights.
    pub db_type: u8,
    /// Human-readable name (e.g. "main", "delta_940611_944000").
    pub name: String,
    /// Base height (0 for full snapshots, start height for deltas).
    pub base_height: u32,
    /// Tip height (snapshot height for full, end height for deltas).
    pub height: u32,
    /// INDEX-level bins_per_table.
    pub index_bins_per_table: u32,
    /// CHUNK-level bins_per_table.
    pub chunk_bins_per_table: u32,
    /// INDEX-level group count.
    pub index_k: u8,
    /// CHUNK-level group count.
    pub chunk_k: u8,
    /// Tag seed for INDEX-level fingerprints.
    pub tag_seed: u64,
    /// DPF domain exponent for INDEX level.
    pub dpf_n_index: u8,
    /// DPF domain exponent for CHUNK level.
    pub dpf_n_chunk: u8,
    /// Whether this database has per-bucket bin Merkle verification data.
    pub has_bucket_merkle: bool,
    /// Database script-key schema: 2 = HASH160, 3 = SHA-256.
    pub schema_version: u8,
    pub script_hash_len: u8,
    pub tag_size: u8,
    /// INDEX cuckoo master seed (read from the DB header). Delivered so
    /// the client computes placements with the server's actual seed
    /// rather than a hardcoded constant — required since the build-side
    /// const was zeroed in favour of chain-derived seeds.
    pub index_master_seed: u64,
    /// CHUNK cuckoo master seed (read from the DB header).
    pub chunk_master_seed: u64,
    /// Chain anchor the seeds were derived from, if the DB carries a v2
    /// header. `None` for legacy databases. Lets the client recompute
    /// `derive_seed(anchor)` and confirm it matches the master/tag seeds,
    /// and surface the block hash to the user for independent checking.
    pub anchor: Option<pir_core::cuckoo::HeaderAnchor>,
}

/// Server's database catalog listing all available databases.
#[derive(Clone, Debug)]
pub struct DatabaseCatalog {
    pub databases: Vec<DatabaseCatalogEntry>,
}

impl DatabaseCatalog {
    /// The DB V2 entries, each under its own `db_id`: what a client that
    /// predates DB V3 can validate.
    pub fn v2_only(&self) -> Self {
        Self {
            databases: self
                .databases
                .iter()
                .filter(|entry| entry.schema_version < 3)
                .cloned()
                .collect(),
        }
    }
}

/// Result of an attestation request.
///
/// Wire format (encoded after the `RESP_ATTEST` variant byte):
///
///   [4B sev_report_len LE][sev_report_bytes]   (len=0 if not on SEV-SNP)
///   [1B num_manifest_roots][num × 32B]          (per-DB roots in db_id order)
///   [32B binary_sha256]
///   [2B git_rev_len LE][git_rev_bytes UTF-8]
///
/// Per-DB manifest roots are zero (`[0u8; 32]`) for DBs that don't have
/// a `MANIFEST.toml` (back-compat with legacy DBs).
/// Server's response to a `REQ_HANDSHAKE`. Carries the per-session
/// X25519 ephemeral public key. The client combines this with the
/// server's long-lived static pubkey (verified via attestation) and
/// its own ephemeral secret to derive the session key — see
/// `pir_channel::ClientHandshake::complete_handshake`.
///
/// Wire format (after the `RESP_HANDSHAKE` variant byte):
/// `[u8; 32] server_eph_pub`
#[derive(Clone, Debug)]
pub struct HandshakeResult {
    /// Per-session X25519 ephemeral pubkey. Different for every
    /// handshake even within the same boot of the server (provides
    /// forward secrecy).
    pub server_eph_pub: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct AttestResult {
    /// Raw signed SEV-SNP attestation report bytes (~1184 for v5).
    /// Empty if /dev/sev-guest unavailable on the host.
    pub sev_snp_report: Vec<u8>,
    /// Per-DB manifest roots in db_id order. Length matches catalog.
    pub manifest_roots: Vec<[u8; 32]>,
    /// SHA-256 of `/proc/self/exe` captured at server startup.
    pub binary_sha256: [u8; 32],
    /// Long-lived X25519 public key the server generated inside the
    /// SEV-SNP guest at boot. Bound into REPORT_DATA via
    /// `pir_core::attest::build_report_data` (V2 layout) so a chip-
    /// signed report authenticates this exact key. Used by clients
    /// to establish an end-to-end encrypted channel that cloudflared
    /// (and Cloudflare's edge) can't read. All-zero on servers that
    /// don't yet have a channel key (transitional).
    pub server_static_pub: [u8; 32],
    /// Git commit baked in at build time (40-char SHA, optionally
    /// suffixed with `-dirty`, or "unknown" for non-git builds).
    pub git_rev: String,
    /// PEM-encoded AMD ARK (Root Key) certificate. Empty if the server
    /// doesn't have the cert chain loaded (operator hasn't run the
    /// fetch-vcek-chain step). The browser's pir-attest-verify uses
    /// it (combined with `ask_pem` + `vcek_pem`) to chain-validate
    /// the SEV-SNP report's signature back to AMD's known root.
    pub ark_pem: Vec<u8>,
    /// PEM-encoded AMD ASK (SEV Signing Key) certificate, per
    /// SoC family (Milan / Genoa / Turin). Empty if not loaded.
    pub ask_pem: Vec<u8>,
    /// PEM-encoded VCEK (Versioned Chip Endorsement Key) certificate
    /// for THIS chip + TCB. Empty if not loaded. The chip ID + TCB
    /// in the SNP report determine the AMD KDS URL the operator
    /// fetched this from.
    pub vcek_pem: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct BatchResult {
    pub level: u8,
    pub round_id: u16,
    /// Per-group: list of results. Same structure as request keys.
    pub results: Vec<Vec<Vec<u8>>>,
}

#[derive(Clone, Debug)]
pub enum Response {
    Pong,
    Info(ServerInfo),
    /// Legacy catalog: encoded with the DB V2 entries only.
    DbCatalog(DatabaseCatalog),
    /// Schema-aware catalog with every entry.
    DbCatalogV2(DatabaseCatalog),
    DbProof(DatabaseProofBundle),
    DbProofV2(DatabaseProofBundle),
    Attest(AttestResult),
    AttestV3(AttestV3Result),
    /// Server's reply to `Request::Handshake`. Carries the per-session
    /// X25519 ephemeral pubkey. After this exchange both sides have the
    /// same session key derived via `pir_channel`'s ECDH+HKDF.
    Handshake(HandshakeResult),
    HandshakeV2(HandshakeV2Result),
    /// Server's reply to `Request::Announce`. Body is the raw bytes of
    /// `pir_identity::AnnouncementBundle::encode()` — the wire format
    /// is opaque to this enum so a future bundle version bump doesn't
    /// require touching the protocol layer.
    Announce(Vec<u8>),
    IndexBatch(BatchResult),
    ChunkBatch(BatchResult),
    BucketMerkleSibBatch(BatchResult),
    Error(String),
    HarmonyInfo(ServerInfo),
    HarmonyBatchResult(HarmonyBatchResult),
    OramLookupResult(OramLookupResult),
    OramLookupResultV3(OramLookupResult),
    /// Credits accepted: `gas_added` gas bought, `gas_balance` the
    /// connection's balance afterwards (negative only transiently, after an
    /// egress charge the balance did not cover).
    CreditOk {
        gas_added: u64,
        gas_balance: i64,
    },
    /// The API key was accepted: the connection is served unmetered.
    ApiKeyOk,
}

// ─── Encoding ───────────────────────────────────────────────────────────────

impl Request {
    pub fn encode(&self) -> Vec<u8> {
        let mut payload = Vec::new();
        match self {
            Request::Ping => {
                payload.push(REQ_PING);
            }
            Request::GetInfo => {
                payload.push(REQ_GET_INFO);
            }
            Request::GetDbCatalog => {
                payload.push(REQ_GET_DB_CATALOG);
            }
            Request::GetDbCatalogV2 => {
                payload.push(REQ_GET_DB_CATALOG_V2);
            }
            Request::GetDbProof { db_id } => {
                payload.push(REQ_GET_DB_PROOF);
                payload.push(*db_id);
            }
            Request::GetDbProofV2 { db_id } => {
                payload.push(REQ_GET_DB_PROOF_V2);
                payload.push(*db_id);
            }
            Request::Attest { nonce } => {
                payload.push(REQ_ATTEST);
                payload.extend_from_slice(nonce);
            }
            Request::AttestV3 { nonce } => {
                payload.push(REQ_ATTEST_V3);
                payload.extend_from_slice(nonce);
            }
            Request::Handshake {
                client_eph_pub,
                nonce,
            } => {
                payload.push(REQ_HANDSHAKE);
                payload.extend_from_slice(client_eph_pub);
                payload.extend_from_slice(nonce);
            }
            Request::HandshakeV2 {
                client_eph_pub,
                client_eph_kem_ek,
                ct_static,
                nonce,
            } => {
                pq::encode_handshake_v2_request(
                    &mut payload,
                    client_eph_pub,
                    client_eph_kem_ek,
                    ct_static,
                    nonce,
                );
            }
            Request::IndexBatch(q) => {
                payload.push(REQ_INDEX_BATCH);
                encode_batch_query(&mut payload, q);
            }
            Request::ChunkBatch(q) => {
                payload.push(REQ_CHUNK_BATCH);
                encode_batch_query(&mut payload, q);
            }
            Request::BucketMerkleSibBatch(q) => {
                payload.push(REQ_BUCKET_MERKLE_SIB_BATCH);
                encode_batch_query(&mut payload, q);
            }
            Request::HarmonyGetInfo => {
                payload.push(REQ_HARMONY_GET_INFO);
            }
            Request::HarmonyHints(h) => {
                payload.push(REQ_HARMONY_HINTS);
                payload.extend_from_slice(&h.prp_key);
                payload.push(h.prp_backend);
                payload.push(h.level);
                payload.push(h.group_ids.len() as u8);
                payload.extend_from_slice(&h.group_ids);
                // Trailing db_id byte: only appended when non-zero for backward compatibility.
                if h.db_id != 0 {
                    payload.push(h.db_id);
                }
            }
            Request::HarmonyHintsV2(h) => {
                payload.push(REQ_HARMONY_HINTS_V2);
                payload.push(0xFFu8); // level_sentinel: all levels
                payload.push(0x00u8); // reserved
                if h.db_id != 0 {
                    payload.push(h.db_id);
                }
            }
            Request::HarmonyHintsV2Half(h) => {
                payload.push(REQ_HARMONY_HINTS_V2_HALF);
                payload.extend_from_slice(&h.session_token);
                payload.push(h.side);
                if h.db_id != 0 {
                    payload.push(h.db_id);
                }
            }
            Request::HarmonyHints256(h) => {
                pq::encode_harmony_hint_request_256(&mut payload, h);
            }
            Request::HarmonyHintsV3(h) => {
                pq::encode_harmony_hint_request_v3(&mut payload, h);
            }
            Request::HarmonyHintsV3Half(h) => {
                pq::encode_harmony_hint_request_v3_half(&mut payload, h);
            }
            Request::HarmonyBatchQuery(q) => {
                payload.push(REQ_HARMONY_BATCH_QUERY);
                encode_harmony_batch_query(&mut payload, q);
            }
            Request::OramLookup(q) => {
                payload.push(REQ_ORAM_LOOKUP);
                encode_oram_lookup_request(&mut payload, q);
            }
            Request::OramLookupV3(q) => {
                payload.push(REQ_ORAM_LOOKUP_V2);
                encode_oram_lookup_request(&mut payload, q);
            }
            Request::Announce => {
                payload.push(REQ_ANNOUNCE);
            }
            Request::CreditPresent {
                kind,
                payload: body,
            } => {
                payload.push(REQ_CREDIT_PRESENT);
                payload.push(*kind);
                payload.extend_from_slice(&(body.len() as u32).to_le_bytes());
                payload.extend_from_slice(body);
            }
            Request::ApiKey { key } => {
                payload.push(REQ_API_KEY);
                payload.extend_from_slice(key);
            }
        }
        let mut msg = Vec::with_capacity(4 + payload.len());
        msg.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        msg.extend_from_slice(&payload);
        msg
    }

    pub fn decode(data: &[u8]) -> io::Result<Self> {
        if data.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "empty request"));
        }
        match data[0] {
            REQ_PING => Ok(Request::Ping),
            REQ_GET_INFO => Ok(Request::GetInfo),
            REQ_GET_DB_CATALOG => Ok(Request::GetDbCatalog),
            REQ_GET_DB_CATALOG_V2 => Ok(Request::GetDbCatalogV2),
            REQ_GET_DB_PROOF => {
                if data.len() != 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "db proof request must carry exactly one db_id byte",
                    ));
                }
                Ok(Request::GetDbProof { db_id: data[1] })
            }
            REQ_GET_DB_PROOF_V2 => {
                if data.len() != 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "db proof v2 request must carry exactly one db_id byte",
                    ));
                }
                Ok(Request::GetDbProofV2 { db_id: data[1] })
            }
            REQ_ATTEST => {
                if data.len() < 1 + 32 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "attest request must carry a 32-byte nonce",
                    ));
                }
                let mut nonce = [0u8; 32];
                nonce.copy_from_slice(&data[1..33]);
                Ok(Request::Attest { nonce })
            }
            REQ_ATTEST_V3 => {
                if data.len() != 1 + 32 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "attest v3 request must carry a 32-byte nonce",
                    ));
                }
                let mut nonce = [0u8; 32];
                nonce.copy_from_slice(&data[1..33]);
                Ok(Request::AttestV3 { nonce })
            }
            REQ_HANDSHAKE => {
                // Wire layout: [variant:1][client_eph_pub:32][nonce:32]
                if data.len() < 1 + 32 + 32 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "handshake request must carry 32-byte client_eph_pub + 32-byte nonce",
                    ));
                }
                let mut client_eph_pub = [0u8; 32];
                client_eph_pub.copy_from_slice(&data[1..33]);
                let mut nonce = [0u8; 32];
                nonce.copy_from_slice(&data[33..65]);
                Ok(Request::Handshake {
                    client_eph_pub,
                    nonce,
                })
            }
            REQ_HANDSHAKE_V2 => pq::decode_handshake_v2_request(&data[1..]),
            REQ_INDEX_BATCH => {
                // INDEX groups must carry both cuckoo-position keys.
                let q = decode_batch_query(&data[1..], pir_core::params::INDEX_CUCKOO_NUM_HASHES)?;
                Ok(Request::IndexBatch(q))
            }
            REQ_CHUNK_BATCH => {
                let q = decode_batch_query(&data[1..], 0)?;
                Ok(Request::ChunkBatch(q))
            }
            REQ_BUCKET_MERKLE_SIB_BATCH => {
                let q = decode_batch_query(&data[1..], 0)?;
                Ok(Request::BucketMerkleSibBatch(q))
            }
            REQ_HARMONY_GET_INFO => Ok(Request::HarmonyGetInfo),
            REQ_HARMONY_HINTS => {
                let h = decode_harmony_hint_request(&data[1..])?;
                Ok(Request::HarmonyHints(h))
            }
            REQ_HARMONY_HINTS_V2 => {
                let h = decode_harmony_hint_request_v2(&data[1..])?;
                Ok(Request::HarmonyHintsV2(h))
            }
            REQ_HARMONY_HINTS_V2_HALF => {
                let h = decode_harmony_hint_request_v2_half(&data[1..])?;
                Ok(Request::HarmonyHintsV2Half(h))
            }
            REQ_HARMONY_HINTS_256 => {
                let h = pq::decode_harmony_hint_request_256(&data[1..])?;
                Ok(Request::HarmonyHints256(h))
            }
            REQ_HARMONY_HINTS_V3 => {
                let h = pq::decode_harmony_hint_request_v3(&data[1..])?;
                Ok(Request::HarmonyHintsV3(h))
            }
            REQ_HARMONY_HINTS_V3_HALF => {
                let h = pq::decode_harmony_hint_request_v3_half(&data[1..])?;
                Ok(Request::HarmonyHintsV3Half(h))
            }
            REQ_HARMONY_BATCH_QUERY => {
                let q = decode_harmony_batch_query(&data[1..])?;
                Ok(Request::HarmonyBatchQuery(q))
            }
            REQ_ORAM_LOOKUP => {
                let q = decode_oram_lookup_request(&data[1..])?;
                Ok(Request::OramLookup(q))
            }
            REQ_ORAM_LOOKUP_V2 => {
                let q = decode_oram_lookup_request_v3(&data[1..])?;
                Ok(Request::OramLookupV3(q))
            }
            REQ_ANNOUNCE => Ok(Request::Announce),
            REQ_CREDIT_PRESENT => {
                // [opcode][kind][len:u32 LE][payload]; exact length.
                const HEADER: usize = 1 + 1 + 4;
                if data.len() < HEADER {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "credit present request header too short",
                    ));
                }
                let kind = data[1];
                let len = u32::from_le_bytes(data[2..6].try_into().unwrap()) as usize;
                if len > MAX_CREDIT_PRESENT_PAYLOAD_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "credit present request: payload length above limit",
                    ));
                }
                if data.len() != HEADER + len {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "credit present request: payload length disagrees with buffer",
                    ));
                }
                Ok(Request::CreditPresent {
                    kind,
                    payload: data[HEADER..].to_vec(),
                })
            }
            REQ_API_KEY => {
                // [opcode][key bytes]; the key is the rest of the buffer.
                let key = &data[1..];
                if key.is_empty() || key.len() > MAX_API_KEY_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "API key request: key must be 1 to 128 bytes",
                    ));
                }
                Ok(Request::ApiKey { key: key.to_vec() })
            }
            v => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown request variant: 0x{:02x}", v),
            )),
        }
    }
}

impl Response {
    pub fn encode(&self) -> Vec<u8> {
        let mut payload = Vec::new();
        match self {
            Response::Pong => {
                payload.push(RESP_PONG);
            }
            Response::Info(info) => {
                payload.push(RESP_INFO);
                payload.extend_from_slice(&info.index_bins_per_table.to_le_bytes());
                payload.extend_from_slice(&info.chunk_bins_per_table.to_le_bytes());
                payload.push(info.index_k);
                payload.push(info.chunk_k);
                payload.extend_from_slice(&info.tag_seed.to_le_bytes());
                // v2 trailing fields (older clients stop after tag_seed).
                payload.extend_from_slice(&info.index_master_seed.to_le_bytes());
                payload.extend_from_slice(&info.chunk_master_seed.to_le_bytes());
                encode_anchor_ext(&mut payload, &info.anchor);
            }
            Response::DbCatalog(cat) => {
                payload.push(RESP_DB_CATALOG);
                encode_db_catalog(&mut payload, &cat.v2_only());
            }
            Response::DbCatalogV2(cat) => {
                payload.push(RESP_DB_CATALOG_V2);
                encode_db_catalog(&mut payload, cat);
            }
            Response::DbProof(bundle) => {
                payload.push(RESP_DB_PROOF);
                encode_db_proof_bundle(&mut payload, bundle, DATABASE_PROOF_BUNDLE_VERSION);
            }
            Response::DbProofV2(bundle) => {
                payload.push(RESP_DB_PROOF_V2);
                encode_db_proof_bundle(&mut payload, bundle, DATABASE_PROOF_BUNDLE_VERSION_V2);
            }
            Response::Attest(r) => {
                payload.push(RESP_ATTEST);
                encode_attest_result(&mut payload, r);
            }
            Response::AttestV3(r) => {
                payload.push(RESP_ATTEST_V3);
                pq::encode_attest_v3_result(&mut payload, r);
            }
            Response::Handshake(r) => {
                payload.push(RESP_HANDSHAKE);
                payload.extend_from_slice(&r.server_eph_pub);
            }
            Response::HandshakeV2(r) => {
                pq::encode_handshake_v2_result(&mut payload, r);
            }
            Response::Announce(bundle_bytes) => {
                payload.push(RESP_ANNOUNCE);
                payload.extend_from_slice(&(bundle_bytes.len() as u32).to_le_bytes());
                payload.extend_from_slice(bundle_bytes);
            }
            Response::IndexBatch(r) => {
                payload.push(RESP_INDEX_BATCH);
                encode_batch_result(&mut payload, r);
            }
            Response::ChunkBatch(r) => {
                payload.push(RESP_CHUNK_BATCH);
                encode_batch_result(&mut payload, r);
            }
            Response::BucketMerkleSibBatch(r) => {
                payload.push(RESP_BUCKET_MERKLE_SIB_BATCH);
                encode_batch_result(&mut payload, r);
            }
            Response::Error(msg) => {
                payload.push(RESP_ERROR);
                let bytes = msg.as_bytes();
                payload.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
                payload.extend_from_slice(bytes);
            }
            Response::HarmonyInfo(info) => {
                payload.push(RESP_HARMONY_INFO);
                payload.extend_from_slice(&info.index_bins_per_table.to_le_bytes());
                payload.extend_from_slice(&info.chunk_bins_per_table.to_le_bytes());
                payload.push(info.index_k);
                payload.push(info.chunk_k);
                payload.extend_from_slice(&info.tag_seed.to_le_bytes());
                // v2 trailing fields (older clients stop after tag_seed).
                payload.extend_from_slice(&info.index_master_seed.to_le_bytes());
                payload.extend_from_slice(&info.chunk_master_seed.to_le_bytes());
                encode_anchor_ext(&mut payload, &info.anchor);
            }
            Response::HarmonyBatchResult(r) => {
                payload.push(RESP_HARMONY_BATCH_QUERY);
                encode_harmony_batch_result(&mut payload, r);
            }
            Response::OramLookupResult(r) => {
                payload.push(RESP_ORAM_LOOKUP);
                encode_oram_lookup_result(&mut payload, r);
            }
            Response::OramLookupResultV3(r) => {
                payload.push(RESP_ORAM_LOOKUP_V2);
                encode_oram_lookup_result(&mut payload, r);
            }
            Response::CreditOk {
                gas_added,
                gas_balance,
            } => {
                payload.push(RESP_CREDIT_OK);
                payload.extend_from_slice(&gas_added.to_le_bytes());
                payload.extend_from_slice(&gas_balance.to_le_bytes());
            }
            Response::ApiKeyOk => {
                payload.push(RESP_API_KEY_OK);
            }
        }
        let mut msg = Vec::with_capacity(4 + payload.len());
        msg.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        msg.extend_from_slice(&payload);
        msg
    }

    pub fn decode(data: &[u8]) -> io::Result<Self> {
        if data.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "empty response"));
        }
        match data[0] {
            RESP_PONG => Ok(Response::Pong),
            RESP_INFO => {
                if data.len() < 19 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "info too short"));
                }
                // v2 trailing fields: index/chunk master seeds + anchor.
                // Absent (len == 19) when talking to a pre-ext server.
                let (index_master_seed, chunk_master_seed, anchor) = if data.len() >= 35 {
                    let ims = u64::from_le_bytes(data[19..27].try_into().unwrap());
                    let cms = u64::from_le_bytes(data[27..35].try_into().unwrap());
                    let mut pos = 36;
                    let anchor = if data.len() >= 36 {
                        decode_anchor_ext(data[35], data, &mut pos)?
                    } else {
                        None
                    };
                    (ims, cms, anchor)
                } else {
                    (0, 0, None)
                };
                Ok(Response::Info(ServerInfo {
                    index_bins_per_table: u32::from_le_bytes(data[1..5].try_into().unwrap()),
                    chunk_bins_per_table: u32::from_le_bytes(data[5..9].try_into().unwrap()),
                    index_k: data[9],
                    chunk_k: data[10],
                    tag_seed: u64::from_le_bytes(data[11..19].try_into().unwrap()),
                    index_master_seed,
                    chunk_master_seed,
                    anchor,
                }))
            }
            RESP_DB_CATALOG => {
                let cat = decode_db_catalog(&data[1..])?;
                Ok(Response::DbCatalog(cat))
            }
            RESP_DB_CATALOG_V2 => {
                let cat = decode_db_catalog(&data[1..])?;
                Ok(Response::DbCatalogV2(cat))
            }
            RESP_DB_PROOF => {
                let bundle = decode_db_proof_bundle(&data[1..], DATABASE_PROOF_BUNDLE_VERSION)?;
                Ok(Response::DbProof(bundle))
            }
            RESP_DB_PROOF_V2 => {
                let bundle = decode_db_proof_bundle(&data[1..], DATABASE_PROOF_BUNDLE_VERSION_V2)?;
                Ok(Response::DbProofV2(bundle))
            }
            RESP_ATTEST => {
                let r = decode_attest_result(&data[1..])?;
                Ok(Response::Attest(r))
            }
            RESP_ATTEST_V3 => {
                let r = pq::decode_attest_v3_result(&data[1..])?;
                Ok(Response::AttestV3(r))
            }
            RESP_HANDSHAKE => {
                if data.len() < 1 + 32 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "handshake response missing 32-byte server_eph_pub",
                    ));
                }
                let mut server_eph_pub = [0u8; 32];
                server_eph_pub.copy_from_slice(&data[1..33]);
                Ok(Response::Handshake(HandshakeResult { server_eph_pub }))
            }
            RESP_HANDSHAKE_V2 => pq::decode_handshake_v2_result(&data[1..]),
            RESP_ANNOUNCE => {
                if data.len() < 1 + 4 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "announce response missing 4-byte bundle length",
                    ));
                }
                let blen = u32::from_le_bytes(data[1..5].try_into().unwrap()) as usize;
                if 5 + blen > data.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "announce response: bundle length exceeds buffer",
                    ));
                }
                Ok(Response::Announce(data[5..5 + blen].to_vec()))
            }
            RESP_INDEX_BATCH => {
                let r = decode_batch_result(&data[1..])?;
                Ok(Response::IndexBatch(r))
            }
            RESP_CHUNK_BATCH => {
                let r = decode_batch_result(&data[1..])?;
                Ok(Response::ChunkBatch(r))
            }
            RESP_BUCKET_MERKLE_SIB_BATCH => {
                let r = decode_batch_result(&data[1..])?;
                Ok(Response::BucketMerkleSibBatch(r))
            }
            RESP_CREDIT_OK => {
                // [opcode][gas_added:u64 LE][gas_balance:i64 LE]; exact length.
                if data.len() != 1 + 8 + 8 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "credit ok response must be exactly 17 bytes",
                    ));
                }
                Ok(Response::CreditOk {
                    gas_added: u64::from_le_bytes(data[1..9].try_into().unwrap()),
                    gas_balance: i64::from_le_bytes(data[9..17].try_into().unwrap()),
                })
            }
            RESP_API_KEY_OK => {
                if data.len() != 1 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "API key ok response must be exactly 1 byte",
                    ));
                }
                Ok(Response::ApiKeyOk)
            }
            RESP_ERROR => {
                let len = u32::from_le_bytes(data[1..5].try_into().unwrap()) as usize;
                let msg = String::from_utf8_lossy(&data[5..5 + len]).to_string();
                Ok(Response::Error(msg))
            }
            RESP_HARMONY_INFO => {
                if data.len() < 19 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "harmony info too short",
                    ));
                }
                let (index_master_seed, chunk_master_seed, anchor) = if data.len() >= 35 {
                    let ims = u64::from_le_bytes(data[19..27].try_into().unwrap());
                    let cms = u64::from_le_bytes(data[27..35].try_into().unwrap());
                    let mut pos = 36;
                    let anchor = if data.len() >= 36 {
                        decode_anchor_ext(data[35], data, &mut pos)?
                    } else {
                        None
                    };
                    (ims, cms, anchor)
                } else {
                    (0, 0, None)
                };
                Ok(Response::HarmonyInfo(ServerInfo {
                    index_bins_per_table: u32::from_le_bytes(data[1..5].try_into().unwrap()),
                    chunk_bins_per_table: u32::from_le_bytes(data[5..9].try_into().unwrap()),
                    index_k: data[9],
                    chunk_k: data[10],
                    tag_seed: u64::from_le_bytes(data[11..19].try_into().unwrap()),
                    index_master_seed,
                    chunk_master_seed,
                    anchor,
                }))
            }
            RESP_HARMONY_BATCH_QUERY => {
                let r = decode_harmony_batch_result(&data[1..])?;
                Ok(Response::HarmonyBatchResult(r))
            }
            RESP_ORAM_LOOKUP => {
                let r = decode_oram_lookup_result(&data[1..])?;
                Ok(Response::OramLookupResult(r))
            }
            RESP_ORAM_LOOKUP_V2 => {
                let r = decode_oram_lookup_result(&data[1..])?;
                Ok(Response::OramLookupResultV3(r))
            }
            v => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown response variant: 0x{:02x}", v),
            )),
        }
    }
}

mod pq;
pub use pq::{
    AttestV3Result, HandshakeV2Result, HarmonyHintRequest256, HarmonyHintRequestV3,
    HarmonyHintRequestV3Half,
};

mod wire;
use wire::{
    decode_anchor_ext, decode_attest_result, decode_batch_query, decode_batch_result,
    decode_db_catalog, decode_db_proof_bundle, decode_harmony_batch_result,
    decode_harmony_hint_request, decode_harmony_hint_request_v2,
    decode_harmony_hint_request_v2_half, decode_oram_lookup_request, decode_oram_lookup_request_v3,
    decode_oram_lookup_result, encode_anchor_ext, encode_attest_result, encode_batch_query,
    encode_batch_result, encode_db_catalog, encode_db_proof_bundle, encode_harmony_batch_result,
    encode_oram_lookup_request, encode_oram_lookup_result,
};
pub use wire::{
    decode_harmony_batch_query, encode_harmony_batch_query, validate_dpf_key_bytes,
    MAX_DPF_DOMAIN_N, MIN_DPF_DOMAIN_N,
};

#[cfg(test)]
mod tests;
