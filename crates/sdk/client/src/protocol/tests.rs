use super::*;

/// The extension blocks of a catalog of `entries` databases: zero seeds and
/// no anchor, then one `schema` record per database.
fn extension_blocks(entries: usize, schema: [u8; 3]) -> Vec<u8> {
    let mut out = vec![0x01];
    for _ in 0..entries {
        out.extend_from_slice(&[0u8; 17]);
    }
    out.push(0x02);
    for _ in 0..entries {
        out.extend_from_slice(&schema);
    }
    out
}

const DB_V3: [u8; 3] = [3, 32, 8];

/// Round-trip one full catalog entry through `decode_catalog`, mirroring
/// the server encoder's exact byte layout.
#[test]
fn decode_catalog_single_entry() {
    let mut buf = catalog_entries(750_000, 1_500_000, 75, 80);
    buf.push(0x01);
    buf.extend_from_slice(&0x1111_2222_3333_4444u64.to_le_bytes()); // index_master_seed
    buf.extend_from_slice(&0x5555_6666_7777_8888u64.to_le_bytes()); // chunk_master_seed
    buf.push(0); // no anchor
    buf.push(0x02);
    buf.extend_from_slice(&DB_V3);

    let catalog = decode_catalog(&buf).expect("decode");
    assert_eq!(catalog.databases.len(), 1);
    let db = &catalog.databases[0];
    assert_eq!(db.db_id, 0);
    assert!(matches!(db.kind, DatabaseKind::Full));
    assert_eq!(db.name, "main");
    assert_eq!(db.height, 900_000);
    assert_eq!(db.index_bins, 750_000);
    assert_eq!(db.chunk_bins, 1_500_000);
    assert_eq!(db.index_k, 75);
    assert_eq!(db.chunk_k, 80);
    assert_eq!(db.tag_seed, 0xdead_beef_cafe_f00d);
    assert!(db.has_bucket_merkle);
    assert_eq!(db.index_master_seed, 0x1111_2222_3333_4444);
    assert_eq!(db.chunk_master_seed, 0x5555_6666_7777_8888);
    assert_eq!(db.anchor_kind, 0);
}

/// A catalog entry is queried with 32-byte script hashes and 8-byte tags
/// only. An entry without a schema record, or with another one, fails the
/// decode: no layout is assumed for it.
#[test]
fn decode_catalog_requires_the_schema_record_of_every_entry() {
    let entries = catalog_entries(750_000, 1_500_000, 75, 80);
    let decode_error = |bytes: &[u8]| match decode_catalog(bytes) {
        Err(PirError::Decode(message)) => message,
        other => panic!("expected a decode error, got {other:?}"),
    };

    // No extension at all, and the seed block without the schema block.
    assert!(decode_error(&entries).contains("no schema extension"));
    let mut seeds_only = entries.clone();
    seeds_only.extend_from_slice(&extension_blocks(1, DB_V3)[..18]);
    assert!(decode_error(&seeds_only).contains("no schema extension"));

    // A record that is not (3, 32, 8).
    for record in [[2, 20, 8], [3, 20, 8], [3, 32, 16], [4, 32, 8], [0, 0, 0]] {
        let mut bytes = entries.clone();
        bytes.extend_from_slice(&extension_blocks(1, record));
        let message = decode_error(&bytes);
        assert!(message.contains("schema record"), "{record:?}: {message}");
    }

    // A schema block shorter than its entries.
    let mut truncated = entries.clone();
    truncated.extend_from_slice(&extension_blocks(1, DB_V3));
    truncated.pop();
    assert!(decode_error(&truncated).contains("truncated catalog schema extension"));

    // Two entries, the second with another record.
    let mut two = entries.clone();
    two[0] = 2;
    let mut second = entries[1..].to_vec();
    second[0] = 1; // db_id
    two.extend_from_slice(&second);
    let mut blocks = extension_blocks(2, DB_V3);
    let len = blocks.len();
    blocks[len - 3..].copy_from_slice(&[2, 20, 8]);
    let mut mixed = two.clone();
    mixed.extend_from_slice(&blocks);
    assert!(decode_error(&mixed).contains("DB 1"));
    two.extend_from_slice(&extension_blocks(2, DB_V3));
    assert_eq!(decode_catalog(&two).unwrap().databases.len(), 2);

    // A catalog that lists no database has nothing to describe.
    assert!(decode_catalog(&[0]).unwrap().databases.is_empty());
}

#[test]
fn decode_catalog_rejects_empty() {
    let err = decode_catalog(&[]).unwrap_err();
    assert!(matches!(err, PirError::Decode(_)));
}

/// The entry section of a single-entry catalog with caller-chosen geometry:
/// 1 num_dbs + entry(1 db_id + 1 db_type + 1 name_len + 4 name + 29 fixed).
fn catalog_entries(index_bins: u32, chunk_bins: u32, index_k: u8, chunk_k: u8) -> Vec<u8> {
    let mut buf = vec![
        1u8, // num_dbs
        0u8, // db_id
        0u8, // db_type (full)
        4u8, // name_len
    ];
    buf.extend_from_slice(b"main");
    buf.extend_from_slice(&0u32.to_le_bytes()); // base_height
    buf.extend_from_slice(&900_000u32.to_le_bytes()); // height
    buf.extend_from_slice(&index_bins.to_le_bytes());
    buf.extend_from_slice(&chunk_bins.to_le_bytes());
    buf.push(index_k);
    buf.push(chunk_k);
    buf.extend_from_slice(&0xdead_beef_cafe_f00du64.to_le_bytes()); // tag_seed
    buf.push(17u8); // dpf_n_index
    buf.push(18u8); // dpf_n_chunk
    buf.push(1u8); // has_bucket_merkle
    buf
}

/// A well-formed single-entry catalog with caller-chosen geometry.
fn catalog_with_geometry(index_bins: u32, chunk_bins: u32, index_k: u8, chunk_k: u8) -> Vec<u8> {
    let mut buf = catalog_entries(index_bins, chunk_bins, index_k, chunk_k);
    buf.extend_from_slice(&extension_blocks(1, DB_V3));
    buf
}

/// A malicious catalog advertising k < 3 must be rejected at decode
/// time: `derive_groups_3` / `derive_int_groups_3` rejection-sample
/// 3 *distinct* groups mod k, so k = 2 would otherwise pin the
/// client in an infinite 100 %-CPU loop on its first query.
#[test]
fn decode_catalog_rejects_k_below_pbc_minimum() {
    for (ik, ck) in [(2u8, 80u8), (75, 2), (0, 0), (1, 1)] {
        let err = decode_catalog(&catalog_with_geometry(750_000, 1_500_000, ik, ck)).unwrap_err();
        match err {
            PirError::Decode(msg) => assert!(
                msg.contains("k out of range"),
                "index_k={ik} chunk_k={ck}: unexpected message {msg:?}"
            ),
            other => panic!("index_k={ik} chunk_k={ck}: expected Decode, got {other:?}"),
        }
    }
    // k = 3 (the minimum) is accepted.
    decode_catalog(&catalog_with_geometry(750_000, 1_500_000, 3, 3)).expect("k = 3 is valid");
}

/// Zero bins would turn downstream cuckoo bin hashing (`h % bins`)
/// into a divide-by-zero panic — rejected at decode time.
#[test]
fn decode_catalog_rejects_zero_bins() {
    for (ib, cb) in [(0u32, 1_500_000u32), (750_000, 0), (0, 0)] {
        let err = decode_catalog(&catalog_with_geometry(ib, cb, 75, 80)).unwrap_err();
        match err {
            PirError::Decode(msg) => assert!(
                msg.contains("zero bins"),
                "index_bins={ib} chunk_bins={cb}: unexpected message {msg:?}"
            ),
            other => panic!("index_bins={ib} chunk_bins={cb}: expected Decode, got {other:?}"),
        }
    }
}

#[test]
fn decode_catalog_rejects_truncated_entry() {
    // num_dbs=1 but no entry bytes follow.
    let err = decode_catalog(&[1u8]).unwrap_err();
    assert!(matches!(err, PirError::Decode(_)));
}

#[test]
fn encode_request_layout() {
    let r = encode_request(0x02, b"hi");
    // [len=3 LE][variant][payload]
    assert_eq!(&r[..4], &3u32.to_le_bytes());
    assert_eq!(r[4], 0x02);
    assert_eq!(&r[5..], b"hi");
}

#[test]
fn reject_error_response_requires_canonical_exact_envelope() {
    let message = b"authorization required";
    let mut body = vec![RESP_ERROR];
    body.extend_from_slice(&(message.len() as u32).to_le_bytes());
    body.extend_from_slice(message);
    let error = reject_error_response(&body, "query").unwrap_err();
    assert!(
        matches!(error, PirError::ServerError(ref text) if text == "query: authorization required")
    );

    assert!(matches!(
        reject_error_response(&[RESP_ERROR, 1, 0, 0], "query"),
        Err(PirError::Decode(_))
    ));
    body.push(0);
    assert!(matches!(
        reject_error_response(&body, "query"),
        Err(PirError::Decode(_))
    ));
    assert!(reject_error_response(&[RESP_DB_CATALOG_V2], "query").is_ok());
}

// ─── Catalog fetch ──────────────────────────────────────────────────────────

/// Answers each request with the next scripted reply.
struct ScriptedTransport {
    replies: std::collections::VecDeque<Vec<u8>>,
    requests: Vec<Vec<u8>>,
}

impl ScriptedTransport {
    fn new(replies: Vec<Vec<u8>>) -> Self {
        Self {
            replies: replies.into(),
            requests: Vec::new(),
        }
    }

    fn opcodes(&self) -> Vec<u8> {
        self.requests.iter().map(|request| request[4]).collect()
    }
}

#[async_trait::async_trait]
impl PirTransport for ScriptedTransport {
    async fn send(&mut self, _data: Vec<u8>) -> PirResult<()> {
        unimplemented!()
    }

    async fn recv(&mut self) -> PirResult<Vec<u8>> {
        unimplemented!()
    }

    async fn roundtrip(&mut self, request: &[u8]) -> PirResult<Vec<u8>> {
        self.requests.push(request.to_vec());
        self.replies
            .pop_front()
            .ok_or_else(|| PirError::ServerError("no scripted reply".into()))
    }

    async fn close(&mut self) -> PirResult<()> {
        Ok(())
    }

    fn url(&self) -> &str {
        "scripted://catalog"
    }
}

fn catalog_reply(variant: u8) -> Vec<u8> {
    let mut reply = vec![variant];
    reply.extend_from_slice(&catalog_with_geometry(750_000, 1_500_000, 75, 80));
    reply
}

fn error_reply(message: &str) -> Vec<u8> {
    let mut reply = vec![RESP_ERROR];
    reply.extend_from_slice(&(message.len() as u32).to_le_bytes());
    reply.extend_from_slice(message.as_bytes());
    reply
}

#[tokio::test]
async fn catalog_request_sends_one_catalog_frame() {
    let mut transport = ScriptedTransport::new(vec![catalog_reply(RESP_DB_CATALOG_V2)]);
    let mut rounds = Vec::new();
    let catalog = request_catalog(&mut transport, &mut rounds).await.unwrap();
    assert_eq!(catalog.databases.len(), 1);
    assert_eq!(transport.opcodes(), [REQ_GET_DB_CATALOG_V2]);
    assert_eq!(transport.requests[0], [1, 0, 0, 0, 0x16]);
    assert_eq!(rounds.len(), 1);
    assert_eq!(rounds[0].0, 5);
}

/// A server error ends the fetch: no other catalog request follows, even
/// when the server would answer one.
#[tokio::test]
async fn catalog_request_does_not_retry_after_a_server_error() {
    let mut transport = ScriptedTransport::new(vec![
        error_reply("unsupported request 0x16 for query role"),
        catalog_reply(0x02),
    ]);
    let mut rounds = Vec::new();
    let error = request_catalog(&mut transport, &mut rounds)
        .await
        .unwrap_err();
    assert!(
        matches!(error, PirError::ServerError(ref text) if text.ends_with("for query role")),
        "{error}"
    );
    assert_eq!(transport.opcodes(), [REQ_GET_DB_CATALOG_V2]);
    assert_eq!(rounds.len(), 1);
}

#[tokio::test]
async fn catalog_request_rejects_an_answer_of_another_variant() {
    for reply in [catalog_reply(0x02), Vec::new()] {
        let mut transport = ScriptedTransport::new(vec![reply]);
        let error = request_catalog(&mut transport, &mut Vec::new())
            .await
            .unwrap_err();
        assert!(
            matches!(
                error,
                PirError::UnexpectedResponse { .. } | PirError::Protocol(_)
            ),
            "{error}"
        );
        assert_eq!(transport.opcodes(), [REQ_GET_DB_CATALOG_V2]);
    }
}

/// Every step of a plan must name a database of the catalog.
#[test]
fn a_sync_plan_must_name_catalog_databases() {
    let catalog = decode_catalog(&catalog_with_geometry(750_000, 1_500_000, 75, 80)).unwrap();
    let mut plan = pir_sdk::compute_sync_plan(&catalog, None).unwrap();
    validate_sync_plan(&catalog, &plan).unwrap();
    plan.steps[0].db_id = 9;
    assert!(matches!(
        validate_sync_plan(&catalog, &plan),
        Err(PirError::DatabaseNotFound(9))
    ));
}
