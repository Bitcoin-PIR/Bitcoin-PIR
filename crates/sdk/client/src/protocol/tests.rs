use super::*;

/// Round-trip one full catalog entry through `decode_catalog`, mirroring
/// the server encoder's exact byte layout.
#[test]
fn decode_catalog_single_entry() {
    // 1 num_dbs + entry(1 db_id + 1 db_type + 1 name_len + 4 name + 29 fixed)
    let mut buf = vec![
        1u8, // num_dbs
        0u8, // db_id
        0u8, // db_type (full)
        4u8, // name_len
    ];
    buf.extend_from_slice(b"main");
    buf.extend_from_slice(&0u32.to_le_bytes()); // base_height
    buf.extend_from_slice(&900_000u32.to_le_bytes()); // height
    buf.extend_from_slice(&750_000u32.to_le_bytes()); // index_bins
    buf.extend_from_slice(&1_500_000u32.to_le_bytes()); // chunk_bins
    buf.push(75u8); // index_k
    buf.push(80u8); // chunk_k
    buf.extend_from_slice(&0xdead_beef_cafe_f00du64.to_le_bytes()); // tag_seed
    buf.push(17u8); // dpf_n_index
    buf.push(18u8); // dpf_n_chunk
    buf.push(1u8); // has_bucket_merkle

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
}

#[test]
fn decode_catalog_rejects_empty() {
    let err = decode_catalog(&[]).unwrap_err();
    assert!(matches!(err, PirError::Decode(_)));
}

/// Build the same well-formed single-entry catalog as
/// `decode_catalog_single_entry`, with caller-chosen geometry.
fn catalog_with_geometry(index_bins: u32, chunk_bins: u32, index_k: u8, chunk_k: u8) -> Vec<u8> {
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
    assert!(reject_error_response(&[RESP_DB_CATALOG], "query").is_ok());
}

// ─── Catalog fetch: schema-aware opcode with legacy fallback ────────────────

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
async fn catalog_request_uses_the_schema_aware_opcode() {
    let mut transport = ScriptedTransport::new(vec![catalog_reply(RESP_DB_CATALOG_V2)]);
    let mut rounds = Vec::new();
    let catalog = request_catalog(&mut transport, &mut rounds).await.unwrap();
    assert_eq!(catalog.databases.len(), 1);
    assert_eq!(transport.opcodes(), [REQ_GET_DB_CATALOG_V2]);
    assert_eq!(rounds.len(), 1);
    assert_eq!(rounds[0].0, 5);
}

/// A server that predates the schema-aware opcode answers `RESP_ERROR` and
/// keeps the connection; the legacy catalog is then all it can hold.
#[tokio::test]
async fn catalog_request_falls_back_on_a_server_without_the_new_opcode() {
    let mut transport = ScriptedTransport::new(vec![
        error_reply("unsupported request 0x16 for query role"),
        catalog_reply(RESP_DB_CATALOG),
    ]);
    let mut rounds = Vec::new();
    let catalog = request_catalog(&mut transport, &mut rounds).await.unwrap();
    assert_eq!(catalog.databases.len(), 1);
    assert_eq!(
        transport.opcodes(),
        [REQ_GET_DB_CATALOG_V2, REQ_GET_DB_CATALOG]
    );
    assert_eq!(rounds.len(), 2);
}

#[tokio::test]
async fn catalog_request_rejects_an_answer_to_the_other_opcode() {
    let rejected = [
        vec![catalog_reply(RESP_DB_CATALOG)],
        vec![error_reply("no"), catalog_reply(RESP_DB_CATALOG_V2)],
        vec![Vec::new()],
    ];
    for replies in rejected {
        let mut transport = ScriptedTransport::new(replies);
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
    }

    let mut transport = ScriptedTransport::new(vec![error_reply("no"), error_reply("still no")]);
    let error = request_catalog(&mut transport, &mut Vec::new())
        .await
        .unwrap_err();
    assert!(
        matches!(error, PirError::ServerError(ref text) if text.ends_with("still no")),
        "{error}"
    );
}

#[test]
fn a_key_batch_has_one_schema() {
    let v2 = ScriptKey::Hash160([1; 20]);
    let v3 = ScriptKey::Sha256([2; 32]);
    assert_eq!(batch_schema(&[]).unwrap(), DbSchema::V2);
    assert_eq!(batch_schema(&[v2, v2]).unwrap(), DbSchema::V2);
    assert_eq!(batch_schema(&[v3]).unwrap(), DbSchema::V3);
    for mixed in [[v2, v3], [v3, v2]] {
        assert!(matches!(
            batch_schema(&mixed),
            Err(PirError::InvalidScriptHash(_))
        ));
    }
}
