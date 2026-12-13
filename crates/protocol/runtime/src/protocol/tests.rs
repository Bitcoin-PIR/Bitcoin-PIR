#[cfg(test)]
mod attest_wire_tests {
    use crate::protocol::*;

    #[test]
    fn harmony_v2_full_accepts_only_canonical_two_or_three_byte_bodies() {
        for (db_id, expected_body_len) in [(0, 2usize), (7, 3usize)] {
            let request = Request::HarmonyHintsV2(HarmonyHintRequestV2 { db_id });
            let encoded = request.encode();
            assert_eq!(encoded.len(), 4 + 1 + expected_body_len);
            match Request::decode(&encoded[4..]).unwrap() {
                Request::HarmonyHintsV2(decoded) => assert_eq!(decoded.db_id, db_id),
                _ => panic!("wrong request variant"),
            }
        }

        for invalid in [
            vec![REQ_HARMONY_HINTS_V2],
            vec![REQ_HARMONY_HINTS_V2, 0xff],
            vec![REQ_HARMONY_HINTS_V2, 0xff, 1],
            vec![REQ_HARMONY_HINTS_V2, 0xff, 0, 0],
            vec![REQ_HARMONY_HINTS_V2, 0xff, 0, 7, 8],
        ] {
            assert_eq!(
                Request::decode(&invalid).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn harmony_v2_half_accepts_only_canonical_17_or_18_byte_bodies() {
        for (db_id, expected_body_len) in [(0, 17usize), (7, 18usize)] {
            let request = Request::HarmonyHintsV2Half(HarmonyHintRequestV2Half {
                session_token: [0xA5; 16],
                side: 1,
                db_id,
            });
            let encoded = request.encode();
            assert_eq!(encoded.len(), 4 + 1 + expected_body_len);
            match Request::decode(&encoded[4..]).unwrap() {
                Request::HarmonyHintsV2Half(decoded) => {
                    assert_eq!(decoded.session_token, [0xA5; 16]);
                    assert_eq!(decoded.side, 1);
                    assert_eq!(decoded.db_id, db_id);
                }
                _ => panic!("wrong request variant"),
            }
        }

        for body_len in [0usize, 16, 19, 20] {
            let mut encoded = vec![REQ_HARMONY_HINTS_V2_HALF];
            encoded.resize(1 + body_len, 1);
            assert_eq!(
                Request::decode(&encoded).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn harmony_v2_half_rejects_zero_token_and_redundant_zero_db_id() {
        let mut zero_token = vec![REQ_HARMONY_HINTS_V2_HALF];
        zero_token.extend_from_slice(&[0; 16]);
        zero_token.push(0);
        assert_eq!(
            Request::decode(&zero_token).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let mut redundant_zero_db = vec![REQ_HARMONY_HINTS_V2_HALF];
        redundant_zero_db.extend_from_slice(&[1; 16]);
        redundant_zero_db.push(0);
        redundant_zero_db.push(0);
        assert_eq!(
            Request::decode(&redundant_zero_db).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn attest_request_roundtrip() {
        let nonce = [0xAAu8; 32];
        let req = Request::Attest { nonce };
        let encoded = req.encode();
        // [4B len LE][1B variant][32B nonce] = 4 + 33
        assert_eq!(encoded.len(), 4 + 33);
        let payload_len = u32::from_le_bytes(encoded[..4].try_into().unwrap()) as usize;
        assert_eq!(payload_len, 33);
        // skip the 4B length prefix when decoding the payload
        let decoded = Request::decode(&encoded[4..]).unwrap();
        match decoded {
            Request::Attest { nonce: n } => assert_eq!(n, nonce),
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn attest_request_truncated_nonce_fails() {
        // Missing the last byte of the nonce.
        let mut bad = vec![REQ_ATTEST];
        bad.extend_from_slice(&[0u8; 31]);
        let err = Request::decode(&bad).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    fn sample_entry(
        db_id: u8,
        anchor: Option<pir_core::cuckoo::HeaderAnchor>,
    ) -> DatabaseCatalogEntry {
        DatabaseCatalogEntry {
            db_id,
            db_type: 0,
            name: format!("db{}", db_id),
            base_height: 0,
            height: 850_000,
            index_bins_per_table: 1000,
            chunk_bins_per_table: 2000,
            index_k: 75,
            chunk_k: 80,
            tag_seed: 0xAABB_CCDD_EEFF_0011,
            dpf_n_index: 20,
            dpf_n_chunk: 21,
            has_bucket_merkle: true,
            index_master_seed: 0x1111_2222_3333_4444,
            chunk_master_seed: 0x5555_6666_7777_8888,
            anchor,
        }
    }

    #[test]
    fn db_catalog_roundtrip_snapshot_and_delta() {
        use pir_core::cuckoo::HeaderAnchor;
        use pir_core::seeds::{ChainAnchor, DeltaAnchor};
        let anchor = ChainAnchor {
            block_hash: [0x42; 32],
            block_height: 850_000,
        };
        let snap = HeaderAnchor::Snapshot(anchor);
        let delta = HeaderAnchor::Delta(DeltaAnchor {
            from: anchor,
            to: ChainAnchor {
                block_hash: [0x43; 32],
                block_height: 851_000,
            },
        });
        let cat = DatabaseCatalog {
            databases: vec![
                sample_entry(0, Some(snap)),
                sample_entry(1, Some(delta)),
                sample_entry(2, None),
            ],
        };
        let mut buf = Vec::new();
        encode_db_catalog(&mut buf, &cat);
        let decoded = decode_db_catalog(&buf).unwrap();
        assert_eq!(decoded.databases.len(), 3);
        // Seeds and anchors survive.
        assert_eq!(
            decoded.databases[0].index_master_seed,
            0x1111_2222_3333_4444
        );
        assert_eq!(
            decoded.databases[0].chunk_master_seed,
            0x5555_6666_7777_8888
        );
        assert_eq!(decoded.databases[0].anchor, Some(snap));
        assert_eq!(decoded.databases[1].anchor, Some(delta));
        // An entry without an anchor: seeds survive, anchor is None.
        assert_eq!(
            decoded.databases[2].index_master_seed,
            0x1111_2222_3333_4444
        );
        assert_eq!(decoded.databases[2].anchor, None);
    }

    /// The catalog ends in the schema block: its marker, then the DB V3
    /// tuple `[3][32][8]` per database. A catalog with another tuple, or
    /// without the block, lists databases this code does not read.
    #[test]
    fn db_catalog_schema_block_is_db_v3_only() {
        let cat = DatabaseCatalog {
            databases: vec![sample_entry(0, None), sample_entry(1, None)],
        };
        let mut buf = Vec::new();
        encode_db_catalog(&mut buf, &cat);
        assert!(buf.ends_with(&[0x02, 3, 32, 8, 3, 32, 8]));
        decode_db_catalog(&buf).unwrap();

        // The tuple of a database with 20-byte script keys.
        let len = buf.len();
        let mut v2_first = buf.clone();
        v2_first[len - 6..len - 3].copy_from_slice(&[2, 20, 8]);
        let err = decode_db_catalog(&v2_first).unwrap_err();
        assert!(
            err.to_string().contains("database 0 has schema tuple"),
            "{err}"
        );
        let mut v2_second = buf.clone();
        v2_second[len - 3..].copy_from_slice(&[2, 20, 8]);
        let err = decode_db_catalog(&v2_second).unwrap_err();
        assert!(
            err.to_string().contains("database 1 has schema tuple"),
            "{err}"
        );
        let mut invalid = buf.clone();
        *invalid.last_mut().unwrap() = 15;
        assert!(decode_db_catalog(&invalid).is_err());
        assert!(decode_db_catalog(&buf[..len - 1]).is_err());

        // No schema block at all: what a server of databases with 20-byte
        // script keys sends.
        let err = decode_db_catalog(&buf[..len - 7]).unwrap_err();
        assert!(err.to_string().contains("no schema block"), "{err}");
    }

    #[test]
    fn db_catalog_request_and_response_variants() {
        let cat = DatabaseCatalog {
            databases: vec![sample_entry(0, None), sample_entry(2, None)],
        };
        let full = Response::DbCatalogV2(cat).encode();
        assert_eq!(full[4], RESP_DB_CATALOG_V2);
        match Response::decode(&full[4..]).unwrap() {
            Response::DbCatalogV2(cat) => assert_eq!(
                cat.databases
                    .iter()
                    .map(|entry| entry.db_id)
                    .collect::<Vec<_>>(),
                [0, 2]
            ),
            _ => panic!("wrong response variant"),
        }

        let request = Request::GetDbCatalogV2.encode();
        assert_eq!(request, vec![1, 0, 0, 0, REQ_GET_DB_CATALOG_V2]);
        assert!(matches!(
            Request::decode(&request[4..]).unwrap(),
            Request::GetDbCatalogV2
        ));
    }

    #[test]
    fn db_catalog_without_seed_block_is_refused() {
        let mut buf = Vec::new();
        encode_db_catalog(
            &mut buf,
            &DatabaseCatalog {
                databases: vec![sample_entry(0, None)],
            },
        );
        // Cut everything from CATALOG_EXT_V1 on. One entry is
        // 1 num + (1+1+1+name + 28 + 1).
        let name_len = 3; // "db0"
        let entries_len = 1 + (1 + 1 + 1 + name_len + 4 + 4 + 4 + 4 + 1 + 1 + 8 + 1 + 1 + 1);
        assert_eq!(buf[entries_len], 0x01);
        let err = decode_db_catalog(&buf[..entries_len]).unwrap_err();
        assert!(err.to_string().contains("no seed block"), "{err}");
        assert!(decode_db_catalog(&buf[..entries_len - 1]).is_err());
    }

    /// The requests and responses of databases with 20-byte script keys
    /// (catalog `0x02`, proof bundle version 1 `0x0a`, Direct ORAM lookup
    /// `0x60`) and the OnionPIR Merkle sibling queries (`0x53`, `0x55`) are
    /// unknown variants.
    #[test]
    fn removed_requests_and_responses_are_unknown_variants() {
        for variant in [0x02u8, 0x0a, 0x53, 0x55, 0x60] {
            for body in [&[][..], &[0], &[0; 23], &[0; 64]] {
                let mut frame = vec![variant];
                frame.extend_from_slice(body);
                let err = Request::decode(&frame).unwrap_err();
                assert_eq!(
                    err.to_string(),
                    format!("unknown request variant: 0x{variant:02x}")
                );
            }
        }
        for variant in [0x02u8, 0x0a, 0x60] {
            let err = Response::decode(&[variant, 0, 0, 0]).unwrap_err();
            assert_eq!(
                err.to_string(),
                format!("unknown response variant: 0x{variant:02x}")
            );
        }
    }

    #[test]
    fn db_proof_request_and_response_roundtrip() {
        let bundle = DatabaseProofBundle {
            db_id: 9,
            build_evidence: b"evidence".to_vec(),
            root_bundle_payload: b"rootbundle".to_vec(),
            sev_snp_report: b"report".to_vec(),
            database_manifest_sha256: b"dbmanifest".to_vec(),
            all_artifacts_manifest_sha256: b"allmanifest".to_vec(),
            server_db_manifest_toml: b"manifest toml".to_vec(),
        };
        let req = Request::GetDbProofV2 { db_id: 9 };
        let encoded = req.encode();
        assert_eq!(encoded, vec![2, 0, 0, 0, REQ_GET_DB_PROOF_V2, 9]);
        assert!(matches!(
            Request::decode(&encoded[4..]).unwrap(),
            Request::GetDbProofV2 { db_id: 9 }
        ));
        let encoded = Response::DbProofV2(bundle.clone()).encode();
        assert_eq!(encoded[4], RESP_DB_PROOF_V2);
        match Response::decode(&encoded[4..]).unwrap() {
            Response::DbProofV2(decoded) => assert_eq!(decoded, bundle),
            other => panic!("wrong v2 response variant: {:?}", other),
        }
        // The bundle carries its version, 2, after the variant byte; a
        // bundle of version 1 is not decoded.
        assert_eq!(encoded[5..7], [2, 0]);
        let mut version_1 = encoded[4..].to_vec();
        version_1[1] = 1;
        let err = Response::decode(&version_1).unwrap_err();
        assert!(
            err.to_string()
                .contains("unsupported db proof bundle version: 1"),
            "{err}"
        );
    }

    #[test]
    fn server_info_v2_roundtrip() {
        use pir_core::cuckoo::HeaderAnchor;
        use pir_core::seeds::ChainAnchor;
        let info = ServerInfo {
            index_bins_per_table: 100,
            chunk_bins_per_table: 200,
            index_k: 75,
            chunk_k: 80,
            tag_seed: 0xCAFE_F00D,
            index_master_seed: 0x0123_4567_89AB_CDEF,
            chunk_master_seed: 0xFEDC_BA98_7654_3210,
            anchor: Some(HeaderAnchor::Snapshot(ChainAnchor {
                block_hash: [7; 32],
                block_height: 42,
            })),
        };
        let encoded = Response::Info(info.clone()).encode();
        match Response::decode(&encoded[4..]).unwrap() {
            Response::Info(d) => {
                assert_eq!(d.index_master_seed, info.index_master_seed);
                assert_eq!(d.chunk_master_seed, info.chunk_master_seed);
                assert_eq!(d.anchor, info.anchor);
                assert_eq!(d.tag_seed, info.tag_seed);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn oram_lookup_request_and_response_roundtrip() {
        let req = OramLookupRequestV3::compact(
            7,
            vec![
                [0x11; pir_core::params::SCRIPT_HASH_V3_SIZE],
                [0x22; pir_core::params::SCRIPT_HASH_V3_SIZE],
            ],
        );
        let encoded = Request::OramLookupV3(req.clone()).encode();
        assert_eq!(encoded[4], REQ_ORAM_LOOKUP_V2);
        match Request::decode(&encoded[4..]).unwrap() {
            Request::OramLookupV3(decoded) => {
                assert_eq!(decoded.db_id, req.db_id);
                assert_eq!(decoded.script_hashes, req.script_hashes);
                assert_eq!(decoded.slot_present, vec![true, true]);
            }
            other => panic!("wrong variant: {:?}", other),
        }

        let result = OramLookupResult {
            db_id: 7,
            items: vec![
                OramLookupItem {
                    found: true,
                    whale: false,
                    start_chunk_id: 42,
                    num_chunks: 2,
                    raw_chunk_data: vec![0xAA; 2 * pir_core::params::CHUNK_SIZE],
                },
                OramLookupItem {
                    found: false,
                    whale: false,
                    start_chunk_id: 0,
                    num_chunks: 0,
                    raw_chunk_data: Vec::new(),
                },
            ],
            trailing_padding_bytes: 0,
        };
        let encoded = Response::OramLookupResultV3(result.clone()).encode();
        assert_eq!(encoded[4], RESP_ORAM_LOOKUP_V2);
        match Response::decode(&encoded[4..]).unwrap() {
            Response::OramLookupResultV3(decoded) => assert_eq!(decoded, result),
            other => panic!("wrong variant: {:?}", other),
        }
    }

    #[test]
    fn oram_lookup_empty_slots_roundtrip_and_other_key_widths_are_rejected() {
        let req = OramLookupRequestV3 {
            db_id: 2,
            script_hashes: vec![[0x11; 32], [0; 32], [0x22; 32]],
            slot_present: vec![true, false, true],
        };
        let encoded = Request::OramLookupV3(req.clone()).encode();
        assert_eq!(encoded[4], REQ_ORAM_LOOKUP_V2);
        match Request::decode(&encoded[4..]).unwrap() {
            Request::OramLookupV3(decoded) => {
                assert_eq!(decoded.db_id, 2);
                assert_eq!(decoded.script_hashes, req.script_hashes);
                assert_eq!(decoded.slot_present, req.slot_present);
            }
            other => panic!("wrong variant: {other:?}"),
        }
        // The same body under the variant of 20-byte keys is not a request.
        let mut wrong_schema = encoded[4..].to_vec();
        wrong_schema[0] = 0x60;
        assert!(Request::decode(&wrong_schema).is_err());
        // Nor are 20-byte keys under this variant: two of them are 40 bytes,
        // neither one nor two 32-byte keys.
        let mut short_keys = vec![REQ_ORAM_LOOKUP_V2, 2, 2, 0];
        short_keys.extend_from_slice(&[0x11; 40]);
        let err = Request::decode(&short_keys).unwrap_err();
        assert!(
            err.to_string().contains("truncated ORAM scripthash list"),
            "{err}"
        );
        let mut one_short_key = vec![REQ_ORAM_LOOKUP_V2, 2, 1, 0];
        one_short_key.extend_from_slice(&[0x11; 20]);
        assert!(Request::decode(&one_short_key).is_err());

        let result = OramLookupResult {
            db_id: 2,
            items: Vec::new(),
            trailing_padding_bytes: 0,
        };
        let encoded = Response::OramLookupResultV3(result.clone()).encode();
        assert_eq!(encoded[4], RESP_ORAM_LOOKUP_V2);
        match Response::decode(&encoded[4..]).unwrap() {
            Response::OramLookupResultV3(decoded) => assert_eq!(decoded, result),
            other => panic!("wrong variant: {other:?}"),
        }
    }

    #[test]
    fn oram_lookup_response_trailing_padding_is_ignored() {
        let padded = OramLookupResult {
            db_id: 7,
            items: vec![OramLookupItem {
                found: true,
                whale: false,
                start_chunk_id: 42,
                num_chunks: 1,
                raw_chunk_data: vec![0xAA; pir_core::params::CHUNK_SIZE],
            }],
            trailing_padding_bytes: 17,
        };
        let mut expected = padded.clone();
        expected.trailing_padding_bytes = 0;

        let encoded = Response::OramLookupResultV3(padded).encode();
        let payload_len = u32::from_le_bytes(encoded[0..4].try_into().unwrap()) as usize;
        assert_eq!(payload_len, encoded.len() - 4);
        assert_eq!(
            encoded.len(),
            Response::OramLookupResultV3(expected.clone())
                .encode()
                .len()
                + 17
        );

        match Response::decode(&encoded[4..]).unwrap() {
            Response::OramLookupResultV3(decoded) => assert_eq!(decoded, expected),
            other => panic!("wrong variant: {:?}", other),
        }
    }

    #[test]
    fn padded_oram_lookup_request_roundtrip() {
        let req = OramLookupRequestV3 {
            db_id: 8,
            script_hashes: vec![
                [0x11; pir_core::params::SCRIPT_HASH_V3_SIZE],
                [0x00; pir_core::params::SCRIPT_HASH_V3_SIZE],
                [0x22; pir_core::params::SCRIPT_HASH_V3_SIZE],
            ],
            slot_present: vec![true, false, true],
        };
        let encoded = Request::OramLookupV3(req.clone()).encode();
        assert_eq!(encoded[4], REQ_ORAM_LOOKUP_V2);
        assert_eq!(&encoded[6..8], &ORAM_LOOKUP_PADDED_MARKER.to_le_bytes());
        assert_eq!(&encoded[8..10], &3u16.to_le_bytes());
        assert_eq!(&encoded[10..13], &[1, 0, 1]);

        match Request::decode(&encoded[4..]).unwrap() {
            Request::OramLookupV3(decoded) => {
                assert_eq!(decoded.db_id, req.db_id);
                assert_eq!(decoded.script_hashes, req.script_hashes);
                assert_eq!(decoded.slot_present, req.slot_present);
                assert_eq!(decoded.present_count(), 2);
            }
            other => panic!("wrong variant: {:?}", other),
        }
    }

    #[test]
    fn oram_lookup_rejects_oversized_batch() {
        let mut payload = vec![REQ_ORAM_LOOKUP_V2, 0];
        payload.extend_from_slice(&((MAX_ORAM_LOOKUP_SCRIPTHASHES as u16 + 1).to_le_bytes()));
        let err = Request::decode(&payload).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("exceeds maximum"), "got: {}", err);
    }

    #[test]
    fn attest_response_roundtrip_with_sev_report() {
        let r = AttestResult {
            sev_snp_report: vec![0xCDu8; 1184],
            manifest_roots: vec![[0x11u8; 32], [0x22u8; 32]],
            binary_sha256: [0x33u8; 32],
            server_static_pub: [0x44u8; 32],
            git_rev: "deadbeef".to_string(),
            ark_pem: b"-----BEGIN ARK-----\nfakebytes\n-----END ARK-----\n".to_vec(),
            ask_pem: b"-----BEGIN ASK-----\nfakebytes\n-----END ASK-----\n".to_vec(),
            vcek_pem: b"-----BEGIN VCEK-----\nfakebytes\n-----END VCEK-----\n".to_vec(),
        };
        let encoded = Response::Attest(r.clone()).encode();
        let decoded = Response::decode(&encoded[4..]).unwrap();
        match decoded {
            Response::Attest(r2) => {
                assert_eq!(r2.sev_snp_report, r.sev_snp_report);
                assert_eq!(r2.manifest_roots, r.manifest_roots);
                assert_eq!(r2.binary_sha256, r.binary_sha256);
                assert_eq!(r2.server_static_pub, r.server_static_pub);
                assert_eq!(r2.git_rev, r.git_rev);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn attest_response_roundtrip_no_sev_report() {
        // Hetzner case: empty sev_snp_report, still has the rest.
        let r = AttestResult {
            sev_snp_report: vec![],
            manifest_roots: vec![[0u8; 32]],
            binary_sha256: [0xFFu8; 32],
            server_static_pub: [0u8; 32], // no channel key on this server yet
            git_rev: "unknown".to_string(),
            ark_pem: Vec::new(),
            ask_pem: Vec::new(),
            vcek_pem: Vec::new(),
        };
        let encoded = Response::Attest(r.clone()).encode();
        let decoded = Response::decode(&encoded[4..]).unwrap();
        match decoded {
            Response::Attest(r2) => {
                assert!(r2.sev_snp_report.is_empty());
                assert_eq!(r2.manifest_roots.len(), 1);
                assert_eq!(r2.server_static_pub, [0u8; 32]);
                assert_eq!(r2.git_rev, "unknown");
                assert!(r2.ark_pem.is_empty());
                assert!(r2.ask_pem.is_empty());
                assert!(r2.vcek_pem.is_empty());
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn attest_response_zero_dbs() {
        let r = AttestResult {
            sev_snp_report: vec![0u8; 50],
            manifest_roots: vec![],
            binary_sha256: [0xAAu8; 32],
            server_static_pub: [0xBBu8; 32],
            git_rev: "abc".into(),
            ark_pem: Vec::new(),
            ask_pem: Vec::new(),
            vcek_pem: vec![0xCCu8; 1500], // simulate ~1.5 KB VCEK PEM
        };
        let encoded = Response::Attest(r.clone()).encode();
        let decoded = Response::decode(&encoded[4..]).unwrap();
        match decoded {
            Response::Attest(r2) => {
                assert!(r2.manifest_roots.is_empty());
                assert_eq!(r2.sev_snp_report.len(), 50);
                assert_eq!(r2.server_static_pub, [0xBBu8; 32]);
                assert_eq!(r2.vcek_pem.len(), 1500);
                assert_eq!(r2.vcek_pem[0], 0xCC);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn attest_response_decoder_back_compat_no_cert_fields() {
        // Synthesise a wire payload that ends right after git_rev —
        // mimics what a V2-only server (pre-Slice-D.2) would emit.
        // The decoder should fill the cert fields with empty rather
        // than erroring with "truncated".
        let mut payload = Vec::new();
        payload.push(RESP_ATTEST);
        payload.extend_from_slice(&0u32.to_le_bytes()); // sev_snp_report len
        payload.push(0u8); // n_roots
        payload.extend_from_slice(&[0u8; 32]); // binary_sha256
        payload.extend_from_slice(&[0u8; 32]); // server_static_pub
        payload.extend_from_slice(&3u16.to_le_bytes()); // git_rev len
        payload.extend_from_slice(b"abc"); // git_rev
                                           // INTENTIONALLY no cert fields — pre-D.2 server behavior.

        let decoded = Response::decode(&payload).unwrap();
        match decoded {
            Response::Attest(r) => {
                assert_eq!(r.git_rev, "abc");
                assert!(r.ark_pem.is_empty(), "ark_pem should default empty");
                assert!(r.ask_pem.is_empty(), "ask_pem should default empty");
                assert!(r.vcek_pem.is_empty(), "vcek_pem should default empty");
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn attest_response_decoder_rejects_truncated_cert_length() {
        // Build a payload where the ark_pem length prefix starts but
        // is cut short mid-u32 — must error, not silently truncate.
        let mut payload = Vec::new();
        payload.push(RESP_ATTEST);
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.push(0u8);
        payload.extend_from_slice(&[0u8; 32]);
        payload.extend_from_slice(&[0u8; 32]);
        payload.extend_from_slice(&0u16.to_le_bytes());
        // Only 2 of the 4 length-prefix bytes for ark_pem.
        payload.extend_from_slice(&[0xCC, 0xDD]);

        let err = Response::decode(&payload).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(format!("{}", err).contains("ark_pem"), "got: {}", err);
    }

    // ─── Announce wire round-trips ──────────────────────────────────────

    #[test]
    fn announce_request_roundtrip() {
        let encoded = Request::Announce.encode();
        // [4B len LE][1B variant] = 5 bytes total.
        assert_eq!(encoded.len(), 5);
        assert_eq!(u32::from_le_bytes(encoded[..4].try_into().unwrap()), 1);
        let decoded = Request::decode(&encoded[4..]).unwrap();
        assert!(matches!(decoded, Request::Announce));
    }

    #[test]
    fn announce_response_roundtrip_arbitrary_bundle() {
        // The Response::Announce wraps the bundle bytes verbatim — it
        // doesn't decode them. So this test uses an arbitrary blob to
        // confirm the length-prefix framing is symmetric.
        let bundle_bytes = (0u8..200u8).collect::<Vec<u8>>();
        let encoded = Response::Announce(bundle_bytes.clone()).encode();
        let decoded = Response::decode(&encoded[4..]).unwrap();
        match decoded {
            Response::Announce(bytes) => assert_eq!(bytes, bundle_bytes),
            other => panic!("wrong variant: {:?}", other),
        }
    }

    #[test]
    fn announce_response_truncated_bundle_length_fails() {
        // [RESP_ANNOUNCE][len = 100][only 50 bytes of payload]
        let mut payload = vec![RESP_ANNOUNCE];
        payload.extend_from_slice(&100u32.to_le_bytes());
        payload.extend_from_slice(&[0u8; 50]);
        let err = Response::decode(&payload).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    // ─── Batch-query DoS guards (S1–S3) ─────────────────────────────────

    fn valid_key_bytes(n: u8) -> Vec<u8> {
        libdpf::Dpf::with_default_key().gen(1, n).0.to_bytes()
    }

    /// S2: an uncapped keys_per_group used to flow straight into the
    /// eval layer's fixed 8-slot bit array (OOB write).
    #[test]
    fn decode_batch_query_rejects_oversized_keys_per_group() {
        // [variant][2B round_id][1B num_groups = 1][1B keys_per_group = 200]
        let payload = vec![REQ_CHUNK_BATCH, 0, 0, 1, 200];
        let err = Request::decode(&payload).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("keys_per_group"), "got: {}", err);
    }

    /// S3: an INDEX batch group with fewer than INDEX_CUCKOO_NUM_HASHES
    /// keys used to panic at key_refs[1] in the handler.
    #[test]
    fn decode_index_batch_rejects_fewer_than_two_keys_per_group() {
        let key = valid_key_bytes(8);
        let mut payload = vec![REQ_INDEX_BATCH, 0, 0, 1, 1];
        payload.extend_from_slice(&(key.len() as u16).to_le_bytes());
        payload.extend_from_slice(&key);
        let err = Request::decode(&payload).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("below required"), "got: {}", err);
    }

    /// S1: a garbage key blob (declared domain n = 0) used to reach
    /// `DpfKey::from_bytes(..).expect(..)` in the handler.
    #[test]
    fn decode_batch_query_rejects_garbage_key_blob() {
        let mut payload = vec![REQ_CHUNK_BATCH, 0, 0, 1, 2];
        for _ in 0..2 {
            payload.extend_from_slice(&20u16.to_le_bytes());
            payload.extend_from_slice(&[0u8; 20]);
        }
        let err = Request::decode(&payload).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("bad DPF key"), "got: {}", err);
    }

    /// A key whose declared domain implies more bytes than supplied
    /// must be rejected (mirrors from_bytes' length check).
    #[test]
    fn decode_batch_query_rejects_truncated_key_for_domain() {
        // n = 20 needs 1+16+1+18×13+16 = 268 bytes; send only 30.
        let mut blob = vec![20u8];
        blob.extend_from_slice(&[0u8; 29]);
        let mut payload = vec![REQ_CHUNK_BATCH, 0, 0, 1, 1];
        payload.extend_from_slice(&(blob.len() as u16).to_le_bytes());
        payload.extend_from_slice(&blob);
        let err = Request::decode(&payload).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    /// What the real DPF client sends (2 keys per group, n = 20)
    /// must keep decoding unchanged.
    #[test]
    fn decode_batch_query_accepts_legitimate_index_batch() {
        let g: Vec<Vec<u8>> = vec![valid_key_bytes(20), valid_key_bytes(20)];
        let q = BatchQuery {
            level: 0,
            round_id: 0,
            db_id: 0,
            keys: vec![g.clone(); 3],
        };
        let encoded = Request::IndexBatch(q).encode();
        match Request::decode(&encoded[4..]).unwrap() {
            Request::IndexBatch(d) => {
                assert_eq!(d.keys.len(), 3);
                assert_eq!(d.keys[0], g);
            }
            other => panic!("wrong variant: {:?}", other),
        }
    }

    /// Merkle sibling batches legitimately carry 1 key per group — the
    /// INDEX-only minimum must not reject them.
    #[test]
    fn decode_sibling_batch_accepts_single_key_groups() {
        let q = BatchQuery {
            level: 0,
            round_id: 100,
            db_id: 0,
            keys: vec![vec![valid_key_bytes(14)]; 2],
        };
        let encoded = Request::BucketMerkleSibBatch(q).encode();
        assert!(matches!(
            Request::decode(&encoded[4..]).unwrap(),
            Request::BucketMerkleSibBatch(_)
        ));
    }

    /// An empty batch (0 groups) has nothing to process — stays accepted.
    #[test]
    fn decode_index_batch_accepts_empty_batch() {
        let payload = vec![REQ_INDEX_BATCH, 0, 0, 0, 0];
        assert!(matches!(
            Request::decode(&payload).unwrap(),
            Request::IndexBatch(_)
        ));
    }

    #[test]
    fn validate_dpf_key_bytes_bounds() {
        assert!(validate_dpf_key_bytes(&valid_key_bytes(MIN_DPF_DOMAIN_N)).is_ok());
        assert!(validate_dpf_key_bytes(&valid_key_bytes(MAX_DPF_DOMAIN_N)).is_ok());
        // Too short for any key.
        assert!(validate_dpf_key_bytes(&[0u8; 17]).is_err());
        // Domain below the libdpf structural minimum (n − 7 underflow).
        let mut k = valid_key_bytes(8);
        k[0] = MIN_DPF_DOMAIN_N - 1;
        assert!(validate_dpf_key_bytes(&k).is_err());
        // Domain above the cap.
        let mut k = valid_key_bytes(MAX_DPF_DOMAIN_N);
        k[0] = MAX_DPF_DOMAIN_N + 1;
        assert!(validate_dpf_key_bytes(&k).is_err());
    }

    #[test]
    fn announce_end_to_end_with_pir_identity() {
        use ed25519_dalek::SigningKey;
        // Build a real bundle the SDK client will parse.
        let op_sk = SigningKey::from_bytes(&[0x11u8; 32]);
        let id_sk = SigningKey::from_bytes(&[0x22u8; 32]);
        let cert = pir_identity::sign_identity_cert(
            &op_sk,
            "pir-test",
            id_sk.verifying_key().to_bytes(),
            0,
            0,
        );
        let manifest = pir_identity::sign_channel_manifest(
            &id_sk,
            "pir-test",
            [0xCCu8; 32],
            [0xAAu8; 32],
            "test-rev",
            vec![],
            1_700_000_000,
        );
        let bundle = pir_identity::AnnouncementBundle { cert, manifest };
        let encoded_bundle = bundle.encode();

        // Server-side: produce the RESP_ANNOUNCE wire bytes.
        let wire = Response::Announce(encoded_bundle.clone()).encode();

        // Client-side: decode the same wire. Bundle bytes round-trip.
        let parsed = Response::decode(&wire[4..]).unwrap();
        match parsed {
            Response::Announce(b) => {
                assert_eq!(b, encoded_bundle);
                // And the bundle itself decodes + verify_chain passes.
                let bundle2 = pir_identity::AnnouncementBundle::decode(&b).unwrap();
                bundle2.verify_chain().unwrap();
                assert_eq!(bundle2.cert.server_id, "pir-test");
            }
            other => panic!("expected Announce, got {:?}", other),
        }
    }
}

#[cfg(test)]
mod credit_wire_tests {
    use crate::protocol::*;

    #[test]
    fn api_key_round_trips_and_rejects_empty_or_oversized_keys() {
        let key = b"bpk_0123456789abcdef".to_vec();
        let encoded = Request::ApiKey { key: key.clone() }.encode();
        let mut expected = vec![REQ_API_KEY];
        expected.extend_from_slice(&key);
        assert_eq!(&encoded[4..], &expected[..]);
        assert!(matches!(
            Request::decode(&encoded[4..]).unwrap(),
            Request::ApiKey { key: got } if got == key
        ));
        assert!(Request::decode(&[REQ_API_KEY]).is_err());
        let mut oversized = vec![REQ_API_KEY];
        oversized.resize(1 + MAX_API_KEY_LEN + 1, b'a');
        assert!(Request::decode(&oversized).is_err());

        let ok = Response::ApiKeyOk.encode();
        assert_eq!(&ok[4..], &[RESP_API_KEY_OK]);
        assert!(matches!(
            Response::decode(&ok[4..]).unwrap(),
            Response::ApiKeyOk
        ));
        assert!(Response::decode(&[RESP_API_KEY_OK, 0]).is_err());
    }

    #[test]
    fn credit_present_round_trips_with_exact_length() {
        let payload = vec![0xaa; 300];
        let encoded = Request::CreditPresent {
            kind: 2,
            payload: payload.clone(),
        }
        .encode();
        let mut expected = vec![REQ_CREDIT_PRESENT, 2];
        expected.extend_from_slice(&300u32.to_le_bytes());
        expected.extend_from_slice(&payload);
        assert_eq!(&encoded[4..], &expected[..]);
        match Request::decode(&encoded[4..]).unwrap() {
            Request::CreditPresent { kind, payload: got } => {
                assert_eq!(kind, 2);
                assert_eq!(got, payload);
            }
            other => panic!("unexpected {other:?}"),
        }
        // An empty payload is structurally fine; the server rejects it.
        let empty = Request::CreditPresent {
            kind: 1,
            payload: Vec::new(),
        }
        .encode();
        assert!(matches!(
            Request::decode(&empty[4..]).unwrap(),
            Request::CreditPresent { kind: 1, payload } if payload.is_empty()
        ));
    }

    #[test]
    fn credit_present_rejects_short_oversized_and_disagreeing_lengths() {
        assert!(Request::decode(&[REQ_CREDIT_PRESENT, 1, 0, 0]).is_err());
        let mut oversized = vec![REQ_CREDIT_PRESENT, 1];
        oversized.extend_from_slice(&((MAX_CREDIT_PRESENT_PAYLOAD_LEN as u32) + 1).to_le_bytes());
        assert!(Request::decode(&oversized).is_err());
        let mut trailing = vec![REQ_CREDIT_PRESENT, 1];
        trailing.extend_from_slice(&2u32.to_le_bytes());
        trailing.extend_from_slice(&[9, 9, 9]);
        assert!(Request::decode(&trailing).is_err());
        let mut truncated = vec![REQ_CREDIT_PRESENT, 1];
        truncated.extend_from_slice(&2u32.to_le_bytes());
        truncated.push(9);
        assert!(Request::decode(&truncated).is_err());
    }

    #[test]
    fn credit_ok_round_trips_and_carries_negative_balances() {
        let encoded = Response::CreditOk {
            gas_added: 72_000,
            gas_balance: -1_500,
        }
        .encode();
        let mut expected = vec![RESP_CREDIT_OK];
        expected.extend_from_slice(&72_000u64.to_le_bytes());
        expected.extend_from_slice(&(-1_500i64).to_le_bytes());
        assert_eq!(&encoded[4..], &expected[..]);
        match Response::decode(&encoded[4..]).unwrap() {
            Response::CreditOk {
                gas_added,
                gas_balance,
            } => {
                assert_eq!(gas_added, 72_000);
                assert_eq!(gas_balance, -1_500);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(Response::decode(&encoded[4..encoded.len() - 1]).is_err());
        let mut longer = encoded[4..].to_vec();
        longer.push(0);
        assert!(Response::decode(&longer).is_err());
    }

    #[test]
    fn handshake_v2_and_attest_v3_roundtrip_and_length_checks() {
        let client_eph_pub = [0x11u8; 32];
        let client_eph_kem_ek = Box::new([0x22u8; pir_channel::MLKEM768_EK_LEN]);
        let ct_static = Box::new([0x33u8; pir_channel::MLKEM768_CT_LEN]);
        let nonce = [0x44u8; 32];

        let req = Request::HandshakeV2 {
            client_eph_pub,
            client_eph_kem_ek: client_eph_kem_ek.clone(),
            ct_static: ct_static.clone(),
            nonce,
        };
        let encoded_req = req.encode();
        match Request::decode(&encoded_req[4..]).unwrap() {
            Request::HandshakeV2 {
                client_eph_pub: p,
                client_eph_kem_ek: ek,
                ct_static: ct,
                nonce: n,
            } => {
                assert_eq!(p, client_eph_pub);
                assert_eq!(*ek, *client_eph_kem_ek);
                assert_eq!(*ct, *ct_static);
                assert_eq!(n, nonce);
            }
            other => panic!("unexpected req variant: {:?}", other),
        }
        assert!(Request::decode(&encoded_req[4..encoded_req.len() - 1]).is_err());

        let resp_hs = Response::HandshakeV2(HandshakeV2Result {
            server_eph_pub: [0x55u8; 32],
            ct_eph: Box::new([0x66u8; pir_channel::MLKEM768_CT_LEN]),
        });
        let encoded_hs = resp_hs.encode();
        match Response::decode(&encoded_hs[4..]).unwrap() {
            Response::HandshakeV2(h) => {
                assert_eq!(h.server_eph_pub, [0x55u8; 32]);
                assert_eq!(*h.ct_eph, [0x66u8; pir_channel::MLKEM768_CT_LEN]);
            }
            other => panic!("unexpected resp variant: {:?}", other),
        }
        assert!(Response::decode(&encoded_hs[4..encoded_hs.len() - 1]).is_err());

        let attest_req = Request::AttestV3 { nonce };
        let encoded_attest_req = attest_req.encode();
        match Request::decode(&encoded_attest_req[4..]).unwrap() {
            Request::AttestV3 { nonce: n } => assert_eq!(n, nonce),
            other => panic!("unexpected attest req variant: {:?}", other),
        }
        assert!(Request::decode(&[REQ_ATTEST_V3, 0u8]).is_err());

        let attest_v3 = AttestV3Result {
            sev_snp_report: vec![0xaa; 16],
            manifest_roots: vec![[0xbb; 32]],
            binary_sha256: [0xcc; 32],
            server_static_pub: [0xdd; 32],
            server_static_kem_ek: Box::new([0xee; pir_channel::MLKEM768_EK_LEN]),
            git_rev: "deadbeef".into(),
            ark_pem: b"ARK".to_vec(),
            ask_pem: b"ASK".to_vec(),
            vcek_pem: b"VCEK".to_vec(),
        };
        let encoded_attest_v3 = Response::AttestV3(attest_v3.clone()).encode();
        match Response::decode(&encoded_attest_v3[4..]).unwrap() {
            Response::AttestV3(dec) => {
                assert_eq!(dec.sev_snp_report, attest_v3.sev_snp_report);
                assert_eq!(dec.manifest_roots, attest_v3.manifest_roots);
                assert_eq!(dec.binary_sha256, attest_v3.binary_sha256);
                assert_eq!(dec.server_static_pub, attest_v3.server_static_pub);
                assert_eq!(*dec.server_static_kem_ek, *attest_v3.server_static_kem_ek);
                assert_eq!(dec.git_rev, attest_v3.git_rev);
                assert_eq!(dec.ark_pem, attest_v3.ark_pem);
                assert_eq!(dec.ask_pem, attest_v3.ask_pem);
                assert_eq!(dec.vcek_pem, attest_v3.vcek_pem);
            }
            other => panic!("unexpected attest v3 resp variant: {:?}", other),
        }
    }

    #[test]
    fn harmony_v3_and_256_requests_roundtrip_and_reject_malformed() {
        let req_256 = Request::HarmonyHints256(HarmonyHintRequest256 {
            prp_key: [0x5a; 32],
            prp_backend: 3,
            level: 10,
            group_ids: vec![0, 1, 2],
            db_id: 2,
        });
        let enc_256 = req_256.encode();
        assert_eq!(enc_256[4], REQ_HARMONY_HINTS_256);
        match Request::decode(&enc_256[4..]).unwrap() {
            Request::HarmonyHints256(dec) => {
                assert_eq!(dec.prp_key, [0x5a; 32]);
                assert_eq!(dec.prp_backend, 3);
                assert_eq!(dec.level, 10);
                assert_eq!(dec.group_ids, vec![0, 1, 2]);
                assert_eq!(dec.db_id, 2);
            }
            other => panic!("unexpected variant: {:?}", other),
        }

        // Reject truncated / zero trailing db_id / extra trailing bytes on 0x49.
        assert!(Request::decode(&[REQ_HARMONY_HINTS_256; 20]).is_err());
        let mut zero_db = enc_256[4..].to_vec();
        *zero_db.last_mut().unwrap() = 0;
        assert!(Request::decode(&zero_db).is_err());
        let mut extra = enc_256[4..].to_vec();
        extra.push(9);
        assert!(Request::decode(&extra).is_err());

        // V3 full hint request (db_id = 0 omits trailing byte).
        let req_v3 = Request::HarmonyHintsV3(HarmonyHintRequestV3 {
            level: 0xFF,
            reserved: 0x00,
            db_id: 0,
        });
        let enc_v3 = req_v3.encode();
        assert_eq!(&enc_v3[4..], &[REQ_HARMONY_HINTS_V3, 0xFF, 0x00]);
        match Request::decode(&enc_v3[4..]).unwrap() {
            Request::HarmonyHintsV3(dec) => assert_eq!(dec.db_id, 0),
            other => panic!("unexpected variant: {:?}", other),
        }
        assert!(Request::decode(&[REQ_HARMONY_HINTS_V3, 0xFE, 0x00]).is_err());
        assert!(Request::decode(&[REQ_HARMONY_HINTS_V3, 0xFF, 0x01]).is_err());
        assert!(Request::decode(&[REQ_HARMONY_HINTS_V3, 0xFF, 0x00, 0x00]).is_err());

        // V3 half-stream hint request.
        let req_v3_half = Request::HarmonyHintsV3Half(HarmonyHintRequestV3Half {
            side: 1,
            reserved: 0,
            session_token: [0x99; 16],
            db_id: 4,
        });
        let enc_v3_half = req_v3_half.encode();
        assert_eq!(enc_v3_half[4], REQ_HARMONY_HINTS_V3_HALF);
        match Request::decode(&enc_v3_half[4..]).unwrap() {
            Request::HarmonyHintsV3Half(dec) => {
                assert_eq!(dec.side, 1);
                assert_eq!(dec.session_token, [0x99; 16]);
                assert_eq!(dec.db_id, 4);
            }
            other => panic!("unexpected variant: {:?}", other),
        }
        assert!(Request::decode(&[REQ_HARMONY_HINTS_V3_HALF; 18]).is_err());
    }
}
