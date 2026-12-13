//! Exact bytes of the frames a client of a DB V3 database exchanges with a
//! server: catalog, info, database proof, Direct ORAM lookup, credits.
//! Each expected value is a literal, so a change to an encoder shows here.

use pir_core::cuckoo::HeaderAnchor;
use pir_core::seeds::{ChainAnchor, DeltaAnchor};
use pir_runtime_core::protocol::*;

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

/// `REQ_GET_DB_CATALOG_V2` answer of a server with one snapshot database.
const CATALOG_ONE: &str = "6000000016010000046d61696e00000000d3e40e00d11000009c2900004b50c04e1d6073029af70d0e010151114f1fa8d6ffe9dadac6e2632b39bf01000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1fd3e40e0002032008";

/// The same for a snapshot and a delta on top of it.
const CATALOG_TWO: &str = "ef00000016020000046d61696e00000000d3e40e0068cf0800249010004b50080706050403020114150101011364656c74615f3937363038335f393737303030d3e40e0068e80e0069cf0800259010004b500907060504030201141500014444333322221111888877776666555501a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1d3e40e004544333322221111898877776666555502a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1d3e40e00b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b268e80e0002032008032008";

fn decode_catalog(frame: &[u8]) -> DatabaseCatalog {
    match Response::decode(&frame[4..]).unwrap() {
        Response::DbCatalogV2(catalog) => catalog,
        other => panic!("not a catalog: {other:?}"),
    }
}

#[test]
fn catalog_request_and_response() {
    assert_eq!(Request::GetDbCatalogV2.encode(), [1, 0, 0, 0, 0x16]);
    assert!(matches!(
        Request::decode(&[0x16]).unwrap(),
        Request::GetDbCatalogV2
    ));

    let one = unhex(CATALOG_ONE);
    let catalog = decode_catalog(&one);
    assert_eq!(catalog.databases.len(), 1);
    let main = &catalog.databases[0];
    assert_eq!(
        (main.db_id, main.db_type, main.name.as_str()),
        (0, 0, "main")
    );
    assert_eq!((main.base_height, main.height), (0, 976_083));
    assert_eq!(
        (main.index_bins_per_table, main.chunk_bins_per_table),
        (4305, 10652)
    );
    assert_eq!((main.index_k, main.chunk_k), (75, 80));
    assert_eq!((main.dpf_n_index, main.dpf_n_chunk), (13, 14));
    assert!(main.has_bucket_merkle);
    assert_eq!(main.tag_seed, 0xf79a_0273_601d_4ec0);
    let mut block_hash = [0u8; 32];
    for (i, byte) in block_hash.iter_mut().enumerate() {
        *byte = i as u8;
    }
    assert_eq!(
        main.anchor,
        Some(HeaderAnchor::Snapshot(ChainAnchor {
            block_hash,
            block_height: 976_083,
        }))
    );
    assert_eq!(Response::DbCatalogV2(catalog).encode(), one);

    let two = unhex(CATALOG_TWO);
    let catalog = decode_catalog(&two);
    assert_eq!(catalog.databases.len(), 2);
    let delta = &catalog.databases[1];
    assert_eq!(
        (delta.db_id, delta.db_type, delta.name.as_str()),
        (1, 1, "delta_976083_977000")
    );
    assert_eq!((delta.base_height, delta.height), (976_083, 977_000));
    assert!(!delta.has_bucket_merkle);
    assert_eq!(delta.index_master_seed, 0x1111_2222_3333_4445);
    assert_eq!(delta.chunk_master_seed, 0x5555_6666_7777_8889);
    let snapshot = ChainAnchor {
        block_hash: [0xA1; 32],
        block_height: 976_083,
    };
    assert_eq!(
        delta.anchor,
        Some(HeaderAnchor::Delta(DeltaAnchor {
            from: snapshot,
            to: ChainAnchor {
                block_hash: [0xB2; 32],
                block_height: 977_000,
            },
        }))
    );
    assert_eq!(Response::DbCatalogV2(catalog).encode(), two);
}

/// The catalog ends in the schema block: its marker, then
/// `[schema 3][32-byte script key][8-byte tag]` per database.
#[test]
fn catalog_ends_in_the_schema_block() {
    assert!(CATALOG_ONE.ends_with("02032008"));
    assert!(CATALOG_TWO.ends_with("02032008032008"));
}

#[test]
fn info_responses() {
    let info = unhex("4800000001d11000009c2900004b50c04e1d6073029af751114f1fa8d6ffe9dadac6e2632b39bf01000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1fd3e40e00");
    let decoded = match Response::decode(&info[4..]).unwrap() {
        Response::Info(decoded) => decoded,
        other => panic!("not an info response: {other:?}"),
    };
    assert_eq!(decoded.index_master_seed, 0xe9ff_d6a8_1f4f_1151);
    assert_eq!(decoded.chunk_master_seed, 0xbf39_2b63_e2c6_dada);
    assert_eq!(Response::Info(decoded.clone()).encode(), info);
    let mut harmony = info;
    harmony[4] = 0x40;
    assert_eq!(Response::HarmonyInfo(decoded).encode(), harmony);
}

#[test]
fn database_proof_request_and_response() {
    assert_eq!(
        Request::GetDbProofV2 { db_id: 7 }.encode(),
        [2, 0, 0, 0, 0x0c, 7]
    );
    assert!(matches!(
        Request::decode(&[0x0c, 7]).unwrap(),
        Request::GetDbProofV2 { db_id: 7 }
    ));
    assert!(Request::decode(&[0x0c]).is_err());
    assert!(Request::decode(&[0x0c, 7, 0]).is_err());

    let bundle = DatabaseProofBundle {
        db_id: 7,
        build_evidence: vec![0xE0, 0xE1, 0xE2],
        root_bundle_payload: vec![0xB0, 0xB1],
        sev_snp_report: vec![0x50; 5],
        database_manifest_sha256: b"d\n".to_vec(),
        all_artifacts_manifest_sha256: b"a\n".to_vec(),
        server_db_manifest_toml: b"[manifest]\n".to_vec(),
    };
    let frame = Response::DbProofV2(bundle.clone()).encode();
    assert_eq!(
        hex::encode(&frame),
        "350000000c02000703000000e0e1e202000000b0b1050000005050505050020000\
         00640a02000000610a0b0000005b6d616e69666573745d0a"
    );
    match Response::decode(&frame[4..]).unwrap() {
        Response::DbProofV2(decoded) => assert_eq!(decoded, bundle),
        other => panic!("not a proof: {other:?}"),
    }
}

#[test]
fn oram_lookup_request_and_response() {
    let compact = OramLookupRequestV3::compact(1, vec![[0x11; 32], [0x22; 32]]);
    let frame = Request::OramLookupV3(compact).encode();
    let mut expected = vec![68, 0, 0, 0, 0x61, 1, 2, 0];
    expected.extend([0x11; 32]);
    expected.extend([0x22; 32]);
    assert_eq!(frame, expected);

    let padded = OramLookupRequestV3 {
        db_id: 0,
        script_hashes: vec![[0x33; 32], [0; 32]],
        slot_present: vec![true, false],
    };
    let frame = Request::OramLookupV3(padded.clone()).encode();
    let mut expected = vec![72, 0, 0, 0, 0x61, 0, 0xff, 0xff, 2, 0, 1, 0];
    expected.extend([0x33; 32]);
    expected.extend([0; 32]);
    assert_eq!(frame, expected);
    match Request::decode(&frame[4..]).unwrap() {
        Request::OramLookupV3(decoded) => {
            assert_eq!(decoded.db_id, 0);
            assert_eq!(decoded.script_hashes, padded.script_hashes);
            assert_eq!(decoded.slot_present, padded.slot_present);
        }
        other => panic!("not an ORAM lookup: {other:?}"),
    }
    // One byte short or long of two 32-byte keys.
    assert!(Request::decode(&frame[4..frame.len() - 1]).is_err());
    let mut long = frame[4..].to_vec();
    long.push(0);
    assert!(Request::decode(&long).is_err());

    let result = OramLookupResult {
        db_id: 1,
        items: vec![
            OramLookupItem {
                found: true,
                whale: false,
                start_chunk_id: 0x0102_0304,
                num_chunks: 1,
                raw_chunk_data: vec![0xC0; 4],
            },
            OramLookupItem {
                found: true,
                whale: true,
                start_chunk_id: 9,
                num_chunks: 0,
                raw_chunk_data: Vec::new(),
            },
            OramLookupItem {
                found: false,
                whale: false,
                start_chunk_id: 0,
                num_chunks: 0,
                raw_chunk_data: Vec::new(),
            },
        ],
        trailing_padding_bytes: 3,
    };
    let frame = Response::OramLookupResultV3(result).encode();
    assert_eq!(hex::encode(&frame), "290000006101030001040302010104000000c0c0c0c00309000000000000000000000000000000000000000000");
}

#[test]
fn credit_and_error_responses() {
    assert_eq!(
        hex::encode(
            Response::CreditOk {
                gas_added: 72_000,
                gas_balance: -5,
            }
            .encode()
        ),
        "11000000124019010000000000fbffffffffffffff"
    );
    assert_eq!(Response::ApiKeyOk.encode(), [1, 0, 0, 0, 0x13]);
    assert_eq!(Response::Pong.encode(), [1, 0, 0, 0, 0x00]);
    assert_eq!(
        Response::Error("no".into()).encode(),
        [7, 0, 0, 0, 0xff, 2, 0, 0, 0, b'n', b'o']
    );
    let present = Request::CreditPresent {
        kind: 1,
        payload: b"cashuB".to_vec(),
    }
    .encode();
    assert_eq!(hex::encode(present), "0c000000120106000000636173687542");
    assert_eq!(
        Request::ApiKey {
            key: b"k1".to_vec()
        }
        .encode(),
        [3, 0, 0, 0, 0x13, b'k', b'1']
    );
}
