//! Parity tests between `bitcoin` (Rust) and `web/src/hash.ts` (TypeScript) for
//! BIP-360 P2MR (`OP_2 <32-byte Merkle root>`, `bc1z...`) and SegWit v2–v16 Bech32m addresses.

use bitcoin::address::NetworkUnchecked;
use bitcoin::hashes::{hash160, sha256, Hash};
use bitcoin::{Address, Network, ScriptBuf, WitnessProgram, WitnessVersion};
use std::str::FromStr;

struct P2mrVector {
    name: &'static str,
    merkle_root_hex: &'static str,
    address: &'static str,
    spk_hex: &'static str,
    hash160_hex: &'static str,
    sha256_hex: &'static str,
    bad_bech32_v1_addr: &'static str,
    testnet_addr: &'static str,
}

const P2MR_VECTORS: &[P2mrVector] = &[
    P2mrVector {
        name: "zero",
        merkle_root_hex: "0000000000000000000000000000000000000000000000000000000000000000",
        address: "bc1zqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqfaekas",
        spk_hex: "52200000000000000000000000000000000000000000000000000000000000000000",
        hash160_hex: "061b858da678d6e82ccfdf2a7368d143c6a92c24",
        sha256_hex: "379bfa9706fc3e3b0dbe80ff6615a46c781ca7124daf93e513c0f77f5bb12257",
        bad_bech32_v1_addr: "bc1zqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqupf6cj",
        testnet_addr: "tb1zqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq740e8l",
    },
    P2mrVector {
        name: "seq",
        merkle_root_hex: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        address: "bc1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sqfj5af",
        spk_hex: "5220000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        hash160_hex: "5fd52de14e9db51b41aae7cf92dc219f09652bb8",
        sha256_hex: "63b4a8e982c9719835da6096d4cf74ff5baae4fddbc3a44137b6453f8480aa43",
        bad_bech32_v1_addr: "bc1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0s44zcct",
        testnet_addr: "tb1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0shpym8x",
    },
    P2mrVector {
        name: "ab",
        merkle_root_hex: "abababababababababababababababababababababababababababababababab",
        address: "bc1z4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w4sn5lxde",
        spk_hex: "5220abababababababababababababababababababababababababababababababab",
        hash160_hex: "f8ae11d4eec418333f8d2999bbf9988b617ee62c",
        sha256_hex: "f1dd72fd4e0a20fae50f4af0dfe1e1de2df8de9d21fdfe79745c415bc9ebd79c",
        bad_bech32_v1_addr: "bc1z4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w4sxg02gm",
        testnet_addr: "tb1z4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w4syuffhk",
    },
];

const SEGWIT_V2_TO_V16_VECTORS: &[(u8, char, &str, &str)] = &[
    (
        2,
        'z',
        "bc1zyg3jgffxyu5zj23t9skjutesxyerxdp4xcmnswf68v7r603lgpqstc65l6",
        "522022232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f4041",
    ),
    (
        3,
        'r',
        "bc1rxv6r2d3h8qun5weu85lr7szpgfp5g32x7j2k9j",
        "5314333435363738393a3b3c3d3e3f40414243444546",
    ),
    (
        4,
        'y',
        "bc1yg3z5v36gf99yknzdfe84q52j2d2924jhtpv45k6ut4097crpvf3seuyq4v",
        "54204445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60616263",
    ),
    (
        5,
        '9',
        "bc1924t9wkzetfd4ch27tasxzcnrv3jkvemgy6rqac",
        "551455565758595a5b5c5d5e5f606162636465666768",
    ),
    (
        6,
        'x',
        "bc1xvenks6t2ddkx6mn0wpchyum5w4m8w7re0fahclt707qgrq5rsjzsu2r88m",
        "5620666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485",
    ),
    (
        7,
        '8',
        "bc18wau8j7nm037huluqsxpg8py9s6rc3zv2zv75t6",
        "57147778797a7b7c7d7e7f808182838485868788898a",
    ),
    (
        8,
        'g',
        "bc1g3zyc4zuv3k8glyy3j2fef9vkj7vfnx5mnjwea8aq5x328f9956ns9r59x7",
        "582088898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7",
    ),
    (
        9,
        'f',
        "bc1fnxdfh8yan606pgdz5wj2tf484z5642av63njfm",
        "5914999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabac",
    ),
    (
        10,
        '2',
        "bc124246etdw47ctrv4nkj6mddachxath09ah6lupswzc0zvt3k8erysmc8zsj",
        "5a20aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9",
    ),
    (
        11,
        't',
        "bc1thw7tm04lcrqu9s7ychrv0jxfet9uenwwyd6mt8",
        "5b14bbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdce",
    ),
    (
        12,
        'v',
        "bc1venxuan7s68fd84x46mta3kw6m0wdmhklurs79clyuhnw068fat4s8xs4xt",
        "5c20cccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaeb",
    ),
    (
        13,
        'd',
        "bc1dmh0dlc8put37fe0xul5wn6htank7amls8zzugg",
        "5d14dddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0",
    ),
    (
        14,
        'w',
        "bc1wamhlpu0j7060tahhlrul47lulhl07qqpqgpsgpgxquyqjzstpsxs3dpqqg",
        "5e20eeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405060708090a0b0c0d",
    ),
    (
        15,
        '0',
        "bc10luqqzqsrqszsvpcgpy9qkrqdpc83qygjhgxfrv",
        "5f14ff000102030405060708090a0b0c0d0e0f101112",
    ),
    (
        16,
        's',
        "bc1szqg3yyc5z5tpwxqergd3c8g7ruszzg3rysjjvfeg9y4zktpd9chsjsydax",
        "6020101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
    ),
];

#[test]
fn bip360_p2mr_vectors_and_hashes_match_bitcoin_crate() {
    for v in P2MR_VECTORS {
        let root = hex::decode(v.merkle_root_hex).expect("valid root hex");
        let wp = WitnessProgram::new(WitnessVersion::V2, &root).expect("valid v2 witness program");
        let spk = ScriptBuf::new_witness_program(&wp);
        assert_eq!(
            hex::encode(spk.as_bytes()),
            v.spk_hex,
            "spk mismatch for {}",
            v.name
        );

        let addr = Address::from_script(&spk, Network::Bitcoin).expect("valid mainnet P2MR addr");
        assert_eq!(addr.to_string(), v.address, "addr mismatch for {}", v.name);

        let parsed = Address::<NetworkUnchecked>::from_str(v.address)
            .expect("parse P2MR addr")
            .require_network(Network::Bitcoin)
            .expect("mainnet network check");
        assert_eq!(
            parsed.script_pubkey(),
            spk,
            "roundtrip spk mismatch for {}",
            v.name
        );

        let h160 = hash160::Hash::hash(spk.as_bytes());
        assert_eq!(
            hex::encode(h160.to_byte_array()),
            v.hash160_hex,
            "HASH160 mismatch for {}",
            v.name
        );

        let s256 = sha256::Hash::hash(spk.as_bytes());
        assert_eq!(
            hex::encode(s256.to_byte_array()),
            v.sha256_hex,
            "SHA-256 mismatch for {}",
            v.name
        );
    }
}

#[test]
fn segwit_v2_to_v16_bech32m_roundtrip_matches_expected_vectors() {
    for &(version, version_char, expected_addr, expected_spk_hex) in SEGWIT_V2_TO_V16_VECTORS {
        let spk_bytes = hex::decode(expected_spk_hex).expect("valid spk hex");
        let prog_len = if version % 2 == 0 { 32 } else { 20 };
        assert_eq!(spk_bytes[0], 0x50 + version);
        assert_eq!(spk_bytes[1] as usize, prog_len);

        let wv = WitnessVersion::try_from(version).expect("valid witness version");
        let wp = WitnessProgram::new(wv, &spk_bytes[2..]).expect("valid witness program");
        let spk = ScriptBuf::new_witness_program(&wp);
        assert_eq!(hex::encode(spk.as_bytes()), expected_spk_hex);

        let addr = Address::from_script(&spk, Network::Bitcoin).expect("mainnet SegWit addr");
        let addr_str = addr.to_string();
        assert_eq!(addr_str, expected_addr, "v{version} addr mismatch");
        assert!(
            addr_str.starts_with(&format!("bc1{version_char}")),
            "v{version} addr {addr_str} missing prefix bc1{version_char}"
        );

        let parsed = Address::<NetworkUnchecked>::from_str(&addr_str)
            .expect("parse SegWit v2..v16")
            .require_network(Network::Bitcoin)
            .expect("require mainnet");
        assert_eq!(parsed.script_pubkey(), spk);
    }
}

#[test]
fn p2mr_rejects_bech32_v1_checksum_and_testnet_network() {
    for v in P2MR_VECTORS {
        assert!(
            Address::<NetworkUnchecked>::from_str(v.bad_bech32_v1_addr).is_err(),
            "P2MR {} with Bech32-v1 checksum must fail",
            v.name
        );

        let testnet_parsed = Address::<NetworkUnchecked>::from_str(v.testnet_addr)
            .expect("valid testnet P2MR address syntax");
        assert!(
            testnet_parsed.require_network(Network::Bitcoin).is_err(),
            "testnet P2MR {} must not validate as mainnet",
            v.name
        );
    }
}
