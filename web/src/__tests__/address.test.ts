import { describe, it, expect } from 'vitest';
import {
  addressToScriptPubKey,
  scriptPubKeyToAddress,
  scriptHash,
  sha256,
  hexToBytes,
  bytesToHex,
} from '../hash.js';

describe('addressToScriptPubKey and scriptPubKeyToAddress', () => {
  describe('valid mainnet addresses and scriptPubKeys', () => {
    const validVectors: Array<{ name: string; address: string; spk: string }> = [
      {
        name: 'P2PKH',
        address: '132F25rTsvBdp9JzLLBHP5mvGY66i1xdiM',
        spk: '76a914162c5ea71c0b23f5b9022ef047c4a86470a5b07088ac',
      },
      {
        name: 'P2PKH with leading zero bytes',
        address: '1111111111111111111114oLvT2',
        spk: '76a914000000000000000000000000000000000000000088ac',
      },
      {
        name: 'P2SH',
        address: '33iFwdLuRpW1uK1RTRqsoi8rR4NpDzk66k',
        spk: 'a914162c5ea71c0b23f5b9022ef047c4a86470a5b07087',
      },
      {
        name: 'SegWit v0 P2WPKH (20B)',
        address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
        spk: '0014751e76e8199196d454941c45d1b3a323f1433bd6',
      },
      {
        name: 'SegWit v0 P2WSH (32B)',
        address: 'bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3',
        spk: '00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262',
      },
      {
        name: 'SegWit v1 P2TR (32B)',
        address: 'bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0',
        spk: '512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
      },
      {
        name: 'SegWit v1 P2A (2B)',
        address: 'bc1pfeessrawgf',
        spk: '51024e73',
      },
      {
        name: 'SegWit v1 max length (40B)',
        address: 'bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y',
        spk: '5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6',
      },
      {
        name: 'SegWit v2 (16B)',
        address: 'bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs',
        spk: '5210751e76e8199196d454941c45d1b3a323',
      },
      {
        name: 'SegWit v16 min length (2B)',
        address: 'bc1sw50qgdz25j',
        spk: '6002751e',
      },
    ];

    it.each(validVectors)('converts $name bidirectionally', ({ address, spk }) => {
      expect(addressToScriptPubKey(address)).toBe(spk);
      expect(scriptPubKeyToAddress(spk)).toBe(address);
    });

    it('accepts all-uppercase Bech32/Bech32m and surrounding whitespace', () => {
      expect(addressToScriptPubKey('  BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4  ')).toBe(
        '0014751e76e8199196d454941c45d1b3a323f1433bd6',
      );
      expect(addressToScriptPubKey(' BC1PFEESSRAWGF ')).toBe('51024e73');
    });

    it('accepts uppercase scriptPubKey hex', () => {
      expect(scriptPubKeyToAddress('51024E73')).toBe('bc1pfeessrawgf');
      expect(
        scriptPubKeyToAddress('76A914162C5EA71C0B23F5B9022EF047C4A86470A5B07088AC'),
      ).toBe('132F25rTsvBdp9JzLLBHP5mvGY66i1xdiM');
    });

    it('round-trips a 32-byte SegWit v2 (P2MR-style Merkle root) output', () => {
      const spk = '5220' + 'ab'.repeat(32);
      const addr = scriptPubKeyToAddress(spk);
      expect(addr).not.toBeNull();
      expect(addr!.startsWith('bc1z')).toBe(true);
      expect(addressToScriptPubKey(addr!)).toBe(spk);
    });
  });

  describe('invalid and malformed address rejection', () => {
    const invalidAddresses: Array<{ name: string; address: string }> = [
      { name: 'empty string', address: '' },
      { name: 'whitespace only', address: '   ' },
      { name: 'mixed-case Bech32 v0', address: 'Bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4' },
      { name: 'mixed-case Bech32 payload', address: 'BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7Kv8f3t4' },
      { name: 'mixed-case Bech32m', address: 'bc1Pfeessrawgf' },
      { name: 'Bech32m longer than 90 chars', address: 'bc1p' + 'q'.repeat(87) },
      {
        name: 'v0 encoded with Bech32m checksum',
        address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh',
      },
      {
        name: 'v1 encoded with Bech32 checksum',
        address: 'bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7k7grplx',
      },
      {
        name: 'v16 encoded with Bech32 checksum',
        address: 'bc1sw50qa3jx3s',
      },
      {
        name: 'witness version > 16',
        address: 'bc130xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqynjegk',
      },
      {
        name: 'invalid v0 program length (16B)',
        address: 'BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P',
      },
      { name: 'program shorter than 2 bytes', address: 'bc1gmk9yu' },
      { name: 'zero-padding > 4 bits', address: 'bc1pw5dgrnzv' },
      {
        name: 'non-zero padding in 5-to-8 conversion',
        address: 'bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav',
      },
      {
        name: 'testnet Bech32 HRP',
        address: 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx',
      },
      {
        name: 'testnet Bech32m HRP',
        address: 'tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c',
      },
      { name: 'corrupted Base58Check checksum', address: '132F25rTsvBdp9JzLLBHP5mvGY66i1xdiN' },
      { name: 'unsupported Base58Check version prefix (testnet)', address: 'mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn' },
      { name: 'oversized Base58 string', address: '1'.repeat(55) },
    ];

    it.each(invalidAddresses)('rejects $name', ({ address }) => {
      expect(addressToScriptPubKey(address)).toBeNull();
    });
  });

  describe('invalid and non-address scriptPubKey rejection', () => {
    const invalidSpks: Array<{ name: string; spk: string }> = [
      { name: 'empty string', spk: '' },
      { name: 'odd-length hex', spk: '51024e7' },
      { name: 'non-hex characters', spk: '5102zzzz' },
      { name: 'OP_RETURN output', spk: '6a04deadbeef' },
      { name: 'v0 with 2-byte program', spk: '00024e73' },
      { name: 'v0 with 16-byte program', spk: '0010751e76e8199196d454941c45d1b3a323' },
      { name: 'witness program shorter than 2 bytes', spk: '510100' },
      { name: 'witness program longer than 40 bytes', spk: '5129' + '00'.repeat(41) },
      { name: 'non-minimal OP_PUSHDATA1 witness push', spk: '514c20' + '11'.repeat(32) },
      { name: 'data push 0x01 instead of OP_1 (0x51)', spk: '01020000' },
      { name: 'trailing bytes after witness program', spk: '51024e7300' },
    ];

    it.each(invalidSpks)('rejects $name', ({ spk }) => {
      expect(scriptPubKeyToAddress(spk)).toBeNull();
    });
  });

  describe('BIP-360 P2MR (SegWit v2) and SegWit v2-v16 parity', () => {
    const p2mrVectors = [
      {
        name: 'zero',
        address: 'bc1zqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqfaekas',
        spk: '52200000000000000000000000000000000000000000000000000000000000000000',
        hash160: '061b858da678d6e82ccfdf2a7368d143c6a92c24',
        sha256: '379bfa9706fc3e3b0dbe80ff6615a46c781ca7124daf93e513c0f77f5bb12257',
        badBech32V1: 'bc1zqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqupf6cj',
        testnetAddr: 'tb1zqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq740e8l',
      },
      {
        name: 'seq',
        address: 'bc1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sqfj5af',
        spk: '5220000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
        hash160: '5fd52de14e9db51b41aae7cf92dc219f09652bb8',
        sha256: '63b4a8e982c9719835da6096d4cf74ff5baae4fddbc3a44137b6453f8480aa43',
        badBech32V1: 'bc1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0s44zcct',
        testnetAddr: 'tb1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0shpym8x',
      },
      {
        name: 'ab',
        address: 'bc1z4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w4sn5lxde',
        spk: '5220abababababababababababababababababababababababababababababababab',
        hash160: 'f8ae11d4eec418333f8d2999bbf9988b617ee62c',
        sha256: 'f1dd72fd4e0a20fae50f4af0dfe1e1de2df8de9d21fdfe79745c415bc9ebd79c',
        badBech32V1: 'bc1z4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w4sxg02gm',
        testnetAddr: 'tb1z4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w4syuffhk',
      },
    ];

    it.each(p2mrVectors)(
      'matches Rust bitcoin crate P2MR address, spk, HASH160 and SHA256 ($name)',
      ({ address, spk, hash160: expectedH160, sha256: expectedS256 }) => {
        expect(addressToScriptPubKey(address)).toBe(spk);
        expect(scriptPubKeyToAddress(spk)).toBe(address);
        const spkBytes = hexToBytes(spk);
        expect(bytesToHex(scriptHash(spkBytes))).toBe(expectedH160);
        expect(bytesToHex(sha256(spkBytes))).toBe(expectedS256);
      },
    );

    const segwitV2ToV16Vectors: Array<{ version: number; char: string; address: string; spk: string }> = [
      {
        version: 2,
        char: 'z',
        address: 'bc1zyg3jgffxyu5zj23t9skjutesxyerxdp4xcmnswf68v7r603lgpqstc65l6',
        spk: '522022232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f4041',
      },
      {
        version: 3,
        char: 'r',
        address: 'bc1rxv6r2d3h8qun5weu85lr7szpgfp5g32x7j2k9j',
        spk: '5314333435363738393a3b3c3d3e3f40414243444546',
      },
      {
        version: 4,
        char: 'y',
        address: 'bc1yg3z5v36gf99yknzdfe84q52j2d2924jhtpv45k6ut4097crpvf3seuyq4v',
        spk: '54204445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60616263',
      },
      {
        version: 5,
        char: '9',
        address: 'bc1924t9wkzetfd4ch27tasxzcnrv3jkvemgy6rqac',
        spk: '551455565758595a5b5c5d5e5f606162636465666768',
      },
      {
        version: 6,
        char: 'x',
        address: 'bc1xvenks6t2ddkx6mn0wpchyum5w4m8w7re0fahclt707qgrq5rsjzsu2r88m',
        spk: '5620666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485',
      },
      {
        version: 7,
        char: '8',
        address: 'bc18wau8j7nm037huluqsxpg8py9s6rc3zv2zv75t6',
        spk: '57147778797a7b7c7d7e7f808182838485868788898a',
      },
      {
        version: 8,
        char: 'g',
        address: 'bc1g3zyc4zuv3k8glyy3j2fef9vkj7vfnx5mnjwea8aq5x328f9956ns9r59x7',
        spk: '582088898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7',
      },
      {
        version: 9,
        char: 'f',
        address: 'bc1fnxdfh8yan606pgdz5wj2tf484z5642av63njfm',
        spk: '5914999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabac',
      },
      {
        version: 10,
        char: '2',
        address: 'bc124246etdw47ctrv4nkj6mddachxath09ah6lupswzc0zvt3k8erysmc8zsj',
        spk: '5a20aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9',
      },
      {
        version: 11,
        char: 't',
        address: 'bc1thw7tm04lcrqu9s7ychrv0jxfet9uenwwyd6mt8',
        spk: '5b14bbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdce',
      },
      {
        version: 12,
        char: 'v',
        address: 'bc1venxuan7s68fd84x46mta3kw6m0wdmhklurs79clyuhnw068fat4s8xs4xt',
        spk: '5c20cccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaeb',
      },
      {
        version: 13,
        char: 'd',
        address: 'bc1dmh0dlc8put37fe0xul5wn6htank7amls8zzugg',
        spk: '5d14dddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0',
      },
      {
        version: 14,
        char: 'w',
        address: 'bc1wamhlpu0j7060tahhlrul47lulhl07qqpqgpsgpgxquyqjzstpsxs3dpqqg',
        spk: '5e20eeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405060708090a0b0c0d',
      },
      {
        version: 15,
        char: '0',
        address: 'bc10luqqzqsrqszsvpcgpy9qkrqdpc83qygjhgxfrv',
        spk: '5f14ff000102030405060708090a0b0c0d0e0f101112',
      },
      {
        version: 16,
        char: 's',
        address: 'bc1szqg3yyc5z5tpwxqergd3c8g7ruszzg3rysjjvfeg9y4zktpd9chsjsydax',
        spk: '6020101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f',
      },
    ];

    it.each(segwitV2ToV16Vectors)(
      'round-trips SegWit v$version (bc1$char) Bech32m',
      ({ version, char, address, spk }) => {
        expect(address.startsWith(`bc1${char}`)).toBe(true);
        expect(spk.startsWith((0x50 + version).toString(16))).toBe(true);
        expect(addressToScriptPubKey(address)).toBe(spk);
        expect(scriptPubKeyToAddress(spk)).toBe(address);
      },
    );

    it('rejects P2MR with Bech32-v1 checksum, testnet HRP, mixed case, and out-of-bounds v2 lengths', () => {
      for (const v of p2mrVectors) {
        expect(addressToScriptPubKey(v.badBech32V1)).toBeNull();
        expect(addressToScriptPubKey(v.testnetAddr)).toBeNull();
      }
      expect(addressToScriptPubKey('Bc1zqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqfaekas')).toBeNull();
      expect(scriptPubKeyToAddress('520100')).toBeNull();
      expect(scriptPubKeyToAddress('5229' + '00'.repeat(41))).toBeNull();
    });
  });
});
