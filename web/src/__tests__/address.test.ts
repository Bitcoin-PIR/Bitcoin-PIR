import { describe, it, expect } from 'vitest';
import { addressToScriptPubKey, scriptPubKeyToAddress } from '../hash.js';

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
});
