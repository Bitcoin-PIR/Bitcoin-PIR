import { beforeEach, describe, expect, it, vi } from 'vitest';

const sdk = vi.hoisted(() => ({
  hybridBridge: vi.fn(),
  classicalBridge: vi.fn(),
}));

vi.mock('../sdk-bridge.js', () => ({
  requireSdkWasm: () => ({
    WasmStandaloneSecureChannelV2: sdk.hybridBridge,
    WasmStandaloneSecureChannelV1: sdk.classicalBridge,
  }),
}));

import type { WasmAttestVerification } from '../sdk-bridge.js';
import {
  HYBRID_CHANNEL_REQUIRED,
  attestPreferringHybrid,
  deploymentBoundV1,
  openStandaloneSecureChannel,
  summariseAttestation,
} from '../verification.js';

const KEM_EK_LEN = 1184;

/** An attestation handle of a host without SEV-SNP. `kemEkFill` makes it a
 * hybrid one, with that byte repeated as its ML-KEM-768 key. */
function attestation(pubFill: number, kemEkFill?: number) {
  const handle = {
    sevStatus: 'noSevHost',
    serverStaticPub: new Uint8Array(32).fill(pubFill),
    serverStaticPubHex: pubFill.toString(16).padStart(2, '0').repeat(32),
    serverStaticKemEk: kemEkFill === undefined ? undefined : new Uint8Array(KEM_EK_LEN).fill(kemEkFill),
    binarySha256Hex: 'ab'.repeat(32),
    gitRev: 'test',
    launchMeasurementHex: '',
    manifestRootsHex: [],
    hasVcekChain: false,
    free: vi.fn(),
  };
  return handle as typeof handle & WasmAttestVerification;
}

function logger() {
  const lines: string[] = [];
  return { lines, log: (msg: string, level: string) => void lines.push(`${level}: ${msg}`) };
}

describe('summariseAttestation', () => {
  it('names the key exchange the attestation covers', () => {
    expect(summariseAttestation(attestation(1, 2), undefined, null).keyExchange).toBe('x25519-mlkem768');
    expect(summariseAttestation(attestation(1), undefined, null).keyExchange).toBe('x25519');
    // No channel key, no channel.
    const plaintext = summariseAttestation(attestation(0), undefined, null);
    expect(plaintext.state).toBe('plaintext');
    expect(plaintext.keyExchange).toBeUndefined();
  });

  it('reports a classical-only answer as a pin mismatch when the pin requires the hybrid channel', () => {
    const pin = { requireHybridChannel: true };
    expect(summariseAttestation(attestation(1, 2), pin, null)).toMatchObject({
      state: 'verified',
      pinStatus: 'match',
    });
    const classical = summariseAttestation(attestation(1), pin, null);
    expect(classical.state).toBe('mismatch');
    expect(classical.pinStatus).toBe('channel-mismatch');
    expect(classical.pinError).toContain('hybrid X25519 + ML-KEM-768 channel');
    // Without the flag the classical channel is accepted.
    expect(summariseAttestation(attestation(1), {}, null)).toMatchObject({ state: 'verified', pinStatus: 'match' });
  });
});

describe('deploymentBoundV1', () => {
  const pinnedSevSnp = { state: 'verified-vcek', pinStatus: 'match' } as const;

  it('accepts a verified operator identity', () => {
    expect(deploymentBoundV1({ state: 'verified' }, { state: 'verified', pinStatus: 'match' })).toBe(true);
  });

  it('accepts a server without an identity only on a pinned SEV-SNP report', () => {
    expect(deploymentBoundV1({ state: 'unconfigured' }, pinnedSevSnp)).toBe(true);
    expect(deploymentBoundV1({ state: 'unconfigured' }, { state: 'verified', pinStatus: 'match' })).toBe(false);
    expect(deploymentBoundV1({ state: 'unconfigured' }, { state: 'verified-vcek', pinStatus: 'no-pin' })).toBe(false);
    expect(deploymentBoundV1({ state: 'unconfigured' }, { state: 'verified-vcek', pinStatus: 'measurement-mismatch' })).toBe(false);
    expect(deploymentBoundV1({ state: 'unconfigured' }, { state: 'unattested' })).toBe(false);
  });

  it('rejects an identity that failed or was not checked, whatever the report', () => {
    for (const state of ['unverified', 'error', 'not-checked'] as const) {
      expect(deploymentBoundV1({ state }, pinnedSevSnp)).toBe(false);
    }
  });
});

describe('attestPreferringHybrid', () => {
  it('returns the hybrid attestation without asking for the classical one', async () => {
    const hybrid = attestation(1, 2);
    const client = { attestV3: vi.fn(async () => hybrid), attest: vi.fn() };
    expect(await attestPreferringHybrid(client, 'ORAM', logger().log)).toBe(hybrid);
    expect(client.attest).not.toHaveBeenCalled();
  });

  it('asks for the classical attestation when the server has no hybrid channel', async () => {
    const classical = attestation(1);
    const client = { attestV3: vi.fn(async () => undefined), attest: vi.fn(async () => classical) };
    const { lines, log } = logger();
    expect(await attestPreferringHybrid(client, 'ORAM', log)).toBe(classical);
    expect(lines).toEqual([]);
  });

  it('returns null and logs both failures', async () => {
    const client = {
      attestV3: vi.fn(async () => { throw new Error('v3 down'); }),
      attest: vi.fn(async () => { throw new Error('v1 down'); }),
    };
    const { lines, log } = logger();
    expect(await attestPreferringHybrid(client, 'ORAM', log)).toBeNull();
    expect(lines).toEqual(['error: ORAM attestV3 failed: v3 down', 'error: ORAM attest failed: v1 down']);
  });
});

describe('openStandaloneSecureChannel', () => {
  const frame = (tag: number) => Uint8Array.of(tag);

  function hybridBridge(att: WasmAttestVerification | undefined) {
    return {
      attestRequest: vi.fn(() => frame(0x15)),
      verifyAttestation: vi.fn(() => att),
      handshakeRequest: vi.fn(() => frame(0x14)),
      completeHandshake: vi.fn(),
      sealFrame: vi.fn(),
      openFrame: vi.fn(),
      free: vi.fn(),
    };
  }

  function classicalBridge(att: WasmAttestVerification) {
    return {
      attestRequest: vi.fn(() => frame(0x05)),
      verifyAttestation: vi.fn(() => att),
      handshakeRequest: vi.fn(() => frame(0x06)),
      completeHandshake: vi.fn(),
      sealFrame: vi.fn(),
      openFrame: vi.fn(),
      free: vi.fn(),
    };
  }

  /** A socket that answers each request frame with `[request tag, 0xff]`. */
  function socket() {
    const sent: number[] = [];
    return {
      sent,
      sendRaw: async (request: Uint8Array) => {
        sent.push(request[0]);
        return Uint8Array.of(request[0], 0xff);
      },
    };
  }

  beforeEach(() => {
    sdk.hybridBridge.mockReset();
    sdk.classicalBridge.mockReset();
  });

  it('opens the hybrid channel on a server that offers it', async () => {
    const att = attestation(0x11, 0xa1);
    const bridge = hybridBridge(att);
    sdk.hybridBridge.mockImplementation(function () { return bridge; });
    const { sent, sendRaw } = socket();
    const onAttested = vi.fn(() => {
      // The attestation is summarised before the handshake goes out.
      expect(sent).toEqual([0x15]);
    });

    const outcome = await openStandaloneSecureChannel(sendRaw, onAttested, logger().log, false);

    expect(outcome).toEqual({ att, channel: bridge, keyExchange: 'x25519-mlkem768' });
    expect(sent).toEqual([0x15, 0x14]);
    expect(onAttested).toHaveBeenCalledExactlyOnceWith(att);
    expect(bridge.handshakeRequest).toHaveBeenCalledExactlyOnceWith(att.serverStaticPub, att.serverStaticKemEk);
    expect(bridge.completeHandshake).toHaveBeenCalledExactlyOnceWith(Uint8Array.of(0x14, 0xff));
    expect(sdk.classicalBridge).not.toHaveBeenCalled();
    // The caller owns both.
    expect(bridge.free).not.toHaveBeenCalled();
    expect(att.free).not.toHaveBeenCalled();
  });

  it('hands over to the classical bridge on a server without the hybrid channel', async () => {
    const att = attestation(0x11);
    const first = hybridBridge(undefined);
    const second = classicalBridge(att);
    sdk.hybridBridge.mockImplementation(function () { return first; });
    sdk.classicalBridge.mockImplementation(function () { return second; });
    const { sent, sendRaw } = socket();

    const outcome = await openStandaloneSecureChannel(sendRaw, vi.fn(), logger().log, false);

    expect(outcome).toEqual({ att, channel: second, keyExchange: 'x25519' });
    // Same socket: hybrid attestation, classical attestation, classical handshake.
    expect(sent).toEqual([0x15, 0x05, 0x06]);
    expect(first.free).toHaveBeenCalledOnce();
    expect(first.handshakeRequest).not.toHaveBeenCalled();
    expect(second.completeHandshake).toHaveBeenCalledExactlyOnceWith(Uint8Array.of(0x06, 0xff), att.serverStaticPub);
    expect(second.free).not.toHaveBeenCalled();
  });

  it('leaves the socket in cleartext when the server has no channel key', async () => {
    const att = attestation(0);
    const first = hybridBridge(undefined);
    const second = classicalBridge(att);
    sdk.hybridBridge.mockImplementation(function () { return first; });
    sdk.classicalBridge.mockImplementation(function () { return second; });
    const { sent, sendRaw } = socket();
    const { lines, log } = logger();

    const outcome = await openStandaloneSecureChannel(sendRaw, vi.fn(), log, false);

    expect(outcome).toEqual({ att, channel: null });
    expect(sent).toEqual([0x15, 0x05]);
    expect(lines).toEqual(['info: channel left in cleartext: no channel key']);
    expect(second.free).toHaveBeenCalledOnce();
  });

  it('frees everything and throws when the handshake is refused', async () => {
    const att = attestation(0x11, 0xa1);
    const bridge = hybridBridge(att);
    bridge.completeHandshake.mockImplementation(() => { throw new Error('server rejected hybrid handshake'); });
    sdk.hybridBridge.mockImplementation(function () { return bridge; });

    await expect(openStandaloneSecureChannel(socket().sendRaw, vi.fn(), logger().log, false)).rejects.toThrow(
      'server rejected hybrid handshake',
    );
    expect(bridge.free).toHaveBeenCalledOnce();
    expect(att.free).toHaveBeenCalledOnce();
  });

  it('refuses a server without the hybrid channel when it is required, before any handshake', async () => {
    const att = attestation(0x11);
    const first = hybridBridge(undefined);
    const second = classicalBridge(att);
    sdk.hybridBridge.mockImplementation(function () { return first; });
    sdk.classicalBridge.mockImplementation(function () { return second; });
    const { sent, sendRaw } = socket();
    const onAttested = vi.fn();

    await expect(openStandaloneSecureChannel(sendRaw, onAttested, logger().log, true)).rejects.toThrow(
      HYBRID_CHANNEL_REQUIRED,
    );

    // The classical attestation is still reported; no handshake goes out.
    expect(onAttested).toHaveBeenCalledExactlyOnceWith(att);
    expect(sent).toEqual([0x15, 0x05]);
    expect(second.handshakeRequest).not.toHaveBeenCalled();
    expect(second.free).toHaveBeenCalledOnce();
    expect(att.free).toHaveBeenCalledOnce();
  });

  it('opens the hybrid channel when it is required and offered', async () => {
    const att = attestation(0x11, 0xa1);
    const bridge = hybridBridge(att);
    sdk.hybridBridge.mockImplementation(function () { return bridge; });

    const outcome = await openStandaloneSecureChannel(socket().sendRaw, vi.fn(), logger().log, true);

    expect(outcome.keyExchange).toBe('x25519-mlkem768');
  });
});
