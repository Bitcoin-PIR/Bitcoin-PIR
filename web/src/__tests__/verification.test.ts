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
  attestPair,
  attestPreferringHybrid,
  deploymentBoundV1,
  openStandaloneSecureChannel,
  summariseAttestation,
  type AttestingPairClient,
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

/** A two-server client whose servers answer the hybrid attestation with
 * `hybrid[idx]` (a handle, `undefined` for "no hybrid channel", or an error
 * to throw) and the classical one with `classical[idx]`. */
function pairClient(
  hybrid: [WasmAttestVerification | undefined | Error, WasmAttestVerification | undefined | Error],
  classical: [WasmAttestVerification, WasmAttestVerification] = [attestation(0x11), attestation(0x22)],
) {
  return {
    attestV3: vi.fn(async (idx: number) => {
      const answer = hybrid[idx];
      if (answer instanceof Error) throw answer;
      return answer;
    }),
    attest: vi.fn(async (idx: number) => classical[idx]),
    upgradeToSecureChannel: vi.fn(async () => {}),
    upgradeToSecureChannelV2: vi.fn(async () => {}),
    announce: vi.fn(),
  } satisfies AttestingPairClient;
}

function pairOptions(log: (msg: string, level: 'info' | 'success' | 'error') => void, pins = {}) {
  return {
    pins: [undefined, undefined] as [undefined, undefined],
    operatorPins: [undefined, undefined] as [undefined, undefined],
    arkFingerprint: null,
    log,
    ...pins,
  };
}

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

describe('attestPair', () => {
  it('opens the hybrid channel when both servers offer it', async () => {
    const atts = [attestation(0x11, 0xa1), attestation(0x22, 0xa2)] as const;
    const client = pairClient([atts[0], atts[1]]);
    const { lines, log } = logger();

    const checks = await attestPair(client, pairOptions(log));

    expect(client.upgradeToSecureChannelV2).toHaveBeenCalledExactlyOnceWith(
      atts[0].serverStaticPub,
      atts[0].serverStaticKemEk,
      atts[1].serverStaticPub,
      atts[1].serverStaticKemEk,
    );
    expect(client.attest).not.toHaveBeenCalled();
    expect(client.upgradeToSecureChannel).not.toHaveBeenCalled();
    expect(checks.secureChannel).toBe(true);
    expect(checks.keyExchange).toBe('x25519-mlkem768');
    expect(checks.attestation.map((a) => a.keyExchange)).toEqual(['x25519-mlkem768', 'x25519-mlkem768']);
    expect(lines).toContain('success: Upgraded to the hybrid encrypted channel (X25519 + ML-KEM-768)');
    expect(atts[0].free).toHaveBeenCalledOnce();
    expect(atts[1].free).toHaveBeenCalledOnce();
  });

  it('takes the classical channel on both servers when one has no hybrid channel', async () => {
    const hybrid0 = attestation(0x11, 0xa1);
    const classical = [attestation(0x11), attestation(0x22)] as [WasmAttestVerification, WasmAttestVerification];
    const client = pairClient([hybrid0, undefined], classical);
    // The classical attestation of server 0 replaces its hybrid one.
    client.attest.mockImplementation(async (idx: number) => {
      expect(hybrid0.free).toHaveBeenCalledOnce();
      return classical[idx];
    });
    const { lines, log } = logger();

    const checks = await attestPair(client, pairOptions(log));

    expect(client.attest.mock.calls).toEqual([[0], [1]]);
    expect(client.upgradeToSecureChannel).toHaveBeenCalledExactlyOnceWith(
      classical[0].serverStaticPub,
      classical[1].serverStaticPub,
    );
    expect(client.upgradeToSecureChannelV2).not.toHaveBeenCalled();
    expect(checks.secureChannel).toBe(true);
    expect(checks.keyExchange).toBe('x25519');
    expect(checks.attestation.map((a) => a.keyExchange)).toEqual(['x25519', 'x25519']);
    expect(lines).toContain('success: Upgraded to the encrypted channel (X25519)');
  });

  it('falls back when the hybrid attestation fails, and says why', async () => {
    const client = pairClient([new Error('socket reset'), attestation(0x22, 0xa2)]);
    const { lines, log } = logger();

    const checks = await attestPair(client, pairOptions(log));

    expect(lines).toContain('error: attestV3(server0) failed: socket reset');
    expect(client.upgradeToSecureChannel).toHaveBeenCalledOnce();
    expect(checks.keyExchange).toBe('x25519');
  });

  it('refuses a pair whose pin requires the hybrid channel when a server offers none', async () => {
    // Server 1 has no hybrid channel, so the pair cannot be hybrid.
    const client = pairClient([attestation(0x11, 0xa1), undefined]);
    const { lines, log } = logger();

    const checks = await attestPair(
      client,
      pairOptions(log, {
        pins: [{ requireHybridChannel: true }, {}],
        operatorPins: [new Uint8Array(32), new Uint8Array(32)],
      }),
    );

    expect(checks.refusal).toBe(HYBRID_CHANNEL_REQUIRED);
    expect(lines).toContain(`error: Connection refused: ${HYBRID_CHANNEL_REQUIRED}`);
    // The classical attestations are still reported, with the reason.
    expect(checks.attestation[0]).toMatchObject({ state: 'mismatch', pinStatus: 'channel-mismatch' });
    expect(checks.attestation[1]).toMatchObject({ state: 'verified', pinStatus: 'match' });
    // No classical channel in its place, and nothing further is asked.
    expect(client.upgradeToSecureChannel).not.toHaveBeenCalled();
    expect(client.upgradeToSecureChannelV2).not.toHaveBeenCalled();
    expect(client.announce).not.toHaveBeenCalled();
    expect(checks.secureChannel).toBe(false);
    expect(checks.keyExchange).toBeUndefined();
  });

  it('accepts a hybrid pair whose pins require the hybrid channel', async () => {
    const client = pairClient([attestation(0x11, 0xa1), attestation(0x22, 0xa2)]);

    const checks = await attestPair(
      client,
      pairOptions(logger().log, { pins: [{ requireHybridChannel: true }, { requireHybridChannel: true }] }),
    );

    expect(checks.refusal).toBeUndefined();
    expect(checks.keyExchange).toBe('x25519-mlkem768');
    expect(checks.attestation.map((a) => a.pinStatus)).toEqual(['match', 'match']);
  });

  it('refuses when the pin requires the hybrid channel and its handshake fails', async () => {
    const client = pairClient([attestation(0x11, 0xa1), attestation(0x22, 0xa2)]);
    client.upgradeToSecureChannelV2.mockRejectedValueOnce(new Error('handshake v2 rejected'));

    const checks = await attestPair(
      client,
      pairOptions(logger().log, { pins: [undefined, { requireHybridChannel: true }] }),
    );

    expect(checks.refusal).toBe(HYBRID_CHANNEL_REQUIRED);
    expect(client.upgradeToSecureChannel).not.toHaveBeenCalled();
  });

  it('refuses rather than stay in cleartext when the pin requires the hybrid channel', async () => {
    // Neither attestation of server 0 comes back.
    const client = pairClient([new Error('v3 down'), attestation(0x22, 0xa2)]);
    client.attest.mockImplementation(async (idx: number) => {
      if (idx === 0) throw new Error('v1 down');
      return attestation(0x22);
    });

    const checks = await attestPair(
      client,
      pairOptions(logger().log, { pins: [{ requireHybridChannel: true }, undefined] }),
    );

    expect(checks.refusal).toBe(HYBRID_CHANNEL_REQUIRED);
    expect(checks.attestation[0].state).toBe('mismatch');
  });

  it('reports a failed hybrid upgrade', async () => {
    const client = pairClient([attestation(0x11, 0xa1), attestation(0x22, 0xa2)]);
    client.upgradeToSecureChannelV2.mockRejectedValueOnce(new Error('handshake v2 rejected'));
    const { lines, log } = logger();

    const checks = await attestPair(client, pairOptions(log));

    expect(checks.secureChannel).toBe(false);
    expect(checks.keyExchange).toBeUndefined();
    expect(lines).toContain('error: upgradeToSecureChannelV2 failed: handshake v2 rejected');
    expect(client.upgradeToSecureChannel).not.toHaveBeenCalled();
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
