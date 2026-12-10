import { beforeEach, describe, expect, it, vi } from 'vitest';
import { OramPirClientAdapter } from '../oram-adapter.js';
import { HYBRID_CHANNEL_REQUIRED } from '../verification.js';

const mocks = vi.hoisted(() => ({ wasmConstructor: vi.fn() }));

vi.mock('../sdk-bridge.js', () => ({
  initSdkWasm: vi.fn(async () => true),
  isSdkWasmReady: vi.fn(() => true),
  requireSdkWasm: () => ({ WasmOramClient: mocks.wasmConstructor }),
}));

/** An attestation handle of a host without SEV-SNP; `kemEk` makes it hybrid. */
function attestation(kemEk?: Uint8Array) {
  return {
    sevStatus: 'noSevHost',
    serverStaticPub: new Uint8Array(32).fill(7),
    serverStaticPubHex: '07'.repeat(32),
    serverStaticKemEk: kemEk,
    binarySha256Hex: 'ab'.repeat(32),
    gitRev: 'test',
    launchMeasurementHex: '',
    manifestRootsHex: [],
    hasVcekChain: false,
    free: vi.fn(),
  };
}

function fakeClient(hybrid: ReturnType<typeof attestation> | undefined) {
  return {
    isConnected: true,
    connect: vi.fn(async () => {}),
    disconnect: vi.fn(async () => {}),
    free: vi.fn(),
    attestV3: vi.fn(async () => hybrid),
    attest: vi.fn(async () => attestation()),
    upgradeToSecureChannel: vi.fn(async () => {}),
    upgradeToSecureChannelV2: vi.fn(async () => {}),
    fetchCatalog: vi.fn(async () => ({ toJson: () => ({ databases: [] }), free: vi.fn() })),
  };
}

beforeEach(() => {
  vi.clearAllMocks();
});

describe('OramPirClientAdapter secure channel', () => {
  it('upgrades to the hybrid channel with both attested keys', async () => {
    const kemEk = new Uint8Array(1184).fill(9);
    const hybrid = attestation(kemEk);
    const client = fakeClient(hybrid);
    mocks.wasmConstructor.mockImplementation(function () { return client; });
    const log: string[] = [];
    const adapter = new OramPirClientAdapter({
      serverUrl: 'wss://oram.example',
      onLog: (msg) => void log.push(msg),
    });

    await adapter.connect();

    expect(client.upgradeToSecureChannelV2).toHaveBeenCalledExactlyOnceWith(hybrid.serverStaticPub, kemEk);
    expect(client.attest).not.toHaveBeenCalled();
    expect(client.upgradeToSecureChannel).not.toHaveBeenCalled();
    expect(adapter.attestation).toMatchObject({ state: 'verified', keyExchange: 'x25519-mlkem768' });
    expect(log).toContain('ORAM upgraded to the hybrid encrypted channel (X25519 + ML-KEM-768)');
    expect(hybrid.free).toHaveBeenCalledOnce();
  });

  it('takes the classical channel from a server without the hybrid one', async () => {
    const client = fakeClient(undefined);
    mocks.wasmConstructor.mockImplementation(function () { return client; });
    const adapter = new OramPirClientAdapter({ serverUrl: 'wss://oram.example' });

    await adapter.connect();

    expect(client.attestV3).toHaveBeenCalledOnce();
    expect(client.attest).toHaveBeenCalledOnce();
    expect(client.upgradeToSecureChannel).toHaveBeenCalledOnce();
    expect(client.upgradeToSecureChannelV2).not.toHaveBeenCalled();
    expect(adapter.attestation).toMatchObject({ state: 'verified', keyExchange: 'x25519' });
  });

  it('refuses that server when its pin requires the hybrid channel', async () => {
    const client = fakeClient(undefined);
    mocks.wasmConstructor.mockImplementation(function () { return client; });
    const reported: unknown[] = [];
    const adapter = new OramPirClientAdapter({
      serverUrl: 'wss://oram.example',
      expectedServerPin: { requireHybridChannel: true },
      onAttestation: (info) => void reported.push(info),
    });

    await expect(adapter.connect()).rejects.toThrow(HYBRID_CHANNEL_REQUIRED);

    // Reported with the reason, then closed: no classical channel, no catalog.
    expect(reported).toEqual([
      expect.objectContaining({ state: 'mismatch', keyExchange: 'x25519', pinStatus: 'channel-mismatch' }),
    ]);
    expect(client.upgradeToSecureChannel).not.toHaveBeenCalled();
    expect(client.upgradeToSecureChannelV2).not.toHaveBeenCalled();
    expect(client.fetchCatalog).not.toHaveBeenCalled();
    expect(client.disconnect).toHaveBeenCalled();
    expect(client.free).toHaveBeenCalledOnce();
  });
});
