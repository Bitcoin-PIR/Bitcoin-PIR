import { beforeEach, describe, expect, it, vi } from 'vitest';
import { HarmonyPirClientAdapter } from '../harmonypir-adapter.js';

const mocks = vi.hoisted(() => ({
  wasmConstructor: vi.fn(),
  attestPair: vi.fn(),
}));

vi.mock('../sdk-bridge.js', () => ({
  initSdkWasm: vi.fn(async () => true),
  isSdkWasmReady: vi.fn(() => true),
  requireSdkWasm: () => ({ WasmHarmonyClient: mocks.wasmConstructor }),
}));

vi.mock('../verification.js', () => ({
  arkFingerprint: vi.fn(),
  attestPair: mocks.attestPair,
  gateOperatorIdentity: vi.fn(),
  verifyDatabaseProofs: vi.fn(),
}));

function fakeClient() {
  return {
    isConnected: true,
    setPrpBackend: vi.fn(),
    setMasterKey: vi.fn(),
    connect: vi.fn(async () => {}),
    disconnect: vi.fn(async () => {}),
    free: vi.fn(),
    fetchCatalog: vi.fn(async () => ({ toJson: () => ({ databases: [] }), free: vi.fn() })),
  };
}

beforeEach(() => {
  vi.clearAllMocks();
});

describe('HarmonyPirClientAdapter secure channel', () => {
  it('closes the connection when the channel policy refuses it', async () => {
    const client = fakeClient();
    mocks.wasmConstructor.mockImplementation(function () { return client; });
    const mismatch = { state: 'mismatch', pinStatus: 'channel-mismatch' };
    mocks.attestPair.mockResolvedValueOnce({
      attestation: [{ state: 'verified' }, mismatch],
      operatorIdentity: [{ state: 'not-checked' }, { state: 'not-checked' }],
      secureChannel: false,
      refusal: 'a server pin requires the hybrid channel',
    });
    const reported: unknown[] = [];
    const adapter = new HarmonyPirClientAdapter({
      hintServerUrl: 'wss://hint.example',
      queryServerUrl: 'wss://query.example',
      onAttestation: (idx, info) => void reported.push([idx, info]),
    });

    await expect(adapter.connect()).rejects.toThrow('a server pin requires the hybrid channel');

    // Both attestations are reported before the connection goes down.
    expect(reported).toEqual([[0, { state: 'verified' }], [1, mismatch]]);
    expect(client.fetchCatalog).not.toHaveBeenCalled();
    expect(client.disconnect).toHaveBeenCalledOnce();
    expect(client.free).toHaveBeenCalledOnce();
  });
});
