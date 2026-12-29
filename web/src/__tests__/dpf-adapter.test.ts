import { beforeEach, describe, expect, it, vi } from 'vitest';
import { BatchPirClientAdapter } from '../dpf-adapter.js';

const mocks = vi.hoisted(() => ({
  wasmConstructor: vi.fn(),
  verifyDatabaseProofs: vi.fn(),
  attestPair: vi.fn(),
}));

vi.mock('../sdk-bridge.js', () => ({
  initSdkWasm: vi.fn(async () => true),
  isSdkWasmReady: vi.fn(() => true),
  requireSdkWasm: () => ({ WasmDpfClient: mocks.wasmConstructor }),
}));

vi.mock('../verification.js', () => ({
  arkFingerprint: vi.fn(),
  attestPair: mocks.attestPair,
  gateOperatorIdentity: vi.fn(),
  pinsForCatalog: (pins: unknown[]) => pins,
  verifyDatabaseProofs: mocks.verifyDatabaseProofs,
}));

function fakeClient() {
  return {
    isConnected: true,
    connect: vi.fn(async () => {}),
    connectIroh: vi.fn(async () => {}),
    disconnect: vi.fn(async () => {}),
    free: vi.fn(),
    onStateChange: vi.fn(),
    fetchCatalog: vi.fn(async () => ({
      toJson: () => ({ databases: [] }),
      free: vi.fn(),
    })),
  };
}

let client: ReturnType<typeof fakeClient>;

beforeEach(() => {
  vi.clearAllMocks();
  client = fakeClient();
  // Called with `new`: vitest 4 constructs the implementation, so it cannot be an arrow function.
  mocks.wasmConstructor.mockImplementation(function () {
    return client;
  });
  mocks.verifyDatabaseProofs.mockResolvedValue(undefined);
});

describe('BatchPirClientAdapter transport selection', () => {
  it('keeps URL WebSocket connect as the default', async () => {
    const adapter = new BatchPirClientAdapter({
      server0Url: 'wss://server0.example',
      server1Url: 'wss://server1.example',
      useSecureChannel: false,
    });
    await adapter.connect();

    expect(mocks.wasmConstructor).toHaveBeenCalledWith(
      'wss://server0.example',
      'wss://server1.example',
    );
    expect(client.connect).toHaveBeenCalledOnce();
    expect(client.connectIroh).not.toHaveBeenCalled();
  });

  it('passes manual tickets in server order without calling URL connect', async () => {
    const adapter = new BatchPirClientAdapter({
      server0Url: 'wss://unused0.example',
      server1Url: 'wss://unused1.example',
      irohTickets: ['ticket-zero', 'ticket-one'],
      useSecureChannel: false,
    });
    await adapter.connect();

    expect(mocks.wasmConstructor).toHaveBeenCalledWith('iroh:server0', 'iroh:server1');
    expect(client.connectIroh).toHaveBeenCalledWith('ticket-zero', 'ticket-one');
    expect(client.connect).not.toHaveBeenCalled();
    expect(mocks.verifyDatabaseProofs).toHaveBeenCalledOnce();
  });

  it('uses the existing teardown when Iroh connect fails', async () => {
    client.connectIroh.mockRejectedValueOnce(new Error('relay unavailable'));
    const adapter = new BatchPirClientAdapter({
      server0Url: 'wss://unused0.example',
      server1Url: 'wss://unused1.example',
      irohTickets: ['ticket-zero', 'ticket-one'],
      useSecureChannel: false,
    });

    await expect(adapter.connect()).rejects.toThrow('relay unavailable');
    expect(client.disconnect).toHaveBeenCalledOnce();
    expect(client.free).toHaveBeenCalledOnce();
  });
});

describe('BatchPirClientAdapter secure channel', () => {
  it('closes the connection when the channel policy refuses it', async () => {
    const mismatch = { state: 'mismatch', pinStatus: 'channel-mismatch' };
    mocks.attestPair.mockResolvedValueOnce({
      attestation: [mismatch, { state: 'verified' }],
      operatorIdentity: [{ state: 'not-checked' }, { state: 'not-checked' }],
      secureChannel: false,
      refusal: 'a server pin requires the hybrid channel',
    });
    const reported: unknown[] = [];
    const adapter = new BatchPirClientAdapter({
      server0Url: 'wss://server0.example',
      server1Url: 'wss://server1.example',
      onAttestation: (idx, info) => void reported.push([idx, info]),
    });

    await expect(adapter.connect()).rejects.toThrow('a server pin requires the hybrid channel');

    // Both attestations are reported before the connection goes down.
    expect(reported).toEqual([[0, mismatch], [1, { state: 'verified' }]]);
    expect(client.fetchCatalog).not.toHaveBeenCalled();
    expect(client.disconnect).toHaveBeenCalledOnce();
    expect(client.free).toHaveBeenCalledOnce();
  });
});
