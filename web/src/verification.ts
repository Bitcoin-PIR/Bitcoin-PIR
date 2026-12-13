/**
 * The checks the browser clients run on a connection: server attestation,
 * operator identity, and database proofs. Each check reports its outcome
 * and never refuses the connection; the caller decides what to show.
 *
 * One exception: a server pin with `requireHybridChannel` refuses the
 * connection unless the hybrid channel is established
 * ([`HYBRID_CHANNEL_REQUIRED`]).
 */

import {
  applySevSnpPlatformFloor,
  AMD_TURIN_ARK_FINGERPRINT,
  pinAcceptsBinary,
  type ServerAttestPin,
} from './attest-pin.js';
import {
  databaseProofUnavailable,
  verifiedDatabaseProofFromWasm,
  verifyDatabaseProofAgainstPin,
  type DatabaseProofPin,
  type DatabaseProofStatus,
  type VerifiedDatabaseProof,
} from './db-proof.js';
import { DB_SCHEMA_VERSION } from './constants.js';
import { isDbV3, type DatabaseCatalog } from './server-info.js';
import {
  requireSdkWasm,
  type WasmAnnounceVerification,
  type WasmAttestVerification,
  type WasmDatabaseProof,
  type WasmStandaloneSecureChannelV1,
  type WasmStandaloneSecureChannelV2,
} from './sdk-bridge.js';

/**
 * One server's attestation.
 *
 * `state`:
 *   - `'unattested'`: not attested (yet).
 *   - `'plaintext'`: the server has no channel key.
 *   - `'verified'`: the SEV-SNP report binds the channel key (or the host has
 *     no SEV-SNP), the VCEK chain was not checked, and any build pin matched.
 *   - `'verified-vcek'`: as `'verified'`, plus the AMD VCEK chain and the guest
 *     policy verified against the pinned ARK.
 *   - `'mismatch'`: the binding, the VCEK chain or a build pin failed;
 *     `vcekChainError` / `pinError` say which.
 *
 * `keyExchange` is the channel the attestation covers: `'x25519-mlkem768'`
 * when the report also binds the server's ML-KEM-768 key (the hybrid
 * channel), `'x25519'` for the classical one. Absent without a channel key.
 */
export interface ServerAttestation {
  state: 'unattested' | 'verified' | 'verified-vcek' | 'plaintext' | 'mismatch';
  sevStatus?: string;
  keyExchange?: KeyExchange;
  serverStaticPubHex?: string;
  binarySha256Hex?: string;
  gitRev?: string;
  launchMeasurementHex?: string;
  manifestRootsHex?: string[];
  vcekChain?: 'pass' | 'fail' | 'skipped';
  vcekChainError?: string;
  pinStatus?: 'no-pin' | 'match' | 'measurement-mismatch' | 'binary-mismatch' | 'channel-mismatch';
  pinError?: string;
}

export type KeyExchange = 'x25519' | 'x25519-mlkem768';

/**
 * One server's operator-signed identity (REQ_ANNOUNCE). `'verified'` means the
 * bundle is signed by the pinned operator key, valid now, and bound to the
 * attested channel key. `'unconfigured'`: the server has no identity.
 */
export interface OperatorIdentity {
  state: 'not-checked' | 'unconfigured' | 'verified' | 'unverified' | 'error';
  serverId?: string;
  operatorPubkeyHex?: string;
  identityPubkeyHex?: string;
  gitRev?: string;
  binarySha256Hex?: string;
  validUntil?: number;
  error?: string;
}

/**
 * Whether a server is bound to the deployment the client expects: by a
 * verified operator identity, or, for a server that announces none, by an
 * SEV-SNP report that verified to AMD and matched the client's pin. This is
 * the rule `directoryBindingMismatchV1` binds a directory entry by; the
 * Direct ORAM host has no operator identity and is named by its pinned
 * measurement.
 */
export function deploymentBoundV1(
  identity: OperatorIdentity,
  attestation: ServerAttestation,
): boolean {
  if (identity.state === 'verified') return true;
  return identity.state === 'unconfigured'
    && attestation.state === 'verified-vcek'
    && attestation.pinStatus === 'match';
}

function errorMessage(error: unknown): string {
  return (error as Error)?.message ?? String(error);
}

function short(hex: string): string {
  return `${hex.slice(0, 16)}…`;
}

/** Summarise one attestation: the REPORT_DATA binding, the VCEK chain and
 * guest policy when `arkFingerprint` is given, and `pin` when one is set. */
export function summariseAttestation(
  att: WasmAttestVerification | null,
  pin: ServerAttestPin | undefined,
  arkFingerprint: Uint8Array | null,
): ServerAttestation {
  if (!att) return { state: 'mismatch' };
  const matched = att.sevStatus === 'reportDataMatch';
  const bound = matched || att.sevStatus === 'noSevHost';
  const plaintext = !hasChannelKey(att);
  const result: ServerAttestation = {
    state: plaintext ? 'plaintext' : bound ? 'verified' : 'mismatch',
    sevStatus: att.sevStatus,
    keyExchange: plaintext ? undefined : att.serverStaticKemEk ? 'x25519-mlkem768' : 'x25519',
    serverStaticPubHex: att.serverStaticPubHex,
    binarySha256Hex: att.binarySha256Hex,
    gitRev: att.gitRev,
    launchMeasurementHex: att.launchMeasurementHex,
    manifestRootsHex: att.manifestRootsHex,
  };

  if (result.state === 'verified' && matched) {
    if (!att.hasVcekChain || !arkFingerprint) {
      result.vcekChain = 'skipped';
    } else {
      const policy = new (requireSdkWasm().WasmPolicyRequirements)();
      try {
        applySevSnpPlatformFloor(policy, arkFingerprint);
        att.verifyFull(arkFingerprint, policy);
        result.state = 'verified-vcek';
        result.vcekChain = 'pass';
      } catch (error) {
        result.state = 'mismatch';
        result.vcekChain = 'fail';
        result.vcekChainError = errorMessage(error);
      } finally {
        policy.free();
      }
    }
  }

  if (!pin) {
    result.pinStatus = 'no-pin';
  } else if (result.state === 'verified' || result.state === 'verified-vcek') {
    const failure = pinFailure(pin, att);
    if (failure) {
      result.state = 'mismatch';
      result.pinStatus = failure.status;
      result.pinError = failure.message;
    } else {
      result.pinStatus = 'match';
    }
  }
  return result;
}

function pinFailure(
  pin: ServerAttestPin,
  att: WasmAttestVerification,
): { status: 'measurement-mismatch' | 'binary-mismatch' | 'channel-mismatch'; message: string } | null {
  if (pin.measurementHex) {
    if (!att.launchMeasurementHex) {
      return { status: 'measurement-mismatch', message: `MEASUREMENT pin ${short(pin.measurementHex)} but the report has no MEASUREMENT` };
    }
    if (pin.measurementHex.toLowerCase() !== att.launchMeasurementHex.toLowerCase()) {
      return { status: 'measurement-mismatch', message: `MEASUREMENT ${short(att.launchMeasurementHex)} does not match the pin ${short(pin.measurementHex)}` };
    }
  }
  if (pin.binarySha256Hex) {
    if (!att.binarySha256Hex) {
      return { status: 'binary-mismatch', message: `binary pin ${short(pin.binarySha256Hex)} but the report has no binary hash` };
    }
    if (!pinAcceptsBinary(pin, att.binarySha256Hex)) {
      return { status: 'binary-mismatch', message: `binary ${short(att.binarySha256Hex)} does not match the pin ${short(pin.binarySha256Hex)}` };
    }
  }
  if (pin.requireHybridChannel && !att.serverStaticKemEk) {
    return { status: 'channel-mismatch', message: 'the pin requires the hybrid X25519 + ML-KEM-768 channel, but the server offered the classical one only' };
  }
  return null;
}

/**
 * Why a connection is refused: a pin sets `requireHybridChannel` and the
 * hybrid X25519 + ML-KEM-768 channel was not established, whatever the
 * reason (the server offered the classical channel only, an attestation
 * failed, the server has no channel key, the handshake failed). No classical
 * channel is opened in its place.
 */
export const HYBRID_CHANNEL_REQUIRED =
  'a server pin requires the hybrid X25519 + ML-KEM-768 channel, which was not established';

/** The BuildEvidence version of a DB V3 database's proof. */
const DB_PROOF_VERSION = DB_SCHEMA_VERSION;

type Log = (msg: string, level: 'info' | 'success' | 'error') => void;

function hasChannelKey(att: WasmAttestVerification): boolean {
  return att.serverStaticPub.some((b) => b !== 0);
}

/** Run one attestation request. `null` when the server has no hybrid channel
 * (a hybrid request resolving to `undefined`) or the request fails (logged
 * as `what`). */
async function attempt(
  what: string,
  request: () => Promise<WasmAttestVerification | undefined>,
  log: Log,
): Promise<WasmAttestVerification | null> {
  try {
    return (await request()) ?? null;
  } catch (error) {
    log(`${what} failed: ${errorMessage(error)}`, 'error');
    return null;
  }
}

/** The two attestation requests of a single-server client. */
export interface AttestingClient {
  attest(): Promise<WasmAttestVerification>;
  /** `undefined` when the server has no hybrid channel. */
  attestV3(): Promise<WasmAttestVerification | undefined>;
}

/** Attest one server: for the hybrid X25519 + ML-KEM-768 channel when it has
 * one, for the classical channel otherwise. `null` when the attestation
 * failed; failures are logged as `${label} attestV3` / `${label} attest`.
 * The caller frees the result. */
export async function attestPreferringHybrid(
  client: AttestingClient,
  label: string,
  log: Log,
): Promise<WasmAttestVerification | null> {
  return (
    (await attempt(`${label} attestV3`, () => client.attestV3(), log)) ??
    (await attempt(`${label} attest`, () => client.attest(), log))
  );
}

/** Classify a fetched announce bundle against `pinnedOperatorPubkey` and the
 * attested channel key. Never throws. */
export function gateOperatorIdentity(
  v: WasmAnnounceVerification,
  pinnedOperatorPubkey: Uint8Array,
  expectedChannelPub: Uint8Array,
  nowUnixSeconds: bigint,
  maxAgeSeconds: bigint = 0n,
): OperatorIdentity {
  try {
    v.checkPinnedOperator(pinnedOperatorPubkey, nowUnixSeconds);
    v.checkChannelBinding(expectedChannelPub);
    v.checkFreshness(nowUnixSeconds, maxAgeSeconds);
    return {
      state: 'verified',
      serverId: v.serverId,
      operatorPubkeyHex: v.operatorPubkeyHex,
      identityPubkeyHex: v.identityPubkeyHex,
      binarySha256Hex: v.binarySha256Hex,
      gitRev: v.gitRev,
      validUntil: Number(v.validUntil),
    };
  } catch (error) {
    return {
      state: 'unverified',
      serverId: v.serverId,
      operatorPubkeyHex: v.operatorPubkeyHex,
      binarySha256Hex: v.binarySha256Hex,
      error: errorMessage(error),
    };
  }
}

/** Fetch one server's announce bundle and check it. Never throws. */
export async function checkOperatorIdentity(
  announce: () => Promise<WasmAnnounceVerification>,
  att: WasmAttestVerification | null,
  pin: Uint8Array,
  maxAgeSeconds = 0,
): Promise<OperatorIdentity> {
  if (!att) return { state: 'error', error: 'no attestation to bind the channel key to' };
  let v: WasmAnnounceVerification;
  try {
    v = await announce();
  } catch (error) {
    const message = errorMessage(error);
    return /not configured/i.test(message) ? { state: 'unconfigured' } : { state: 'error', error: message };
  }
  try {
    const now = BigInt(Math.floor(Date.now() / 1000));
    return gateOperatorIdentity(v, pin, att.serverStaticPub, now, BigInt(maxAgeSeconds));
  } finally {
    v.free();
  }
}

/** The ARK fingerprint for the VCEK chain check: `configured`, or the Turin ARK
 * when `undefined`; `null` skips the check. */
export function arkFingerprint(configured: Uint8Array | null | undefined): Uint8Array | null {
  if (configured !== undefined) return configured;
  return AMD_TURIN_ARK_FINGERPRINT;
}

/** The WASM client methods a two-server client needs for `attestPair`. */
export interface AttestingPairClient {
  attest(serverIndex: number): Promise<WasmAttestVerification>;
  /** `undefined` when the server has no hybrid channel. */
  attestV3(serverIndex: number): Promise<WasmAttestVerification | undefined>;
  upgradeToSecureChannel(pub0: Uint8Array, pub1: Uint8Array): Promise<void>;
  upgradeToSecureChannelV2(pub0: Uint8Array, kemEk0: Uint8Array, pub1: Uint8Array, kemEk1: Uint8Array): Promise<void>;
  announce(serverIndex: number): Promise<WasmAnnounceVerification>;
}

export interface PairChecks {
  attestation: [ServerAttestation, ServerAttestation];
  operatorIdentity: [OperatorIdentity, OperatorIdentity];
  secureChannel: boolean;
  /** The key exchange of the encrypted channel; absent in cleartext. */
  keyExchange?: KeyExchange;
  /** Set when the connection must be refused ([`HYBRID_CHANNEL_REQUIRED`]):
   * the caller reports the attestations and closes both connections. */
  refusal?: string;
}

/** Attest both servers, upgrade to the encrypted channel when both present a
 * channel key, and check each server's operator identity when its operator
 * key is given. Outcomes are reported in the result.
 *
 * The channel is the hybrid X25519 + ML-KEM-768 one when both servers offer
 * it, and the classical one otherwise: one call upgrades both connections,
 * so a pair with one classical-only server is classical on both.
 *
 * When either pin sets `requireHybridChannel`, the pair is hybrid or the
 * result carries a `refusal`: set that flag on both pins of a pair, once
 * both servers run a build with the hybrid channel. */
export async function attestPair(
  client: AttestingPairClient,
  options: {
    pins: [ServerAttestPin | undefined, ServerAttestPin | undefined];
    operatorPins: [Uint8Array | undefined, Uint8Array | undefined];
    arkFingerprint: Uint8Array | null;
    maxAnnounceAgeSeconds?: number;
    log: (msg: string, level: 'info' | 'success' | 'error') => void;
  },
): Promise<PairChecks> {
  const attestV3 = (idx: 0 | 1) => attempt(`attestV3(server${idx})`, () => client.attestV3(idx), options.log);
  const attest = (idx: 0 | 1) => attempt(`attest(server${idx})`, () => client.attest(idx), options.log);
  // Sequential: every call borrows the same native client.
  let atts: [WasmAttestVerification | null, WasmAttestVerification | null] = [await attestV3(0), await attestV3(1)];
  const kemEks = [atts[0]?.serverStaticKemEk, atts[1]?.serverStaticKemEk] as const;
  const hybrid = kemEks[0] !== undefined && kemEks[1] !== undefined;
  if (!hybrid) {
    // A classical attestation replaces the hybrid one of its server.
    atts[0]?.free();
    atts[1]?.free();
    atts = [await attest(0), await attest(1)];
  }
  try {
    const checks: PairChecks = {
      attestation: [
        summariseAttestation(atts[0], options.pins[0], options.arkFingerprint),
        summariseAttestation(atts[1], options.pins[1], options.arkFingerprint),
      ],
      operatorIdentity: [{ state: 'not-checked' }, { state: 'not-checked' }],
      secureChannel: false,
    };

    const mustBeHybrid = options.pins.some((pin) => pin?.requireHybridChannel === true);
    const refuse = (): PairChecks => {
      checks.refusal = HYBRID_CHANNEL_REQUIRED;
      options.log(`Connection refused: ${HYBRID_CHANNEL_REQUIRED}`, 'error');
      return checks;
    };
    const keyed = !!atts[0] && !!atts[1] && hasChannelKey(atts[0]) && hasChannelKey(atts[1]);
    if (mustBeHybrid && !(keyed && hybrid)) return refuse();

    if (atts[0] && atts[1] && keyed) {
      try {
        if (hybrid) {
          await client.upgradeToSecureChannelV2(
            atts[0].serverStaticPub,
            kemEks[0]!,
            atts[1].serverStaticPub,
            kemEks[1]!,
          );
          options.log('Upgraded to the hybrid encrypted channel (X25519 + ML-KEM-768)', 'success');
        } else {
          await client.upgradeToSecureChannel(atts[0].serverStaticPub, atts[1].serverStaticPub);
          options.log('Upgraded to the encrypted channel (X25519)', 'success');
        }
        checks.secureChannel = true;
        checks.keyExchange = hybrid ? 'x25519-mlkem768' : 'x25519';
      } catch (error) {
        options.log(`${hybrid ? 'upgradeToSecureChannelV2' : 'upgradeToSecureChannel'} failed: ${errorMessage(error)}`, 'error');
      }
    } else {
      options.log('Channel left in cleartext: a server has no channel key', 'info');
    }
    if (mustBeHybrid && !checks.secureChannel) return refuse();

    for (const idx of [0, 1] as const) {
      const pin = options.operatorPins[idx];
      if (!pin) continue;
      checks.operatorIdentity[idx] = await checkOperatorIdentity(
        () => client.announce(idx),
        atts[idx],
        pin,
        options.maxAnnounceAgeSeconds ?? 0,
      );
    }
    return checks;
  } finally {
    atts[0]?.free();
    atts[1]?.free();
  }
}

/** A same-socket secure channel of the standalone OnionPIR client. */
export type StandaloneSecureChannel = WasmStandaloneSecureChannelV1 | WasmStandaloneSecureChannelV2;

export interface StandaloneChannelOutcome {
  /** The attestation, `null` when it failed. The caller frees it. */
  att: WasmAttestVerification | null;
  /** The established channel, `null` when the socket stays in cleartext.
   * The caller frees it. */
  channel: StandaloneSecureChannel | null;
  /** The key exchange of `channel`. */
  keyExchange?: KeyExchange;
}

/**
 * Attest the server behind `sendRaw` and open the same-socket secure channel:
 * the hybrid X25519 + ML-KEM-768 one, or the classical one when the server
 * has no hybrid channel. `sendRaw` sends one cleartext frame and resolves to
 * the response frame. `onAttested` runs after the attestation and before the
 * handshake. An attestation failure is logged and leaves the socket in
 * cleartext; a handshake failure throws.
 *
 * With `requireHybrid` (the server pin's `requireHybridChannel`), anything
 * but an established hybrid channel throws [`HYBRID_CHANNEL_REQUIRED`] after
 * `onAttested`, before any handshake.
 */
export async function openStandaloneSecureChannel(
  sendRaw: (frame: Uint8Array) => Promise<Uint8Array>,
  onAttested: (att: WasmAttestVerification | null) => void,
  log: Log,
  requireHybrid: boolean,
): Promise<StandaloneChannelOutcome> {
  const sdk = requireSdkWasm();
  let att: WasmAttestVerification | null = null;
  let hybrid: WasmStandaloneSecureChannelV2 | null = new sdk.WasmStandaloneSecureChannelV2();
  let classical: WasmStandaloneSecureChannelV1 | null = null;
  try {
    const first = hybrid;
    att = await attempt('attestV3', async () => first.verifyAttestation(await sendRaw(first.attestRequest())), log);
    if (!att) {
      // No hybrid channel on this server: the classical bridge takes over.
      hybrid.free();
      hybrid = null;
      const second = new sdk.WasmStandaloneSecureChannelV1();
      classical = second;
      att = await attempt('attest', async () => second.verifyAttestation(await sendRaw(second.attestRequest())), log);
    }
    onAttested(att);
    if (requireHybrid && !(hybrid && att && hasChannelKey(att) && att.serverStaticKemEk)) {
      throw new Error(HYBRID_CHANNEL_REQUIRED);
    }
    if (!att || !hasChannelKey(att)) {
      log('channel left in cleartext: no channel key', 'info');
      hybrid?.free();
      classical?.free();
      return { att, channel: null };
    }

    const kemEk = att.serverStaticKemEk;
    if (hybrid && kemEk) {
      hybrid.completeHandshake(await sendRaw(hybrid.handshakeRequest(att.serverStaticPub, kemEk)));
      return { att, channel: hybrid, keyExchange: 'x25519-mlkem768' };
    }
    if (!classical) throw new Error('hybrid attestation without an ML-KEM-768 key');
    classical.completeHandshake(await sendRaw(classical.handshakeRequest()), att.serverStaticPub);
    return { att, channel: classical, keyExchange: 'x25519' };
  } catch (error) {
    hybrid?.free();
    classical?.free();
    att?.free();
    throw error;
  }
}

/** The WASM client methods database-proof verification needs. */
export interface DatabaseProofClient {
  verifyDatabaseProof(
    dbId: number,
    expectedParamsHashHex?: string | null,
    allowedBuilderBinarySha256Hex?: string | null,
    allowedBuilderGitCommit?: string | null,
  ): Promise<WasmDatabaseProof>;
  /** Consumes `proof`, even when it throws. */
  installVerifiedDatabaseProof(proof: WasmDatabaseProof): void;
  /** Checks the server's Merkle tree-tops against the installed root. */
  preflightDatabase?(dbId: number): Promise<void>;
}

/** The pins that apply to a server: for each DB V3 database it lists, the
 * version 3 proof pin of that `dbId`. A pin for a database the server does
 * not list has nothing to check there, a database that is not DB V3 gets no
 * pin, and a pin of another proof version applies to nothing. Without a
 * catalog every pin applies. */
export function pinsForCatalog(
  pins: readonly DatabaseProofPin[],
  catalog: DatabaseCatalog | null | undefined,
): DatabaseProofPin[] {
  if (!catalog) return [...pins];
  return pins.filter(pin =>
    catalog.databases.some(
      db => db.dbId === pin.dbId && isDbV3(db) && pin.proofVersion === DB_PROOF_VERSION,
    ),
  );
}

/** Verify each pinned database proof. A proof that matches its pin becomes the
 * database's trusted root, and the server's tree-tops are checked against it.
 * Every outcome goes to `onStatus`; this never throws. */
export async function verifyDatabaseProofs(
  client: DatabaseProofClient,
  pins: readonly DatabaseProofPin[],
  onStatus: (dbId: number, status: DatabaseProofStatus) => void,
): Promise<void> {
  for (const pin of pins) onStatus(pin.dbId, await verifyDatabaseProof(client, pin));
}

async function verifyDatabaseProof(
  client: DatabaseProofClient,
  pin: DatabaseProofPin,
): Promise<DatabaseProofStatus> {
  let handle: WasmDatabaseProof | null;
  try {
    handle = await client.verifyDatabaseProof(
      pin.dbId,
      pin.paramsHashHex,
      pin.builderBinarySha256Hex,
      pin.builderGitCommit,
    );
  } catch (error) {
    return databaseProofUnavailable(pin, error);
  }
  let proof: VerifiedDatabaseProof | undefined;
  try {
    proof = verifiedDatabaseProofFromWasm(handle);
    const status = verifyDatabaseProofAgainstPin(proof, pin);
    if (status.state !== 'verified') return status;
    const installed = handle;
    handle = null;
    client.installVerifiedDatabaseProof(installed);
    await client.preflightDatabase?.(pin.dbId);
    return status;
  } catch (error) {
    return { state: 'unverified', dbId: pin.dbId, pin, proof, error: errorMessage(error) };
  } finally {
    handle?.free();
  }
}
