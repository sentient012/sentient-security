#!/usr/bin/env node
// Category E / D3 — EXECUTABLE INDEPENDENT RESTORATION CHECKPOINT AUTHORITY (SMAX-009 restore drills, SMAX-013).
//
//   node tools/restoration-authority-service.mjs init <dir> [--root-id <id>] [--submitter-id <id>] [--submitter-keys <n>]
//   node tools/restoration-authority-service.mjs serve <dir> [--port 8750]
//   node tools/restoration-authority-service.mjs authority-file <dir> [--out <file>]
//   node tools/restoration-authority-service.mjs rotate <dir> --authorization <file>
//   node tools/restoration-authority-service.mjs revoke <dir> --authorization <file>
//   node tools/restoration-authority-service.mjs verify <dir>
//
// WHAT THIS IS
//   The signer D3.3's enforcing boundary was missing. `src/operations/restoration.ts` verifies a checkpoint that an
//   INDEPENDENT party produced; this service is that party, running as its own process, with its own key and its own
//   persistence, deliberately outside the database whose restoration it authenticates. Its output is byte-for-byte
//   what `SENTIENT_RESTORATION_CHECKPOINT_FILE` must contain and what `SENTIENT_RESTORATION_AUTHORITY_FILE` pins.
//
// WHY A RESTORED DATABASE CANNOT ESTABLISH ITS OWN CURRENTNESS HERE
//   The authority is not a signature oracle. It enforces, and persists, four monotonic invariants:
//     * sequence strictly advances, and a digest that has been committed before can NEVER be committed at a new
//       sequence. A restored database that re-presents its old state therefore cannot obtain a fresh signature at a
//       higher position; it can only be told its position is stale.
//     * one digest per sequence: a second, different digest at the same sequence is a conflict and is refused.
//     * retained freshness floors never fall, retained revoked credentials never shrink, and the retained witness
//       head never moves backwards.
//     * the FIRST commitment requires a bootstrap authorization signed by the rotation authority, so a database that
//       was restored before the authority was initialised cannot become the authority's starting position.
//   What it does NOT prove: that a submitting service told the truth about its own state. The guarantee is
//   monotonicity, non-replay and retention — not independent inspection of the database.
//
// NOTHING PRODUCTION IS TOUCHED: synthetic keys, synthetic state, loopback only.
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync, appendFileSync } from "node:fs";
import { createServer } from "node:http";
import { createHash, randomBytes } from "node:crypto";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { signHybrid, verifyHybrid, signingKeysFromSeeds, toB64, fromB64 } from "../dist/business/core.js";
import {
  RESTORATION_DOMAIN,
  RESTORATION_PROTOCOL,
  restorationCheckpointBody,
} from "../dist/operations/restoration.js";

export const AUTHORITY_SCHEMA = "sentient-restoration-authority-v1";
export const COMMIT_PROTOCOL = "sentient-restoration-commit-v1";
export const COMMIT_CONTEXT = "sentient-restoration-commit-v1";
export const ROTATION_CONTEXT = "sentient-restoration-authority-rotation-v1";
export const AUTHORITY_FILE_SCHEMA = "sentient-restoration-authority-file-v1";

/** The error a deployment's checkpoint refresh sees once the authority has been revoked. */
export const REVOCATION_REFUSAL = "authority_revoked";

export const REFUSALS = Object.freeze({
  UNAUTHENTICATED: "commit_unauthenticated",
  BOOTSTRAP_UNAUTHORIZED: "commit_bootstrap_unauthorized",
  SUBMISSION_STALE_TIME: "commit_submission_outside_window",
  SHAPE: "commit_shape_invalid",
  STALE: "commit_stale",
  REPLAY: "commit_replay",
  CONFLICT: "commit_conflict",
  FLOOR_REGRESSION: "commit_floor_regression",
  REVOCATION_REGRESSION: "commit_revocation_regression",
  WITNESS_REGRESSION: "commit_witness_regression",
  REVOKED: "authority_revoked",
});

const sha256hex = (value) => createHash("sha256").update(value).digest("hex");
const readJson = (p) => JSON.parse(readFileSync(p, "utf8"));
const HEX64 = /^[0-9a-f]{64}$/;
const SUBMISSION_WINDOW_MS = 5 * 60 * 1000;

function writeAtomic(path, value) {
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, JSON.stringify(value, null, 2) + "\n", { mode: 0o600 });
  renameSync(tmp, path);
}

/** The exact fields a submitting service signs. Nothing else is covered, and nothing else is trusted. */
export function commitmentFields(commitment) {
  return {
    v: COMMIT_PROTOCOL,
    submitter: commitment.submitter,
    at: commitment.at,
    sequence: commitment.sequence,
    stateDigest: commitment.stateDigest,
    freshnessFloors: commitment.freshnessFloors ?? {},
    revokedCredentials: [...(commitment.revokedCredentials ?? [])].sort(),
    witness: {
      size: commitment.witness?.size ?? 0,
      root: commitment.witness?.root ?? "",
      quorumMet: commitment.witness?.quorumMet === true,
    },
  };
}

export function signCommitment(commitment, keys) {
  return signHybrid(COMMIT_CONTEXT, commitmentFields(commitment), keys);
}

/** Rotation / revocation / bootstrap authorizations are signed by the ROTATION authority, not the signing key. */
export function signRotationAuthorization(action, payload, keys) {
  return signHybrid(ROTATION_CONTEXT, { action, ...payload }, keys);
}

export function emptyState(rootId) {
  return {
    v: AUTHORITY_SCHEMA,
    rootId,
    keyGeneration: 1,
    revokedAt: null,
    sequence: -1,
    stateDigest: null,
    checkpointId: null,
    floors: {},
    revoked: [],
    witness: { size: 0, root: "", quorumMet: false },
    digestHistory: {},
    historyLength: 0,
    chainHead: "genesis",
    committedAt: null,
    checkpoint: null,
    activeKeyFile: "authority-key-1.SECRET.json",
  };
}

/**
 * Decide one commitment against the retained state. Pure: the clock, the state and the submission are inputs, so the
 * decision is reproducible and testable without a running service. Every branch that is not an advance is a refusal.
 */
export function evaluateCommitment(state, commitment, options = {}) {
  const now = options.now ?? new Date();
  if (state.revokedAt) return { ok: false, reason: REFUSALS.REVOKED, detail: "the authority is revoked" };

  const fields = commitmentFields(commitment);
  if (typeof fields.stateDigest !== "string" || !HEX64.test(fields.stateDigest)) {
    return { ok: false, reason: REFUSALS.SHAPE, detail: "stateDigest must be a sha256 hex digest" };
  }
  if (!Number.isSafeInteger(fields.sequence) || fields.sequence < 0) {
    return { ok: false, reason: REFUSALS.SHAPE, detail: "sequence must be a non-negative integer" };
  }
  if (!Number.isFinite(Date.parse(fields.at))) return { ok: false, reason: REFUSALS.SHAPE, detail: "at must be a timestamp" };
  for (const [scope, floor] of Object.entries(fields.freshnessFloors)) {
    if (!HEX64.test(scope)) return { ok: false, reason: REFUSALS.SHAPE, detail: `floor scope ${scope} is not a 64-hex scope` };
    if (!Number.isSafeInteger(floor) || floor < 0) return { ok: false, reason: REFUSALS.SHAPE, detail: `floor ${scope} is not a non-negative integer` };
  }
  if (!Array.isArray(fields.revokedCredentials) || fields.revokedCredentials.some((id) => typeof id !== "string" || id === "")) {
    return { ok: false, reason: REFUSALS.SHAPE, detail: "revokedCredentials must be an array of ids" };
  }
  const skew = now.getTime() - Date.parse(fields.at);
  if (skew > SUBMISSION_WINDOW_MS || skew < -60_000) {
    return { ok: false, reason: REFUSALS.SUBMISSION_STALE_TIME, detail: "submission timestamp is outside the accepted window" };
  }

  // First commitment: the authority must have been initialised against a CURRENT service, and the bootstrap
  // authorization proves that decision was made by the rotation authority rather than by whatever submitted first.
  if (state.sequence < 0) {
    if (!options.bootstrapAuthorized) {
      return { ok: false, reason: REFUSALS.BOOTSTRAP_UNAUTHORIZED, detail: "the first commitment requires a bootstrap authorization from the rotation authority" };
    }
    return { ok: true, advance: true, detail: "initial commitment" };
  }

  if (fields.sequence < state.sequence) {
    return { ok: false, reason: REFUSALS.STALE, detail: `submitted sequence ${fields.sequence} is behind retained ${state.sequence}` };
  }
  if (fields.sequence === state.sequence) {
    const same = fields.stateDigest === state.stateDigest
      && JSON.stringify(sortObject(fields.freshnessFloors)) === JSON.stringify(sortObject(state.floors))
      && JSON.stringify(fields.revokedCredentials) === JSON.stringify([...state.revoked].sort())
      && (fields.witness.size ?? 0) === (state.witness.size ?? 0);
    return same
      ? { ok: true, advance: false, detail: "idempotent: this is the retained position" }
      : { ok: false, reason: REFUSALS.CONFLICT, detail: `a different state is already committed at sequence ${fields.sequence}` };
  }

  // sequence > retained: the state must be NEW, and nothing may go backwards.
  if (fields.stateDigest === state.stateDigest) {
    return { ok: false, reason: REFUSALS.REPLAY, detail: "the submitted digest is the retained state at a higher sequence" };
  }
  if (state.digestHistory[fields.stateDigest] !== undefined) {
    return { ok: false, reason: REFUSALS.REPLAY, detail: `this digest was already committed at sequence ${state.digestHistory[fields.stateDigest]}` };
  }
  for (const [scope, floor] of Object.entries(state.floors)) {
    const submitted = fields.freshnessFloors[scope] ?? 0;
    if (submitted < floor) {
      return { ok: false, reason: REFUSALS.FLOOR_REGRESSION, detail: `floor ${scope} would fall from ${floor} to ${submitted}` };
    }
  }
  for (const id of state.revoked) {
    if (!fields.revokedCredentials.includes(id)) {
      return { ok: false, reason: REFUSALS.REVOCATION_REGRESSION, detail: `revoked credential ${id} would be reinstated` };
    }
  }
  if ((fields.witness.size ?? 0) < (state.witness.size ?? 0)) {
    return { ok: false, reason: REFUSALS.WITNESS_REGRESSION, detail: `witness head would move backwards from ${state.witness.size} to ${fields.witness.size}` };
  }
  return { ok: true, advance: true, detail: `advance ${state.sequence} -> ${fields.sequence}` };
}

const sortObject = (value) => Object.fromEntries(Object.entries(value).sort(([a], [b]) => (a < b ? -1 : 1)));

/** The exact bytes the deployment writes as its checkpoint. Signed with the authority's own hybrid key. */
export function signCheckpoint(state, fields, keys, issuedAt = new Date().toISOString()) {
  const chain = sha256hex(`${state.chainHead}:${fields.stateDigest}:${fields.sequence}`).slice(0, 32);
  const body = {
    v: RESTORATION_PROTOCOL,
    checkpointId: `rcp-${fields.sequence}-${chain}`,
    sequence: fields.sequence,
    stateDigest: fields.stateDigest,
    issuedAt,
  };
  const signature = signHybrid(RESTORATION_DOMAIN, restorationCheckpointBody(body), keys);
  return { ...body, signature };
}

/** Apply an accepted commitment to the state and append it to the authenticated history. */
export function applyCommitment(state, fields, checkpoint, options = {}) {
  const next = {
    ...state,
    sequence: fields.sequence,
    stateDigest: fields.stateDigest,
    checkpointId: checkpoint.checkpointId,
    floors: { ...fields.freshnessFloors },
    revoked: [...fields.revokedCredentials].sort(),
    witness: { ...fields.witness },
    digestHistory: { ...state.digestHistory, [fields.stateDigest]: fields.sequence },
    historyLength: state.historyLength + 1,
    chainHead: checkpoint.checkpointId,
    committedAt: checkpoint.issuedAt,
    // The signed checkpoint is PERSISTED so `/checkpoint` is byte-stable: the gate caches an authorization on the
    // checkpoint's bytes, and a re-signed (different ML-DSA randomness) checkpoint on every read would defeat it.
    checkpoint,
  };
  if (options.historyFile) {
    appendFileSync(options.historyFile, JSON.stringify({
      sequence: checkpoint.sequence,
      checkpointId: checkpoint.checkpointId,
      stateDigest: checkpoint.stateDigest,
      issuedAt: checkpoint.issuedAt,
      submitter: fields.submitter,
      prevCheckpointId: state.checkpointId,
    }) + "\n");
  }
  return next;
}

/* ------------------------ storage ------------------------ */

export function loadAuthority(dir) {
  const root = resolve(dir);
  const statePathForKeys = join(root, "state", "state.json");
  const prior = existsSync(statePathForKeys) ? readJson(statePathForKeys) : null;
  const secret = readJson(join(root, prior?.activeKeyFile ?? "authority-key-1.SECRET.json"));
  const keys = signingKeysFromSeeds({
    ed25519Seed: fromB64(secret.ed25519Seed),
    mlDsaSeed: fromB64(secret.mlDsaSeed),
  });
  const publicFile = readJson(join(root, "authority.public.json"));
  const submitters = readJson(join(root, "submitters.json"));
  const rotation = readJson(join(root, "rotation-key.public.json"));
  const statePath = statePathForKeys;
  const state = prior ?? emptyState(secret.rootId);
  return { dir: root, secret, keys, publicFile, submitters, rotation, state, statePath, historyFile: join(root, "state", "history.jsonl") };
}

export function initAuthority(dir, options = {}) {
  const root = resolve(dir);
  mkdirSync(join(root, "state"), { recursive: true, mode: 0o700 });
  const rootId = options.rootId ?? "synthetic-restoration-authority-1";
  const secretPath = join(root, "authority-key-1.SECRET.json");
  if (existsSync(secretPath)) throw new Error(`an authority key already exists in ${root}; refusing to overwrite it`);
  const seeds = { ed25519Seed: randomBytes(32), mlDsaSeed: randomBytes(32) };
  const keys = signingKeysFromSeeds(seeds);
  writeFileSync(secretPath, JSON.stringify({ rootId, ed25519Seed: toB64(seeds.ed25519Seed), mlDsaSeed: toB64(seeds.mlDsaSeed) }), { mode: 0o600, flag: "wx" });
  try { chmodSync(secretPath, 0o600); } catch { /* not POSIX */ }
  const publicFile = { rootId, ed25519_public_key: toB64(keys.ed25519PublicKey), ml_dsa_public_key: toB64(keys.mlDsaPublicKey) };
  writeFileSync(join(root, "authority.public.json"), JSON.stringify(publicFile, null, 2) + "\n");

  // The submitting service authenticates itself; the rotation authority authorizes bootstrap, rotation and
  // revocation. They are DIFFERENT keys so that a compromised signing key cannot rotate itself or re-bootstrap.
  const submitterCount = Number(options.submitters ?? 1);
  const submitters = [];
  for (let i = 1; i <= submitterCount; i += 1) {
    const id = i === 1 ? (options.submitterId ?? "synthetic-platform-service") : `synthetic-platform-service-${i}`;
    const secret = { ed25519Seed: randomBytes(32), mlDsaSeed: randomBytes(32) };
    const k = signingKeysFromSeeds(secret);
    writeFileSync(join(root, `${id}.SECRET.json`), JSON.stringify({ id, ed25519Seed: toB64(secret.ed25519Seed), mlDsaSeed: toB64(secret.mlDsaSeed) }), { mode: 0o600, flag: "wx" });
    submitters.push({ id, ed25519_public_key: toB64(k.ed25519PublicKey), ml_dsa_public_key: toB64(k.mlDsaPublicKey) });
  }
  writeFileSync(join(root, "submitters.json"), JSON.stringify(submitters, null, 2) + "\n");

  const rotationSecret = { ed25519Seed: randomBytes(32), mlDsaSeed: randomBytes(32) };
  const rotationKeys = signingKeysFromSeeds(rotationSecret);
  writeFileSync(join(root, "rotation-key.SECRET.json"), JSON.stringify({ ed25519Seed: toB64(rotationSecret.ed25519Seed), mlDsaSeed: toB64(rotationSecret.mlDsaSeed) }), { mode: 0o600, flag: "wx" });
  writeFileSync(join(root, "rotation-key.public.json"), JSON.stringify({ ed25519_public_key: toB64(rotationKeys.ed25519PublicKey), ml_dsa_public_key: toB64(rotationKeys.mlDsaPublicKey) }, null, 2) + "\n");

  writeAtomic(join(root, "state", "state.json"), emptyState(rootId));
  writeFileSync(join(root, "state", "history.jsonl"), "");
  return { dir: root, publicFile, submitters: submitters.length };
}

/** The deployment configuration the gate pins. Public keys and retained positions only. */
export function authorityFile(authority) {
  const { state, publicFile } = authority;
  return {
    v: AUTHORITY_FILE_SCHEMA,
    ...publicFile,
    independentFloors: state.floors,
    independentRevokedCredentials: state.revoked,
    ...(state.witness?.root ? { witness: state.witness } : {}),
  };
}

/* ------------------------ service ------------------------ */

/** Verify a rotation/bootstrap/revocation authorization signed by the ROTATION authority. */
export function verifyRotationAuthorization(authority, raw, action, payload) {
  if (typeof raw !== "string" || raw === "") return false;
  let signature;
  try { signature = JSON.parse(Buffer.from(raw, "base64").toString("utf8")); } catch { return false; }
  return verifyHybrid(ROTATION_CONTEXT, { action, ...payload }, signature, authority.rotation)?.both === true;
}

export function createAuthorityServer(authority, options = {}) {
  const now = options.now ?? (() => new Date());
  let state = authority.state;
  let generation = authority.state.keyGeneration ?? 1;
  let keys = authority.keys;
  let publicFile = authority.publicFile;

  const persist = () => writeAtomic(authority.statePath, state);
  const json = (res, status, value) => {
    res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store" });
    res.end(JSON.stringify(value));
  };
  const verifySubmission = (headers, fields) => {
    const id = headers["x-sentient-submitter"];
    const raw = headers["x-sentient-submission"];
    if (typeof id !== "string" || typeof raw !== "string") return { ok: false, reason: REFUSALS.UNAUTHENTICATED, detail: "missing submitter identity or signature" };
    const submitter = authority.submitters.find((s) => s.id === id);
    if (!submitter) return { ok: false, reason: REFUSALS.UNAUTHENTICATED, detail: `unknown submitter ${id}` };
    let signature;
    try { signature = JSON.parse(Buffer.from(raw, "base64").toString("utf8")); } catch { return { ok: false, reason: REFUSALS.UNAUTHENTICATED, detail: "signature is not JSON" }; }
    const verified = verifyHybrid(COMMIT_CONTEXT, { ...fields, submitter: id }, signature, submitter);
    if (verified?.both !== true) return { ok: false, reason: REFUSALS.UNAUTHENTICATED, detail: "submission signature does not verify" };
    return { ok: true };
  };
  const verifyRotation = (headers, action, payload) => verifyRotationAuthorization(authority, headers["x-sentient-rotation-authorization"], action, payload);
  const bootstrapOk = (raw) => verifyRotationAuthorization(authority, raw, "bootstrap", { rootId: publicFile.rootId });

  return {
    get state() { return state; },
    get publicFile() { return publicFile; },
    bootstrapAuthorized: bootstrapOk,
    /** Submission authentication is part of the service, not of the HTTP layer, so it cannot be skipped. */
    verifySubmission: (headers, commitment) => verifySubmission(headers, commitmentFields(commitment)),
    /** Commit one security-state position. Synchronous by design: the caller awaits this before treating the state
     *  change as committed, so the unprotected interval is the round trip, not an unbounded background delay. */
    commit(commitment, { bootstrapAuthorized = false } = {}) {
      const fields = { ...commitmentFields(commitment), submitter: commitment.submitter };
      const decision = evaluateCommitment(state, commitment, { now: now(), bootstrapAuthorized });
      if (!decision.ok) return { ok: false, ...decision };
      if (!decision.advance) return { ok: true, idempotent: true, checkpoint: currentCheckpoint() };
      const checkpoint = signCheckpoint(state, fields, keys, now().toISOString());
      state = applyCommitment(state, fields, checkpoint, { historyFile: authority.historyFile });
      persist();
      return { ok: true, idempotent: false, checkpoint, sequence: state.sequence };
    },
    rotate(newKeys, newPublic, { authorization, action = "rotate", activeKeyFile = state.activeKeyFile }) {
      if (!verifyRotation({ "x-sentient-rotation-authorization": authorization }, action, { rootId: publicFile.rootId, generation: generation + 1, newPublic })) {
        return { ok: false, reason: "rotation_unauthorized" };
      }
      keys = newKeys;
      publicFile = newPublic;
      generation += 1;
      state = { ...state, keyGeneration: generation, activeKeyFile };
      // Re-sign the retained position with the NEW key so the published checkpoint stays verifiable under the
      // public key the deployment now pins. The position itself does not move: rotation is not a state change.
      if (state.sequence >= 0) {
        state = { ...state, checkpoint: signCheckpoint({ ...state }, { sequence: state.sequence, stateDigest: state.stateDigest }, keys, state.committedAt ?? now().toISOString()) };
      }
      persist();
      return { ok: true, generation, publicFile };
    },
    revoke(authorization) {
      if (!verifyRotation({ "x-sentient-rotation-authorization": authorization }, "revoke", { rootId: publicFile.rootId })) {
        return { ok: false, reason: "revocation_unauthorized" };
      }
      state = { ...state, revokedAt: now().toISOString() };
      persist();
      return { ok: true, revokedAt: state.revokedAt };
    },
    currentCheckpoint() { return currentCheckpoint(); },
  };

  /** Byte-stable: the persisted signature is returned, never a fresh one for an unchanged position. */
  function currentCheckpoint() {
    if (state.sequence < 0 || !state.stateDigest) return null;
    if (state.checkpoint) return state.checkpoint;
    return signCheckpoint({ ...state }, { sequence: state.sequence, stateDigest: state.stateDigest }, keys, state.committedAt ?? now().toISOString());
  }
}

export function startAuthorityService(dir, options = {}) {
  const authority = loadAuthority(dir);
  const service = createAuthorityServer(authority, options);
  const port = Number(options.port ?? 8750);
  const server = createServer(async (req, res) => {
    const jsonOut = (status, value) => { try { res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store" }); res.end(JSON.stringify(value)); } catch { /* client gone */ } };
    try {
    if (req.method === "GET" && req.url === "/health") {
      const state = service.state;
      return jsonOut(200, { ok: !state.revokedAt, role: "restoration-authority", rootId: state.rootId, sequence: state.sequence, revoked: !!state.revokedAt, keyGeneration: state.keyGeneration });
    }
    if (req.method === "GET" && req.url === "/checkpoint") {
      // A revoked authority publishes NOTHING further. Its last checkpoint may still be authentic, but the
      // deployment's refresh job must see a refusal rather than a fresh-looking artefact from a retired signer.
      if (service.state.revokedAt) return jsonOut(409, { error: REVOCATION_REFUSAL });
      const checkpoint = service.currentCheckpoint();
      if (!checkpoint) return jsonOut(409, { error: "no_committed_position" });
      return jsonOut(200, checkpoint);
    }
    if (req.method === "GET" && req.url === "/authority-file") {
      return jsonOut(200, authorityFile({ state: service.state, publicFile: service.publicFile }));
    }
    if (req.method === "GET" && req.url === "/status") {
      const state = service.state;
      return jsonOut(200, {
        rootId: state.rootId, sequence: state.sequence, checkpointId: state.checkpointId,
        floors: Object.keys(state.floors).length, revoked: state.revoked.length, witnessSize: state.witness.size,
        historyLength: state.historyLength, chainHead: state.chainHead, keyGeneration: state.keyGeneration,
        revokedAt: state.revokedAt,
      });
    }
    if (req.method === "POST" && req.url === "/commit") {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      let body;
      try { body = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}"); } catch { return jsonOut(400, { ok: false, reason: REFUSALS.SHAPE }); }
      const commitment = { ...body, submitter: req.headers["x-sentient-submitter"] };
      const auth = service.state.revokedAt
        ? { ok: false, reason: REFUSALS.REVOKED }
        : service.verifySubmission(req.headers, commitment);
      if (!auth.ok) return jsonOut(401, { ok: false, reason: auth.reason, detail: auth.detail });
      const bootstrapHeader = req.headers["x-sentient-bootstrap-authorization"];
      const bootstrapAuthorized = typeof bootstrapHeader === "string" && service.bootstrapAuthorized(bootstrapHeader);
      const result = service.commit(commitment, { bootstrapAuthorized });
      return jsonOut(result.ok ? 200 : 409, result);
    }
    if (req.method === "POST" && req.url === "/revoke") {
      const raw = req.headers["x-sentient-rotation-authorization"];
      const result = service.revoke(typeof raw === "string" ? raw : "");
      return jsonOut(result.ok ? 200 : 403, result);
    }
      return jsonOut(404, { error: "not_found" });
    } catch (error) {
      // An internal failure must be a status the caller can see, never a dropped connection that a client would
      // read as ambiguous.
      return jsonOut(500, { ok: false, reason: "authority_internal_error", detail: String(error?.message || error) });
    }
  });
  return new Promise((resolveServer) => server.listen(port, "127.0.0.1", () => resolveServer({ server, service, port })));
}

/* ------------------------ CLI ------------------------ */

const isMain = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (isMain) {
  const [cmd, dir, ...rest] = process.argv.slice(2);
  const flag = (name, dflt) => { const i = rest.indexOf(`--${name}`); return i >= 0 ? rest[i + 1] : dflt; };
  try {
    if (cmd === "init") {
      const result = initAuthority(dir, { rootId: flag("root-id"), submitterId: flag("submitter-id"), submitters: flag("submitters") });
      console.log(JSON.stringify({ initialized: result.dir, rootId: result.publicFile.rootId, submitters: result.submitters, note: "synthetic keys; SEE the .SECRET.json files on this host only" }, null, 2));
      process.exit(0);
    } else if (cmd === "serve") {
      const { port } = await startAuthorityService(dir, { port: flag("port", "8750") });
      console.log(JSON.stringify({ authority: resolve(dir), listening: port, endpoints: ["/health", "/checkpoint", "/authority-file", "/status", "POST /commit", "POST /revoke"] }));
    } else if (cmd === "authority-file") {
      const authority = loadAuthority(dir);
      const file = authorityFile(authority);
      const out = flag("out");
      if (out) writeFileSync(resolve(out), JSON.stringify(file, null, 2) + "\n");
      console.log(JSON.stringify(file, null, 2));
      process.exit(0);
    } else if (cmd === "rotate") {
      const authorization = readFileSync(resolve(flag("authorization")), "utf8").trim();
      const authority = loadAuthority(dir);
      const seeds = { ed25519Seed: randomBytes(32), mlDsaSeed: randomBytes(32) };
      const keys = signingKeysFromSeeds(seeds);
      const generation = (authority.state.keyGeneration ?? 1) + 1;
      const publicFile = { rootId: `${authority.publicFile.rootId}-g${generation}`, ed25519_public_key: toB64(keys.ed25519PublicKey), ml_dsa_public_key: toB64(keys.mlDsaPublicKey) };
      const activeKeyFile = `authority-key-${generation}.SECRET.json`;
      // The new key is written BEFORE the state names it, so a crash leaves an unused key rather than a dangling
      // pointer to a key that does not exist.
      writeFileSync(join(resolve(dir), activeKeyFile), JSON.stringify({ rootId: publicFile.rootId, ed25519Seed: toB64(seeds.ed25519Seed), mlDsaSeed: toB64(seeds.mlDsaSeed) }), { mode: 0o600, flag: "wx" });
      const service = createAuthorityServer(authority, {});
      const result = service.rotate(keys, publicFile, { authorization, activeKeyFile });
      if (!result.ok) { console.error(JSON.stringify(result)); process.exit(1); }
      writeFileSync(join(resolve(dir), "authority.public.json"), JSON.stringify(publicFile, null, 2) + "\n");
      console.log(JSON.stringify({ rotated: true, generation, publicFile }, null, 2));
      process.exit(0);
    } else if (cmd === "revoke") {
      const authorization = readFileSync(resolve(flag("authorization")), "utf8").trim();
      const authority = loadAuthority(dir);
      const result = createAuthorityServer(authority, {}).revoke(authorization);
      if (!result.ok) { console.error(JSON.stringify(result)); process.exit(1); }
      console.log(JSON.stringify({ revoked: true, ...result }, null, 2));
      process.exit(0);
    } else if (cmd === "verify") {
      const authority = loadAuthority(dir);
      const state = authority.state;
      const problems = [];
      if (state.sequence < 0) problems.push("no committed position");
      if (state.historyLength !== Object.keys(state.digestHistory).length) problems.push("history length does not match the digest history");
      for (const [digest, sequence] of Object.entries(state.digestHistory)) {
        if (!HEX64.test(digest)) problems.push(`digest ${digest} is not a sha256 digest`);
        if (sequence > state.sequence) problems.push(`digest ${digest} claims a future sequence`);
      }
      console.log(JSON.stringify({ ok: problems.length === 0, rootId: state.rootId, sequence: state.sequence, historyLength: state.historyLength, chainHead: state.chainHead, problems }, null, 2));
      process.exit(problems.length === 0 ? 0 : 1);
    } else {
      console.error("usage: restoration-authority-service.mjs init|serve|authority-file|rotate|revoke|verify <dir> [...]");
      process.exit(2);
    }
  } catch (error) {
    console.error(JSON.stringify({ ok: false, error: String(error?.stack || error) }, null, 2));
    process.exit(1);
  }
}
