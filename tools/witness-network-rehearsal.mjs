#!/usr/bin/env node
// Category E / B4 — CONTROLLED FOUR-OPERATOR WITNESS NETWORK REHEARSAL (SMAX-002).
//
//   node tools/witness-network-rehearsal.mjs <setDir> [--json-out <file>] [--only s1,s3]
//
// Executes the fifteen required scenarios against FOUR REAL OPERATOR PROCESSES started from four independently
// generated packages, each with its own signing key, its own state directory and its own port, plus a real
// log-signed Merkle tree this harness serves over HTTP. Nothing contacts a real log, and no real credential exists.
//
// It verifies with the SAME code a client uses: `verifyCosignedHeadWithConfig`, `enforceDirectoryTrust` in
// `witnessed` mode, `verifyWitnessConfigUpdate` and `verifyBootstrapConfig`. A scenario passes only when the
// intended security assertion holds — a crash or a syntax error is never a pass.
//
// WHAT THIS PROVES: four separately keyed, separately stated, separately addressed witness services cosign a log;
// three-of-four reaches quorum; two unavailable does not; a revoked witness stops counting; a rollback and a split
// view produce signed evidence and halt the witness; an invalid signature does not count; configuration rollback is
// refused; state survives a restart and a restore.
// WHAT THIS DOES NOT PROVE: that the four operators are separately ORGANIZED. Four directories, four ports and four
// keys on one machine are software separation. The reports say exactly that.
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync, cpSync } from "node:fs";
import { spawn, spawnSync } from "node:child_process";
import { createServer, get as httpGet, request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { newDeviceSeeds, signingKeysFromSeeds, toB64 } from "../dist/business/core.js";
import * as T from "../dist/experimental/transparency.js";
import {
  configHash,
  enforceDirectoryTrust,
  verifyBootstrapConfig,
  verifyCosignedHeadWithConfig,
  verifyWitnessConfigUpdate,
  signWitnessConfig,
  witnessCosign,
} from "../dist/experimental/witness.js";
import { checkIndependence } from "./operator-onboarding.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const readJson = (p) => JSON.parse(readFileSync(p, "utf8"));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/* ------------------------ process helpers ------------------------ */

function freePort() {
  return new Promise((resolvePort, reject) => {
    const server = createServer();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolvePort(port));
    });
  });
}

const oneShot = (url) => new Promise((resolveRequest) => {
  const target = new URL(url);
  const request = httpGet({ hostname: target.hostname, port: target.port, path: target.pathname + target.search, agent: false }, (response) => {
    let raw = "";
    response.on("data", (d) => { raw += d; });
    response.on("end", () => {
      let body = null;
      try { body = JSON.parse(raw); } catch { body = raw; }
      resolveRequest({ status: response.statusCode, body });
    });
  });
  request.on("error", () => resolveRequest({ status: 0, body: null }));
  request.setTimeout(5_000, () => { request.destroy(); resolveRequest({ status: 0, body: null }); });
});

const postJson = (url, payload, timeout = 10_000) => new Promise((resolveRequest) => {
  const target = new URL(url);
  const data = Buffer.from(JSON.stringify(payload));
  const request = httpRequest({ hostname: target.hostname, port: target.port, path: target.pathname, method: "POST", agent: false, headers: { "content-type": "application/json", "content-length": data.length } }, (response) => {
    let raw = "";
    response.on("data", (d) => { raw += d; });
    response.on("end", () => {
      let body = null;
      try { body = JSON.parse(raw); } catch { body = raw; }
      resolveRequest({ status: response.statusCode, body });
    });
  });
  request.on("error", () => resolveRequest({ status: 0, body: null }));
  request.setTimeout(timeout, () => { request.destroy(); resolveRequest({ status: 0, body: null }); });
  request.end(data);
});

/**
 * Run a one-shot child tool WITHOUT blocking this process: the rehearsal's own HTTP log servers live in this event
 * loop, so `spawnSync` here would deadlock a child that has to call them back.
 */
function runOnce(command, args, timeoutMs = 60_000) {
  return new Promise((resolveRun) => {
    const child = spawn(command, args, { stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => { stdout += d; });
    child.stderr.on("data", (d) => { stderr += d; });
    const timer = setTimeout(() => { try { child.kill("SIGKILL"); } catch { /* gone */ } }, timeoutMs);
    child.once("exit", (status) => { clearTimeout(timer); resolveRun({ status, stdout, stderr }); });
    child.once("error", (error) => { clearTimeout(timer); resolveRun({ status: null, stdout, stderr: String(error) }); });
  });
}

async function waitFor(fn, what, timeoutMs = 30_000) {
  const started = Date.now();
  for (;;) {
    const value = await fn();
    if (value) return value;
    if (Date.now() - started > timeoutMs) throw new Error(`timed out waiting for ${what}`);
    await sleep(120);
  }
}

/* ------------------------ the log ------------------------ */

/**
 * A real log: a Merkle tree of entries, signed tree heads, consistency proofs and cosignature/evidence receipt.
 * `setEntries` advances the head; `truncate` makes it shorter (a rollback to detect). A second instance built from
 * different entries at the same size is a split view.
 */
export function createLogServer({ logId, keys, entries }) {
  let currentEntries = [...entries];
  let tree = null;
  let head = null;
  const submissions = { cosignature: [], evidence: [] };

  const rebuild = () => {
    tree = new T.MerkleTree(currentEntries.map((entry) => T.leafHash(entry)));
    head = T.signTreeHead({ logId, size: tree.size, root: T.hashToHex(tree.root()), timestamp: new Date().toISOString() }, keys);
  };
  rebuild();

  const server = createServer(async (req, res) => {
    let raw = "";
    for await (const chunk of req) raw += chunk;
    let body = {};
    try { body = JSON.parse(raw || "{}"); } catch { body = {}; }
    const send = (status, value) => { res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store" }); res.end(JSON.stringify(value)); };
    if (body.action === "head") return send(200, { head });
    if (body.action === "consistency") {
      try {
        return send(200, { proof: tree.consistencyProof(body.first, body.second).map(T.hashToHex) });
      } catch (error) {
        return send(400, { error: String(error?.message || error) });
      }
    }
    if (body.action === "submit_cosignature") { submissions.cosignature.push(body.cosignature); return send(200, { ok: true }); }
    if (body.action === "submit_evidence") { submissions.evidence.push(body.evidence); return send(200, { ok: true }); }
    return send(404, { error: "unknown_action" });
  });

  return {
    async listen() {
      await new Promise((r) => server.listen(0, "127.0.0.1", r));
      this.url = `http://127.0.0.1:${server.address().port}`;
      return this;
    },
    get head() { return head; },
    get tree() { return tree; },
    get entries() { return currentEntries; },
    submissions,
    setEntries(next) { currentEntries = [...next]; rebuild(); return head; },
    truncate(to) { currentEntries = currentEntries.slice(0, to); rebuild(); return head; },
    cosignaturesForCurrentHead() {
      return submissions.cosignature.filter((c) => c && c.size === head.size && c.root === head.root);
    },
    async close() {
      server.closeAllConnections?.();
      await new Promise((r) => { const t = setTimeout(r, 1500); server.close(() => { clearTimeout(t); r(); }); });
    },
  };
}

/* ------------------------ witness processes ------------------------ */

const running = new Set();

function startWitness({ tool, stateDir, logUrl, logKeyFile, port }) {
  const child = spawn(process.execPath, [tool, "serve", stateDir, "--log", logUrl, "--log-key", logKeyFile, "--port", String(port), "--interval", "15"], { stdio: "ignore" });
  running.add(child);
  return child;
}

async function stopWitness(child) {
  if (!child || child.exitCode !== null) { running.delete(child); return; }
  await new Promise((r) => {
    const timer = setTimeout(() => { try { child.kill("SIGKILL"); } catch { /* already gone */ } r(); }, 5_000);
    child.once("exit", () => { clearTimeout(timer); r(); });
    try { child.kill(); } catch { clearTimeout(timer); r(); }
  });
  running.delete(child);
}

/**
 * One cosign round: start each named witness, wait until the log has that witness's submission for THIS head, then
 * stop it. The witness tool polls every 15 s, so each round is executed as a freshly started service process whose
 * first tick is immediate. That is a real service start, not a shortcut through the library.
 */
async function cosignRound({ operators, log, logKeyFile, timeoutMs = 30_000 }) {
  const children = operators.map((operator) => ({
    operator,
    child: startWitness({ tool: operator.tool, stateDir: operator.stateDir, logUrl: log.url, logKeyFile, port: operator.port }),
  }));
  try {
    for (const { operator } of children) {
      await waitFor(
        () => log.cosignaturesForCurrentHead().some((c) => c?.witnessId === operator.witnessId)
          || log.submissions.evidence.some((e) => e?.reportedBy === operator.witnessId)
          || existsSync(join(operator.stateDir, "HALTED")),
        `${operator.witnessId} to submit for size ${log.head.size}`,
        timeoutMs,
      ).catch(() => null);
    }
  } finally {
    for (const { child } of children) await stopWitness(child);
  }
}

/** A fresh, disposable operator package NOT in the trust configuration, for destructive scenarios. */
function makeProbeWitness({ label, logUrl, logKeyFile }) {
  const dir = mkdtempSync(join(tmpdir(), `sentient-probe-${label}-`));
  const built = spawnSync(process.execPath, [join(HERE, "kt-witness-operator-package.mjs"), dir, `probe-${label}`, "--log", logUrl, "--log-key", logKeyFile, "--port", "8799"], { encoding: "utf8" });
  if (built.status !== 0) throw new Error(`probe package failed: ${built.stderr || built.stdout}`);
  const manifest = JSON.parse(built.stdout);
  const operator = readJson(join(dir, "operator.json"));
  return { dir, tool: operator.tool, stateDir: operator.stateDir, witnessId: manifest.witnessId, publicKey: manifest.publicKey, port: 8799 };
}

/* ------------------------ scenarios ------------------------ */

export async function rehearse(setDir, options = {}) {
  const root = resolve(setDir);
  const set = readJson(join(root, "witness-set.json"));
  const rootSecret = readJson(join(root, "witness-config-root.SECRET.json"));
  const rootKeys = signingKeysFromSeeds({
    ed25519Seed: Uint8Array.from(Buffer.from(rootSecret.ed25519Seed, "base64")),
    mlDsaSeed: Uint8Array.from(Buffer.from(rootSecret.mlDsaSeed, "base64")),
  });
  const logId = set.logKey.logId;

  // The rehearsal serves its own log, signed by a synthetic key generated here. Same logId as the packaged set, so
  // the signed witness configuration (which commits to logId) still verifies against its pinned hash.
  const work = mkdtempSync(join(tmpdir(), "sentient-witness-rehearsal-"));
  const logKeys = signingKeysFromSeeds(newDeviceSeeds());
  const logKey = { logId, ed25519_public_key: toB64(logKeys.ed25519PublicKey), ml_dsa_public_key: toB64(logKeys.mlDsaPublicKey) };
  const logKeyFile = join(work, "log-key.rehearsal.json");
  writeFileSync(logKeyFile, JSON.stringify(logKey));

  const operators = set.operators.map((operator) => ({ ...operator, tool: readJson(join(operator.packageDir, "operator.json")).tool }));
  // Each rehearsal run starts from the PACKAGED IDENTITY with an empty checkpoint history, so runs are independent of
  // each other. The signing key, the witness id and the pinned log key are never touched — only what the operator
  // accumulated by observing a previous run's log.
  for (const operator of operators) {
    for (const file of ["checkpoint.json", "heads.jsonl", "cosignature.json", "evidence.jsonl", "HALTED"]) {
      rmSync(join(operator.stateDir, file), { force: true });
    }
  }
  const results = [];
  const only = options.only ? new Set(String(options.only).split(",").filter(Boolean)) : null;
  const want = (id) => !only || only.has(id);
  const record = (id, name, ok, detail) => { results.push({ id, name, ok: !!ok, detail }); return ok; };
  const logs = [];

  try {
    // A head every operator accepts, used by the scenarios that need a full quorum baseline.
    const logA = await createLogServer({ logId, keys: logKeys, entries: ["e-0", "e-1", "e-2"] }).listen();
    logs.push(logA);
    const configState = { current: readJson(set.configFile), versions: [readJson(set.configFile)] };

    /* --- s1: four healthy witnesses, valid three-of-four quorum ------------------------ */
    if (want("s1")) {
      await cosignRound({ operators, log: logA, logKeyFile });
      const cosignatures = logA.cosignaturesForCurrentHead();
      const quorum = verifyCosignedHeadWithConfig({ head: logA.head, cosignatures, config: configState.current });
      const enforcement = enforceDirectoryTrust({ head: logA.head, cosignatures, config: configState.current, pinnedHead: null, logKey, mode: "witnessed", minIndependentOperators: 3 });
      record(
        "s1",
        "four healthy witnesses reach a verified three-of-four quorum",
        quorum.ok === true && quorum.count === 4 && quorum.operators === 4 && enforcement.allow === true
          && enforcement.independence === "independent_witnesses" && enforcement.preventsSplitView === true && enforcement.independentOperators === 4,
        { count: quorum.count, operators: quorum.operators, witnesses: quorum.witnesses, intersection: enforcement.allow ? enforcement.quorumIntersection : null, independentOperators: enforcement.allow ? enforcement.independentOperators : null },
      );
    }

    /* --- s2: witnessed mode refuses single-operator witness sets ------------------------ */
    if (want("s2")) {
      await cosignRound({ operators, log: logA, logKeyFile });
      const cosignatures = logA.cosignaturesForCurrentHead();
      const asSingleOperator = { ...configState.current, witnesses: configState.current.witnesses.map((w) => ({ ...w, independent: false })) };
      const witnessed = enforceDirectoryTrust({ head: logA.head, cosignatures, config: asSingleOperator, pinnedHead: null, logKey, mode: "witnessed", minIndependentOperators: 3 });
      const pinned = enforceDirectoryTrust({ head: logA.head, cosignatures, config: asSingleOperator, pinnedHead: null, logKey, mode: "pinned-log" });
      record(
        "s2",
        "witnessed mode refuses witnesses not marked independent; pinned-log still reports single-operator trust",
        witnessed.allow === false && witnessed.reason === "independence_required" && pinned.allow === true && pinned.independence === "single_operator",
        { witnessed: witnessed.allow ? null : witnessed.reason, pinnedLogIndependence: pinned.allow ? pinned.independence : null },
      );
    }

    /* --- s3: one unavailable witness, quorum still met ------------------------ */
    if (want("s3")) {
      logA.setEntries(["e-0", "e-1", "e-2", "e-3"]);
      await cosignRound({ operators: operators.slice(0, 3), log: logA, logKeyFile });
      const quorum = verifyCosignedHeadWithConfig({ head: logA.head, cosignatures: logA.cosignaturesForCurrentHead(), config: configState.current });
      record(
        "s3",
        "one unavailable witness still yields a valid three-of-four quorum",
        quorum.ok === true && quorum.count === 3 && quorum.operators === 3 && quorum.inactiveWitnesses.length === 0,
        { count: quorum.count, operators: quorum.operators, unavailable: operators[3].witnessId },
      );
    }

    /* --- s4: two unavailable witnesses, quorum refused ------------------------ */
    if (want("s4")) {
      logA.setEntries(["e-0", "e-1", "e-2", "e-3", "e-4"]);
      await cosignRound({ operators: operators.slice(0, 2), log: logA, logKeyFile });
      const cosignatures = logA.cosignaturesForCurrentHead();
      const quorum = verifyCosignedHeadWithConfig({ head: logA.head, cosignatures, config: configState.current });
      const enforcement = enforceDirectoryTrust({ head: logA.head, cosignatures, config: configState.current, pinnedHead: null, logKey, mode: "witnessed", minIndependentOperators: 3 });
      record(
        "s4",
        "two unavailable witnesses are REFUSED, never silently accepted as witnessed transparency",
        quorum.ok === false && quorum.reason === "quorum" && enforcement.allow === false && enforcement.reason === "quorum_short",
        { count: quorum.count, quorum: configState.current.quorum, refusal: enforcement.allow ? null : enforcement.reason },
      );
    }

    /* --- s5: one malicious witness cosigns a conflicting head ------------------------ */
    if (want("s5")) {
      logA.setEntries(["e-0", "e-1", "e-2", "e-3", "e-4", "e-5"]);
      await cosignRound({ operators, log: logA, logKeyFile });
      const conflicting = await createLogServer({ logId, keys: logKeys, entries: ["x-0", "x-1", "x-2", "x-3", "x-4", "x-5"] }).listen();
      logs.push(conflicting);
      const rogue = operators[3];
      const seed = readFileSync(join(rogue.stateDir, "witness.seed"), "utf8").trim();
      const hex = (h) => Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16));
      const rogueKeys = signingKeysFromSeeds({ ed25519Seed: hex(seed.slice(0, 64)), mlDsaSeed: hex(seed.slice(64)) });
      const evil = witnessCosign({ witnessId: rogue.witnessId, witnessKeys: rogueKeys, logKey, last: null, next: conflicting.head, consistency: [] });
      const honest = logA.cosignaturesForCurrentHead();
      const forHonest = verifyCosignedHeadWithConfig({ head: logA.head, cosignatures: [...honest, evil.cosignature], config: configState.current });
      const forConflicting = verifyCosignedHeadWithConfig({ head: conflicting.head, cosignatures: [evil.cosignature], config: configState.current });
      record(
        "s5",
        "one malicious witness cosigning a conflicting head cannot produce a second quorum",
        forHonest.ok === true && forHonest.count === 4 && forConflicting.ok === false && forConflicting.count === 1
          && logA.head.size === conflicting.head.size && logA.head.root !== conflicting.head.root,
        {
          honestHeadQuorum: forHonest.count, conflictingHeadQuorum: forConflicting.count, sameSize: logA.head.size,
          intersection: 2 * configState.current.quorum - configState.current.witnesses.length, malicious: 1,
        },
      );
    }

    /* --- s6: duplicate operator identity ------------------------ */
    if (want("s6")) {
      const registry = readJson(join(root, "operator-registry.json"));
      const duplicate = structuredClone(registry);
      duplicate.operators[1].operatorId = duplicate.operators[0].operatorId;
      const finding = checkIndependence(duplicate, { scope: "witness" });
      let configRefused = false;
      try {
        signWitnessConfig(
          { ...stripSignatures(configState.current), version: 99, prevHash: null, witnesses: configState.current.witnesses.map((w, i) => (i === 1 ? { ...w, witnessId: configState.current.witnesses[0].witnessId } : w)) },
          [{ rootId: configState.current.roots.keys[0].rootId, keys: rootKeys }],
        );
      } catch (error) {
        configRefused = /config_witnesses/.test(String(error?.message || error));
      }
      record(
        "s6",
        "a duplicate operator identifier is refused by onboarding and cannot enter a signed configuration",
        finding.ok === false && finding.findings.some((f) => f.code === "operator_id_duplicate") && configRefused,
        { findings: finding.findings.filter((f) => f.code === "operator_id_duplicate").map((f) => f.detail), configurationRefused: configRefused },
      );
    }

    /* --- s7: duplicate witness key ------------------------ */
    if (want("s7")) {
      await cosignRound({ operators, log: logA, logKeyFile });
      const registry = readJson(join(root, "operator-registry.json"));
      const duplicate = structuredClone(registry);
      duplicate.operators[1].publicKeys = { ...duplicate.operators[0].publicKeys };
      const finding = checkIndependence(duplicate, { scope: "witness" });
      const seed = readFileSync(join(operators[0].stateDir, "witness.seed"), "utf8").trim();
      const hex = (h) => Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16));
      const sharedKeys = signingKeysFromSeeds({ ed25519Seed: hex(seed.slice(0, 64)), mlDsaSeed: hex(seed.slice(64)) });
      const witnessOneCosig = logA.cosignaturesForCurrentHead().find((c) => c.witnessId === operators[0].witnessId);
      const underSecondId = witnessCosign({ witnessId: operators[1].witnessId, witnessKeys: sharedKeys, logKey, last: null, next: logA.head, consistency: [] });
      // A configuration that ADMITS the duplicate key is what turns the collision into a second cosignature that
      // verifies. Onboarding is the control that prevents such a configuration; that is why it must refuse.
      const duplicatedConfig = signWitnessConfig(
        {
          ...stripSignatures(configState.current),
          version: configState.current.version + 1,
          prevHash: configHash(configState.current),
          issuedAt: new Date().toISOString(),
          witnesses: configState.current.witnesses.map((w) => (w.witnessId === operators[1].witnessId
            ? { ...w, ed25519_public_key: operators[0].publicKey.ed25519_public_key, ml_dsa_public_key: operators[0].publicKey.ml_dsa_public_key }
            : w)),
        },
        [{ rootId: configState.current.roots.keys[0].rootId, keys: rootKeys }],
      );
      const counted = verifyCosignedHeadWithConfig({ head: logA.head, cosignatures: [witnessOneCosig, underSecondId.cosignature].filter(Boolean), config: duplicatedConfig });
      record(
        "s7",
        "a duplicate witness key is refused by onboarding, and is shown to inflate a raw cosignature count if it is not",
        finding.ok === false && finding.findings.some((f) => f.code === "duplicate_signing_key") && counted.count === 2,
        { findings: finding.findings.filter((f) => f.code === "duplicate_signing_key").map((f) => f.detail), countFromOneKeyUnderTwoIds: counted.count },
      );
    }

    /* --- s8: invalid witness signature ------------------------ */
    if (want("s8")) {
      await cosignRound({ operators, log: logA, logKeyFile });
      // Exactly three cosignatures (the fourth operator is treated as unavailable), then one of them is tampered:
      // three valid reaches quorum, two does not. This shows the tampered signature is not counted.
      const available = logA.cosignaturesForCurrentHead().slice(0, 3);
      const intact = verifyCosignedHeadWithConfig({ head: logA.head, cosignatures: available, config: configState.current });
      const flipFirstByte = (b64) => {
        const bytes = Uint8Array.from(Buffer.from(b64, "base64"));
        bytes[0] ^= 0xff;
        return Buffer.from(bytes).toString("base64");
      };
      const cosignatures = available.map((c, i) => (i === 0 ? { ...c, signature: { ...c.signature, mlDsa: flipFirstByte(c.signature.mlDsa) } } : c));
      const quorum = verifyCosignedHeadWithConfig({ head: logA.head, cosignatures, config: configState.current });
      const enforcement = enforceDirectoryTrust({ head: logA.head, cosignatures, config: configState.current, pinnedHead: null, logKey, mode: "witnessed", minIndependentOperators: 3 });
      record(
        "s8",
        "a tampered cosignature does not count: three valid cosignatures reach quorum, the tampered set does not",
        intact.ok === true && intact.count === 3 && quorum.ok === false && quorum.count === 3 - 1 && enforcement.allow === false && enforcement.reason === "quorum_short",
        { intactCount: intact.count, tamperedCount: quorum.count, quorum: configState.current.quorum, tampered: cosignatures[0].witnessId, refusal: enforcement.allow ? null : enforcement.reason },
      );
    }

    /* --- s9: revoked witness ------------------------ */
    if (want("s9")) {
      const revokedAt = new Date(Date.now() - 1000).toISOString();
      const v2Body = {
        ...stripSignatures(configState.current),
        version: configState.current.version + 1,
        prevHash: configHash(configState.current),
        issuedAt: new Date().toISOString(),
        witnesses: configState.current.witnesses.map((w, i) => (i === 3 ? { ...w, revokedAt } : w)),
      };
      const v2 = signWitnessConfig(v2Body, [{ rootId: v2Body.roots.keys[0].rootId, keys: rootKeys }]);
      const update = verifyWitnessConfigUpdate(configState.current, v2);
      logA.setEntries([...logA.entries, `e-${logA.entries.length}`]);
      await cosignRound({ operators, log: logA, logKeyFile });
      const cosignatures = logA.cosignaturesForCurrentHead();
      const underRevocation = verifyCosignedHeadWithConfig({ head: logA.head, cosignatures, config: v2 });
      const revokedOnly = cosignatures.filter((c) => c.witnessId === operators[3].witnessId || c.witnessId === operators[2].witnessId);
      const refused = verifyCosignedHeadWithConfig({ head: logA.head, cosignatures: revokedOnly, config: v2 });
      let unreachableRefused = false;
      try {
        signWitnessConfig(
          { ...stripSignatures(v2), version: v2.version + 1, prevHash: configHash(v2), witnesses: v2.witnesses.map((w, i) => (i >= 2 ? { ...w, revokedAt } : w)) },
          [{ rootId: v2Body.roots.keys[0].rootId, keys: rootKeys }],
        );
      } catch (error) {
        unreachableRefused = /config_quorum_unreachable/.test(String(error?.message || error));
      }
      if (update.ok) { configState.current = update.config; configState.versions.push(update.config); }
      record(
        "s9",
        "a revoked witness stops counting, and a revocation that would drop below quorum cannot even be signed",
        update.ok === true && underRevocation.ok === true && underRevocation.inactiveWitnesses.includes(operators[3].witnessId)
          && refused.ok === false && unreachableRefused === true,
        { revoked: operators[3].witnessId, inactiveWitnesses: underRevocation.inactiveWitnesses, countUnderRevocation: underRevocation.count, countFromRevokedPair: refused.count, unreachableConfigurationRefused: unreachableRefused },
      );
    }

    /* --- s10: stale configuration ------------------------ */
    if (want("s10")) {
      const staleAttempt = verifyWitnessConfigUpdate(configState.current, configState.versions[0]);
      const bootstrapOk = verifyBootstrapConfig(readJson(set.configFile), set.configHash);
      const bootstrapBad = verifyBootstrapConfig(readJson(set.configFile), "0".repeat(64));
      record(
        "s10",
        "a stale configuration is refused as a rollback, and a wrong pinned hash is refused",
        staleAttempt.ok === false && staleAttempt.reason === "rollback" && bootstrapOk.ok === true && bootstrapBad.ok === false && bootstrapBad.reason === "pinned_hash",
        { update: staleAttempt.ok ? null : staleAttempt.reason, bootstrap: bootstrapOk.ok, wrongPin: bootstrapBad.ok ? null : bootstrapBad.reason },
      );
    }

    /* --- s11: conflicting checkpoint (rollback) ------------------------ */
    if (want("s11")) {
      const probeLog = await createLogServer({ logId, keys: logKeys, entries: ["p-0", "p-1", "p-2", "p-3"] }).listen();
      logs.push(probeLog);
      const probe = makeProbeWitness({ label: "rollback", logUrl: probeLog.url, logKeyFile });
      await cosignRound({ operators: [probe], log: probeLog, logKeyFile });
      const accepted = readJson(join(probe.stateDir, "checkpoint.json"));
      const port = await freePort();
      const child = startWitness({ tool: probe.tool, stateDir: probe.stateDir, logUrl: probeLog.url, logKeyFile, port });
      await waitFor(() => oneShot(`http://127.0.0.1:${port}/witness`).then((r) => r.status === 200), "probe http");
      probeLog.truncate(2);
      await waitFor(() => (probeLog.submissions.evidence.length ? probeLog.submissions.evidence[0] : null), "rollback evidence", 40_000).catch(() => null);
      await stopWitness(child);
      const evidence = probeLog.submissions.evidence.find((e) => e?.reportedBy === probe.witnessId);
      record(
        "s11",
        "a conflicting (rolled-back) checkpoint produces signed evidence and halts cosigning",
        !!evidence && evidence.kind === "rollback" && evidence.first.size > evidence.second.size && existsSync(join(probe.stateDir, "HALTED")) && accepted.size === 4,
        { kind: evidence?.kind, from: evidence?.first?.size, to: evidence?.second?.size, halted: existsSync(join(probe.stateDir, "HALTED")) },
      );
      rmSync(probe.dir, { recursive: true, force: true });
    }

    /* --- s12: gossip-based equivocation detection ------------------------ */
    if (want("s12")) {
      const gossipLog = await createLogServer({ logId, keys: logKeys, entries: ["g-0", "g-1", "g-2"] }).listen();
      const twinLog = await createLogServer({ logId, keys: logKeys, entries: ["h-0", "h-1", "h-2"] }).listen();
      logs.push(gossipLog, twinLog);
      const peerA = makeProbeWitness({ label: "gossip-a", logUrl: gossipLog.url, logKeyFile });
      const peerB = makeProbeWitness({ label: "gossip-b", logUrl: twinLog.url, logKeyFile });
      await cosignRound({ operators: [peerA], log: gossipLog, logKeyFile });
      await cosignRound({ operators: [peerB], log: twinLog, logKeyFile });
      const port = await freePort();
      const serverA = startWitness({ tool: peerA.tool, stateDir: peerA.stateDir, logUrl: gossipLog.url, logKeyFile, port });
      await waitFor(() => oneShot(`http://127.0.0.1:${port}/witness`).then((r) => r.status === 200), "peer A http");
      const gossip = await postJson(`http://127.0.0.1:${port}/gossip`, { head: twinLog.head });
      await stopWitness(serverA);
      // An independent monitor on the same log, comparing with the other peer's accepted checkpoint, exits 3.
      const peerBPort = await freePort();
      const serverB = startWitness({ tool: peerB.tool, stateDir: peerB.stateDir, logUrl: twinLog.url, logKeyFile, port: peerBPort });
      await waitFor(() => oneShot(`http://127.0.0.1:${peerBPort}/checkpoint`).then((r) => r.body?.checkpoint), "peer B http");
      const monitorState = mkdtempSync(join(tmpdir(), "sentient-monitor-"));
      writeFileSync(join(monitorState, "monitor-head.json"), JSON.stringify(gossipLog.head));
      const monitor = await runOnce(process.execPath, [peerA.tool, "monitor", monitorState, "--log", gossipLog.url, "--log-key", logKeyFile, "--peer", `http://127.0.0.1:${peerBPort}`], 60_000);
      await stopWitness(serverB);
      const monitorDetected = monitor.status === 3 || /split_view/.test(String(monitor.stdout || ""));
      record(
        "s12",
        "gossip reports a split view with evidence, and an independent monitor refuses the conflicting peer",
        gossip.status === 409 && gossip.body?.result === "split_view" && !!gossip.body?.evidence && monitorDetected === true,
        { gossipStatus: gossip.status, gossipResult: gossip.body?.result, evidenceKind: gossip.body?.evidence?.kind, monitorExit: monitor.status, monitorOutput: String(monitor.stdout || "").slice(0, 400) },
      );
      rmSync(peerA.dir, { recursive: true, force: true });
      rmSync(peerB.dir, { recursive: true, force: true });
      rmSync(monitorState, { recursive: true, force: true });
    }

    /* --- s13: operator restart ------------------------ */
    if (want("s13")) {
      const before = readJson(join(operators[0].stateDir, "checkpoint.json"));
      const port = await freePort();
      const first = startWitness({ tool: operators[0].tool, stateDir: operators[0].stateDir, logUrl: logA.url, logKeyFile, port });
      await waitFor(() => oneShot(`http://127.0.0.1:${port}/checkpoint`).then((r) => r.body?.checkpoint), "witness 1 checkpoint");
      await stopWitness(first);
      const second = startWitness({ tool: operators[0].tool, stateDir: operators[0].stateDir, logUrl: logA.url, logKeyFile, port });
      const after = await waitFor(() => oneShot(`http://127.0.0.1:${port}/checkpoint`).then((r) => r.body?.checkpoint), "checkpoint after restart");
      const health = spawnSync(process.execPath, [join(operators[0].packageDir, "healthcheck.mjs"), `http://127.0.0.1:${port}`], { encoding: "utf8" });
      const evidence = await oneShot(`http://127.0.0.1:${port}/evidence`);
      await stopWitness(second);
      record(
        "s13",
        "an operator restart preserves the accepted checkpoint and produces no false evidence",
        after.size === before.size && after.root === before.root && health.status === 0 && Array.isArray(evidence.body?.evidence) && evidence.body.evidence.length === 0,
        { sizeBefore: before.size, sizeAfter: after.size, healthcheckExit: health.status },
      );
    }

    /* --- s14: persistent-state restoration ------------------------ */
    if (want("s14")) {
      const original = operators[2].stateDir;
      const backup = join(work, "witness-3-backup");
      const accepted = readJson(join(original, "checkpoint.json"));
      cpSync(original, backup, { recursive: true });
      rmSync(original, { recursive: true, force: true });
      const identityMissing = !existsSync(join(original, "witness.seed"));
      cpSync(backup, original, { recursive: true });
      const port = await freePort();
      const child = startWitness({ tool: operators[2].tool, stateDir: original, logUrl: logA.url, logKeyFile, port });
      const restored = await waitFor(() => oneShot(`http://127.0.0.1:${port}/checkpoint`).then((r) => r.body?.checkpoint), "restored checkpoint");
      const health = spawnSync(process.execPath, [join(operators[2].packageDir, "healthcheck.mjs"), `http://127.0.0.1:${port}`], { encoding: "utf8" });
      await stopWitness(child);
      // An authentic-but-OLDER position must not be silently adopted: a forged root at the previous size is
      // reported as equivocation rather than trusted as a checkpoint.
      const older = join(work, "witness-3-forged");
      cpSync(original, older, { recursive: true });
      writeFileSync(join(older, "checkpoint.json"), JSON.stringify({ ...accepted, size: accepted.size - 1, root: "00".repeat(32) }));
      const olderPort = await freePort();
      const olderChild = startWitness({ tool: operators[2].tool, stateDir: older, logUrl: logA.url, logKeyFile, port: olderPort });
      await waitFor(() => oneShot(`http://127.0.0.1:${olderPort}/evidence`).then((r) => (r.body?.evidence ?? []).length > 0), "forged-root evidence", 40_000).catch(() => null);
      const olderEvidence = await oneShot(`http://127.0.0.1:${olderPort}/evidence`);
      await stopWitness(olderChild);
      const forgedRootDetected = (olderEvidence.body?.evidence ?? []).length > 0;
      record(
        "s14",
        "state restoration re-establishes the exact accepted position, and a forged older root is detected rather than trusted",
        identityMissing === true && restored.size === accepted.size && restored.root === accepted.root && health.status === 0 && forgedRootDetected === true,
        { restoredSize: restored.size, acceptedSize: accepted.size, healthcheckExit: health.status, forgedRootDetected },
      );
      rmSync(older, { recursive: true, force: true });
      rmSync(backup, { recursive: true, force: true });
    }

    /* --- s15: valid credential rotation ------------------------ */
    if (want("s15")) {
      const newDir = join(work, "witness-5");
      const built = spawnSync(process.execPath, [join(HERE, "kt-witness-operator-package.mjs"), newDir, "synthetic-witness-5", "--log", set.log, "--log-key", logKeyFile, "--port", "8805"], { encoding: "utf8" });
      if (built.status !== 0) throw new Error(`rotation package failed: ${built.stderr || built.stdout}`);
      const manifest = JSON.parse(built.stdout);
      const rotatedOperator = { ...readJson(join(newDir, "operator.json")), witnessId: manifest.witnessId, tool: readJson(join(newDir, "operator.json")).tool, port: 8805 };
      const v3Body = {
        ...stripSignatures(configState.current),
        version: configState.current.version + 1,
        prevHash: configHash(configState.current),
        issuedAt: new Date().toISOString(),
        witnesses: [
          ...configState.current.witnesses.filter((w) => !w.revokedAt),
          { witnessId: manifest.witnessId, ed25519_public_key: manifest.publicKey.ed25519_public_key, ml_dsa_public_key: manifest.publicKey.ml_dsa_public_key, operator: "synthetic-org-epsilon", independent: true, validFrom: new Date().toISOString(), revokedAt: null },
        ],
      };
      let rotated = null;
      let rotationAccepted = false;
      try {
        rotated = signWitnessConfig(v3Body, [{ rootId: v3Body.roots.keys[0].rootId, keys: rootKeys }]);
        rotationAccepted = verifyWitnessConfigUpdate(configState.current, rotated).ok === true;
      } catch {
        rotationAccepted = false;
      }
      let rotatedQuorum = { ok: false, count: 0, witnesses: [] };
      if (rotated) {
        logA.setEntries([...logA.entries, `e-${logA.entries.length}`]);
        await cosignRound({ operators: [...operators, rotatedOperator], log: logA, logKeyFile });
        rotatedQuorum = verifyCosignedHeadWithConfig({ head: logA.head, cosignatures: logA.cosignaturesForCurrentHead(), config: rotated });
      }
      record(
        "s15",
        "an authorized rotation admits a new independent operator whose cosignature counts, without reinstating a revoked one",
        rotationAccepted === true && rotatedQuorum.ok === true && rotatedQuorum.witnesses.includes(manifest.witnessId) && !rotatedQuorum.witnesses.includes(operators[3].witnessId),
        { rotationAccepted, count: rotatedQuorum.count, witnesses: rotatedQuorum.witnesses, revokedStillExcluded: !rotatedQuorum.witnesses.includes(operators[3].witnessId) },
      );
      rmSync(newDir, { recursive: true, force: true });
    }

    const ok = results.length > 0 && results.every((r) => r.ok);
    return { ok, set: root, topology: set.topology, logId, scenarios: results.sort((a, b) => a.id.localeCompare(b.id, "en", { numeric: true })) };
  } finally {
    for (const child of [...running]) await stopWitness(child);
    for (const log of logs) await log.close();
    rmSync(work, { recursive: true, force: true });
  }
}

const stripSignatures = (signed) => {
  const { signatures: _signatures, ...body } = signed;
  return body;
};

/* ------------------------ CLI ------------------------ */

const isMain = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (isMain) {
  const [setDir, ...rest] = process.argv.slice(2);
  const flag = (name, dflt) => { const i = rest.indexOf(`--${name}`); return i >= 0 ? rest[i + 1] : dflt; };
  if (!setDir) {
    console.error("usage: witness-network-rehearsal.mjs <setDir> [--json-out <file>] [--only s1,s3]");
    process.exit(2);
  }
  rehearse(setDir, { only: flag("only") })
    .then((result) => {
      const out = flag("json-out");
      if (out) writeFileSync(resolve(out), JSON.stringify(result, null, 2) + "\n");
      console.log(JSON.stringify(result, null, 2));
      process.exit(result.ok ? 0 : 1);
    })
    .catch((error) => {
      console.error(JSON.stringify({ ok: false, error: String(error?.stack || error) }, null, 2));
      process.exit(1);
    });
}
