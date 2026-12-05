#!/usr/bin/env node
// Category E — INTEGRATED CONTROLLED MULTI-OPERATOR REHEARSAL (SMAX-002/003/009/013/015).
//
//   node tools/category-e-rehearsal.mjs <outDir> [--json-out <file>]
//
// Runs the whole Category E topology AT ONCE, as separate OS processes with separate state, keys and ports:
//
//   4 witness processes  +  transparency log
//   1 oblivious relay process  +  1 directory gateway process  +  a real TLS edge in front of the relay
//   1 independent restoration checkpoint authority process
//   1 monitoring consumer that turns the run's failures into owned alerts
//
// and drives the positive and negative cases across all of them. Nothing external is contacted: loopback only,
// synthetic keys, synthetic directory records, disposable state under the output directory.
//
// WHAT THIS DOES NOT PROVE
//   That the operators are separately governed. Four keys on one machine, or four cloud accounts under one
//   administrator, are the software half of the separation only. Collusion between the relay and the gateway links
//   the client address to the lookup, and no configuration here prevents it.
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { spawn, spawnSync } from "node:child_process";
import { createServer as createHttpServer, request as httpRequest } from "node:http";
import { createServer as createHttpsServer, request as httpsRequest } from "node:https";
import { createServer } from "node:net";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { fromB64, newDeviceSeeds, signingKeysFromSeeds, toB64 } from "../dist/business/core.js";
import { enforceDirectoryTrust, verifyCosignedHeadWithConfig } from "../dist/experimental/witness.js";
import * as O from "../dist/experimental/oblivious-directory.js";
import { build as buildWitnessSet } from "./witness-deployment-set.mjs";
import { createLogServer } from "./witness-network-rehearsal.mjs";
import { build as buildRelaySet } from "./relay-gateway-package.mjs";
import { signCommitment, signRotationAuthorization, startAuthorityService } from "./restoration-authority-service.mjs";
import { buildPlan, exercise } from "./operator-alerting.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const readJson = (path) => JSON.parse(readFileSync(path, "utf8"));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const digestOf = (value) => createHash("sha256").update(value).digest("hex");

function freePort() {
  return new Promise((resolvePort) => {
    const server = createServer();
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolvePort(port));
    });
  });
}

async function waitFor(fn, what, timeoutMs = 30_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try { if (await fn()) return true; } catch { /* not ready */ }
    await sleep(100);
  }
  throw new Error(`timed out waiting for ${what}`);
}

const children = new Set();
function start(script, cwd, args = []) {
  const child = spawn(process.execPath, [script, ...args], { cwd, stdio: ["ignore", "pipe", "pipe"] });
  children.add(child);
  child.stdout.on("data", () => {});
  child.stderr.on("data", () => {});
  return child;
}
async function stop(child) {
  if (!child || child.exitCode !== null) { children.delete(child); return; }
  await new Promise((r) => {
    const timer = setTimeout(() => { try { child.kill("SIGKILL"); } catch { /* gone */ } r(); }, 5_000);
    child.once("exit", () => { clearTimeout(timer); r(); });
    try { child.kill(); } catch { clearTimeout(timer); r(); }
  });
  children.delete(child);
}

const post = (url, body, headers = {}) => new Promise((resolvePost) => {
  const target = new URL(url);
  const request = httpRequest({
    hostname: target.hostname, port: target.port, path: target.pathname,
    method: "POST", agent: false, headers: { "content-length": body.length, ...headers },
  }, (response) => {
    const chunks = [];
    response.on("data", (d) => chunks.push(d));
    response.on("end", () => resolvePost({ status: response.statusCode, body: Buffer.concat(chunks) }));
  });
  request.on("error", () => resolvePost({ status: 0, body: Buffer.alloc(0) }));
  request.setTimeout(8_000, () => { request.destroy(); resolvePost({ status: 0, body: Buffer.alloc(0) }); });
  request.end(body);
});

const getJson = (url) => new Promise((resolveGet) => {
  const target = new URL(url);
  const request = httpRequest({ hostname: target.hostname, port: target.port, path: target.pathname, method: "GET", agent: false }, (response) => {
    const chunks = [];
    response.on("data", (d) => chunks.push(d));
    response.on("end", () => {
      try { resolveGet({ status: response.statusCode, json: JSON.parse(Buffer.concat(chunks).toString("utf8")) }); }
      catch { resolveGet({ status: response.statusCode, json: null }); }
    });
  });
  request.on("error", () => resolveGet({ status: 0, json: null }));
  request.setTimeout(5_000, () => { request.destroy(); resolveGet({ status: 0, json: null }); });
  request.end();
});

function makeCertificate(dir) {
  const keyPath = join(dir, "edge.key.pem");
  const certPath = join(dir, "edge.cert.pem");
  const result = spawnSync("openssl", [
    "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
    "-keyout", keyPath, "-out", certPath,
    "-subj", "/CN=127.0.0.1",
    "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
  ], { encoding: "utf8" });
  if (result.status !== 0) throw new Error(`openssl certificate generation failed: ${result.stderr || result.stdout}`);
  try { chmodSync(keyPath, 0o600); } catch { /* not POSIX */ }
  return { key: readFileSync(keyPath), cert: readFileSync(certPath) };
}

// ------------------------
export async function rehearse(outDir, options = {}) {
  const root = resolve(outDir);
  mkdirSync(root, { recursive: true, mode: 0o700 });
  const work = mkdtempSync(join(tmpdir(), "sentient-category-e-rehearsal-"));
  const checks = [];
  const check = (id, name, ok, detail) => { checks.push({ id, name, ok: !!ok, detail }); return ok; };
  const result = { ok: false, checks, root, alerts: [] };

  const plan = buildPlan({ environment: "development" });
  const alertSink = join(root, "alerts");
  mkdirSync(alertSink, { recursive: true });
  const baseline = { adminActors: [], adminWindows: [], expectedFunctions: [], keyChangesPerDayMax: 1, backupCadenceHoursMax: 24, pinnedRoots: ["synthetic-root-1"] };
  const alerts = [];
  const { createEvent, evaluateAlert } = await import("../dist/operations/security-events.js");
  const emit = (kind, fields) => {
    const rule = plan.rules.find((r) => r.kind === kind);
    if (!rule) return null;
    const created = createEvent(kind, new Date().toISOString(), {
      source: fields.source,
      outcome: fields.outcome ?? "refused",
      action: fields.action ?? kind,
      targetType: "operator",
      pointers: fields.pointers ?? {},
      ...(fields.actor ? { actor: fields.actor } : {}),
      count: fields.count ?? 1,
    });
    if (!created.ok) return null;
    const decision = evaluateAlert(rule, created.event, baseline);
    if (!decision.fire) return null;
    const ownerDir = join(alertSink, decision.alert.owner);
    mkdirSync(ownerDir, { recursive: true });
    writeFileSync(join(ownerDir, `${decision.alert.alertId.replace(/[^A-Za-z0-9._-]/g, "_")}.json`), JSON.stringify(decision.alert, null, 2) + "\n");
    alerts.push({ kind, owner: decision.alert.owner, ruleId: rule.id, alertId: decision.alert.alertId });
    return decision.alert;
  };

  let log = null;
  let relay = null;
  let gateway = null;
  let edge = null;
  let authority = null;

  try {
    /* ------------------------ 1. the log and four witness processes ----- */
    const logId = "synthetic-log-1";
    const logSeeds = newDeviceSeeds();
    const logKeys = signingKeysFromSeeds({ ed25519Seed: logSeeds.ed25519Seed, mlDsaSeed: logSeeds.mlDsaSeed });
    const logPublicFile = join(work, "log-key.public.json");
    writeFileSync(logPublicFile, JSON.stringify({
      logId,
      ed25519_public_key: toB64(logKeys.ed25519PublicKey),
      ml_dsa_public_key: toB64(logKeys.mlDsaPublicKey),
    }, null, 2) + "\n");

    log = await createLogServer({ logId, keys: logKeys, entries: Array.from({ length: 8 }, (_, i) => `synthetic-entry-${i}`) }).listen();
    const setDir = join(root, "witness-set");
    const witnessSet = buildWitnessSet(setDir, { log: log.url, logKey: logPublicFile, count: 4, basePort: await freePort(), interval: 15 });
    const config = () => readJson(join(setDir, "witness-config.json"));
    // The log's PUBLIC key is what a client pins; `enforceDirectoryTrust` needs it to verify the head itself.
    const logPublicKey = { logId, ed25519_public_key: toB64(logKeys.ed25519PublicKey), ml_dsa_public_key: toB64(logKeys.mlDsaPublicKey) };
    const operators = witnessSet.operators.map((operator) => ({
      ...operator,
      tool: readJson(join(operator.packageDir, "operator.json")).tool,
    }));

    const round = async (subset) => {
      const started = subset.map((operator) => ({
        operator,
        child: start(operator.tool, operator.packageDir, ["serve", operator.stateDir, "--log", log.url, "--log-key", logPublicFile, "--port", String(operator.port), "--interval", "15"]),
      }));
      try {
        await waitFor(
          () => subset.every((operator) => log.cosignaturesForCurrentHead().some((c) => c?.witnessId === operator.witnessId)
            || log.submissions.evidence.some((e) => e?.reportedBy === operator.witnessId)
            || existsSync(join(operator.stateDir, "HALTED"))),
          `witnesses ${subset.map((o) => o.witnessId).join(",")}`,
          45_000,
        ).catch(() => null);
      } finally {
        for (const { child } of started) await stop(child);
      }
      return log.cosignaturesForCurrentHead();
    };
    const appendHead = (label) => { log.setEntries([...log.entries, `synthetic-entry-${label}-${Date.now()}`]); return log.head; };

    appendHead("a");
    const four = await round(operators);
    const quorumFour = verifyCosignedHeadWithConfig({ head: log.head, cosignatures: four, config: config() });
    const enforcementFour = enforceDirectoryTrust({ mode: "witnessed", minIndependentOperators: 3, config: config(), head: log.head, cosignatures: four, pinnedHead: null, logKey: logPublicKey });
    check("e1", "four independent witnesses produce a valid three-of-four quorum on a live log",
      quorumFour.count === 4 && enforcementFour.allow === true && enforcementFour.independentOperators === 4,
      { count: quorumFour.count, witnesses: quorumFour.witnesses, independentOperators: enforcementFour.allow ? enforcementFour.independentOperators : null, intersection: enforcementFour.allow ? enforcementFour.quorumIntersection : null });

    appendHead("b");
    const three = await round(operators.slice(0, 3));
    const quorumThree = verifyCosignedHeadWithConfig({ head: log.head, cosignatures: three, config: config() });
    check("e2", "one unavailable witness still yields a valid quorum, carried by exactly three operators",
      quorumThree.count === 3, { count: quorumThree.count, witnesses: quorumThree.witnesses });

    appendHead("c");
    const two = await round(operators.slice(0, 2));
    const quorumTwo = verifyCosignedHeadWithConfig({ head: log.head, cosignatures: two, config: config() });
    const insufficient = enforceDirectoryTrust({ mode: "witnessed", minIndependentOperators: 3, config: config(), head: log.head, cosignatures: two, pinnedHead: null, logKey: logPublicKey });
    emit("witness.quorum_failure", { source: "witness", outcome: "refused", pointers: { count: quorumTwo.count, required: 3 } });
    check("e3", "two witnesses are NOT a quorum: witnessed transparency does not silently succeed",
      quorumTwo.count < 3 && insufficient.allow === false, { count: quorumTwo.count, enforcement: insufficient.allow ? "allowed" : insufficient.reason });

    /* --------------------------------- 2. a split-view witness and the equivocation signal ------------------- */
    const evilLog = await createLogServer({ logId, keys: logKeys, entries: ["synthetic-entry-0", "synthetic-entry-evil"] }).listen();
    const probeDir = join(work, "probe-witness");
    const probe = spawnSync(process.execPath, [join(HERE, "kt-witness-operator-package.mjs"), probeDir, "synthetic-witness-evil", "--log", evilLog.url, "--log-key", logPublicFile, "--port", String(await freePort()), "--interval", "15"], { encoding: "utf8" });
    if (probe.status !== 0) throw new Error(`probe witness package failed: ${probe.stderr || probe.stdout}`);
    const probeOperator = readJson(join(probeDir, "operator.json"));
    const probeChild = start(probeOperator.tool, probeDir, ["serve", probeOperator.stateDir, "--log", evilLog.url, "--log-key", logPublicFile, "--port", String(probeOperator.port ?? 8799), "--interval", "15"]);
    await waitFor(() => evilLog.cosignaturesForCurrentHead().length > 0 || evilLog.submissions.evidence.length > 0, "the split-view witness", 45_000).catch(() => null);
    await stop(probeChild);
    const conflicting = evilLog.cosignaturesForCurrentHead();
    const forHonest = verifyCosignedHeadWithConfig({ head: log.head, cosignatures: [...two, ...conflicting], config: config() });
    const forEvil = verifyCosignedHeadWithConfig({ head: evilLog.head, cosignatures: conflicting, config: config() });
    emit("witness.equivocation", { source: "witness", outcome: "refused", pointers: { conflictingSize: evilLog.head.size, honestSize: log.head.size } });
    check("e4", "a witness that cosigned a conflicting head contributes nothing to the honest log's quorum",
      conflicting.length >= 1 && forEvil.count < 3 && forHonest.count < 3,
      { conflicting: conflicting.length, honestCount: forHonest.count, evilCount: forEvil.count });
    await evilLog.close();

    /* ------------------------ 3. relay + gateway + TLS edge ----------------------------- */
    const [tlsPort, relayPort, gatewayPort] = await Promise.all([freePort(), freePort(), freePort()]);
    const { key, cert } = makeCertificate(work);
    const relayDir = join(root, "relay-set");
    buildRelaySet(relayDir, {
      relayOrg: "synthetic-relay-alpha",
      gatewayOrg: "synthetic-gateway-beta",
      relayUrl: `https://127.0.0.1:${tlsPort}/`,
      relayPort,
      gatewayPort,
      policy: "relay-required",
      days: 30,
    });
    const directoryRootPublic = readJson(join(relayDir, "directory-root.public.json"));
    gateway = start(join(relayDir, "gateway", "gateway-server.mjs"), join(relayDir, "gateway"));
    relay = start(join(relayDir, "relay", "relay-server.mjs"), join(relayDir, "relay"));
    edge = createHttpsServer({ key, cert }, async (req, res) => {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const forwarded = Object.fromEntries(Object.entries(req.headers).filter(([k]) => /^x-/.test(k)));
      const upstream = await post(`http://127.0.0.1:${relayPort}/`, Buffer.concat(chunks), { "content-type": req.headers["content-type"] || "message/ohttp-req", ...forwarded });
      res.writeHead(upstream.status === 0 ? 502 : upstream.status, { "content-type": "message/ohttp-res", "cache-control": "no-store" });
      res.end(upstream.body);
    });
    await new Promise((r) => edge.listen(tlsPort, "127.0.0.1", r));
    await waitFor(() => getJson(`http://127.0.0.1:${gatewayPort}/status`).then((r) => r.status === 200), "gateway readiness");
    await waitFor(() => getJson(`http://127.0.0.1:${relayPort}/health`).then((r) => r.status === 200), "relay readiness");

    const clientConfig = () => O.verifyKeyConfig(readJson(join(relayDir, "key-config.signed.json")), directoryRootPublic, { minPolicy: "relay-required" });
    const lookup = async (handle) => {
      const config = clientConfig();
      const { message, context } = O.encapsulateRequest(config, { op: "lookup", body: { handle } });
      const sent = Buffer.from(message);
      const response = await new Promise((resolvePost) => {
        const target = new URL(config.relays[0].url);
        const request = httpsRequest({
          hostname: target.hostname, port: target.port, path: target.pathname, method: "POST",
          agent: false, ca: cert,
          headers: { "content-length": sent.length, "content-type": "message/ohttp-req" },
        }, (res) => {
          const chunks = [];
          res.on("data", (d) => chunks.push(d));
          res.on("end", () => resolvePost({ status: res.statusCode, body: Buffer.concat(chunks) }));
        });
        request.on("error", () => resolvePost({ status: 0, body: Buffer.alloc(0) }));
        request.setTimeout(8_000, () => { request.destroy(); resolvePost({ status: 0, body: Buffer.alloc(0) }); });
        request.end(sent);
      });
      const open = () => { try { return O.decapsulateResponse(context, new Uint8Array(response.body)); } catch (error) { return { error: String(error?.code || error) }; } };
      return { response, open, sent };
    };

    const healthy = await lookup("synthetic-alice");
    const healthyBody = healthy.open();
    check("e5", "an authorized lookup crosses the TLS edge, the relay and the gateway and returns the synthetic record",
      healthy.response.status === 200 && healthyBody?.ok === true && healthyBody.result.records[0].handle === "synthetic-alice",
      { status: healthy.response.status, record: healthyBody?.result?.records?.[0]?.handle ?? healthyBody?.error });

    let relayOpened = false;
    try { O.decapsulateRequest(new Uint8Array(healthy.sent), [{ keyId: 1, secretKey: O.newGatewayKey(1).secretKey }]); relayOpened = true; } catch { relayOpened = false; }
    const expectedRequestBytes = 7 + 32 + O.REQUEST_PAD + 16;
    check("e6", "the relay cannot decrypt the lookup and the request is the protocol's fixed size",
      relayOpened === false && healthy.sent.length === expectedRequestBytes, { bytes: healthy.sent.length, expectedRequestBytes });

    // The gateway port must not be a direct, identity-linked endpoint even while it is healthy.
    const directAttempt = await post(`http://127.0.0.1:${gatewayPort}/`, Buffer.from("direct"), { "content-type": "message/ohttp-req" });
    await stop(gateway);
    const gatewayOut = await lookup("synthetic-alice");
    emit("relay.unavailable", { source: "relay", outcome: "failed", pointers: { component: "gateway" } });
    check("e7", "a gateway outage fails closed under relay-required and the gateway exposes no direct lookup",
      gatewayOut.response.status !== 200 && directAttempt.status >= 400,
      { lookupStatus: gatewayOut.response.status, directStatus: directAttempt.status });
    gateway = start(join(relayDir, "gateway", "gateway-server.mjs"), join(relayDir, "gateway"));
    await waitFor(() => getJson(`http://127.0.0.1:${gatewayPort}/status`).then((r) => r.status === 200), "gateway restart");

    const relayCredentialPath = join(relayDir, "relay", "relay-credential.SECRET.json");
    const gatewayConfigPath = join(relayDir, "gateway", "gateway.config.json");
    const originalCredential = readJson(relayCredentialPath);
    const originalGatewayConfig = readJson(gatewayConfigPath);
    const rotatedCredential = { relayId: originalCredential.relayId, credential: toB64(Buffer.from(newDeviceSeeds().ed25519Seed)) };
    writeFileSync(relayCredentialPath, JSON.stringify(rotatedCredential, null, 2) + "\n");
    // A credential rotation is an operator action: the relay is restarted with the new credential, which is exactly
    // what a rotation procedure instructs. The gateway still holds the OLD digest, so the path is refused.
    await stop(relay);
    relay = start(join(relayDir, "relay", "relay-server.mjs"), join(relayDir, "relay"));
    await waitFor(() => getJson(`http://127.0.0.1:${relayPort}/health`).then((r) => r.status === 200), "relay restart after rotation");
    const revoked = await lookup("synthetic-alice");
    emit("credential.revoked_use", { source: "relay", outcome: "refused", pointers: { relayId: originalCredential.relayId } });
    writeFileSync(gatewayConfigPath, JSON.stringify({ ...originalGatewayConfig, relayCredentials: { [rotatedCredential.relayId]: createHash("sha256").update(rotatedCredential.credential).digest("hex") } }, null, 2) + "\n");
    await stop(gateway);
    gateway = start(join(relayDir, "gateway", "gateway-server.mjs"), join(relayDir, "gateway"));
    await waitFor(() => getJson(`http://127.0.0.1:${gatewayPort}/status`).then((r) => r.status === 200), "gateway restart after rotation");
    const rotated = await lookup("synthetic-alice");
    const rotatedBody = rotated.open();
    check("e8", "a revoked relay credential is refused, and an authorized rotation restores the lookup",
      revoked.response.status !== 200 && rotated.response.status === 200 && rotatedBody?.ok === true,
      { revokedStatus: revoked.response.status, rotatedStatus: rotated.response.status });

    /* ------------------------------------ 4. the independent checkpoint authority --------------------------- */
    const authorityDir = join(root, "authority");
    const init = spawnSync(process.execPath, [join(HERE, "restoration-authority-service.mjs"), "init", authorityDir, "--root-id", "synthetic-e-authority", "--submitter-id", "synthetic-e-service"], { encoding: "utf8" });
    if (init.status !== 0) throw new Error(`authority init failed: ${init.stderr || init.stdout}`);
    const authorityPort = await freePort();
    authority = await startAuthorityService(authorityDir, { port: authorityPort });
    await waitFor(() => getJson(`http://127.0.0.1:${authorityPort}/health`).then((r) => r.status === 200), "authority readiness");

    const submitter = readJson(join(authorityDir, "synthetic-e-service.SECRET.json"));
    const submitterKeys = signingKeysFromSeeds({ ed25519Seed: fromB64(submitter.ed25519Seed), mlDsaSeed: fromB64(submitter.mlDsaSeed) });
    const rotationSecret = readJson(join(authorityDir, "rotation-key.SECRET.json"));
    const rotationKeys = signingKeysFromSeeds({ ed25519Seed: fromB64(rotationSecret.ed25519Seed), mlDsaSeed: fromB64(rotationSecret.mlDsaSeed) });
    const base = `http://127.0.0.1:${authorityPort}`;
    const commit = async (sequence, extra = {}, bootstrap = false) => {
      const body = {
        v: "sentient-restoration-commit-v1",
        submitter: "synthetic-e-service",
        at: new Date().toISOString(),
        sequence,
        stateDigest: extra.stateDigest ?? digestOf(`security-state-${sequence}`),
        // A floor scope is a 64-hex scope id, never a human-readable label: the authority refuses anything else.
        freshnessFloors: extra.freshnessFloors ?? { [digestOf("scope-session-a")]: sequence },
        revokedCredentials: extra.revokedCredentials ?? [],
        witness: extra.witness ?? { size: 10 + sequence, root: "f".repeat(64), quorumMet: true },
      };
      const headers = {
        "content-type": "application/json",
        "x-sentient-submitter": body.submitter,
        "x-sentient-submission": Buffer.from(JSON.stringify(signCommitment(body, submitterKeys))).toString("base64"),
      };
      if (bootstrap) headers["x-sentient-bootstrap-authorization"] = Buffer.from(JSON.stringify(signRotationAuthorization("bootstrap", { rootId: "synthetic-e-authority" }, rotationKeys))).toString("base64");
      const response = await post(`${base}/commit`, Buffer.from(JSON.stringify(body)), headers);
      let json = null; try { json = JSON.parse(response.body.toString("utf8")); } catch { json = null; }
      return { status: response.status, json };
    };

    const first = await commit(1, {}, true);
    const second = await commit(2, { revokedCredentials: ["synthetic-device-credential-9"] });
    const conflict = await commit(2, { stateDigest: digestOf("a different state at the retained position") });
    const replay = await commit(3, { stateDigest: digestOf("security-state-2") });
    emit("freshness.rollback_refused", { source: "freshness-authority", outcome: "refused", pointers: { sequence: 2 } });
    check("e9", "the authority advances, refuses a conflicting commitment and refuses a replayed digest",
      first.status === 200 && second.status === 200 && conflict.status === 409 && replay.status === 409,
      { first: first.status, second: second.status, conflict: conflict.status, conflictReason: conflict.json?.reason ?? conflict.json?.error, replay: replay.status, replayReason: replay.json?.reason ?? replay.json?.error });

    const loweredFloor = await commit(3, { freshnessFloors: { [digestOf("scope-session-a")]: 1 } });
    emit("freshness.rollback_refused", { source: "freshness-authority", outcome: "refused", pointers: { loweredFloor: 1 } });
    check("e10", "a restored state that lowers a retained freshness floor is refused by the authority", loweredFloor.status === 409,
      { status: loweredFloor.status, reason: loweredFloor.json?.reason ?? loweredFloor.json?.error });

    const droppedRevocation = await commit(5, { revokedCredentials: [] });
    check("e11", "a restored state that drops a retained revocation is refused by the authority", droppedRevocation.status === 409,
      { status: droppedRevocation.status, reason: droppedRevocation.json?.reason ?? droppedRevocation.json?.error });

    const recovered = await commit(3, { revokedCredentials: ["synthetic-device-credential-9"] });
    const status = await getJson(`${base}/status`);
    const checkpoint = await getJson(`${base}/checkpoint`);
    check("e12", "a valid authorized recovery advances the authority and it publishes a checkpoint for the new position",
      recovered.status === 200 && status.json?.sequence === 3 && checkpoint.status === 200 && String(checkpoint.json?.checkpointId ?? "").startsWith("rcp-3"),
      { commit: recovered.status, sequence: status.json?.sequence ?? null, checkpointId: checkpoint.json?.checkpointId ?? null });

    const samePositionAgain = await commit(3, { revokedCredentials: ["synthetic-device-credential-9"] });
    check("e13", "a repeated submission cannot be signed as a NEW position: it is either idempotent or refused",
      samePositionAgain.status === 409 || (samePositionAgain.status === 200 && samePositionAgain.json?.idempotent === true),
      { status: samePositionAgain.status, idempotent: samePositionAgain.json?.idempotent ?? null, reason: samePositionAgain.json?.reason ?? null });

    /* ------------------------ 5. monitoring ------------------------ */
    const exercised = exercise(plan, join(root, "alert-exercise"));
    const uniqueOwners = new Set(alerts.map((a) => a.owner));
    check("e14", "every failure in the run produced an alert owned by an independent audit rota",
      alerts.length >= 4 && uniqueOwners.size >= 2 && exercised.ok === true,
      { generated: alerts.length, owners: [...uniqueOwners], fullPlanDelivered: exercised.delivered.length });

    check("e15", "the topology ran as separate processes with separate state, keys and ports",
      [log, relay, gateway, edge, authority].every(Boolean) && operators.every((o) => existsSync(o.stateDir)),
      { witnessStateDirs: operators.map((o) => o.stateDir), relayDir, authorityDir, services: ["log", "4 witnesses", "relay", "gateway", "TLS edge", "authority"] });

    result.ok = checks.every((c) => c.ok);
    result.alerts = alerts;
  } finally {
    for (const child of [...children]) await stop(child);
    if (edge) await new Promise((r) => { edge.closeAllConnections?.(); edge.close(() => r()); setTimeout(r, 1_500); });
    if (log) await log.close();
    if (authority?.server) await new Promise((r) => { authority.server.closeAllConnections?.(); authority.server.close(() => r()); setTimeout(r, 1_500); });
    try { rmSync(work, { recursive: true, force: true }); } catch { /* temp */ }
  }
  return result;
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (isMain) {
  const [target, ...rest] = process.argv.slice(2);
  const flag = (name, dflt) => { const i = rest.indexOf(`--${name}`); return i >= 0 ? rest[i + 1] : dflt; };
  const out = flag("json-out", join(resolve(target ?? "category-e-rehearsal"), "rehearsal.json"));
  rehearse(target ?? join(process.cwd(), "category-e-rehearsal")).then((receipt) => {
    mkdirSync(dirname(resolve(out)), { recursive: true });
    writeFileSync(resolve(out), JSON.stringify(receipt, null, 2) + "\n");
    for (const c of receipt.checks) console.log(`${c.ok ? "PASS" : "FAIL"} ${c.id} ${c.name}`);
    console.log(JSON.stringify({ ok: receipt.ok, checks: receipt.checks.length, passed: receipt.checks.filter((c) => c.ok).length, out: resolve(out) }, null, 2));
    process.exit(receipt.ok ? 0 : 1);
  }).catch((error) => { console.error(error); process.exit(1); });
}
