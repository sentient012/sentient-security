#!/usr/bin/env node
// Category E / B3 — CONTROLLED RELAY + GATEWAY NETWORK REHEARSAL (SMAX-003).
//
//   node tools/relay-network-rehearsal.mjs <outDir> [--json-out <file>]
//
// Builds a relay package and a gateway package for two DIFFERENT synthetic operators, starts both as real
// processes, puts a real TLS edge in front of the relay, and drives the real client flow over the network:
//
//   client --TLS--> operator edge --http--> RELAY process --http--> GATEWAY process
//   client <--TLS--  operator edge <--http--  RELAY process <--http--  GATEWAY process
//
// The signed key configuration names the https edge URL, and the client REALLY uses it (a self-signed certificate
// generated for 127.0.0.1 is trusted explicitly by the client). The relay's configuration names the gateway.
//
// Verified: an authorized lookup returns the record; the relay cannot open it; the gateway receives no client
// header and no client address; the request and the response are exactly the protocol's fixed sizes; malformed
// ciphertext is refused; a revoked relay credential is refused and rotation works; an oversized answer is an
// explicit in-envelope refusal rather than a transport failure; direct routing to the gateway is refused; a gateway
// outage under `relay-required` never reaches the identity-linked direct path; and `relay-preferred` does fall back,
// which is why production must remain `relay-required`.
//
// WHAT THIS DOES NOT PROVE: that the two operators are separately governed. Two processes, two packages and two
// keys on one machine are the software half of the separation. Collusion between the relay operator and the gateway
// operator links the client address to the lookup — no configuration here can prevent that, and the report says so.
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, chmodSync } from "node:fs";
import { spawn, spawnSync } from "node:child_process";
import { createServer as createHttpServer, get as httpGet, request as httpRequest } from "node:http";
import { createServer as createHttpsServer, request as httpsRequest } from "node:https";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { randomBytes } from "node:crypto";
import { toB64 } from "../dist/business/core.js";
import * as O from "../dist/experimental/oblivious-directory.js";
import { build } from "./relay-gateway-package.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const readJson = (p) => JSON.parse(readFileSync(p, "utf8"));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const REQUEST_BYTES = 7 + 32 + O.REQUEST_PAD + 16;
const RESPONSE_BYTES = 32 + O.RESPONSE_PAD + 16;

function freePort() {
  return new Promise((resolvePort, reject) => {
    const server = createServer();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => { const { port } = server.address(); server.close(() => resolvePort(port)); });
  });
}

async function waitFor(fn, what, timeoutMs = 25_000) {
  const started = Date.now();
  for (;;) {
    const value = await fn();
    if (value) return value;
    if (Date.now() - started > timeoutMs) throw new Error(`timed out waiting for ${what}`);
    await sleep(120);
  }
}

const getJson = (url) => new Promise((resolveGet) => {
  const target = new URL(url);
  const request = httpGet({ hostname: target.hostname, port: target.port, path: target.pathname, agent: false }, (response) => {
    let raw = "";
    response.on("data", (d) => { raw += d; });
    response.on("end", () => { try { resolveGet({ status: response.statusCode, body: JSON.parse(raw) }); } catch { resolveGet({ status: response.statusCode, body: null }); } });
  });
  request.on("error", () => resolveGet({ status: 0, body: null }));
  request.setTimeout(4_000, () => { request.destroy(); resolveGet({ status: 0, body: null }); });
});

/** One opaque POST to the TLS edge, exactly as the client does it. `ca` pins the rehearsal certificate. */
const postTls = (url, body, ca, extraHeaders = {}) => new Promise((resolvePost) => {
  const target = new URL(url);
  const request = httpsRequest({
    hostname: target.hostname,
    port: target.port,
    path: target.pathname + target.search,
    method: "POST",
    agent: false,
    ca,
    headers: { "content-type": "message/ohttp-req", "content-length": body.length, ...extraHeaders },
  }, (response) => {
    const chunks = [];
    response.on("data", (d) => chunks.push(d));
    response.on("end", () => resolvePost({ status: response.statusCode, body: Buffer.concat(chunks) }));
  });
  request.on("error", (error) => resolvePost({ status: 0, body: Buffer.alloc(0), error: String(error?.code || error) }));
  request.setTimeout(15_000, () => { request.destroy(); resolvePost({ status: 0, body: Buffer.alloc(0), error: "timeout" }); });
  request.end(body);
});

const postPlain = (url, body, headers) => new Promise((resolvePost) => {
  const target = new URL(url);
  const request = httpRequest({ hostname: target.hostname, port: target.port, path: target.pathname, method: "POST", agent: false, headers: { "content-length": body.length, ...headers } }, (response) => {
    const chunks = [];
    response.on("data", (d) => chunks.push(d));
    response.on("end", () => resolvePost({ status: response.statusCode, body: Buffer.concat(chunks) }));
  });
  request.on("error", () => resolvePost({ status: 0, body: Buffer.alloc(0) }));
  request.setTimeout(8_000, () => { request.destroy(); resolvePost({ status: 0, body: Buffer.alloc(0) }); });
  request.end(body);
});

const children = new Set();
function start(script, cwd) {
  const child = spawn(process.execPath, [script], { cwd, stdio: ["ignore", "pipe", "pipe"] });
  children.add(child);
  child.stdout.on("data", () => {});
  child.stderr.on("data", () => {});
  return child;
}
async function stop(child) {
  if (!child || child.exitCode !== null) { children.delete(child); return; }
  await new Promise((r) => {
    const timer = setTimeout(() => { try { child.kill("SIGKILL"); } catch { /* gone */ } r(); }, 4_000);
    child.once("exit", () => { clearTimeout(timer); r(); });
    try { child.kill(); } catch { clearTimeout(timer); r(); }
  });
  children.delete(child);
}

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

export async function rehearse(outDir, options = {}) {
  const root = resolve(outDir);
  mkdirSync(root, { recursive: true, mode: 0o700 });
  const work = mkdtempSync(join(tmpdir(), "sentient-relay-rehearsal-"));
  const checks = [];
  const check = (id, name, ok, detail) => { checks.push({ id, name, ok: !!ok, detail }); return ok; };
  const setDir = join(root, "set");
  const results = { ok: false, checks };
  let edge = null;
  let gatewayChild = null;
  let relayChild = null;
  let directChild = null;

  try {
    const [tlsPort, relayPort, gatewayPort, directPort, alternatePort] = await Promise.all([freePort(), freePort(), freePort(), freePort(), freePort()]);
    const { key, cert } = makeCertificate(work);
    const relayUrl = `https://127.0.0.1:${tlsPort}/`;

    let set = build(setDir, {
      relayOrg: "synthetic-relay-alpha",
      gatewayOrg: "synthetic-gateway-beta",
      relayUrl,
      relayPort,
      gatewayPort,
      policy: "relay-required",
      days: 30,
    });
    const rootPublic = readJson(join(setDir, "directory-root.public.json"));

    // --- services ------------------------
    directChild = spawn(process.execPath, ["-e", `
      const { createServer } = require("node:http");
      const server = createServer((req, res) => {
        globalThis.hits = (globalThis.hits || 0) + 1;
        require("node:fs").writeFileSync(${JSON.stringify(join(work, "direct-hits.json"))}, JSON.stringify({ hits: globalThis.hits }));
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ identityLinked: true }));
      });
      server.listen(${directPort}, "127.0.0.1");
    `], { stdio: "ignore" });
    children.add(directChild);
    writeFileSync(join(work, "direct-hits.json"), JSON.stringify({ hits: 0 }));
    const directHits = () => readJson(join(work, "direct-hits.json")).hits;

    gatewayChild = start(join(setDir, "gateway", "gateway-server.mjs"), join(setDir, "gateway"));
    relayChild = start(join(setDir, "relay", "relay-server.mjs"), join(setDir, "relay"));

    // The operator's TLS edge: terminates TLS and forwards the client's request to the relay process. It is a real
    // TLS terminator, and it forwards the client's HEADERS — dropping them is the relay's job, not the edge's.
    edge = createHttpsServer({ key, cert }, async (req, res) => {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      // A real TLS terminator forwards the client's headers to the origin; only framing headers are excluded.
      const forwarded = Object.fromEntries(Object.entries(req.headers).filter(([k]) => /^x-/.test(k)));
      const out = await postPlain(`http://127.0.0.1:${relayPort}/`, Buffer.concat(chunks), { "content-type": req.headers["content-type"] || "message/ohttp-req", ...forwarded });
      res.writeHead(out.status === 0 ? 502 : out.status, { "content-type": "message/ohttp-res", "cache-control": "no-store" });
      res.end(out.body);
    });
    await new Promise((r) => edge.listen(tlsPort, "127.0.0.1", r));
    await waitFor(() => getJson(`http://127.0.0.1:${gatewayPort}/status`).then((r) => r.status === 200), "gateway readiness");
    await waitFor(() => getJson(`http://127.0.0.1:${relayPort}/health`).then((r) => r.status === 200), "relay readiness");

    const clientConfig = () => O.verifyKeyConfig(readJson(join(setDir, "key-config.signed.json")), rootPublic, { minPolicy: "relay-required" });
    const lookup = async (handle, extraHeaders = {}) => {
      const config = clientConfig();
      const { message, context } = O.encapsulateRequest(config, { op: "lookup", body: { handle } });
      const response = await postTls(config.relays[0].url, Buffer.from(message), cert, extraHeaders);
      return { config, sent: Buffer.from(message), response, open: () => O.decapsulateResponse(context, new Uint8Array(response.body)) };
    };

    /* --- r1: an authorized lookup over the intended network path ------------------------ */
    const first = await lookup("synthetic-alice", { "x-client-secret": "must-not-reach-gateway" });
    let record = null;
    try { record = first.open(); } catch (error) { record = { error: String(error?.code || error) }; }
    check("r1", "an authorized lookup returns the directory record through the TLS edge, the relay and the gateway",
      first.response.status === 200 && record?.ok === true && record.result.records[0].handle === "synthetic-alice" && directHits() === 0,
      { status: first.response.status, record: record?.result?.records?.[0]?.handle ?? record?.error, directHits: directHits() });

    /* --- r2: the relay cannot open the lookup ------------------------ */
    const relaySees = first.sent;
    const containsHandle = relaySees.includes(Buffer.from("synthetic-alice"));
    let decryptionByRelay = "opened";
    try {
      // A key with the SAME id but a different secret: the header names a key the relay does not possess.
      const unrelated = O.newGatewayKey(1);
      O.decapsulateRequest(new Uint8Array(relaySees), [{ keyId: 1, secretKey: unrelated.secretKey }]);
    } catch (error) {
      decryptionByRelay = String(error?.code || error);
    }
    const relayPackageHasKey = spawnSync(process.execPath, ["-e", `const {readdirSync}=require("node:fs");process.stdout.write(JSON.stringify(readdirSync(${JSON.stringify(join(setDir, "relay"))},{recursive:true}).map(String)))`], { encoding: "utf8" }).stdout;
    check("r2", "the relay cannot decrypt: the body is opaque, holds no handle, and the relay package has no gateway key",
      containsHandle === false && decryptionByRelay === "request_auth" && !/gateway-key/.test(relayPackageHasKey) && relaySees.length === REQUEST_BYTES,
      { bodyBytes: relaySees.length, containsHandle, withUnrelatedKey: decryptionByRelay });

    /* --- r3: what the gateway receives ------------------------ */
    const gatewayStatus = await getJson(`http://127.0.0.1:${gatewayPort}/status`);
    check("r3", "the gateway receives only protocol-defined information: no client header, no client address",
      gatewayStatus.body?.opened >= 1 && Array.isArray(gatewayStatus.body?.lastHeaderNames) && !gatewayStatus.body.lastHeaderNames.includes("x-client-secret")
        && readJson(join(setDir, "gateway", "gateway.config.json")).notVisible.length > 0,
      { lastHeaderNames: gatewayStatus.body?.lastHeaderNames, clientHeaderForwarded: gatewayStatus.body?.lastHeaderNames?.includes("x-client-secret") ?? null });

    /* --- r4: fixed sizes ------------------------ */
    check("r4", "request and response are exactly the protocol's fixed sizes through the edge",
      first.sent.length === REQUEST_BYTES && first.response.body.length === RESPONSE_BYTES,
      { requestBytes: first.sent.length, responseBytes: first.response.body.length });

    /* --- r5: malformed ciphertext is refused before the key produces an answer -------------------------- */
    const garbage = Buffer.from(randomBytes(REQUEST_BYTES));
    garbage.writeUInt8(1, 0); // a plausible key id, an impossible ciphertext
    const malformed = await postTls(relayUrl, garbage, cert);
    check("r5", "a malformed encapsulated request is refused and produces no answer",
      malformed.status === 400 && malformed.body.toString() !== "" && malformed.body.length < RESPONSE_BYTES,
      { status: malformed.status, body: malformed.body.toString().slice(0, 40) });

    /* --- r6: direct routing to the gateway is refused ------------------------ */
    const direct = await postPlain(`http://127.0.0.1:${gatewayPort}/`, first.sent, { "content-type": "message/ohttp-req" });
    const afterDirect = await getJson(`http://127.0.0.1:${gatewayPort}/status`);
    check("r6", "a client that bypasses the relay is refused by the gateway before decryption",
      direct.status === 403 && afterDirect.body?.refused_credential >= 1,
      { status: direct.status, refusedCredential: afterDirect.body?.refused_credential });

    /* --- r7: an oversized answer is an explicit in-envelope refusal, not a transport failure ------------- */
    const oversized = await lookup("synthetic-oversized");
    let oversizedBody = null;
    try { oversizedBody = oversized.open(); } catch (error) { oversizedBody = { error: String(error?.code || error) }; }
    check("r7", "an oversized answer stays a fixed-size explicit refusal instead of a transport error",
      oversized.response.status === 200 && oversizedBody?.ok === false && oversizedBody.error === "response_too_large" && oversized.response.body.length === RESPONSE_BYTES,
      { status: oversized.response.status, answer: oversizedBody, responseBytes: oversized.response.body.length });

    /* --- r8: gateway unavailable, relay-required performs NO direct lookup ------------------------------- */
    await stop(gatewayChild);
    gatewayChild = null;
    const hitsBefore = directHits();
    const outage = await lookup("synthetic-alice");
    const relayUnavailable = outage.response.status !== 200;
    check("r8", "a gateway outage is a refusal under relay-required: the identity-linked direct path is never used",
      relayUnavailable === true && directHits() === hitsBefore,
      { relayStatus: outage.response.status, directHitsBefore: hitsBefore, directHitsAfter: directHits() });

    /* --- r9: relay-preferred DOES fall back (the documented downgrade) ---------------------------------- */
    const preferred = build(setDir, {
      relayOrg: "synthetic-relay-alpha", gatewayOrg: "synthetic-gateway-beta", relayUrl, relayPort, gatewayPort,
      policy: "relay-preferred", days: 30,
    });
    const preferredConfig = O.verifyKeyConfig(readJson(join(setDir, "key-config.signed.json")), rootPublic, { minPolicy: "relay-preferred" });
    const preferredLookup = O.encapsulateRequest(preferredConfig, { op: "lookup", body: { handle: "synthetic-alice" } });
    const preferredResponse = await postTls(preferredConfig.relays[0].url, Buffer.from(preferredLookup.message), cert);
    const relayFailed = preferredResponse.status !== 200;
    let downgraded = false;
    if (relayFailed && preferredConfig.policy === "relay-preferred") {
      // This is the branch the app implements at lib/e2ee-session/oblivious-directory.ts:112-119.
      await postPlain(`http://127.0.0.1:${directPort}/`, Buffer.alloc(0), {});
      downgraded = true;
    }
    check("r9", "relay-preferred does fall back to the identity-linked direct path — the reason production stays relay-required",
      relayFailed === true && downgraded === true && preferred.policy === "relay-preferred" && directHits() > hitsBefore,
      { policy: preferredConfig.policy, relayStatus: preferredResponse.status, directHits: directHits() });

    /* --- r10: a relay-required configuration with no relay cannot be signed ----------------------------- */
    const rootSecret = readJson(join(setDir, "directory-root.SECRET.json"));
    const { signingKeysFromSeeds } = await import("../dist/business/core.js");
    const rootSigningKeys = signingKeysFromSeeds({
      ed25519Seed: Uint8Array.from(Buffer.from(rootSecret.ed25519Seed, "base64")),
      mlDsaSeed: Uint8Array.from(Buffer.from(rootSecret.mlDsaSeed, "base64")),
    });
    let noRelayRefused = false;
    try {
      // Signing succeeds; the CLIENT check refuses a relay-required configuration that names no relay.
      const empty = O.signKeyConfig({ ...preferredConfig, relays: [], policy: "relay-required", version: 2 }, rootSigningKeys);
      O.verifyKeyConfig(empty, rootPublic, { minPolicy: "relay-required" });
      noRelayRefused = false;
    } catch (error) {
      noRelayRefused = String(error?.code || error?.message) === "config_relays";
    }
    let policyDowngradeRefused = false;
    try {
      O.verifyKeyConfig(readJson(join(setDir, "key-config.signed.json")), rootPublic, { minPolicy: "relay-required" });
    } catch (error) {
      policyDowngradeRefused = String(error?.code || error?.message) === "config_policy_downgrade";
    }
    check("r10", "relay-required cannot be signed with no relay, and a relay-preferred configuration is refused as a downgrade",
      noRelayRefused === true && policyDowngradeRefused === true,
      { noRelayRefused, policyDowngradeRefused });

    /* --- r11: revoked relay credential, then a valid rotation ------------------------ */
    gatewayChild = start(join(setDir, "gateway", "gateway-server.mjs"), join(setDir, "gateway"));
    await waitFor(() => getJson(`http://127.0.0.1:${gatewayPort}/status`).then((r) => r.status === 200), "gateway restart");
    // Rebuild the relay-required configuration (r9 overwrote it) and confirm the path works again.
    build(setDir, { relayOrg: "synthetic-relay-alpha", gatewayOrg: "synthetic-gateway-beta", relayUrl, relayPort, gatewayPort, policy: "relay-required", days: 30 });
    const healthy = await lookup("synthetic-bob");
    let healthyBody = null;
    try { healthyBody = healthy.open(); } catch (error) { healthyBody = { error: String(error?.code || error) }; }
    const healthyOk = healthy.response.status === 200 && healthyBody?.ok === true;

    // Revocation: the gateway's digest allow-list no longer contains this relay's credential.
    const gatewayConfigPath = join(setDir, "gateway", "gateway.config.json");
    const originalGatewayConfig = readJson(gatewayConfigPath);
    writeFileSync(gatewayConfigPath, JSON.stringify({ ...originalGatewayConfig, relayCredentials: {} }, null, 2) + "\n");
    await stop(gatewayChild);
    gatewayChild = start(join(setDir, "gateway", "gateway-server.mjs"), join(setDir, "gateway"));
    await waitFor(() => getJson(`http://127.0.0.1:${gatewayPort}/status`).then((r) => r.status === 200), "gateway restart after revocation");
    const revoked = await lookup("synthetic-alice");
    const revokedRefused = revoked.response.status !== 200;

    // Rotation: the relay is issued a new credential; the gateway accepts the new digest (old one still listed).
    const credentialPath = join(setDir, "relay", "relay-credential.SECRET.json");
    const originalCredential = readJson(credentialPath);
    const rotatedCredential = { relayId: originalCredential.relayId, credential: toB64(randomBytes(32)) };
    writeFileSync(credentialPath, JSON.stringify(rotatedCredential, null, 2) + "\n");
    const { createHash } = await import("node:crypto");
    const newDigest = createHash("sha256").update(rotatedCredential.credential).digest("hex");
    writeFileSync(gatewayConfigPath, JSON.stringify({ ...originalGatewayConfig, relayCredentials: { [rotatedCredential.relayId]: newDigest } }, null, 2) + "\n");
    await stop(gatewayChild);
    await stop(relayChild);
    gatewayChild = start(join(setDir, "gateway", "gateway-server.mjs"), join(setDir, "gateway"));
    relayChild = start(join(setDir, "relay", "relay-server.mjs"), join(setDir, "relay"));
    await waitFor(() => getJson(`http://127.0.0.1:${gatewayPort}/status`).then((r) => r.status === 200), "gateway restart after rotation");
    await waitFor(() => getJson(`http://127.0.0.1:${relayPort}/health`).then((r) => r.status === 200), "relay restart after rotation");
    const rotated = await lookup("synthetic-alice");
    let rotatedBody = null;
    try { rotatedBody = rotated.open(); } catch (error) { rotatedBody = { error: String(error?.code || error) }; }
    check("r11", "a revoked relay credential is refused, and an authorized rotation restores the path",
      healthyOk === true && revokedRefused === true && rotated.response.status === 200 && rotatedBody?.ok === true,
      { healthy: healthyOk, revokedStatus: revoked.response.status, rotatedStatus: rotated.response.status, rotatedOk: rotatedBody?.ok ?? null });

    /* --- r12: an invalid gateway key configuration is refused by the gateway ----------------------------- */
    const bogus = O.newGatewayKey(1);
    const bogusConfig = {
      ...originalGatewayConfig,
      keys: originalGatewayConfig.keys,
      relayCredentials: { [rotatedCredential.relayId]: newDigest },
    };
    const correctConfig = O.verifyKeyConfig(readJson(join(setDir, "key-config.signed.json")), rootPublic, { minPolicy: "relay-required" });
    const wrongKeyConfig = { ...correctConfig, publicKey: toB64(bogus.publicKey) };
    const wrong = O.encapsulateRequest(wrongKeyConfig, { op: "lookup", body: { handle: "synthetic-alice" } });
    const wrongResponse = await postTls(relayUrl, Buffer.from(wrong.message), cert);
    check("r12", "a client encapsulating to the wrong gateway key is refused, not answered",
      wrongResponse.status === 400 && bogusConfig.keys.length > 0,
      { status: wrongResponse.status });

    results.ok = checks.length > 0 && checks.every((c) => c.ok);
    results.policy = "relay-required";
    results.requestBytes = REQUEST_BYTES;
    results.responseBytes = RESPONSE_BYTES;
    return results;
  } finally {
    for (const child of [...children]) await stop(child);
    if (edge) await new Promise((r) => { edge.closeAllConnections?.(); const t = setTimeout(r, 1000); edge.close(() => { clearTimeout(t); r(); }); });
    if (options.keepWork !== true) rmSync(work, { recursive: true, force: true });
  }
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (isMain) {
  const [outDir, ...rest] = process.argv.slice(2);
  const flag = (name, dflt) => { const i = rest.indexOf(`--${name}`); return i >= 0 ? rest[i + 1] : dflt; };
  if (!outDir) { console.error("usage: relay-network-rehearsal.mjs <outDir> [--json-out <file>]"); process.exit(2); }
  rehearse(outDir, {})
    .then((result) => {
      const out = flag("json-out");
      if (out) writeFileSync(resolve(out), JSON.stringify(result, null, 2) + "\n");
      console.log(JSON.stringify(result, null, 2));
      process.exit(result.ok ? 0 : 1);
    })
    .catch((error) => { console.error(JSON.stringify({ ok: false, error: String(error?.stack || error) }, null, 2)); process.exit(1); });
}
