#!/usr/bin/env node
// Independent key-transparency witness and monitor for the Sentient log (PMA-06). Shipped in the npm package so an
// operator who is NOT Sentient can run it from the published, provenance-attested code:
//
//   node node_modules/@sentient012/security/tools/kt-witness-node.mjs keygen <stateDir> <witnessId>
//       Creates the witness signing seed (Ed25519 + ML-DSA-65, file mode 0600, never printed) and prints the PUBLIC
//       key JSON that Sentient pins in its apps (KT_WITNESSES) and in kt-log (KT_EXTERNAL_WITNESSES).
//   node .../kt-witness-node.mjs serve <stateDir> --log <kt-log URL> --log-key <log public key JSON file>
//            [--port 8787] [--interval 60] [--apikey <public client key>]
//       Every interval: fetch the newest signed tree head, check it is an append-only extension of the last head this
//       witness accepted (consistency proof), persist the new checkpoint ATOMICALLY first, then cosign and submit the
//       cosignature to the log ("submit_cosignature"). A rollback or a second root for the same size produces signed
//       equivocation evidence, kept locally forever and submitted ("submit_evidence"); the witness then stops
//       cosigning that log until an operator intervenes. HTTP (read-only, for monitors and clients):
//         GET  /witness       public key        GET /checkpoint   last accepted signed head
//         GET  /cosignature   latest cosignature GET /evidence     all evidence this witness produced
//         POST /gossip {head} compares a head someone else was shown with this witness's history (split view)
//   node .../kt-witness-node.mjs monitor <stateDir> --log <URL> --log-key <file> [--peer <witness URL>]...
//       One pass of independent monitoring: verifies the head and its consistency with the monitor's last view, and
//       compares it with every peer witness's checkpoint. Exit 3 and evidence JSON on a split view or rollback.
//
// Independence is an operational property: run it on infrastructure, keys and accounts Sentient does not control.
// Rotation: keygen a new witnessId, have it pinned next to the old one, then retire the old one (clients count
// distinct pinned witnesses; quorum never counts the same operator twice by design only if operators are distinct).
import { createServer } from "node:http";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync, appendFileSync, chmodSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { join } from "node:path";
import { signingKeysFromSeeds, toB64 } from "../dist/business/core.js";
import { evaluateTreeHead, verifyTreeHead } from "../dist/experimental/transparency.js";
import { detectSplitView, verifyEquivocationEvidence, witnessCosign } from "../dist/experimental/witness.js";

const args = process.argv.slice(2);
const opt = (name, dflt) => { const i = args.indexOf(`--${name}`); return i >= 0 ? args[i + 1] : dflt; };
const opts = (name) => args.flatMap((a, i) => (a === `--${name}` ? [args[i + 1]] : []));
const hex = (h) => Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16));
const readJson = (p, dflt = null) => (existsSync(p) ? JSON.parse(readFileSync(p, "utf8")) : dflt);
function writeAtomic(path, value) {
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, JSON.stringify(value, null, 2));
  renameSync(tmp, path);
}

const [cmd, stateDir, third] = args;
if (!cmd || !stateDir) { console.error("usage: kt-witness-node.mjs keygen|serve|monitor <stateDir> ..."); process.exit(2); }
mkdirSync(stateDir, { recursive: true });
const P = { seed: join(stateDir, "witness.seed"), id: join(stateDir, "witness-id"), checkpoint: join(stateDir, "checkpoint.json"), history: join(stateDir, "heads.jsonl"), cosig: join(stateDir, "cosignature.json"), evidence: join(stateDir, "evidence.jsonl"), halted: join(stateDir, "HALTED") };

function witness() {
  const seed = readFileSync(P.seed, "utf8").trim();
  const keys = signingKeysFromSeeds({ ed25519Seed: hex(seed.slice(0, 64)), mlDsaSeed: hex(seed.slice(64)) });
  const witnessId = readFileSync(P.id, "utf8").trim();
  return { keys, witnessId, publicKey: { witnessId, ed25519_public_key: toB64(keys.ed25519PublicKey), ml_dsa_public_key: toB64(keys.mlDsaPublicKey) } };
}

if (cmd === "keygen") {
  if (existsSync(P.seed)) { console.error("A witness key already exists in this directory; refusing to overwrite it."); process.exit(1); }
  if (!/^[a-z0-9][a-z0-9.-]{2,63}$/.test(third || "")) { console.error("witnessId: 3-64 of a-z 0-9 . -"); process.exit(2); }
  writeFileSync(P.seed, randomBytes(64).toString("hex"), { mode: 0o600 });
  try { chmodSync(P.seed, 0o600); } catch { /* not POSIX */ }
  writeFileSync(P.id, third);
  console.log(JSON.stringify(witness().publicKey, null, 2));
  process.exit(0);
}

const LOG = opt("log");
const LOG_KEY = readJson(opt("log-key"));
const APIKEY = opt("apikey");
if (!LOG || !LOG_KEY?.logId) { console.error("--log <kt-log URL> and --log-key <file with {logId, ed25519_public_key, ml_dsa_public_key}> are required"); process.exit(2); }
async function log(body) {
  const r = await fetch(LOG, { method: "POST", headers: { "Content-Type": "application/json", ...(APIKEY ? { apikey: APIKEY, Authorization: `Bearer ${APIKEY}` } : {}) }, body: JSON.stringify(body) });
  const data = await r.json().catch(() => null);
  if (!r.ok) throw Object.assign(new Error(`log ${r.status} ${data?.error || ""}`), { data });
  return data;
}
const remember = (head) => appendFileSync(P.history, JSON.stringify({ size: head.size, root: head.root, timestamp: head.timestamp, head }) + "\n");
const history = () => (existsSync(P.history) ? readFileSync(P.history, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)) : []);

async function cosignOnce() {
  if (existsSync(P.halted)) return { status: "halted" };
  const w = witness();
  const next = (await log({ action: "head" }))?.head;
  const last = readJson(P.checkpoint);
  const consistency = last && next && next.size > last.size && last.size > 0 ? (await log({ action: "consistency", first: last.size, second: next.size }))?.proof ?? [] : [];
  const decision = witnessCosign({ witnessId: w.witnessId, witnessKeys: w.keys, logKey: LOG_KEY, last, next, consistency });
  if (decision.status === "evidence") {
    appendFileSync(P.evidence, JSON.stringify(decision.evidence) + "\n");
    writeFileSync(P.halted, `halted ${new Date().toISOString()}: ${decision.evidence.kind}\n`);
    await log({ action: "submit_evidence", evidence: decision.evidence, witness: w.publicKey }).catch(() => {});
    console.error(`EVIDENCE: ${decision.evidence.kind} — cosigning halted; evidence in ${P.evidence}`);
    return decision;
  }
  if (decision.status === "rejected") return decision;
  // Persist BEFORE releasing the cosignature: a crash can never make this witness cosign two roots for one size.
  writeAtomic(P.checkpoint, decision.checkpoint);
  if (!last || last.size !== next.size) remember(next);
  writeAtomic(P.cosig, decision.cosignature);
  await log({ action: "submit_cosignature", cosignature: decision.cosignature }).catch((e) => console.error("submit failed:", e.message));
  return { status: "cosigned", size: next.size };
}

if (cmd === "serve") {
  const port = Number(opt("port", "8787"));
  const interval = Math.max(15, Number(opt("interval", "60"))) * 1000;
  const tick = () => cosignOnce().then((r) => console.log(new Date().toISOString(), JSON.stringify(r).slice(0, 160))).catch((e) => console.error(new Date().toISOString(), e.message));
  void tick();
  setInterval(tick, interval);
  createServer(async (req, res) => {
    const send = (code, body) => { res.writeHead(code, { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*", "Cache-Control": "no-store" }); res.end(JSON.stringify(body)); };
    try {
      if (req.method === "GET" && req.url === "/witness") return send(200, { witness: witness().publicKey });
      if (req.method === "GET" && req.url === "/checkpoint") return send(200, { checkpoint: readJson(P.checkpoint) });
      if (req.method === "GET" && req.url === "/cosignature") return send(200, { cosignature: readJson(P.cosig) });
      if (req.method === "GET" && req.url === "/evidence") return send(200, { evidence: existsSync(P.evidence) ? readFileSync(P.evidence, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)) : [] });
      if (req.method === "POST" && req.url === "/gossip") {
        let raw = "";
        for await (const chunk of req) { raw += chunk; if (raw.length > 64_000) return send(413, { error: "too_large" }); }
        const head = JSON.parse(raw || "{}").head;
        if (!verifyTreeHead(head, LOG_KEY)) return send(400, { error: "bad_head" });
        const seen = history().find((h) => h.size === head.size);
        if (seen && detectSplitView(seen.head, head, LOG_KEY) === "split_view") {
          const w = witness();
          const decision = witnessCosign({ witnessId: w.witnessId, witnessKeys: w.keys, logKey: LOG_KEY, last: seen.head, next: head, consistency: [] });
          if (decision.status === "evidence") { appendFileSync(P.evidence, JSON.stringify(decision.evidence) + "\n"); writeFileSync(P.halted, "halted: split view reported by gossip\n"); }
          return send(409, { result: "split_view", evidence: decision.evidence });
        }
        return send(200, { result: seen ? "consistent" : "unknown_size" });
      }
      return send(404, { error: "not_found" });
    } catch (e) { return send(500, { error: String(e?.message || e) }); }
  }).listen(port, () => console.log(`witness ${witness().witnessId} serving on :${port}, log ${LOG_KEY.logId}`));
}

if (cmd === "monitor") {
  const view = join(stateDir, "monitor-head.json");
  const pinned = readJson(view);
  const next = (await log({ action: "head" }))?.head;
  const consistency = pinned && next && next.size > pinned.size && pinned.size > 0 ? (await log({ action: "consistency", first: pinned.size, second: next.size }))?.proof ?? [] : [];
  const verdict = evaluateTreeHead(pinned, next, consistency, LOG_KEY, { maxAgeMs: 7 * 86400_000 });
  const problems = [];
  if (verdict.status === "rejected") problems.push({ kind: verdict.reason, pinned, next });
  for (const peer of opts("peer")) {
    const cp = await fetch(`${peer.replace(/\/$/, "")}/checkpoint`).then((r) => r.json()).catch(() => null);
    if (cp?.checkpoint && cp.checkpoint.size === next?.size && detectSplitView(cp.checkpoint, next, LOG_KEY) === "split_view") problems.push({ kind: "split_view", peer, peerHead: cp.checkpoint, ourHead: next });
    const ev = await fetch(`${peer.replace(/\/$/, "")}/evidence`).then((r) => r.json()).catch(() => null);
    for (const e of ev?.evidence || []) if (verifyEquivocationEvidence(e, LOG_KEY)) problems.push({ kind: "peer_evidence", peer, evidence: e });
  }
  if (problems.length) { console.log(JSON.stringify({ ok: false, problems }, null, 2)); process.exit(3); }
  if (verdict.status !== "rejected") writeAtomic(view, next);
  console.log(JSON.stringify({ ok: true, size: next.size, root: next.root, status: verdict.status }));
  // Exit explicitly: a monitoring pass is a one-shot command, and an open keep-alive socket would otherwise hold the
  // process open until the runtime times it out, which gives a scheduler no exit status to act on.
  process.exit(0);
}
