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
//       witness accepted (consistency proof), persist the new checkpoint ATOMICALLY first (fsync + rename of one state
//       record, recovered against the append-only head history), then cosign and submit the cosignature to the log
//       ("submit_cosignature"). A rollback or a second root for the same size produces signed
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
import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, writeFileSync, appendFileSync, chmodSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { dirname, join } from "node:path";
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
function writeAtomicDurable(path, value) {
  const tmp = `${path}.${process.pid}.tmp`;
  const fd = openSync(tmp, "w");
  try {
    writeFileSync(fd, JSON.stringify(value, null, 2));
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(tmp, path);
  // The rename itself is the commit point; syncing the directory makes it durable against a power loss, not just a crash.
  try {
    const dir = openSync(dirname(path), "r");
    try { fsyncSync(dir); } finally { closeSync(dir); }
  } catch { /* not supported on every platform (Windows); the rename is still atomic */ }
}

/*
 * WITNESS STATE DURABILITY (Category I7).
 *
 * The state this file owns is the ONE thing standing between a log and a split view: the last head this witness accepted.
 * Three failure modes are handled here and each is fail-closed, never "treat it as first contact":
 *
 *   1. A crash between two writes. The authoritative record is ONE atomically replaced file (`state.json`) holding the
 *      checkpoint, its cosignature and a monotonic sequence number, written with fsync + rename. `checkpoint.json` and
 *      `cosignature.json` remain as derived projections for operators and older tooling; they are never read for a
 *      decision when `state.json` exists.
 *   2. A corrupt or truncated record. Reading it used to raise inside JSON.parse and -- if it raised somewhere that
 *      swallowed the error -- could have let the witness start from "no previous head". A record that exists and does
 *      not parse now HALTS the witness (`HALTED`, `state_corrupt`); it never becomes first contact.
 *   3. A lost/rolled-back checkpoint record with the append-only history still present. The witness state is the SAME
 *      head or an extension of the newest head in `heads.jsonl`; when the record is behind the history, the history
 *      wins. So a witness that lost only its checkpoint record cannot be made to cosign a size it already passed.
 *
 * LIMIT, stated exactly. A complete restore of the WHOLE state directory to an older consistent snapshot (state.json and
 * history together) is not detectable here: that needs an external monotonic anchor (I7 dependency, I8 operation). What
 * is established is per-write atomicity, monotonic restart, and detection of a partial restore.
 */
const readJsonStrict = (p) => {
  if (!existsSync(p)) return { status: "absent" };
  try {
    return { status: "ok", value: JSON.parse(readFileSync(p, "utf8")) };
  } catch {
    return { status: "corrupt" };
  }
};

const [cmd, stateDir, third] = args;
if (!cmd || !stateDir) { console.error("usage: kt-witness-node.mjs keygen|serve|monitor <stateDir> ..."); process.exit(2); }
mkdirSync(stateDir, { recursive: true });
const P = { seed: join(stateDir, "witness.seed"), id: join(stateDir, "witness-id"), state: join(stateDir, "state.json"), checkpoint: join(stateDir, "checkpoint.json"), history: join(stateDir, "heads.jsonl"), cosig: join(stateDir, "cosignature.json"), evidence: join(stateDir, "evidence.jsonl"), halted: join(stateDir, "HALTED") };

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
const remember = (head) => {
  // Append + fsync: the history is the recovery floor, so it must be durable before the cosignature is released.
  const fd = openSync(P.history, "a");
  try {
    writeFileSync(fd, JSON.stringify({ size: head.size, root: head.root, timestamp: head.timestamp, head }) + "\n");
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
};
const history = () => (existsSync(P.history) ? readFileSync(P.history, "utf8").trim().split("\n").filter(Boolean).flatMap((l) => { try { return [JSON.parse(l)]; } catch { return []; } }) : []);

/**
 * The authoritative witness state, reconciled with the append-only history. Throws `state_corrupt` for a record that
 * exists and does not parse -- the caller halts rather than starting again from first contact.
 */
function readWitnessState() {
  const record = readJsonStrict(P.state);
  if (record.status === "corrupt") throw new Error("state_corrupt:state.json");
  let state = { v: "sentient-kt-witness-state-v1", seq: 0, checkpoint: null, cosignature: null };
  if (record.status === "ok") {
    if (!record.value || typeof record.value !== "object") throw new Error("state_corrupt:state.json");
    const cp = record.value.checkpoint;
    if (cp !== null && cp !== undefined && (typeof cp?.size !== "number" || typeof cp?.root !== "string")) throw new Error("state_corrupt:state.json");
    state = { ...state, ...record.value };
  } else {
    // Migration from a build that only had checkpoint.json / cosignature.json. A corrupt legacy checkpoint halts too.
    const legacy = readJsonStrict(P.checkpoint);
    if (legacy.status === "corrupt") throw new Error("state_corrupt:checkpoint.json");
    if (legacy.status === "ok") state.checkpoint = legacy.value;
    const cosig = readJsonStrict(P.cosig);
    if (cosig.status === "corrupt") throw new Error("state_corrupt:cosignature.json");
    if (cosig.status === "ok") state.cosignature = cosig.value;
  }
  // Monotonic recovery: the history is append-only, so a state record behind it means a partial restore. The newest
  // history entry wins -- a witness never regresses to a size it already accepted.
  const hist = history();
  if (hist.length) {
    let newest = hist[0];
    for (const h of hist) if (typeof h?.size === "number" && (typeof newest?.size !== "number" || h.size > newest.size)) newest = h;
    if (newest?.head && (!state.checkpoint || typeof state.checkpoint.size !== "number" || state.checkpoint.size < newest.size)) {
      state = { ...state, checkpoint: newest.head, recoveredFromHistory: newest.size };
    }
  }
  return state;
}

function persistWitnessState(state) {
  const next = { v: "sentient-kt-witness-state-v1", seq: (state.seq || 0) + 1, checkpoint: state.checkpoint, cosignature: state.cosignature };
  // Authority first (one atomic replace), then the derived projections.
  writeAtomicDurable(P.state, next);
  if (next.checkpoint) writeAtomic(P.checkpoint, next.checkpoint);
  if (next.cosignature) writeAtomic(P.cosig, next.cosignature);
  return next;
}
function halt(reason) {
  try { writeFileSync(P.halted, `${reason} ${new Date().toISOString()}\n`); } catch { /* best effort */ }
  console.error(`HALTED: ${reason}`);
}

async function cosignOnce() {
  if (existsSync(P.halted)) return { status: "halted" };
  const w = witness();
  let state;
  try {
    state = readWitnessState();
  } catch (error) {
    halt(`state_corrupt ${String(error?.message || error)}`);
    return { status: "halted_state_corrupt" };
  }
  const next = (await log({ action: "head" }))?.head;
  const last = state.checkpoint;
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
  /*
   * I7 crash-safe ordering: history (the recovery floor) is durable first, then ONE atomic state record that holds the
   * checkpoint and the cosignature together, and only then is the cosignature released. A crash at any point leaves the
   * witness at the old head or the new one -- never with a cosignature for a head it does not remember accepting, and
   * never able to cosign a second root for a size it already passed.
   */
  if (!last || last.size !== next.size) remember(next);
  persistWitnessState({ ...state, checkpoint: decision.checkpoint, cosignature: decision.cosignature });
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
      if (req.method === "GET" && req.url === "/checkpoint") {
        let state;
        try { state = readWitnessState(); } catch (error) { return send(500, { error: String(error?.message || error) }); }
        return send(200, { checkpoint: state.checkpoint, seq: state.seq });
      }
      if (req.method === "GET" && req.url === "/cosignature") {
        let state;
        try { state = readWitnessState(); } catch (error) { return send(500, { error: String(error?.message || error) }); }
        return send(200, { cosignature: state.cosignature });
      }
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
