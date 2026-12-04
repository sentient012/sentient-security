// B4 / SMAX-002 — controlled multi-operator execution over a real network path.
//
// The finding was that checkpoint gossip and split-view detection existed only as primitives and as an interface:
// `detectSplitView` was never executed against a peer, no witness ever exchanged a checkpoint over a socket, and no
// three-operator deployment was ever run. Grepping for the functions proves nothing, so this test runs the REAL tools:
//
//   * three separate witness processes (`tools/kt-witness-node.mjs serve`), each with its OWN state directory and its
//     OWN signing keys, on its own port — the deployment shape an operator would run, not three objects in one process;
//   * a real log server over HTTP that the witnesses fetch heads and consistency proofs from and submit
//     cosignatures to;
//   * a real quorum check over the cosignatures those processes actually produced;
//   * real checkpoint GOSSIP: a second, conflicting head at the same size is POSTed to a witness's /gossip endpoint,
//     which must refuse it, record signed evidence and halt;
//   * a real independent monitor process that detects the split view from the log itself and exits non-zero.
//
// Independence here is SOFTWARE and NETWORK separation only. Three instances this test starts are not three separately
// governed organizations, and nothing below claims otherwise.
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import * as T from "../dist/experimental/transparency.js";
import * as W from "../dist/experimental/witness.js";
import { signingKeysFromSeeds, newDeviceSeeds, toB64 } from "../dist/business/core.js";

const TOOL = join(process.cwd(), "tools", "kt-witness-node.mjs");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const logKeys = signingKeysFromSeeds(newDeviceSeeds());
const logKey = { logId: "log-1", ed25519_public_key: toB64(logKeys.ed25519PublicKey), ml_dsa_public_key: toB64(logKeys.mlDsaPublicKey) };
const HONEST = ["a-0", "a-1", "a-2"];
const FORKED = ["f-0", "f-1", "f-2"];

function treeOf(entries) {
  return new T.MerkleTree(entries.map((e) => T.leafHash(e)));
}
function headOf(entries) {
  const tree = treeOf(entries);
  return T.signTreeHead({ logId: "log-1", size: tree.size, root: T.hashToHex(tree.root()), timestamp: new Date().toISOString() }, logKeys);
}

/** A real log server: heads, consistency proofs, and the cosignatures/evidence witnesses submit. */
function startLog() {
  const state = { mode: "honest", cosignatures: [], evidence: [], submits: 0 };
  const entriesOf = () => (state.mode === "honest" ? HONEST : FORKED);
  const server = createServer(async (req, res) => {
    let raw = "";
    for await (const chunk of req) raw += chunk;
    const body = JSON.parse(raw || "{}");
    const send = (value) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(value));
    };
    if (body.action === "head") return send({ head: headOf(entriesOf()) });
    if (body.action === "consistency") {
      const tree = treeOf(entriesOf());
      return send({ proof: tree.consistencyProof(body.first, body.second).map(T.hashToHex) });
    }
    if (body.action === "submit_cosignature") {
      state.submits++;
      state.cosignatures.push(body.cosignature);
      return send({ ok: true });
    }
    if (body.action === "submit_evidence") {
      state.evidence.push(body.evidence);
      return send({ ok: true });
    }
    res.writeHead(400, { "Content-Type": "application/json" });
    return res.end(JSON.stringify({ error: "unknown" }));
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ server, state, url: `http://127.0.0.1:${server.address().port}` })));
}

function run(args, { wait = true } = {}) {
  const child = spawn(process.execPath, [TOOL, ...args], { stdio: ["ignore", "pipe", "pipe"] });
  let out = "";
  let err = "";
  child.stdout.on("data", (d) => { out += d; });
  child.stderr.on("data", (d) => { err += d; });
  if (!wait) return { child, output: () => out, errors: () => err };
  return new Promise((resolve) => child.on("exit", (code) => resolve({ code, out, err })));
}

async function get(url) {
  const r = await fetch(url);
  return { status: r.status, body: await r.json().catch(() => null) };
}

async function waitFor(fn, what, timeoutMs = 25_000) {
  const started = Date.now();
  for (;;) {
    const value = await fn();
    if (value) return value;
    if (Date.now() - started > timeoutMs) throw new Error(`timed out waiting for ${what}`);
    await sleep(150);
  }
}

test("multi-operator: three real witness instances cosign, gossip a conflict, and a monitor detects it", { timeout: 180_000 }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "sentient-witness-net-"));
  const logKeyFile = join(dir, "log-key.json");
  writeFileSync(logKeyFile, JSON.stringify(logKey));
  const log = await startLog();
  const children = [];
  const stop = async () => {
    for (const c of children) c.kill();
    await new Promise((r) => log.server.close(r));
    rmSync(dir, { recursive: true, force: true });
  };

  try {
    // Three separate operators: separate state directory, separate signing keys, separate port.
    const witnesses = [];
    for (const id of ["witness-1", "witness-2", "witness-3"]) {
      const stateDir = join(dir, id);
      const keygen = await run(["keygen", stateDir, id]);
      assert.equal(keygen.code, 0, `keygen ${id}: ${keygen.err}`);
      const pub = JSON.parse(keygen.out);
      // The private seed is mode 0600 and is never printed; only the public half comes back.
      assert.equal(readFileSync(join(stateDir, "witness.seed"), "utf8").trim().length, 128);
      witnesses.push({ id, stateDir, pub });
    }
    assert.equal(new Set(witnesses.map((w) => w.pub.ed25519_public_key)).size, 3, "each operator has its own key");

    // One process per operator, each on its own port.
    const ports = [18871, 18872, 18873];
    witnesses.forEach((w, i) => {
      const served = run(["serve", w.stateDir, "--log", log.url, "--log-key", logKeyFile, "--port", String(ports[i]), "--interval", "15"], { wait: false });
      children.push(served.child);
      w.url = `http://127.0.0.1:${ports[i]}`;
      w.errors = served.errors;
    });

    // Each process cosigns the log's head, durably stores it, and submits its cosignature.
    for (const w of witnesses) {
      const checkpoint = await waitFor(async () => {
        try {
          return (await get(`${w.url}/checkpoint`)).body?.checkpoint ?? null;
        } catch {
          return null;
        }
      }, `${w.id} checkpoint`).catch((error) => {
        throw new Error(`${error.message}; witness stderr: ${w.errors()}`);
      });
      assert.equal(checkpoint.size, HONEST.length);
      assert.equal(checkpoint.root, headOf(HONEST).root);
    }
    await waitFor(async () => (log.state.cosignatures.length === 3 ? true : null), "three submitted cosignatures");

    // A quorum over cosignatures three separate processes really produced.
    const head = headOf(HONEST);
    const pubs = witnesses.map((w) => w.pub);
    const two = W.verifyCosignedHead({ head, cosignatures: log.state.cosignatures, witnesses: pubs, quorum: 2 });
    assert.equal(two.ok, true, "2 of 3 real cosignatures is a quorum");
    assert.equal(two.count, 3, "all three operators cosigned");
    assert.equal(W.verifyCosignedHead({ head, cosignatures: log.state.cosignatures.slice(0, 1), witnesses: pubs, quorum: 2 }).ok, false, "one cosignature is not a quorum");
    // A cosignature from one operator duplicated is still ONE witness: distinctness is enforced, not counted.
    const duplicated = [log.state.cosignatures[0], log.state.cosignatures[0]];
    assert.equal(W.verifyCosignedHead({ head, cosignatures: duplicated, witnesses: pubs, quorum: 2 }).ok, false, "a duplicated cosignature is not two witnesses");

    // Checkpoint gossip over the network: a conflicting history of the SAME size is POSTed to w1.
    const forked = headOf(FORKED);
    const gossip = await fetch(`${witnesses[0].url}/gossip`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ head: forked }),
    });
    assert.equal(gossip.status, 409, "the witness refuses a head that conflicts with what it accepted");
    const answer = await gossip.json();
    assert.equal(answer.result, "split_view");
    assert.equal(answer.evidence?.kind, "equivocation");
    assert.equal(W.verifyEquivocationEvidence(answer.evidence, logKey, witnesses[0].pub), true, "the evidence is signed by the witness and verifies");

    // The witness halted and KEPT the evidence, over its own HTTP surface.
    const evidence = (await get(`${witnesses[0].url}/evidence`)).body.evidence;
    assert.equal(evidence.length, 1);
    assert.equal(W.verifyEquivocationEvidence(evidence[0], logKey, witnesses[0].pub), true);
    assert.ok(existsSync(join(witnesses[0].stateDir, "HALTED")), "the witness stops cosigning that log");

    // The other two operators did not see the conflict, so the conflict is DETECTED, not prevented by gossip alone.
    assert.equal((await get(`${witnesses[1].url}/evidence`)).body.evidence.length, 0);

    // An independent monitor process detects the split view from the log and exits non-zero.
    const monitorDir = join(dir, "monitor");
    const first = await run(["monitor", monitorDir, "--log", log.url, "--log-key", logKeyFile]);
    assert.equal(first.code, 0, `a consistent first view is accepted: ${first.err}`);
    log.state.mode = "forked";
    const second = await run(["monitor", monitorDir, "--log", log.url, "--log-key", logKeyFile]);
    assert.equal(second.code, 3, "the monitor reports the conflict by exit code");
    const report = JSON.parse(second.out);
    assert.equal(report.ok, false);
    assert.ok(report.problems.some((p) => p.kind === "equivocation"), JSON.stringify(report.problems));
    log.state.mode = "honest";
  } finally {
    await stop();
  }
});
