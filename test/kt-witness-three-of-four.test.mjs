// Category C / B4 residual — the EXACT selected topology: four witnesses, a three-of-four quorum, tolerating one
// malicious witness.
//
// The B4 session selected "three of four, tolerating one malicious witness" and then executed only THREE operator
// packages. Three processes cannot establish a three-of-four quorum: with n = 3 there is no fourth signature to be
// missing, no fourth operator to be unavailable, and no fourth cosignature to be the one left out. The topology was
// therefore asserted by a mathematical model and never by the deployment shape it describes.
//
// This test runs the REAL deployment shape, not four objects in one process:
//
//   * four separate `tools/kt-witness-node.mjs serve` processes, each with its OWN state directory, its OWN signing
//     keys and its OWN port;
//   * a real log server over HTTP that they fetch heads and consistency proofs from and submit cosignatures to;
//   * a real three-of-four authorization over the cosignatures those four processes actually produced;
//   * the unavailable-witness case (a process is stopped and the remaining three still form a quorum);
//   * the insufficient-quorum case and the DUPLICATE-VOTE case (one operator's cosignature repeated is still one);
//   * the malicious-witness case: a conflicting head at the same size is gossiped to a witness, which must refuse it,
//     record signed evidence and halt — so the malicious branch cannot collect a three-of-four quorum;
//   * RESTART: the restarted witness still refuses the conflicting root from its persisted state;
//   * the honest quorum intersection 2q - n for n = 4, q = 3 and the 2-of-4 policy that does NOT prevent a split view;
//   * the consumer-facing refusal of an inconsistent authorization (an unregistered cosigner, a stale/duplicated set,
//     and the activation floor).
//
// Independence here is SOFTWARE and NETWORK separation only. Four processes this test starts are NOT four separately
// governed organizations, and nothing below claims otherwise. Collusion beyond the stated one-malicious-witness
// threshold is out of scope and is not claimed.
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
const rootKeys = signingKeysFromSeeds(newDeviceSeeds());
const rootPublic = { rootId: "root-1", ed25519_public_key: toB64(rootKeys.ed25519PublicKey), ml_dsa_public_key: toB64(rootKeys.mlDsaPublicKey) };

const HONEST = ["a-0", "a-1", "a-2"];
const FORKED = ["b-0", "b-1", "b-2"];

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

/** The four-operator witness configuration, signed by the configuration root. */
function threeOfFourConfig(pubs) {
  const now = Date.now();
  const body = {
    v: W.WITNESS_CONFIG_PROTOCOL,
    logId: "log-1",
    version: 1,
    prevHash: null,
    issuedAt: new Date(now - 60_000).toISOString(),
    expiresAt: new Date(now + 24 * 60 * 60 * 1000).toISOString(),
    quorum: 3,
    // Four configured operators, but the operator floor is the QUORUM: the selected topology tolerates one
    // unavailable operator (three still authorize). It does not tolerate one unavailable AND one malicious — that
    // leaves two cosignatures, which the quorum check refuses below.
    minOperators: 3,
    witnesses: pubs.map((pub, i) => ({
      witnessId: pub.witnessId,
      ed25519_public_key: pub.ed25519_public_key,
      ml_dsa_public_key: pub.ml_dsa_public_key,
      operator: `operator-${i + 1}`,
      independent: true,
      validFrom: new Date(now - 60_000).toISOString(),
    })),
    roots: { keys: [rootPublic], threshold: 1 },
  };
  return W.signWitnessConfig(body, [{ rootId: "root-1", keys: rootKeys }]);
}

test("three-of-four: four real witness operators, one malicious, one unavailable, and no split view", { timeout: 180_000 }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "sentient-witness-3of4-"));
  const logKeyFile = join(dir, "log-key.json");
  writeFileSync(logKeyFile, JSON.stringify(logKey));
  const log = await startLog();
  const children = [];
  const stopChildren = () => {
    for (const c of children) {
      try { c.kill(); } catch { /* already gone */ }
    }
  };
  const stop = async () => {
    stopChildren();
    await new Promise((r) => log.server.close(r));
    rmSync(dir, { recursive: true, force: true });
  };

  try {
    // ---- four separate operators: separate state directory, separate signing keys, separate port -----------
    const witnesses = [];
    for (const id of ["witness-1", "witness-2", "witness-3", "witness-4"]) {
      const stateDir = join(dir, id);
      const keygen = await run(["keygen", stateDir, id]);
      assert.equal(keygen.code, 0, `keygen ${id}: ${keygen.err}`);
      const pub = JSON.parse(keygen.out);
      // The private seed is mode 0600 and is never printed; only the public half comes back.
      assert.equal(readFileSync(join(stateDir, "witness.seed"), "utf8").trim().length, 128);
      witnesses.push({ id, stateDir, pub });
    }
    assert.equal(new Set(witnesses.map((w) => w.pub.ed25519_public_key)).size, 4, "each operator has its own key");
    assert.equal(new Set(witnesses.map((w) => w.pub.witnessId)).size, 4, "each operator has its own identifier");

    const ports = [18971, 18972, 18973, 18974];
    const start = (w, i) => {
      const served = run(["serve", w.stateDir, "--log", log.url, "--log-key", logKeyFile, "--port", String(ports[i]), "--interval", "15"], { wait: false });
      children.push(served.child);
      w.url = `http://127.0.0.1:${ports[i]}`;
      w.child = served.child;
      w.errors = served.errors;
    };
    witnesses.forEach((w, i) => start(w, i));

    // ---- four available operators each cosign the honest head ----------------------------------------------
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
    await waitFor(async () => (log.state.cosignatures.length === 4 ? true : null), "four submitted cosignatures");

    const config = threeOfFourConfig(witnesses.map((w) => w.pub));
    const head = headOf(HONEST);
    const all = log.state.cosignatures;

    // Four available operators, three-of-four quorum: satisfied, and all four counted.
    const four = W.verifyCosignedHeadWithConfig({ head, cosignatures: all, config });
    assert.equal(four.ok, true, "four cosignatures satisfy a three-of-four quorum");
    assert.equal(four.count, 4);
    assert.equal(four.operators, 4, "four distinct operators, not four witnesses of one operator");

    // Three valid signatures are exactly the quorum — the fourth is optional by construction, not by accident.
    const three = W.verifyCosignedHeadWithConfig({ head, cosignatures: all.slice(0, 3), config });
    assert.equal(three.ok, true, "three of four is the selected quorum");
    assert.equal(three.count, 3);

    // Insufficient quorum: two signatures are refused.
    const two = W.verifyCosignedHeadWithConfig({ head, cosignatures: all.slice(0, 2), config });
    assert.equal(two.ok, false, "two of four is below the selected quorum");
    assert.equal(two.reason, "quorum");

    // Duplicate operator vote: the same cosignature repeated is still ONE witness.
    const duplicated = [all[0], all[0], all[1]];
    const dup = W.verifyCosignedHeadWithConfig({ head, cosignatures: duplicated, config });
    assert.equal(dup.ok, false, "a duplicated cosignature does not reach the quorum");
    assert.equal(dup.count, 2);

    // An unregistered cosigner is not silently ignored: it is reported and cannot contribute.
    const rogueKeys = signingKeysFromSeeds(newDeviceSeeds());
    const rogueDecision = W.witnessCosign({
      witnessId: "witness-rogue", witnessKeys: rogueKeys, logKey, last: null, next: head, consistency: [],
    });
    assert.equal(rogueDecision.status, "cosigned", "the unregistered party really did produce a valid cosignature");
    const rogue = rogueDecision.cosignature;
    const withRogue = W.verifyCosignedHeadWithConfig({ head, cosignatures: [all[0], all[1], rogue], config });
    assert.equal(withRogue.ok, false, "an unregistered cosigner cannot complete the quorum");
    assert.deepEqual(withRogue.unknownWitnesses, ["witness-rogue"]);

    // ---- one unavailable witness: the three remaining operators still authorize ---------------------------
    witnesses[3].child.kill();
    await sleep(400);
    const firstThree = witnesses.slice(0, 3);
    for (const w of firstThree) {
      const checkpoint = await waitFor(async () => {
        try {
          return (await get(`${w.url}/checkpoint`)).body?.checkpoint ?? null;
        } catch {
          return null;
        }
      }, `${w.id} checkpoint after an operator went away`);
      assert.equal(checkpoint.root, head.root);
    }
    const withoutFourth = W.verifyCosignedHeadWithConfig({ head, cosignatures: all.slice(0, 3), config });
    assert.equal(withoutFourth.ok, true, "three-of-four tolerates one unavailable operator");

    // ---- the malicious branch: a conflicting head at the same size ----------------------------------------
    // The log starts serving a DIFFERENT history of the same size. That is the only head pair that proves
    // equivocation, and a witness that already accepted the honest head must refuse it and record evidence.
    log.state.mode = "forked";
    const forked = headOf(FORKED);
    assert.equal(forked.size, head.size, "the two heads are the same size, so they are an equivocation, not an append");
    assert.notEqual(forked.root, head.root);

    const gossip = await fetch(`${witnesses[0].url}/gossip`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ head: forked }),
    });
    assert.equal(gossip.status, 409, "the honest witness refuses a conflicting head at a size it already accepted");
    const answer = await gossip.json();
    assert.equal(answer.result, "split_view");
    assert.equal(W.verifyEquivocationEvidence(answer.evidence, logKey, witnesses[0].pub), true, "the evidence is signed by the witness and verifies");
    assert.ok(existsSync(join(witnesses[0].stateDir, "HALTED")), "the witness stops cosigning that log");

    // The conflicting head therefore collects NO cosignature from the three honest operators that are still up:
    // w1 halted, and w2/w3 only ever saw the honest head. A malicious branch cannot reach three of four.
    await sleep(1500);
    const forkedSubmissions = log.state.cosignatures.filter((c) => c.root === forked.root);
    assert.equal(forkedSubmissions.length, 0, "no witness cosigned the conflicting head");
    assert.equal(
      W.verifyCosignedHeadWithConfig({ head: forked, cosignatures: forkedSubmissions, config }).ok,
      false,
      "the conflicting head cannot be authorized",
    );
    log.state.mode = "honest";

    // ---- restart: the persisted state still refuses the conflicting root ----------------------------------
    const restarted = run(["serve", witnesses[3].stateDir, "--log", log.url, "--log-key", logKeyFile, "--port", String(ports[3]), "--interval", "15"], { wait: false });
    children.push(restarted.child);
    const after = await waitFor(async () => {
      try {
        return (await get(`${witnesses[3].url}/checkpoint`)).body?.checkpoint ?? null;
      } catch {
        return null;
      }
    }, "witness-4 checkpoint after restart");
    assert.equal(after.root, head.root, "the restarted witness resumes from its durable checkpoint");
    const restartGossip = await fetch(`${witnesses[3].url}/gossip`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ head: forked }),
    });
    assert.equal(restartGossip.status, 409, "a restart does not forget the head it already accepted");

    // ---- honest quorum intersection: 2q - n for the selected topology -------------------------------------
    const selected = W.analyzeQuorumPolicy({ witnesses: 4, quorum: 3, malicious: 1, operators: 4 });
    assert.equal(selected.intersection, 2, "two quorums of three out of four share two witnesses");
    assert.equal(selected.toleratedMalicious, 1);
    assert.equal(selected.preventsEquivocation, true, "2q - n = 2 > 1 under the stated one-malicious model");
    assert.equal(selected.ok, true);

    // The weaker 2-of-4 policy shares no guaranteed witness: it DETECTS, it does not PREVENT.
    const weaker = W.analyzeQuorumPolicy({ witnesses: 4, quorum: 2, malicious: 1, operators: 4 });
    assert.equal(weaker.intersection, 0);
    assert.equal(weaker.preventsEquivocation, false);
    assert.equal(weaker.reason, "split_view_possible");

    // The documented activation floor is met by 3-of-4/4 operators and not by 2-of-3/3 operators.
    assert.equal(W.meetsWitnessedActivationFloor({ witnesses: 4, quorum: 3, malicious: 1, operators: 4 }).ok, true);
    assert.equal(W.meetsWitnessedActivationFloor({ witnesses: 3, quorum: 2, malicious: 1, operators: 3 }).ok, false);

    // One unavailable AND one malicious leaves two cosignatures: the topology tolerates either one, never both.
    const bothGone = W.verifyCosignedHeadWithConfig({ head, cosignatures: all.slice(0, 2), config });
    assert.equal(bothGone.ok, false, "one unavailable plus one malicious witness is not a quorum");
  } finally {
    await stop();
  }
});
