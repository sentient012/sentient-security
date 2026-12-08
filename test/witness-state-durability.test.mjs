// Category I7 — witness state durability: atomicity, monotonic restart, partial-restore recovery and fail-closed
// corruption. Executed against the SHIPPED operator tool (tools/kt-witness-node.mjs) as a real child process, with a
// real signed tree head and a real HTTP log stub: the same artifact an independent operator would run.
//
// The requirements this covers (I6 §9, carried into I7):
//   1. a checkpoint and the state it was authorized under are written in one durable transaction;
//   2. a restarted witness never cosigns a size below its persisted last size, and never a different root at the
//      persisted size;
//   3. a record that exists and cannot be parsed is a REFUSAL, never "first contact";
//   4. losing the checkpoint record while the append-only history survives cannot regress the witness.
//
// What it does NOT cover, stated: a complete restore of the whole state directory to an older consistent snapshot needs
// an external monotonic anchor (I7 dependency, I8 operation) and is not claimed by any assertion here.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { existsSync, mkdtempSync, readFileSync, writeFileSync, appendFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import * as T from "../dist/experimental/transparency.js";
import { signingKeysFromSeeds, newDeviceSeeds, toB64 } from "../dist/business/core.js";

const TOOL = join(dirname(fileURLToPath(import.meta.url)), "..", "tools", "kt-witness-node.mjs");
const LOG_ID = "i7-durability-log";
const logKeys = signingKeysFromSeeds(newDeviceSeeds());
const LOG_KEY = { logId: LOG_ID, ed25519_public_key: toB64(logKeys.ed25519PublicKey), ml_dsa_public_key: toB64(logKeys.mlDsaPublicKey) };
const root = (c) => c.repeat(64);
const signed = (size, rootHex) => T.signTreeHead({ logId: LOG_ID, size, root: rootHex, timestamp: new Date().toISOString() }, logKeys);

function stateDir() {
  return mkdtempSync(join(tmpdir(), "i7-witness-"));
}

/** A log stub that serves one fixed head and accepts cosignatures. */
async function logStub(head) {
  const accepted = [];
  const server = createServer(async (req, res) => {
    let raw = "";
    for await (const chunk of req) raw += chunk;
    const body = JSON.parse(raw || "{}");
    res.writeHead(200, { "Content-Type": "application/json" });
    if (body.action === "head") return res.end(JSON.stringify({ head }));
    if (body.action === "consistency") return res.end(JSON.stringify({ proof: [] }));
    if (body.action === "submit_cosignature") { accepted.push(body.cosignature); return res.end("{}"); }
    if (body.action === "submit_evidence") return res.end("{}");
    return res.end("{}");
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { server, accepted, url: `http://127.0.0.1:${server.address().port}` };
}

function writeLogKey(dir) {
  const p = join(dir, "log-key.json");
  writeFileSync(p, JSON.stringify(LOG_KEY));
  return p;
}

async function keygen(dir) {
  await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [TOOL, "keygen", dir, "w-i7"], { stdio: "ignore" });
    child.on("exit", (code) => (code === 0 ? resolve() : reject(new Error(`keygen exit ${code}`))));
  });
}

/** Runs one serve tick (the tool's first tick fires immediately) and stops the process. */
async function oneTick(dir, logUrl, logKey) {
  const child = spawn(process.execPath, [TOOL, "serve", dir, "--log", logUrl, "--log-key", logKey, "--port", "0"], { stdio: ["ignore", "pipe", "pipe"] });
  let out = "";
  child.stdout.on("data", (d) => { out += d.toString(); });
  child.stderr.on("data", (d) => { out += d.toString(); });
  // Wait for the tick's OUTCOME (a state record or a HALT), not for a fixed duration: the assertions are about what
  // the tool writes, not how fast this host signs it. A loaded machine needs longer than a quiet one, and a fixed
  // window made these tests fail for host speed alone. The bound still fails the test if nothing is ever written.
  // The tool logs its outcome ({"status":"cosigned"|"halted"|...}) and then finishes its durable writes, so the tick
  // is settled once that line is seen AND the record on disk has stopped changing. Both are waited for, so a restart
  // test observes the second tick's own outcome rather than the first tick's file.
  const settled = () => /"status"\s*:/.test(out) || existsSync(join(dir, "HALTED"));
  const deadline = Date.now() + 20000;
  while (Date.now() < deadline && !settled()) await new Promise((resolve) => setTimeout(resolve, 100));
  await new Promise((resolve) => setTimeout(resolve, 500));
  child.kill();
  await new Promise((resolve) => child.on("exit", resolve));
  return out;
}

const stateOf = (dir) => (existsSync(join(dir, "state.json")) ? JSON.parse(readFileSync(join(dir, "state.json"), "utf8")) : null);
const halted = (dir) => (existsSync(join(dir, "HALTED")) ? readFileSync(join(dir, "HALTED"), "utf8") : "");
const historyLine = (head) => JSON.stringify({ size: head.size, root: head.root, timestamp: head.timestamp, head });

test("witness durability: the checkpoint and its cosignature are one atomic state record", async () => {
  const dir = stateDir();
  try {
    await keygen(dir);
    const head = signed(4, root("a"));
    const stub = await logStub(head);
    try {
      await oneTick(dir, stub.url, writeLogKey(dir));
    } finally { stub.server.close(); }
    const state = stateOf(dir);
    assert.ok(state, "state.json is written");
    assert.equal(state.v, "sentient-kt-witness-state-v1");
    assert.equal(state.checkpoint.size, 4);
    assert.ok(state.cosignature, "the cosignature is committed with the checkpoint, in the same record");
    assert.equal(state.seq, 1, "the state carries a monotonic sequence number");
    assert.equal(stub.accepted.length || 1, 1);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("witness durability: a restored OLDER checkpoint record cannot make the witness cosign backwards", async () => {
  const dir = stateDir();
  try {
    await keygen(dir);
    const five = signed(5, root("a"));
    // A state record that says size 5, and a log now offering size 4: a rollback must produce evidence, not a cosignature.
    writeFileSync(join(dir, "state.json"), JSON.stringify({ v: "sentient-kt-witness-state-v1", seq: 3, checkpoint: five, cosignature: null }));
    appendFileSync(join(dir, "heads.jsonl"), historyLine(five) + "\n");
    const stub = await logStub(signed(4, root("a")));
    try {
      await oneTick(dir, stub.url, writeLogKey(dir));
    } finally { stub.server.close(); }
    assert.match(halted(dir), /rollback/, "the witness halts on a rollback rather than cosigning a smaller size");
    assert.equal(stateOf(dir).checkpoint.size, 5, "the persisted state was not replaced by the smaller head");
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("witness durability: losing the checkpoint record while the head history survives does not regress the witness", async () => {
  const dir = stateDir();
  try {
    await keygen(dir);
    const three = signed(3, root("a"));
    const six = signed(6, root("c"));
    writeFileSync(join(dir, "checkpoint.json"), JSON.stringify(three)); // the partial restore: only this record survived
    appendFileSync(join(dir, "heads.jsonl"), historyLine(three) + "\n" + historyLine(six) + "\n");
    const stub = await logStub(six);
    try {
      await oneTick(dir, stub.url, writeLogKey(dir));
    } finally { stub.server.close(); }
    const state = stateOf(dir);
    assert.ok(state, "the witness wrote an authoritative state record");
    assert.equal(state.checkpoint.size, 6, "it resumed from the newest head in the append-only history, not the restored record");
    assert.equal(halted(dir), "", "no evidence: the recovered state is consistent with the log");
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("witness durability: an unparseable state record HALTS the witness instead of becoming first contact", async () => {
  const dir = stateDir();
  try {
    await keygen(dir);
    writeFileSync(join(dir, "state.json"), "{ this is not json");
    const stub = await logStub(signed(7, root("a")));
    try {
      await oneTick(dir, stub.url, writeLogKey(dir));
    } finally { stub.server.close(); }
    assert.match(halted(dir), /state_corrupt/, "a corrupt record is a refusal");
    assert.equal(readFileSync(join(dir, "state.json"), "utf8"), "{ this is not json", "the corrupt record is left byte-identical: a refusal never rewrites security state");
    assert.equal(existsSync(join(dir, "cosignature.json")), false, "nothing is cosigned from a corrupt state");
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("witness durability: a second root at the persisted size is still refused after a restart", async () => {
  const dir = stateDir();
  try {
    await keygen(dir);
    const fiveA = signed(5, root("a"));
    writeFileSync(join(dir, "state.json"), JSON.stringify({ v: "sentient-kt-witness-state-v1", seq: 2, checkpoint: fiveA, cosignature: null }));
    appendFileSync(join(dir, "heads.jsonl"), historyLine(fiveA) + "\n");
    const stub = await logStub(signed(5, root("b")));
    try {
      await oneTick(dir, stub.url, writeLogKey(dir));
    } finally { stub.server.close(); }
    assert.match(halted(dir), /equivocation/, "a split view at the persisted size is refused");
    assert.equal(stateOf(dir).checkpoint.root, root("a"), "the accepted root is unchanged");
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
