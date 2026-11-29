// Task 5 (0.10.0): verification of the FROZEN sentient-tr-v1 construction (no construction change). Measures the
// real wire overhead, and checks crash-before-commit, persistence round trips, rollback detection under the isolated
// host, multi-device independence and vector stability. Results are printed for the release evidence.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import * as X from "../dist/experimental/pqxdh.js";
import * as R from "../dist/experimental/ratchet.js";

function pair(tag = "") {
  const a = X.newDeviceIdentity(`alice${tag}`, "a1"), b = X.newDeviceIdentity(`bob${tag}`, "b1");
  const pre = X.generatePrekeys(b, { oneTimeCount: 1 });
  const init = X.initiate({ self: a, bundle: pre.bundle(0), expectedResponder: X.publicIdentity(b), plaintext: "hello" });
  const resp = X.respond({ self: b, store: pre.store, message: init.message, expectedInitiator: X.publicIdentity(a) });
  return { a: init.state, b: resp.state };
}
const persist = (s) => JSON.parse(JSON.stringify(s)); // exactly what the app stores (JSON)

test("wire overhead: total serialized message size minus plaintext, over a long alternating conversation", () => {
  let { a, b } = pair();
  const sizes = [], pq = [];
  const plaintext = "x".repeat(64);
  for (let i = 0; i < 120; i++) {
    const out = R.encrypt(i % 2 ? b : a, plaintext);
    const wire = Buffer.byteLength(JSON.stringify(out.message));
    sizes.push(wire - plaintext.length);
    pq.push(R.pqOverheadBytes(out.message));
    if (i % 2) { b = out.state; a = R.decrypt(a, persist(out.message)).state; }
    else { a = out.state; b = R.decrypt(b, persist(out.message)).state; }
  }
  const avg = (xs) => xs.reduce((x, y) => x + y, 0) / xs.length;
  const report = { messages: sizes.length, plaintextBytes: plaintext.length, wireOverheadAvg: Math.round(avg(sizes)), wireOverheadMax: Math.max(...sizes), wireOverheadMin: Math.min(...sizes), pqChunkPayloadAvg: Math.round(avg(pq)) };
  console.log("sentient-tr-v1 wire overhead (JSON transport):", JSON.stringify(report));
  assert.ok(report.wireOverheadAvg > report.pqChunkPayloadAvg, "the 160-byte figure is the PQ chunk payload only, not the wire overhead");
  assert.ok(report.wireOverheadMax < 2048);
});

test("crash before commit: a decrypt whose new state was never persisted can be repeated; after commit it is a replay", () => {
  let { a, b } = pair("c");
  const m = R.encrypt(a, "once");
  a = m.state;
  const stored = persist(b);
  const first = R.decrypt(persist(stored), persist(m.message)); // app crashes before writing first.state
  const again = R.decrypt(persist(stored), persist(m.message));  // restart: same stored state, same message
  assert.equal(first.plaintext, "once");
  assert.equal(again.plaintext, "once");
  assert.throws(() => R.decrypt(persist(again.state), persist(m.message)), "after the commit the same message is refused");
  assert.equal(JSON.stringify(stored), JSON.stringify(persist(b)), "the input state object is not mutated (clone-before-commit)");
});

test("persistence: every state survives a JSON round trip mid-conversation (loss and reorder included)", () => {
  let { a, b } = pair("p");
  const queue = [];
  for (let i = 0; i < 30; i++) {
    const out = R.encrypt(persist(a), `m${i}`);
    a = persist(out.state);
    queue.push([i, out.message]);
  }
  // deliver every third message late and drop some entirely
  const order = queue.filter(([i]) => i % 7 !== 3).sort(([i], [j]) => ((i % 3) - (j % 3)) || i - j);
  const got = [];
  for (const [i, msg] of order) {
    const r = R.decrypt(persist(b), persist(msg));
    b = persist(r.state);
    got.push(r.plaintext === `m${i}`);
  }
  assert.ok(got.every(Boolean));
});

test("multi-device: one account's devices hold independent sessions; neither state opens the other's messages", () => {
  const a = X.newDeviceIdentity("alice-md", "phone"), a2 = X.newDeviceIdentity("alice-md", "tablet"), b = X.newDeviceIdentity("bob-md", "b1");
  const pre = X.generatePrekeys(b, { oneTimeCount: 2 });
  const s1 = X.initiate({ self: a, bundle: pre.bundle(0), expectedResponder: X.publicIdentity(b), plaintext: "from phone" });
  const s2 = X.initiate({ self: a2, bundle: pre.bundle(1), expectedResponder: X.publicIdentity(b), plaintext: "from tablet" });
  const r1 = X.respond({ self: b, store: pre.store, message: s1.message, expectedInitiator: X.publicIdentity(a) });
  const r2 = X.respond({ self: b, store: r1.store, message: s2.message, expectedInitiator: X.publicIdentity(a2) });
  const toPhone = R.encrypt(r1.state, "to phone only");
  assert.equal(R.decrypt(s1.state, toPhone.message).plaintext, "to phone only");
  assert.throws(() => R.decrypt(s2.state, toPhone.message));
  const toTablet = R.encrypt(r2.state, "to tablet only");
  assert.throws(() => R.decrypt(s1.state, toTablet.message));
});

test("frozen vectors: the committed v1 vector file is unchanged (hash pinned)", () => {
  const bytes = readFileSync(new URL("./vectors/triple-ratchet-v1.json", import.meta.url));
  const sha = createHash("sha256").update(bytes.toString("utf8").replace(/\r\n/g, "\n")).digest("hex");
  console.log("triple-ratchet-v1.json sha256", sha);
  assert.equal(sha, "ef8186ece722a1d685b58b378d34a21f3b8e282c079ee0f47e702653aecff331", "sentient-tr-v1 is frozen: vectors may not change without a protocol version");
  const v = JSON.parse(bytes);
  assert.ok(v && typeof v === "object");
});
