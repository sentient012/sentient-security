// Call rekey v2: fresh X25519 + ML-KEM contributions per epoch, key confirmation, PCS against a passive
// adversary who holds the current key, tampering ignored, bounded retention; frames are withheld before a key.
import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import * as R from "../dist/call/rekey.js";
import * as F from "../dist/call/frame-web.js";

function pair(base = new Uint8Array(randomBytes(32))) {
  const installed = { caller: new Map(), callee: new Map() };
  const send = { caller: 0, callee: 0 };
  const dropped = { caller: [], callee: [] };
  const target = (who) => ({
    installKey: async (key, index) => void installed[who].set(index, Buffer.from(key).toString("hex")),
    useSendIndex: async (index) => void (send[who] = index),
    dropKey: async (index) => void dropped[who].push(index),
  });
  let t = 0;
  const now = () => t;
  const caller = new R.CallRekeyer({ callId: "c1", role: "caller", baseKey: base, target: target("caller"), now });
  const callee = new R.CallRekeyer({ callId: "c1", role: "callee", baseKey: base, target: target("callee"), now });
  return { caller, callee, installed, send, dropped, tick: (ms) => (t += ms), base };
}

test("rekey v2: three-step exchange, both sides derive the same fresh key and switch", async () => {
  const p = pair();
  p.tick(R.REKEY_INTERVAL_MS);
  const offer = await p.caller.maybeStart();
  assert.ok(offer.x && offer.ek);
  const ack = await p.callee.handle(offer);
  assert.ok(ack.ct && ack.confirm);
  assert.equal(p.send.callee, 0, "the callee does not send with the new key before the switch-over");
  const done = await p.caller.handle(ack);
  assert.equal(p.caller.currentEpoch(), 1);
  await p.callee.handle(done);
  assert.equal(p.callee.currentEpoch(), 1);
  assert.equal(p.send.caller, 1);
  assert.equal(p.send.callee, 1);
  assert.equal(p.installed.caller.get(1), p.installed.callee.get(1), "same epoch-1 key");
});

test("rekey v2: a passive adversary holding K(n) cannot compute K(n+1); fresh keys differ per run", async () => {
  const base = new Uint8Array(randomBytes(32));
  const keys = [];
  for (let i = 0; i < 2; i++) {
    const p = pair(base);
    p.tick(R.REKEY_INTERVAL_MS);
    const offer = await p.caller.maybeStart();
    const ack = await p.callee.handle(offer);
    await p.callee.handle(await p.caller.handle(ack));
    keys.push(p.installed.caller.get(1));
    // The v1 hash chain would give the same key from the same base every time; the passive adversary's best guess:
    const guess = Buffer.from(R.nextEpochKey(base, "c1", 1, new Uint8Array(32), new Uint8Array(32), "")).toString("hex");
    assert.notEqual(keys[i], guess);
  }
  assert.notEqual(keys[0], keys[1], "each rekey mixes fresh randomness");
});

test("rekey v2: tampered, replayed or skipped messages are ignored; the call keeps its key", async () => {
  const p = pair();
  p.tick(R.REKEY_INTERVAL_MS);
  const offer = await p.caller.maybeStart();
  assert.equal(await p.callee.handle({ ...offer, ek: offer.ek.slice(0, -8) + "AAAAAAA=" }), null, "MAC covers the contribution");
  assert.equal(await p.callee.handle({ ...offer, epoch: 2 }), null);
  const ack = await p.callee.handle(offer);
  const bad = await p.caller.handle({ ...ack, confirm: "00".repeat(32) });
  assert.equal(bad, null);
  assert.equal(p.caller.currentEpoch(), 0);
  // The genuine ack still completes.
  const done = await p.caller.handle(ack);
  await p.callee.handle(done);
  assert.equal(await p.callee.handle(done), null, "replayed switch-over ignored");
  assert.equal(p.callee.currentEpoch(), 1);
});

test("frames are withheld before a key is installed (no plaintext pass-through)", async () => {
  const s = F.createFrameCryptoSession();
  const out = [];
  await F.createSessionFrameTransformer("encrypt", s)({ data: new Uint8Array([1, 2, 3]).buffer }, { enqueue: (f) => out.push(f) });
  await F.createSessionFrameTransformer("decrypt", s)({ data: new Uint8Array([1, 2, 3]).buffer }, { enqueue: (f) => out.push(f) });
  assert.equal(out.length, 0);
  assert.equal(s.stats.withheld, 2);
});
