// Category J / CRV-02 — retention maintenance for a session that is SEALED by the isolated host.
//
// The dormant-session sweep used to skip every row written by the isolated host: a sealed session is opaque to the
// library's reader (`state_malformed`), and the host had no operation that could open, normalize and re-seal one.
// Expiry stayed logically enforced (the host refuses an expired skipped key) but the expired key material stayed at
// rest under the installation's sealing key, in every conversation nobody reopened.
//
// What this proves, against the REAL host bundle in its own VM realm (the same way native code loads it):
//   - the host exposes a maintenance operation that opens the sealed session inside the host realm, applies the
//     retention policy and re-seals the result with the same scope and the next generation;
//   - no plaintext session state and no key material crosses back (the result is a sealed envelope, checked for
//     absent key fields);
//   - expired skipped keys are removed; an unexpired skipped key, the active receive chains, the root key, the
//     generation and the clock high-water mark are preserved;
//   - the operation does not advance the ratchet and is idempotent;
//   - the committed-generation rollback check still applies to the re-sealed envelope, and moving the wall clock
//     backwards cannot extend a key's retention;
//   - an object of another kind, or malformed input, is refused rather than reinterpreted.
//
// What it does NOT prove: physical erasure from flash storage or from backups, or deletion on a device the OS never
// runs. The enforceable guarantee is logical expiry plus removal at the next maintenance run the OS executes.
import test from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { readFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { x25519 } from "@noble/curves/ed25519.js";
import * as R from "../dist/experimental/ratchet.js";
import * as S from "../dist/experimental/ratchet-state.js";
import * as SO from "../dist/experimental/secret-ops.js";

const BUNDLE = readFileSync(new URL("../dist/host/sentient-secret-host.js", import.meta.url), "utf8");
const DAY = 24 * 60 * 60 * 1000;
const b64 = (u) => Buffer.from(u).toString("base64");

function detRand(seed0) {
  let seed = seed0;
  return (n) => {
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) {
      seed = (Math.imul(seed, 1103515245) + 12345) >>> 0;
      out[i] = seed >>> 24;
    }
    return out;
  };
}

/** A real sealed host: the shipped bundle, its own realm, native entropy and a committed-generation store. */
function host() {
  const counters = new Map();
  const ctx = vm.createContext({ console: { info() {}, log() {}, warn() {} }, __native: { random: (n) => b64(randomBytes(n)), vault: null, kv: () => null } });
  vm.runInContext(BUNDLE, ctx);
  assert.equal(ctx.__sentientHostInit(JSON.stringify({ sealKey: b64(randomBytes(32)), vault: null })), "ok");
  const ops = SO.hostSecretOps(
    async (json) => {
      const req = JSON.parse(json);
      req.counters = Object.fromEntries((req.scopes || []).map((s) => [s, counters.get(s) ?? 0]));
      req.entropy = b64(randomBytes(32));
      return ctx.__sentientHostCall(JSON.stringify(req));
    },
    {
      commit: async (scopes) => {
        for (const { s, g } of scopes) counters.set(s, Math.max(counters.get(s) ?? 0, g));
      },
    }
  );
  return { ops, counters };
}

/**
 * A responder state left holding the skipped keys of the first message: two messages are encrypted at `at`, only the
 * second is decrypted, so the first message's key (and its post-quantum sibling) is retained, stamped at `at`.
 * Dormant means no later operation touched the row: a later decrypt would itself prune by retention.
 */
function dormantSession(ageDays) {
  const now = Date.now();
  const at = now - ageDays * DAY;
  const spkPriv = new Uint8Array(32).fill(9);
  const spkPub = x25519.getPublicKey(spkPriv);
  const base = { skEc: new Uint8Array(32).fill(7), skPq: new Uint8Array(32).fill(8), ad: new Uint8Array([1, 2, 3]) };
  const rand = detRand(5);
  const a0 = R.initInitiator({ ...base, responderRatchetPub: spkPub, rand });
  const b0 = R.initResponder({ ...base, ratchetKeyPair: { pub: spkPub, priv: spkPriv } });
  const m0 = R.encrypt(a0, "skipped", rand, at);
  const m1 = R.encrypt(m0.state, "arrived", rand, at);
  const b1 = R.decrypt(b0, m1.message, rand, at).state;
  return { state: b1, skippedMessage: m0.message, now };
}

test("the real host re-seals a swept session without exporting its state", async () => {
  const { ops } = host();
  assert.equal(await SO.checkSecretOpsHost(ops), null, "the host bundle still passes conformance");
  assert.ok(SO.SECRET_OPS.includes("maintainSession"), "the maintenance operation is part of the host surface");

  const fixture = dormantSession(40);
  assert.equal(fixture.state.skipped.length, 2, "fixture: the skipped message left its EC and PQ keys behind");
  const sealed = await ops.adopt("session", fixture.state);
  await ops.commit(sealed);
  assert.equal(sealed.v, SO.SEALED_ENVELOPE);

  const out = await ops.maintainSession(sealed, { now: fixture.now });

  // Sealed output, same lineage, next generation: nothing about the session's identity changed.
  assert.ok(SO.isSealed(out.state), "the maintained state comes back sealed");
  assert.equal(out.state.v, SO.SEALED_ENVELOPE);
  assert.equal(out.state.k, "session");
  assert.equal(out.state.s, sealed.s, "the session scope (lineage) is preserved");
  assert.equal(out.state.g, sealed.g + 1, "the generation advances, so it stays a fresh committed head");
  assert.equal(out.changed, true);
  assert.equal(out.removed.skipped, 2, "exactly the expired skipped keys were removed");
  assert.equal(out.removed.receiveChains, 0, "no receive chain was dropped");

  // No plaintext session state crosses the realm boundary: the response is the sealed envelope plus public counters,
  // and the sealed envelope carries no state field or key material.
  assert.deepEqual(Object.keys(out).sort(), ["changed", "removed", "state"], "only public counters accompany the envelope");
  const wire = JSON.stringify(out.state);
  for (const field of ["\"skipped\"", "\"rk\"", "\"ck\"", "\"cks\"", "\"ckr\"", "\"dhs\"", "\"protocol\""]) {
    assert.equal(wire.includes(field), false, `the sealed envelope must not carry ${field}`);
  }
  assert.deepEqual(Object.keys(out.state).sort(), ["c", "g", "k", "m", "n", "s", "v"]);
});

test("unexpired skipped keys, receive chains, root, generation and clock are preserved", async () => {
  const direct = SO.directSecretOps();
  const fixture = dormantSession(1);
  const before = JSON.parse(JSON.stringify(fixture.state));
  assert.equal(before.skipped.length, 2);

  const out = await direct.maintainSession(fixture.state, { now: fixture.now });
  const after = out.state;

  assert.equal(out.changed, false, "a one-day-old key is inside the 30-day maximum, so nothing is rewritten");
  assert.equal(out.removed.skipped, 0);
  assert.deepEqual(after.skipped, before.skipped, "every unexpired skipped key survives byte-for-byte");
  assert.deepEqual(after.rk, before.rk, "the root key is untouched");
  assert.deepEqual(after.pq.recv, before.pq.recv, "the active receive chains are untouched");
  assert.equal(after.gen, before.gen, "the ratchet generation is not advanced");
  assert.equal(after.clock, before.clock, "the clock high-water mark is preserved (never lowered)");
  assert.equal(after.pq.epoch, before.pq.epoch);
  assert.deepEqual(after.dhs, before.dhs, "the sending ratchet key pair is untouched");
  assert.equal(S.sameState(before, after), true, "nothing was rewritten");

  // The retained key still opens its message.
  const opened = R.decrypt(JSON.parse(JSON.stringify(after)), fixture.skippedMessage, detRand(9), fixture.now);
  assert.equal(opened.plaintext, "skipped");
});

test("the expired-key removal is what the dormant sweep could not do for a sealed row", async () => {
  const { ops } = host();
  const fixture = dormantSession(40);
  const sealed = await ops.adopt("session", fixture.state);
  await ops.commit(sealed);

  // The library's row sweep refuses a sealed envelope (unchanged, and correct: only the host may open it).
  const library = S.sweepRatchetStates([{ id: "session:p:d", row: JSON.stringify(sealed) }], fixture.now);
  assert.equal(library.rewrites.length, 0);
  assert.equal(library.refusals[0].code, "state_malformed");

  // The host operation is the consumer's route for that same row.
  const out = await ops.maintainSession(sealed, { now: fixture.now });
  assert.equal(out.changed, true);
  assert.equal(out.removed.skipped, 2);

  // After the committed maintenance generation, the old sealed row is older than the committed head and is refused:
  // the freshness/rollback protection is not weakened by maintenance.
  await ops.commit(out.state);
  await assert.rejects(() => ops.maintainSession(sealed, { now: fixture.now }), (error) => error.code === "sealed_rollback");
});

test("maintenance is idempotent and never rewrites an already-compliant session", async () => {
  const { ops } = host();
  const fixture = dormantSession(40);
  const sealed = await ops.adopt("session", fixture.state);
  await ops.commit(sealed);
  const once = await ops.maintainSession(sealed, { now: fixture.now });
  await ops.commit(once.state);
  const twice = await ops.maintainSession(once.state, { now: fixture.now });
  assert.equal(twice.changed, false, "a second pass has nothing to remove");
  assert.equal(twice.removed.skipped, 0);
  assert.equal(twice.state.g, once.state.g + 1, "the operation re-seals deterministically; the caller skips the write");
});

test("moving the clock backwards cannot extend retention", async () => {
  const direct = SO.directSecretOps();
  const fixture = dormantSession(40);
  // Ten days backwards: the stored clock high-water mark keeps the age at 30 days, which is still the maximum.
  const backwards = await direct.maintainSession(fixture.state, { now: fixture.now - 10 * DAY });
  assert.equal(backwards.changed, true, "the 40-day-old key is still expired when the clock is rolled back 10 days");
  assert.equal(backwards.removed.skipped, 2);
});

test("maintenance refuses another secret kind and malformed input instead of reinterpreting it", async () => {
  const { ops } = host();
  const chain = await ops.newSenderChain({ groupId: "0".repeat(32), epoch: 1, sender: { userId: "u", deviceId: "d" } });
  await assert.rejects(() => ops.maintainSession(chain, { now: Date.now() }), (error) => error.code === "sealed_format");
  const fixture = dormantSession(40);
  const sealed = await ops.adopt("session", fixture.state);
  await assert.rejects(() => ops.maintainSession(sealed, { now: 0 }), (error) => error.code === "maintain_params");
  await assert.rejects(() => ops.maintainSession({ v: "sentient-sealed-v1", k: "session" }, { now: Date.now() }), (error) => error.code === "sealed_format");
});
