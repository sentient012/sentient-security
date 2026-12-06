/*
 * Consolidated remediation — I13-AUD-15 (Low): correspondence-suite sensitivity.
 *
 * The independent audit showed that S3 (responder skips verifyPublicIdentity on the initiator) passed every suite,
 * because the pinned-identity equality check precedes it and no test presented a pinned identity whose binding
 * signature is invalid. S4/S6 (KDF inputs dropped) and S5 (replay cache disabled) are now detected by the I3
 * amendment-1 correspondence suite (PV-KDF3/4 model-derived keys, ST-* replay); the mutation receipt for S3–S6
 * against all correspondence suites is in the consolidated-remediation evidence.
 *
 *   SENS-S3   a validly signed initial message whose initiator identity matches the pin on all five compared
 *             fields but carries an INVALID identity binding is refused with identity_binding (sync and async).
 *   SENS-S3c  control: the same construction with the genuine binding is accepted (the test is not vacuous).
 *   SENS-S5   a last-resort initial message is accepted once and refused as a replay (sync and async).
 *
 * Implementation evidence, not a proof. Uses the existing dist/ build.
 */
import test from "node:test";
import assert from "node:assert/strict";
import * as X from "../dist/experimental/pqxdh.js";
import { signHybrid } from "../dist/business/core.js";

const INIT_CONTEXT = `${X.PQXDH_PROTOCOL}/initial-message`;
const clone = (o) => JSON.parse(JSON.stringify(o));

/** Re-sign an initial message after replacing its initiator identity (the attacker controls nothing else). */
function withInitiator(alice, message, initiator) {
  const { signature: _drop, ...unsigned } = clone(message);
  unsigned.initiator = initiator;
  return { ...unsigned, signature: signHybrid(INIT_CONTEXT, unsigned, X.signingKeysOf(alice)) };
}

function setup() {
  const alice = X.newDeviceIdentity("alice", "a1");
  const bob = X.newDeviceIdentity("bob", "b1");
  const pre = X.generatePrekeys(bob, { oneTimeCount: 1 });
  const a = X.initiate({ self: alice, bundle: pre.bundle(), expectedResponder: X.publicIdentity(bob), plaintext: "sens" });
  return { alice, bob, pre, a };
}

for (const mode of ["sync", "async"]) {
  const respond = (p) => (mode === "sync" ? X.respond(p) : X.respondAsync(p));

  test(`SENS-S3 (${mode}): a pinned identity with an invalid binding signature is refused`, async () => {
    const { alice, bob, pre, a } = setup();
    const genuine = X.publicIdentity(alice);
    const forged = clone(genuine);
    // Corrupt only the binding's Ed25519 half: every field compared against the pin is unchanged.
    const sig = forged.binding.signature ?? forged.binding;
    const key = sig.ed25519 !== undefined ? "ed25519" : Object.keys(sig)[0];
    const bytes = Buffer.from(sig[key], "base64");
    bytes[0] ^= 0x01;
    sig[key] = bytes.toString("base64");
    assert.equal(X.verifyPublicIdentity(forged), false, "fixture: the forged binding must not verify");
    const msg = withInitiator(alice, a.message, forged);
    await assert.rejects(async () => respond({ self: bob, store: pre.store, message: msg, expectedInitiator: forged }), /identity_binding/);
  });

  test(`SENS-S3c (${mode}): control — the same re-signed construction with the genuine binding is accepted`, async () => {
    const { alice, bob, pre, a } = setup();
    const genuine = X.publicIdentity(alice);
    const msg = withInitiator(alice, a.message, genuine);
    const r = await respond({ self: bob, store: pre.store, message: msg, expectedInitiator: genuine });
    assert.equal(r.plaintext, "sens");
  });

  test(`SENS-S5 (${mode}): a last-resort initial message is accepted once, then refused as a replay`, async () => {
    const { alice, bob, pre, a } = setup();
    assert.equal(a.message.opkId ?? null, null, "fixture: last-resort branch");
    const idA = X.publicIdentity(alice);
    const r1 = await respond({ self: bob, store: pre.store, message: a.message, expectedInitiator: idA });
    assert.equal(r1.plaintext, "sens");
    await assert.rejects(async () => respond({ self: bob, store: r1.store, message: a.message, expectedInitiator: idA }), /replay/);
  });
}
