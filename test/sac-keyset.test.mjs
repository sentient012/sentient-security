// F-17 (0.9.0): SAC issuer keys are accepted only from a root-signed key set (no trust on first use).
import test from "node:test";
import assert from "node:assert/strict";
import * as C from "../dist/experimental/anon-credential.js";
import { newDeviceSeeds, signingKeysFromSeeds, toB64 } from "../dist/business/core.js";

const rk = signingKeysFromSeeds(newDeviceSeeds());
const roots = { keys: [{ rootId: "r1", ed25519_public_key: toB64(rk.ed25519PublicKey), ml_dsa_public_key: toB64(rk.mlDsaPublicKey) }], threshold: 1 };
const now = new Date();
const body = (version, over = {}) => ({ v: C.SAC_KEYSET_PROTOCOL, version, validFrom: new Date(now - 864e5).toISOString(), validUntil: new Date(+now + 864e5).toISOString(), keys: [{ purpose: "att-upload", kid: "att-upload:2026q4", publicKey: "PK1" }], revokedKids: [], ...over });
const sign = (b, k = rk) => C.signIssuerKeySet(b, [{ rootId: "r1", keys: k }]);

test("signed key set: accepted keys, mismatching or unknown keys refused, revocation, rollback, expiry, forgery", () => {
  const v1 = sign(body(1));
  const r = C.verifyIssuerKeySet(v1, roots);
  assert.equal(r.ok, true);
  assert.equal(C.issuerKeyFromSet(r.set, "att-upload", "att-upload:2026q4", "PK1"), "PK1");
  assert.equal(C.issuerKeyFromSet(r.set, "att-upload", "att-upload:2026q4", "EVIL"), null, "substituted key");
  assert.equal(C.issuerKeyFromSet(r.set, "pg-join", "att-upload:2026q4", "PK1"), null, "wrong purpose");
  const revoked = C.verifyIssuerKeySet(sign(body(2, { revokedKids: ["att-upload:2026q4"] })), roots);
  assert.equal(C.issuerKeyFromSet(revoked.set, "att-upload", "att-upload:2026q4", "PK1"), null, "revoked");
  assert.equal(C.verifyIssuerKeySet(v1, roots, { minVersion: 2 }).reason, "rollback");
  assert.equal(C.verifyIssuerKeySet(sign(body(3, { validUntil: new Date(now - 1000).toISOString() })), roots).reason, "validity");
  assert.equal(C.verifyIssuerKeySet(sign(body(1), signingKeysFromSeeds(newDeviceSeeds())), roots).reason, "signatures", "unknown root");
  assert.equal(C.verifyIssuerKeySet({ ...v1, keys: [{ purpose: "att-upload", kid: "att-upload:2026q4", publicKey: "EVIL" }] }, roots).reason, "signatures", "tampered set");
  assert.equal(C.verifyIssuerKeySet(null, roots).reason, "shape");
});
