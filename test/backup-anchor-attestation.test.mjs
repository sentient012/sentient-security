// F-08 / F-09 (0.9.0): head-suppression refusal for backups that prove an earlier logged head, and the attestation
// key-release policy (fail closed without a verifier; nonce, freshness, measurements, revocation, erasure receipts).
import test from "node:test";
import assert from "node:assert/strict";
import { ed25519 } from "@noble/curves/ed25519.js";
import * as B from "../dist/recovery/backup-epochs.js";
import * as A from "../dist/recovery/attestation.js";
import { canonicalBytes, toB64 } from "../dist/encoding/index.js";

const key = new Uint8Array(32).fill(5);
const m = (counter, anchoredCounter) => B.sealManifest({ backupKey: key, userId: "u", epoch: 1, counter, chunks: ["x"], anchoredCounter });
const head = (manifest, previous = null) => B.sealBackupHead({ backupKey: key, userId: "u", manifest, previous });

test("F-08: a backup that proves an earlier head refuses a log with no head (suppression) or an older head", () => {
  const m1 = m(1);
  assert.equal(B.checkAgainstHead(m1, null).publish, true, "a first backup may bootstrap");
  const m3 = m(3, 2);
  assert.throws(() => B.checkAgainstHead(m3, null), (e) => e.code === "head_suppressed");
  assert.throws(() => B.checkAgainstHead(m3, head(m1)), (e) => e.code === "head_rollback");
  const h2 = head(m(2, 1), head(m1));
  assert.equal(B.checkAgainstHead(m3, h2).publish, true, "interrupted publication of the newest backup is repaired");
  // The anchor is authenticated: changing it breaks the manifest MAC.
  assert.throws(() => B.verifyManifest({ backupKey: key, manifest: { ...m3, anchoredCounter: 0 }, userId: "u", minCounter: 0 }), (e) => e.code === "manifest_auth");
  assert.ok(B.verifyManifest({ backupKey: key, manifest: m3, userId: "u", minCounter: 0 }));
  assert.throws(() => m(2, 2), (e) => e.code === "anchor");
  // Legacy manifests (no anchor) keep the earlier behaviour.
  assert.equal(B.checkAgainstHead(m(4), null).publish, true);
});

const policy = { v: A.ATTESTATION_POLICY_PROTOCOL, version: 3, allowedFormats: ["test-only"], measurements: { PCR0: ["aa"], PCR8: ["bb"] }, revokedMeasurements: [], maxEvidenceAgeMs: 60_000 };
const releaseSk = new Uint8Array(32).fill(9);
const releasePk = toB64(ed25519.getPublicKey(releaseSk));
// A TEST verifier (format "test-only"): it accepts evidence whose document is the JSON of the attestation. It exists
// only in this test to exercise the policy logic; no such verifier is registered by any application.
const testVerifier = { format: "test-only", verify: async (e) => JSON.parse(Buffer.from(e.document, "base64").toString()) };
const evidence = (over = {}) => {
  const a = { measurements: { PCR0: "aa", PCR8: "bb" }, releasePublicKey: releasePk, nonce: "n1", timestamp: new Date().toISOString(), platform: "test", ...over };
  return { format: "test-only", document: Buffer.from(JSON.stringify(a)).toString("base64"), nonce: "n1", issuedAt: a.timestamp };
};

test("F-09: without a registered verifier every attestation fails closed", async () => {
  A.clearAttestationVerifiers();
  assert.deepEqual(await A.evaluateAttestation({ evidence: evidence(), policy, nonce: "n1" }), { ok: false, reason: "no_verifier" });
});

test("F-09: policy — nonce, freshness, measurements, revocation, format; erasure receipts bound to the attested key", async () => {
  A.registerAttestationVerifier(testVerifier);
  try {
    const ok = await A.evaluateAttestation({ evidence: evidence(), policy, nonce: "n1" });
    assert.equal(ok.ok, true);
    assert.equal((await A.evaluateAttestation({ evidence: evidence(), policy, nonce: "n2" })).reason, "nonce");
    assert.equal((await A.evaluateAttestation({ evidence: evidence({ timestamp: new Date(Date.now() - 120_000).toISOString() }), policy, nonce: "n1" })).reason, "stale");
    assert.equal((await A.evaluateAttestation({ evidence: evidence({ measurements: { PCR0: "zz", PCR8: "bb" } }), policy, nonce: "n1" })).reason, "measurement_PCR0");
    assert.equal((await A.evaluateAttestation({ evidence: evidence(), policy: { ...policy, revokedMeasurements: ["bb"] }, nonce: "n1" })).reason, "revoked_PCR8");
    assert.equal((await A.evaluateAttestation({ evidence: { ...evidence(), format: "other" }, policy, nonce: "n1" })).reason, "format_not_allowed");
    assert.equal((await A.evaluateAttestation({ evidence: { ...evidence(), document: "!!" }, policy, nonce: "n1" })).reason, "evidence_invalid");
    const body = { v: A.ERASURE_RECEIPT_PROTOCOL, epoch: 41, secretId: "s-41", erasedAt: new Date().toISOString(), policyVersion: 3 };
    const receipt = { ...body, signature: toB64(ed25519.sign(canonicalBytes(body), releaseSk)) };
    assert.ok(A.verifyErasureReceipt(receipt, ok.attestation, policy));
    assert.ok(!A.verifyErasureReceipt({ ...receipt, epoch: 42 }, ok.attestation, policy), "altered receipt");
    assert.ok(!A.verifyErasureReceipt(receipt, ok.attestation, { ...policy, version: 4 }), "other policy version");
  } finally {
    A.clearAttestationVerifiers();
  }
});
