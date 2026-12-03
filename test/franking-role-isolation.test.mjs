/*
 * SMAX-010 — message-franking authority separation, enforced.
 *
 * Companions `test/franking-separation.test.mjs` (which covers issuer/opener token separation). This file covers what
 * that one could not: the STAMPER role, which had no verification function at all, plus issuer revocation and
 * role-key-reuse detection.
 *
 * EVERY FIXTURE HERE IS SYNTHETIC. Bodies are the strings "synthetic-fixture"; nothing in this file is, resembles or is
 * derived from real reported content, and none of it should ever be treated as abuse evidence.
 */
import test from "node:test";
import assert from "node:assert/strict";
import * as F from "../dist/experimental/franking.js";

const SYNTHETIC_BODY = "synthetic-fixture";
const issuer = F.newIssuerSecrets();
const issuerPub = F.issuerPublicKey(issuer);
const opener = F.newOpenerSecrets("k1");
const stamper = F.newStamperSecrets();
const otherStamper = F.newStamperSecrets();

const fields = {
  senderUserId: "synthetic-sender",
  senderDeviceId: "synthetic-device",
  recipientUserId: "synthetic-recipient",
  threadId: "synthetic-thread",
  messageId: "synthetic-message",
  body: SYNTHETIC_BODY,
  sentAt: "2026-12-02T00:00:00.000Z",
};
const deliveredAt = "2026-12-02T00:00:01.000Z";

/** A synthetic franked message plus the delivery stamp the stamper role would have produced for it. */
async function syntheticReport({ is = issuer, op = opener } = {}) {
  const ephemeral = await F.newFrankingEphemeral();
  const token = F.issueSeparatedFrankingToken({
    issuer: is,
    opener: F.openerPublicKey(op),
    epk: ephemeral.publicKey,
    senderUserId: fields.senderUserId,
    senderDeviceId: fields.senderDeviceId,
    now: new Date(fields.sentAt),
  });
  const franking = await F.frankMessage({ token, ephemeral, fields });
  const stamp = F.frankingDeliveryStamp(stamper, franking.commitment, fields.recipientUserId, deliveredAt);
  return { franking, stamp };
}

test("the stamper role stamps and verifies exactly the commitment it delivered", async () => {
  const { franking, stamp } = await syntheticReport();
  assert.match(stamp, /^[0-9a-f]{64}$/);
  assert.equal(F.verifyFrankingDeliveryStamp({ stampers: [stamper], stamp, commitment: franking.commitment, recipientUserId: fields.recipientUserId, deliveredAt }), franking.commitment);
  // Rotation overlap: the new stamper key is accepted alongside the old one.
  assert.equal(F.verifyFrankingDeliveryStamp({ stampers: [otherStamper, stamper], stamp, commitment: franking.commitment, recipientUserId: fields.recipientUserId, deliveredAt }), franking.commitment);
});

test("a stamp cannot be moved to another commitment, recipient or delivery time", async () => {
  const { franking, stamp } = await syntheticReport();
  const bad = (over) => () => F.verifyFrankingDeliveryStamp({ stampers: [stamper], stamp, commitment: franking.commitment, recipientUserId: fields.recipientUserId, deliveredAt, ...over });
  assert.throws(bad({ commitment: "0".repeat(64) }), (e) => e.code === "stamp_invalid", "another commitment");
  assert.throws(bad({ recipientUserId: "another-recipient" }), (e) => e.code === "stamp_invalid", "another recipient");
  assert.throws(bad({ deliveredAt: "2026-12-02T00:00:02.000Z" }), (e) => e.code === "stamp_invalid", "another delivery time");
  assert.throws(bad({ stamp: "not-hex" }), (e) => e.code === "stamp_format");
  assert.throws(bad({ stampers: [] }), (e) => e.code === "stamp_required");
});

test("a wrong-role credential cannot perform the stamper's operation", async () => {
  const { franking, stamp } = await syntheticReport();
  // The issuer's and opener's secrets are 32-byte base64 too, so they pass the shape check and must fail the stamp.
  const withIssuerSecret = () => F.verifyFrankingDeliveryStamp({ stampers: [{ stampKey: issuer.ed25519Seed }], stamp, commitment: franking.commitment, recipientUserId: fields.recipientUserId, deliveredAt });
  assert.throws(withIssuerSecret, (e) => e.code === "stamp_invalid");
  const withOpenerSecret = () => F.verifyFrankingDeliveryStamp({ stampers: [{ stampKey: opener.x25519PrivateKey }], stamp, commitment: franking.commitment, recipientUserId: fields.recipientUserId, deliveredAt });
  assert.throws(withOpenerSecret, (e) => e.code === "stamp_invalid");
  // …and a stamp produced with the issuer's secret is not a valid delivery stamp at all.
  const forged = F.frankingDeliveryStamp({ stampKey: issuer.mlDsaSeed }, franking.commitment, fields.recipientUserId, deliveredAt);
  assert.throws(() => F.verifyFrankingDeliveryStamp({ stampers: [stamper], stamp: forged, commitment: franking.commitment, recipientUserId: fields.recipientUserId, deliveredAt }), (e) => e.code === "stamp_invalid");
});

test("a report path WITHOUT stamper keys keeps its previous behaviour", async () => {
  const { franking } = await syntheticReport();
  const r = F.verifySeparatedFrankingReport({ fields, franking, ring: { openers: [opener], issuers: [issuerPub] } });
  assert.equal(r.stampVerified, false, "the stamp role is not configured, so it cannot be claimed as verified");
  assert.equal(r.senderUserId, fields.senderUserId);
});

test("a report path WITH stamper keys requires the delivery stamp and refuses a wrong one", async () => {
  const { franking, stamp } = await syntheticReport();
  const ring = { openers: [opener], issuers: [issuerPub], stampers: [stamper] };
  assert.throws(() => F.verifySeparatedFrankingReport({ fields, franking, ring }), (e) => e.code === "stamp_required", "fail-closed, never silently unstamped");
  const ok = F.verifySeparatedFrankingReport({ fields, franking, ring, stamp: { stamp, recipientUserId: fields.recipientUserId, deliveredAt } });
  assert.equal(ok.stampVerified, true);
  // A stamp minted for a different recipient does not turn this report into someone else's delivery.
  assert.throws(
    () => F.verifySeparatedFrankingReport({ fields, franking, ring, stamp: { stamp, recipientUserId: "another-recipient", deliveredAt } }),
    (e) => e.code === "stamp_recipient",
  );
  assert.throws(
    () => F.verifySeparatedFrankingReport({ fields, franking, ring, stamp: { stamp: "0".repeat(64), recipientUserId: fields.recipientUserId, deliveredAt } }),
    (e) => e.code === "stamp_invalid",
  );
});

test("issuer revocation: a compromised issuer key stops attributing, and live keys still work beside it", async () => {
  const ring = (over) => ({ openers: [opener], issuers: [issuerPub], ...over });
  const fingerprint = F.issuerFingerprint(issuerPub);
  assert.match(fingerprint, /^[0-9a-f]{64}$/);
  const { franking } = await syntheticReport();
  assert.throws(() => F.verifySeparatedFrankingReport({ fields, franking, ring: ring({ revokedIssuers: [fingerprint] }) }), (e) => e.code === "issuer_revoked");
  assert.throws(() => F.openSeparatedFrankingToken(ring({ revokedIssuers: [fingerprint] }), franking.token), (e) => e.code === "issuer_revoked");
  // A revoked key pinned alongside a live key cannot make a live-signed token unverifiable.
  const live = F.newIssuerSecrets();
  const { franking: liveFranked } = await syntheticReport({ is: live });
  const both = ring({ issuers: [issuerPub, F.issuerPublicKey(live)], revokedIssuers: [fingerprint] });
  assert.equal(F.verifySeparatedFrankingReport({ fields, franking: liveFranked, ring: both }).senderUserId, fields.senderUserId);
});

test("role-key reuse is refused, because one secret must not authorize two roles", () => {
  assert.equal(F.assertFrankingRolesSeparated({ issuer, opener, stamper }), true);
  // The mechanical subset that CAN be checked: no two roles may share key material.
  assert.throws(() => F.assertFrankingRolesSeparated({ issuer, stamper: { stampKey: issuer.ed25519Seed } }), (e) => e.code === "role_reuse");
  assert.throws(() => F.assertFrankingRolesSeparated({ opener, stamper: { stampKey: opener.mlKemSeed } }), (e) => e.code === "role_reuse");
  assert.throws(() => F.assertFrankingRolesSeparated({ issuer: { ed25519Seed: issuer.ed25519Seed, mlDsaSeed: issuer.ed25519Seed } }), (e) => e.code === "role_reuse", "an issuer signing with one key twice");
  assert.throws(() => F.assertFrankingRolesSeparated({}), (e) => e.code === "role_material_missing");
  assert.throws(() => F.assertFrankingRolesSeparated({ issuer: { ed25519Seed: "", mlDsaSeed: issuer.mlDsaSeed } }), (e) => e.code === "role_material_missing");
});

test("a compromised opener cannot open a holder it has no key for", async () => {
  const { franking } = await syntheticReport();
  const rogue = F.newOpenerSecrets("k1");
  assert.throws(() => F.openSeparatedFrankingToken({ openers: [rogue], issuers: [issuerPub] }, franking.token), (e) => e.code === "token_identity");
  assert.throws(() => F.openSeparatedFrankingToken({ openers: [], issuers: [issuerPub] }, franking.token), (e) => e.code === "token_kid_unknown");
});

test("a report cannot be reused across contexts: substituted fields fail the commitment", async () => {
  const { franking } = await syntheticReport();
  const ring = { openers: [opener], issuers: [issuerPub] };
  assert.throws(
    () => F.verifySeparatedFrankingReport({ fields: { ...fields, threadId: "another-thread" }, franking, ring }),
    (e) => e.code === "commitment",
  );
  assert.throws(
    () => F.verifySeparatedFrankingReport({ fields: { ...fields, body: `${SYNTHETIC_BODY}-altered` }, franking, ring }),
    (e) => e.code === "commitment",
  );
});

test("a token from one issuer cannot be opened as another issuer's holder", async () => {
  const rogueIssuer = F.newIssuerSecrets();
  const { franking } = await syntheticReport({ is: rogueIssuer });
  assert.throws(
    () => F.verifySeparatedFrankingReport({ fields, franking, ring: { openers: [opener], issuers: [issuerPub] } }),
    (e) => e.code === "token_signature",
    "the opener holds issuer PUBLIC keys only, so a foreign signature is simply not trusted",
  );
});

test("documented limitation: this module keeps no replay state, so re-verifying a report is idempotent", async () => {
  // Stated rather than implied. Replay of an already-accepted report is prevented by the moderation pipeline's own
  // record keeping, not by these pure functions; a deployment must not read this test as replay protection.
  const { franking, stamp } = await syntheticReport();
  const ring = { openers: [opener], issuers: [issuerPub], stampers: [stamper] };
  const args = { fields, franking, ring, stamp: { stamp, recipientUserId: fields.recipientUserId, deliveredAt } };
  assert.equal(F.verifySeparatedFrankingReport(args).stampVerified, true);
  assert.equal(F.verifySeparatedFrankingReport(args).stampVerified, true, "no monotonic state: replay is handled outside this module");
});

test("evidence carries no sender identity and no plaintext-shaped material", async () => {
  const { franking } = await syntheticReport();
  const serialized = JSON.stringify(franking);
  assert.ok(!serialized.includes(fields.senderUserId));
  assert.ok(!serialized.includes(fields.senderDeviceId));
  assert.ok(!serialized.includes(SYNTHETIC_BODY));
});
