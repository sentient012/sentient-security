// Category I9 — I8-F2 correction: operational events never retain a credential-labelled field.
//
// I8 measured: redactEvent({ pointers: { email, password } }) removed only `email`. These cases use SYNTHETIC values
// only and check the single schema decision (isForbiddenField) through both entry points (validateEvent refuses,
// redactEvent removes and reports), plus that every operational pointer used by in-repo producers survives.
import test from "node:test";
import assert from "node:assert/strict";
import {
  FORBIDDEN_FIELDS,
  SECURITY_EVENT_SCHEMA,
  createEvent,
  isForbiddenField,
  redactEvent,
  validateEvent,
} from "../dist/operations/security-events.js";

const base = {
  v: SECURITY_EVENT_SCHEMA,
  kind: "relay.authentication_failure",
  at: "2026-12-06T00:00:00.000Z",
  source: "relay",
  severity: "medium",
};

const CREDENTIAL_KEYS = [
  "password", "Password", "PASSWORD", "pass_word", "user_password", "dbPassword", "newPassword", "passwd", "pwd",
  "passcode", "pin", "otp", "apiKey", "api_key", "x-api-key", "accessToken", "access_token", "refreshToken",
  "idToken", "sessionToken", "authToken", "bearerToken", "Authorization", "cookie", "Set-Cookie", "jwt",
  "clientSecret", "stripeSecretKey", "secret", "mnemonic", "seed_phrase", "token", "TOKEN", "privateKey",
  "private_key", "passphrase", "oldPassphrase", "serviceRoleKey", "SERVICE_ROLE_KEY", "credentialValue",
];
const OPERATIONAL_KEYS = [
  "signal", "count", "required", "conflictingSize", "honestSize", "component", "relayId", "sequence", "loweredFloor",
  "detail", "reason", "mode", "environment", "evidenceKind", "status", "attempt", "durationMs", "region", "function",
];

test("I8-F2: the measured case — password is removed and reported, the event stays valid", () => {
  const r = redactEvent({ ...base, pointers: { email: "x@example.invalid", password: "synthetic-not-a-secret", relayId: "r1" } });
  assert.deepEqual(r.removed.sort(), ["event.pointers.email", "event.pointers.password"]);
  assert.equal(r.event.pointers.password, undefined);
  assert.equal(r.event.pointers.relayId, "r1");
  assert.equal(r.valid, true);
});

test("every credential-labelled key is refused by validateEvent and removed by redactEvent", () => {
  for (const key of CREDENTIAL_KEYS) {
    assert.equal(isForbiddenField(key), true, key);
    assert.ok(validateEvent({ ...base, pointers: { [key]: "synthetic" } }).length > 0, `validate ${key}`);
    const r = redactEvent({ ...base, pointers: { [key]: "synthetic", relayId: "r1" } });
    assert.deepEqual(r.removed, [`event.pointers.${key}`], key);
    assert.equal(r.valid, true, key);
  }
});

test("nested and top-level placements are covered", () => {
  const r = redactEvent({ ...base, password: "synthetic", pointers: { relayId: "r1" }, extra: { inner: { apiKey: "synthetic" } } });
  assert.ok(r.removed.includes("event.password"));
  assert.ok(r.removed.includes("event.extra.inner.apiKey"));
});

test("legitimate operational pointers survive unchanged", () => {
  const pointers = Object.fromEntries(OPERATIONAL_KEYS.map((k, i) => [k, i]));
  for (const key of OPERATIONAL_KEYS) assert.equal(isForbiddenField(key), false, key);
  const r = redactEvent({ ...base, pointers });
  assert.deepEqual(r.removed, []);
  assert.deepEqual(r.event.pointers, pointers);
  assert.deepEqual(validateEvent({ ...base, pointers }), []);
  const made = createEvent("relay.unavailable", "2026-12-06T00:00:00.000Z", { source: "relay", pointers: { component: "gateway" } });
  assert.equal(made.ok, true);
});

test("direct identifiers are caught in any case or separator form", () => {
  for (const key of ["email", "Email", "EMAIL", "email_address", "phone_number", "displayName", "full-name"]) {
    assert.ok(validateEvent({ ...base, pointers: { [key]: "synthetic" } }).some((p) => p.includes("identifies a person")), key);
  }
});

test("the exact list now names password, so the serialized-record checks in incident-response and production-equivalence see it", () => {
  for (const f of ["password", "apiKey", "accessToken", "authorization", "cookie"]) assert.ok(FORBIDDEN_FIELDS.includes(f), f);
});
