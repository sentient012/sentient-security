#!/usr/bin/env node
/*
 * B3 / SMAX-003 metadata-size, padding and batch-cost measurement.
 *
 * Measures the ACTUAL implementation in this package (dist build), not a model:
 *   - session/oblivious-directory: REQUEST_PAD / RESPONSE_PAD envelopes, HPKE seal/open cost,
 *     the real 8-query lookup shape used by the app (lib/e2ee-session/index.ts),
 *     and the fixed response capacity (how many real directory entries fit in RESPONSE_PAD).
 *   - session/sealed-sender: the 512 B -> powers-of-two buckets applied to the sealed plaintext,
 *     the resulting serialized envelope size, and seal/open cost.
 *   - session/private-group: the same bucket applied to the mailbox item.
 *
 * Every size here is measured by running that code. Nothing is estimated except the values under
 * `projections`, which are explicitly labelled and derived by arithmetic from the measured sizes.
 *
 * Usage:  node tools/bench-metadata-sizes.mjs [--json-only] [--samples N]
 * Output: a JSON blob (sizes are deterministic; timings are measured on this host) and a human table.
 * Exit:   0 when every invariant holds, 1 on any failed measurement/invariant.
 *
 * Environment assumptions and limits are printed in `meta`: desktop Node, synthetic payloads
 * (no real user messages), single process, no network. Timings do not represent mobile devices.
 */
import { createHash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { readFileSync } from "node:fs";
import { cpus, platform, release, arch, totalmem } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { x25519 } from "@noble/curves/ed25519.js";

import * as CORE from "../dist/business/core.js";
import * as O from "../dist/experimental/oblivious-directory.js";
import * as S from "../dist/experimental/sealed-sender.js";
import * as PG from "../dist/experimental/private-group.js";
import { canonicalBytes } from "../dist/encoding/index.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = join(HERE, "..");
const argv = process.argv.slice(2);
const jsonOnly = argv.includes("--json-only");
const sampleArg = argv.indexOf("--samples");
const SAMPLES = sampleArg >= 0 ? Math.max(30, Number(argv[sampleArg + 1]) || 200) : 200;
const MSG_SAMPLES = Math.max(20, Math.min(SAMPLES, 120));
const failures = [];
const check = (name, ok, detail) => {
  if (!ok) failures.push(detail ? `${name}: ${detail}` : name);
  return ok;
};

/* ------------------------------------------------------------------ environment */

const sha256File = (p) => createHash("sha256").update(readFileSync(p)).digest("hex");
const git = (() => {
  try {
    const head = readFileSync(join(REPO, ".git", "HEAD"), "utf8").trim();
    if (!head.startsWith("ref: ")) return head;
    return readFileSync(join(REPO, ".git", head.slice(5).trim()), "utf8").trim();
  } catch {
    return null;
  }
})();
const version = JSON.parse(readFileSync(join(REPO, "package.json"), "utf8")).version;
const meta = {
  measuredAtUtc: new Date().toISOString(),
  package: "@sentient012/security",
  version,
  gitCommit: git,
  host: {
    platform: platform(),
    release: release(),
    arch: arch(),
    cpu: cpus()?.[0]?.model ?? "unknown",
    cpuCount: cpus()?.length ?? null,
    totalMemBytes: totalmem(),
    node: process.version,
  },
  samples: { cryptoOps: SAMPLES, messageOps: MSG_SAMPLES },
  dist: {
    "dist/experimental/oblivious-directory.js": sha256File(join(REPO, "dist/experimental/oblivious-directory.js")),
    "dist/experimental/sealed-sender.js": sha256File(join(REPO, "dist/experimental/sealed-sender.js")),
    "dist/experimental/private-group.js": sha256File(join(REPO, "dist/experimental/private-group.js")),
  },
  constants: { REQUEST_PAD: O.REQUEST_PAD, RESPONSE_PAD: O.RESPONSE_PAD },
  limits: [
    "Desktop Node single process; timings are not mobile-device performance.",
    "Synthetic payloads only; no real user message or directory entry was read.",
    "Payload sizes use the product's real serializers (canonical JSON / HPKE / bucket padding).",
    "No network: relay/gateway transport overhead (HTTP headers) is not included in the sizes.",
  ],
};

/* ------------------------------------------------------------------ helpers */

const stats = (xs) => {
  const a = [...xs].sort((x, y) => x - y);
  const n = a.length;
  const mean = a.reduce((s, x) => s + x, 0) / n;
  const median = n % 2 ? a[(n - 1) / 2] : (a[n / 2 - 1] + a[n / 2]) / 2;
  const p95 = a[Math.min(n - 1, Math.ceil(0.95 * n) - 1)];
  const min = a[0];
  const max = a[n - 1];
  const variance = a.reduce((s, x) => s + (x - mean) ** 2, 0) / (n > 1 ? n - 1 : 1);
  const r = (x) => Math.round(x * 1000) / 1000;
  return { n, meanMs: r(mean), medianMs: r(median), p95Ms: r(p95), minMs: r(min), maxMs: r(max), stdevMs: r(Math.sqrt(variance)) };
};
const time = (fn) => {
  const t0 = performance.now();
  const out = fn();
  return { ms: performance.now() - t0, out };
};
const ascii = (n) => "a".repeat(n);
const content = (chars) => ({ t: "text", b: ascii(chars) });
const jsonBytes = (v) => Buffer.byteLength(JSON.stringify(v), "utf8");

/* ------------------------------------------------------------------ 1. directory envelopes */

const gateway = O.newGatewayKey(1);
const config = {
  v: O.OBLIVIOUS_DIRECTORY_PROTOCOL,
  version: 1,
  keyId: gateway.keyId,
  publicKey: CORE.toB64(gateway.publicKey),
  relays: [{ url: "https://relay.invalid/ohttp", operator: "synthetic-test-operator" }],
  policy: "relay-required",
  notBefore: "2026-01-01T00:00:00.000Z",
  notAfter: "2027-01-01T00:00:00.000Z",
  operators: { gateway: "synthetic-test-operator" },
};
const hex = (n) => Array.from({ length: n }, (_, i) => "0123456789abcdef"[i % 16]).join("");
const lookupShape = (subjectHex, kind = "identity") => ({ kind, subject: subjectHex, deviceId: "", version: "" });
const requestCases = [
  { name: "single short query", request: { op: "oprf", body: { blinded: CORE.toB64(new Uint8Array(32).fill(9)) } } },
  { name: "1 lookup (64-hex subject)", request: { op: "lookup", body: { queries: [lookupShape(hex(64))] } } },
  { name: "app 8-query padded lookup (64-hex subjects)", request: { op: "lookup", body: { queries: Array.from({ length: 8 }, () => lookupShape(hex(64))) } } },
  { name: "app 8-query padded lookup (128-hex subjects)", request: { op: "lookup", body: { queries: Array.from({ length: 8 }, () => lookupShape(hex(128))) } } },
  { name: "8-query with unicode subjects", request: { op: "lookup", body: { queries: Array.from({ length: 8 }, () => lookupShape("用户-ключ-utilisateur-🙂")) } } },
  { name: "9 queries (encapsulates; gateway rejects length != 8)", request: { op: "lookup", body: { queries: Array.from({ length: 9 }, () => lookupShape(hex(64))) } } },
  { name: "oversized plaintext (> REQUEST_PAD -> too_large)", request: { op: "lookup", body: { queries: Array.from({ length: 8 }, () => lookupShape("f".repeat(500))) } } },
];

const requestSizes = [];
const requestTiming = [];
for (const c of requestCases) {
  let sealed = null;
  let error = null;
  const t0 = performance.now();
  try {
    sealed = O.encapsulateRequest(config, c.request);
  } catch (e) {
    error = e?.code ?? String(e?.message ?? e);
  }
  const elapsed = performance.now() - t0;
  const plaintext = jsonBytes({ v: O.OBLIVIOUS_DIRECTORY_PROTOCOL, ...c.request });
  requestSizes.push({
    case: c.name,
    plaintextJsonBytes: plaintext,
    paddedPlaintextBytes: sealed ? O.REQUEST_PAD : null,
    encapsulatedBytes: sealed ? sealed.message.length : null,
    overheadBytes: sealed ? sealed.message.length - plaintext : null,
    overheadPct: sealed ? Math.round(((sealed.message.length - plaintext) / plaintext) * 1000) / 10 : null,
    rejected: error !== null,
    error,
    sealMs: Math.round(elapsed * 1000) / 1000,
  });
  if (sealed) requestTiming.push({ case: c.name, context: sealed.context });
}
const acceptedRequests = requestSizes.filter((r) => !r.rejected);
check("all accepted requests are exactly one size", new Set(acceptedRequests.map((r) => r.encapsulatedBytes)).size === 1,
  JSON.stringify([...new Set(acceptedRequests.map((r) => r.encapsulatedBytes))]));
const expectedRequest = 7 + 32 + O.REQUEST_PAD + 16;
check("request envelope = 7 header + 32 enc + REQUEST_PAD + 16 tag", acceptedRequests.every((r) => r.encapsulatedBytes === expectedRequest), `${expectedRequest}`);
check("an oversized request is refused (too_large)", requestSizes.find((r) => r.case.startsWith("oversized"))?.error === "too_large");
check("the 9-query case encapsulates but the gateway refuses it by count", requestSizes.find((r) => r.case.startsWith("9 queries"))?.rejected === false);
check("the 8-query app shape fits REQUEST_PAD", requestSizes.find((r) => r.case.includes("8-query padded lookup (64"))?.rejected === false);

// Timing: seal + server open + respond + client open, using the app's real shape.
const timingSample = requestTiming.find((r) => r.case.includes("8-query padded lookup (64"));
const appRequest = requestCases.find((c) => c.name.includes("8-query padded lookup (64")).request;
const serverKeys = [{ keyId: gateway.keyId, secretKey: gateway.secretKey }];
const sealTimes = [], serverTimes = [], openTimes = [];
let responseMessage = null;
for (let i = 0; i < SAMPLES; i++) {
  const a = time(() => O.encapsulateRequest(config, appRequest));
  sealTimes.push(a.ms);
  const b = time(() => {
    const opened = O.decapsulateRequest(a.out.message, serverKeys);
    return opened.respond({ ok: true, result: [{ idx: 1, entry: hex(64) }] });
  });
  serverTimes.push(b.ms);
  responseMessage = b.out;
  openTimes.push(time(() => O.decapsulateResponse(a.out.context, responseMessage)).ms);
}
check("response envelope = 32 nonce + RESPONSE_PAD + 16 tag", responseMessage?.length === 32 + O.RESPONSE_PAD + 16, String(responseMessage?.length));

/* ------------------------------- response capacity: how many real entries fit in RESPONSE_PAD */

// A representative key-transparency entry signed with the package's real hybrid keys. The size is
// dominated by the ML-DSA-65 public key and signature, which every such entry must carry.
const issuer = CORE.signingKeysFromSeeds({ ed25519Seed: new Uint8Array(32).fill(1), mlDsaSeed: new Uint8Array(32).fill(2) });
const user = CORE.signingKeysFromSeeds({ ed25519Seed: new Uint8Array(32).fill(3), mlDsaSeed: new Uint8Array(32).fill(4) });
const userIk = x25519.getPublicKey(new Uint8Array(32).fill(5));
const entryFields = {
  v: "sentient-kt-v0-experimental",
  kind: "identity",
  idx: 123456,
  subject: hex(64),
  identity: {
    ik: CORE.toB64(userIk),
    ed25519_public_key: CORE.toB64(user.ed25519PublicKey),
    ml_dsa_public_key: CORE.toB64(user.mlDsaPublicKey),
  },
};
const signedEntry = JSON.stringify({ ...entryFields, signature: CORE.signHybrid("sentient-kt-v0-experimental/entry", entryFields, user) });
const representativeEntryBytes = Buffer.byteLength(signedEntry, "utf8");
// The other entry kinds the directory serves (sentient-app lib/e2ee-session/transparency.ts verifyAccount/backupHead):
// a signed device-list version and a backup head. Same hybrid signature cost, different payload.
const deviceListFields = { v: "sentient-kt-v0-experimental", kind: "device_list", idx: 123457, userId: "11111111-1111-4111-8111-111111111111", version: 7, digest: "a".repeat(64) };
const backupHeadFields = { v: "sentient-kt-v0-experimental", kind: "backup_head", idx: 123458, account: "b".repeat(64), head: { v: "sentient-backup-head-v1", epoch: 9, root: "c".repeat(64), size: 42 } };
const representativeEntries = {
  identity: representativeEntryBytes,
  device_list: Buffer.byteLength(JSON.stringify({ ...deviceListFields, signature: CORE.signHybrid("sentient-kt-v0-experimental/entry", deviceListFields, user) }), "utf8"),
  backup_head: Buffer.byteLength(JSON.stringify({ ...backupHeadFields, signature: CORE.signHybrid("sentient-kt-v0-experimental/entry", backupHeadFields, user) }), "utf8"),
  note: "measured with the package's real hybrid keys and signatures over the field shapes the app verifies; the identity entry is the one used for the capacity table",
};

const fitAt = (entryBytes, pad) => {
  let maxFitting = 0;
  for (let count = 0; count <= 12; count++) {
    const result = Array.from({ length: count }, (_, i) => ({ idx: i + 1, entry: "e".repeat(entryBytes) }));
    if (jsonBytes({ ok: true, result }) + 1 <= pad) maxFitting = count;
  }
  return maxFitting;
};
const PREVIOUS_RESPONSE_PAD = 16384;
const responseCapacity = [];
for (const entryBytes of [...new Set([representativeEntryBytes, representativeEntries.device_list, representativeEntries.backup_head, 512, 1024, 2048, 4096, 8192])].sort((a, b) => a - b)) {
  responseCapacity.push({
    entryBytes,
    maxEntriesPerResponse: fitAt(entryBytes, O.RESPONSE_PAD),
    atPreviousPad: fitAt(entryBytes, PREVIOUS_RESPONSE_PAD),
    responsePadBytes: O.RESPONSE_PAD,
  });
}
const realEntryCapacity = responseCapacity.find((r) => r.entryBytes === representativeEntryBytes)?.maxEntriesPerResponse ?? 0;
const realEntryCapacityBefore = responseCapacity.find((r) => r.entryBytes === representativeEntryBytes)?.atPreviousPad ?? 0;

// The client's real batch is eight indices (one real, seven decoys), so eight real signed entries must FIT. Overflow
// must fail closed INSIDE the envelope at the fixed size: it must never throw out of `respond`, because a gateway 500
// is read by the client as `relay_unavailable`, which the relay-preferred policy turns into a direct lookup.
const eightReal = Array.from({ length: 8 }, (_, i) => ({ idx: i, entry: signedEntry }));
const encEight = O.encapsulateRequest(config, appRequest);
const openedEight = O.decapsulateRequest(encEight.message, serverKeys);
const eightReply = openedEight.respond({ ok: true, result: eightReal });
const eightOpened = O.decapsulateResponse(encEight.context, eightReply);
check("eight real signed identity entries fit one response", eightReply.length === 32 + O.RESPONSE_PAD + 16 && eightOpened.result.length === 8);
const encMany = O.encapsulateRequest(config, appRequest);
const openedMany = O.decapsulateRequest(encMany.message, serverKeys);
const overflowReply = openedMany.respond({ ok: true, result: Array.from({ length: 24 }, () => ({ idx: 1, entry: signedEntry })) });
const overflowEnvelope = O.decapsulateResponse(encMany.context, overflowReply);
check("an oversized response fails closed in the envelope at the fixed size",
  overflowEnvelope?.error === "response_too_large" && overflowReply.length === 32 + O.RESPONSE_PAD + 16);

/* ------------------------------------------------------------------ 2. sealed message buckets */

const senderKeys = CORE.signingKeysFromSeeds({ ed25519Seed: new Uint8Array(32).fill(6), mlDsaSeed: new Uint8Array(32).fill(7) });
const certificate = S.issueSenderCertificate({
  userId: "11111111-1111-4111-8111-111111111111",
  deviceId: "device-a",
  identity: {
    ik: CORE.toB64(userIk),
    ed25519_public_key: CORE.toB64(senderKeys.ed25519PublicKey),
    ml_dsa_public_key: CORE.toB64(senderKeys.mlDsaPublicKey),
  },
  issuerKeyId: "sender-cert-1",
  issuerKeys: issuer,
});
const recipientIkSecret = new Uint8Array(32).fill(8);
const recipientIk = x25519.getPublicKey(recipientIkSecret);
const pq = ml_kem768.keygen(new Uint8Array(64).fill(11));
const recipient = {
  userId: "22222222-2222-4222-8222-222222222222",
  deviceId: "device-b",
  ik: CORE.toB64(recipientIk),
  pq: { id: "pq-1", pub: CORE.toB64(pq.publicKey) },
};
const roots = [{ keyId: "sender-cert-1", ed25519_public_key: CORE.toB64(issuer.ed25519PublicKey), ml_dsa_public_key: CORE.toB64(issuer.mlDsaPublicKey) }];
const openKeys = { deviceId: "device-b", ikPriv: CORE.toB64(recipientIkSecret), pqSecretById: (id) => (id === "pq-1" ? CORE.toB64(pq.secretKey) : null) };

const messageCases = [
  ["1 char ASCII", content(1)],
  ["10 chars ASCII", content(10)],
  ["100 chars ASCII", content(100)],
  ["500 chars ASCII", content(500)],
  ["2,000 chars ASCII", content(2000)],
  ["8,000 chars ASCII", content(8000)],
  ["20,000 chars ASCII", content(20000)],
  ["100 chars unicode (multilingual)", { t: "text", b: "héllo 世界 مرحبا 🙂".repeat(6) }],
];
const messageSizes = [];
const sealMsgTimes = [], openMsgTimes = [];
for (const [name, payload] of messageCases) {
  const envelope = S.sealMessage({ certificate, content: payload, recipient });
  const serialized = JSON.stringify(envelope);
  const inner = S.padToBucket({ v: S.SEALED_SENDER_PROTOCOL, certificate, content: payload, to: recipient.deviceId });
  const plaintextBytes = jsonBytes({ v: S.SEALED_SENDER_PROTOCOL, certificate, content: payload, to: recipient.deviceId });
  const opened = S.openSealedMessage({ envelope, keys: openKeys, roots });
  check(`message round-trip (${name})`, isDeepStrictEqual(opened.content, payload), JSON.stringify(opened.content)?.slice(0, 80));
  messageSizes.push({
    case: name,
    unpaddedInnerJsonBytes: plaintextBytes,
    paddedInnerBytes: inner.length,
    padOverheadBytes: inner.length - plaintextBytes,
    serializedEnvelopeBytes: Buffer.byteLength(serialized, "utf8"),
    envelopeOverheadVsInner: Buffer.byteLength(serialized, "utf8") - inner.length,
    sizeBucket: inner.length,
  });
}
// Dedicated timing loop on one representative case (the per-case push above is one sample per size).
const timedEnvelope = S.sealMessage({ certificate, content: content(100), recipient });
for (let i = 0; i < MSG_SAMPLES; i++) {
  sealMsgTimes.push(time(() => S.sealMessage({ certificate, content: content(100), recipient })).ms);
  openMsgTimes.push(time(() => S.openSealedMessage({ envelope: timedEnvelope, keys: openKeys, roots })).ms);
}
check("every padded inner is an exact power-of-two bucket >= 512", messageSizes.every((m) => m.paddedInnerBytes >= 512 && (m.paddedInnerBytes & (m.paddedInnerBytes - 1)) === 0));
check("small messages of different lengths share one size class", new Set(messageSizes.slice(0, 3).map((m) => m.paddedInnerBytes)).size < 3);

// Size classes across a realistic length sweep, using the real padder.
const bucketSweep = [];
const seenBuckets = new Map();
for (let n = 1; n <= 20000; n += Math.max(1, Math.floor(n / 40)) || 1) {
  const b = S.padToBucket({ v: S.SEALED_SENDER_PROTOCOL, certificate, content: content(n), to: recipient.deviceId }).length;
  bucketSweep.push({ chars: n, bucket: b });
  seenBuckets.set(b, (seenBuckets.get(b) ?? 0) + 1);
}
const bucketClasses = [...seenBuckets.keys()].sort((a, b) => a - b);

/* ------------------------------------------------------------------ 3. private-group mailbox */

const stateKey = CORE.toB64(new Uint8Array(32).fill(13));
const groupId = "abcdef0123456789abcdef0123456789";
const mailboxSizes = [];
const mailboxSealTimes = [], mailboxOpenTimes = [];
for (const [name, payload] of messageCases) {
  const item = PG.sealMailboxItem({ stateKey, groupId, keyEpoch: 1, epoch: 3, message: payload, rand: (n) => new Uint8Array(n).fill(17) });
  const back = PG.openMailboxItem({ stateKey, groupId, keyEpoch: 1, epoch: 3, item });
  check(`mailbox round-trip (${name})`, isDeepStrictEqual(back, payload), JSON.stringify(back)?.slice(0, 80));
  const paddedPlain = S.padToBucket({ m: payload }).length;
  check(`mailbox ciphertext is padded plaintext + 16 tag (${name})`, CORE.fromB64(item.c).length === paddedPlain + 16, `${CORE.fromB64(item.c).length} vs ${paddedPlain + 16}`);
  mailboxSizes.push({ case: name, serializedItemBytes: jsonBytes(item), paddedPlaintextBytes: paddedPlain });
}
const timedMailboxItem = PG.sealMailboxItem({ stateKey, groupId, keyEpoch: 1, epoch: 3, message: content(100) });
for (let i = 0; i < MSG_SAMPLES; i++) {
  mailboxSealTimes.push(time(() => PG.sealMailboxItem({ stateKey, groupId, keyEpoch: 1, epoch: 3, message: content(100) })).ms);
  mailboxOpenTimes.push(time(() => PG.openMailboxItem({ stateKey, groupId, keyEpoch: 1, epoch: 3, item: timedMailboxItem })).ms);
}

/* ------------------------------------------------------------------ 4. batching: real limits + measured cost */

// Found by reading the product source (not invented):
const batchConfig = [
  { path: "directory lookup batch (queries per request)", value: 8, source: "sentient-app lib/e2ee-session/index.ts:120-133 + sentient-website supabase/migrations/20261212006000_kt_padded_directory_lookup.sql (exactly 8)" },
  { path: "sealed mailbox fetch page size (p_limit) / pages per drain", value: 100, source: "sentient-app lib/e2ee-session/sealed-sender.ts:155,167 (up to 20 pages = 2,000 rows, one ack per page)" },
  { path: "send_sealed envelopes per RPC call", value: 16, source: "sentient-app lib/e2ee-session/sealed-sender.ts:137 ('send_sealed takes at most 16 envelopes per call')" },
  { path: "chat outbox flush batch", value: 50, source: "sentient-app lib/chat-database.ts:1101 (OUTBOX_BATCH_SIZE)" },
  { path: "call ringing lease sweep interval", value: 10, unit: "seconds", source: "sentient-website supabase/migrations/20261212000200_consumer_call_ringing_leases.sql:225" },
];
const perMessageOpenMs = stats(openMsgTimes).meanMs;
const perMessageSealMs = stats(sealMsgTimes).meanMs;
const perRequestSealMs = stats(sealTimes).meanMs;
const perRequestServerMs = stats(serverTimes).meanMs;
const perResponseOpenMs = stats(openTimes).meanMs;
const batchCost = {
  sealedFetch100: { batch: 100, measuredPerMessageOpenMs: perMessageOpenMs, projectedBatchOpenMs: Math.round(perMessageOpenMs * 100 * 1000) / 1000 },
  outbox50: { batch: 50, measuredPerMessageSealMs: perMessageSealMs, projectedBatchSealMs: Math.round(perMessageSealMs * 50 * 1000) / 1000 },
  directory8: { batch: 8, measuredPerRequestSealMs: perRequestSealMs, measuredServerRespondMs: perRequestServerMs, measuredResponseOpenMs: perResponseOpenMs, projectedBatch8Ms: Math.round((perRequestSealMs + perRequestServerMs + perResponseOpenMs) * 8 * 1000) / 1000 },
  note: "projected* values multiply a measured per-operation cost by the batch size read from source; they are not a measured batch run and exclude network, database and rendering time.",
};

/* ------------------------------------------------------------------ 5. bandwidth / storage (measured -> derived) */

const shortMessage = messageSizes.find((m) => m.case === "100 chars ASCII");
const per1000 = (bytes) => Math.round(bytes * 1000);
const messageWire = Object.fromEntries(messageSizes.map((m) => [m.case, m.serializedEnvelopeBytes]));
const transfer = {
  directoryRequest: { bytes: expectedRequest, per1000 },
  directoryResponse: { bytes: 32 + O.RESPONSE_PAD + 16, per1000 },
  sealedMessageShort: { bytes: shortMessage.serializedEnvelopeBytes, per1000 },
  sealedMessage8k: { bytes: messageSizes.find((m) => m.case === "8,000 chars ASCII").serializedEnvelopeBytes, per1000 },
  groupMailboxItem: { bytes: mailboxSizes.find((m) => m.case === "100 chars ASCII").serializedItemBytes, per1000 },
  directoryPairPer1000: { bytes: expectedRequest + (32 + O.RESPONSE_PAD + 16), per1000 },
  derivation: "bytes are the measured JSON/serialized sizes of the actual envelopes; at-rest storage of a sealed envelope stores the same serialized JSON, so the same byte counts apply to one stored message (database row overhead not included).",
};
const derived = {
  directoryPaddingOverheadPer1000Lookups: acceptedRequests.find((r) => r.case.includes("8-query padded lookup (64")) ? (acceptedRequests.find((r) => r.case.includes("8-query padded lookup (64")).paddedPlaintextBytes - acceptedRequests.find((r) => r.case.includes("8-query padded lookup (64")).plaintextJsonBytes) * 1000 : null,
  messagePaddingOverheadPer1000Short: (shortMessage?.padOverheadBytes ?? 0) * 1000,
  messageEnvelopeToTextRatio100Chars: Math.round((messageWire["100 chars ASCII"] / 100) * 100) / 100,
  messageEnvelopeToTextRatio8000Chars: Math.round((messageWire["8,000 chars ASCII"] / 8000) * 100) / 100,
  wireBytesByBucket: Object.fromEntries(messageSizes.map((m) => [`inner-${m.paddedInnerBytes}`, m.serializedEnvelopeBytes])),
  note: "envelope-to-text ratio counts the whole serialized envelope (certificate, PQ prekey id, hybrid ciphertext, base64), not padding; padding is the separate padOverheadBytes column.",
};

/* ------------------------------------------------------------------ 6. labelled projections */

const projections = {
  label: "PROJECTED — arithmetic on measured sizes, not measured outcomes",
  fixed512RequestPad: {
    wouldRequestBytes: 7 + 32 + 512 + 16,
    currentRequestBytes: expectedRequest,
    savedPerRequestBytes: expectedRequest - (7 + 32 + 512 + 16),
    note: "A smaller fixed pad would shrink every request but the 8-query lookup's JSON already exceeds 512 B; the current 2 KiB pad is the smallest round pad that fits it with margin.",
  },
  noMessagePadding: {
    wouldSaveShortMessageBytes: shortMessage.padOverheadBytes,
    wouldSaveShortMessageWireBytes: shortMessage.padOverheadBytes,
    note: "Removing the bucket pad would restore exact-length exposure (the property the pad exists to remove); not recommended.",
  },
  largerResponsePad: {
    previousPadBytes: PREVIOUS_RESPONSE_PAD,
    previousPadMaxEntries: realEntryCapacityBefore,
    currentPadBytes: O.RESPONSE_PAD,
    currentPadMaxEntries: realEntryCapacity,
    addedBytesPerResponse: O.RESPONSE_PAD - PREVIOUS_RESPONSE_PAD,
    note: "MEASURED fix, not a projection: at 16,384 B only two real identity entries fit, so the client's eight-index batch could overflow; overflow threw, the gateway answered 500 and the client read that as relay_unavailable, which relay-preferred turns into the identity-linked direct lookup. 65,536 B fits the construction's worst case and overflow now returns an in-envelope error.",
  },
};

/* ------------------------------------------------------------------ output */

const result = {
  meta,
  directory: {
    requestPadBytes: O.REQUEST_PAD,
    responsePadBytes: O.RESPONSE_PAD,
    requestByteLength: expectedRequest,
    responseByteLength: 32 + O.RESPONSE_PAD + 16,
    requests: requestSizes,
    distinguishableRequestSizes: new Set(acceptedRequests.map((r) => r.encapsulatedBytes)).size,
    timing: { seal: stats(sealTimes), serverOpenAndRespond: stats(serverTimes), clientOpenResponse: stats(openTimes) },
    representativeKtEntryBytes: representativeEntryBytes,
    representativeEntries,
    responseCapacity,
    realEntryCapacityPerResponse: realEntryCapacity,
    eightRealEntriesFit: eightOpened.result.length === 8,
    overflowFailsClosedInEnvelope: overflowEnvelope?.error === "response_too_large",
  },
  messages: {
    padder: "session/sealed-sender padToBucket: canonical JSON with a 'pad' field, exact 512 B then powers-of-two buckets",
    certificates: { certificateJsonBytes: jsonBytes(certificate) },
    sizes: messageSizes,
    sizeClassesInSweep: bucketClasses,
    distinguishableSizeClasses: bucketClasses.length,
    bucketSweepSample: bucketSweep.slice(0, 12),
    timing: { seal: stats(sealMsgTimes), open: stats(openMsgTimes) },
  },
  groupMailbox: { sizes: mailboxSizes, timing: { seal: stats(mailboxSealTimes), open: stats(mailboxOpenTimes) } },
  batching: { foundInSource: batchConfig, measuredCost: batchCost },
  transfer,
  derived,
  projections,
  failures,
};

if (!jsonOnly) {
  const pad = (s, n) => String(s).padEnd(n);
  const rows = [];
  rows.push(`# B3 metadata size / padding / batch measurement`);
  rows.push(``);
  rows.push(`Host: ${meta.host.cpu} x${meta.host.cpuCount}, ${meta.host.platform} ${meta.host.release}, Node ${meta.host.node}, @sentient012/security ${meta.package}@${meta.version}`);
  rows.push(``);
  rows.push(`## Directory (OHTTP/HPKE) envelopes — ${SAMPLES} timed operations`);
  rows.push(``);
  rows.push(`| case | plaintext JSON B | padded B | wire B | overhead B | overhead % |`);
  rows.push(`|---|---:|---:|---:|---:|---:|`);
  for (const r of requestSizes) rows.push(`| ${r.case} | ${r.plaintextJsonBytes} | ${r.paddedPlaintextBytes ?? "—"} | ${r.encapsulatedBytes ?? "refused (" + r.error + ")"} | ${r.overheadBytes ?? "—"} | ${r.overheadPct ?? "—"} |`);
  rows.push(``);
  rows.push(`Distinguishable request sizes: **${result.directory.distinguishableRequestSizes}** (${expectedRequest} B for every accepted request).`);
  rows.push(`Seal ${result.directory.timing.seal.meanMs} ms mean / ${result.directory.timing.seal.p95Ms} ms p95; server open+respond ${result.directory.timing.serverOpenAndRespond.meanMs} ms; client open ${result.directory.timing.clientOpenResponse.meanMs} ms.`);
  rows.push(``);
  rows.push(`## Response capacity (RESPONSE_PAD = ${O.RESPONSE_PAD} B, response ${32 + O.RESPONSE_PAD + 16} B)`);
  rows.push(``);
  rows.push(`Representative signed entries measured with the real hybrid signer: identity ${representativeEntries.identity} B, device_list ${representativeEntries.device_list} B, backup_head ${representativeEntries.backup_head} B.`);
  rows.push(``);
  rows.push(`| entry B | max real entries per response |`);
  rows.push(`|---:|---:|`);
  for (const r of responseCapacity) rows.push(`| ${r.entryBytes}${r.entryBytes === representativeEntryBytes ? " (representative signed KT entry)" : ""} | ${r.maxEntriesPerResponse} |`);
  rows.push(``);
  rows.push(`## Sealed message buckets (real padToBucket)`);
  rows.push(``);
  rows.push(`| case | inner JSON B | padded inner B | pad overhead B | serialized envelope B |`);
  rows.push(`|---|---:|---:|---:|---:|`);
  for (const m of messageSizes) rows.push(`| ${m.case} | ${m.unpaddedInnerJsonBytes} | ${m.paddedInnerBytes} | ${m.padOverheadBytes} | ${m.serializedEnvelopeBytes} |`);
  rows.push(``);
  rows.push(`Size classes over the sweep: ${bucketClasses.length} (${bucketClasses.join(", ")} B). Seal ${result.messages.timing.seal.meanMs} ms mean, open ${result.messages.timing.open.meanMs} ms mean.`);
  rows.push(``);
  rows.push(`## Group mailbox items`);
  rows.push(``);
  rows.push(`| case | serialized item B |`);
  rows.push(`|---|---:|`);
  for (const m of mailboxSizes) rows.push(`| ${m.case} | ${m.serializedItemBytes} |`);
  rows.push(``);
  rows.push(`## Batching`);
  rows.push(``);
  for (const b of batchConfig) rows.push(`- ${b.path}: **${b.value}${b.unit ? " " + b.unit : ""}** — ${b.source}`);
  rows.push(`- Projected (labelled): fetch-100 open ${batchCost.sealedFetch100.projectedBatchOpenMs} ms; outbox-50 seal ${batchCost.outbox50.projectedBatchSealMs} ms; directory-8 total ${batchCost.directory8.projectedBatch8Ms} ms.`);
  rows.push(``);
  rows.push(`## Transfer per 1,000 operations`);
  rows.push(``);
  rows.push(`| operation | bytes each | bytes / 1,000 |`);
  rows.push(`|---|---:|---:|`);
  for (const [k, v] of Object.entries(transfer)) if (v && typeof v === "object" && "bytes" in v) rows.push(`| ${k} | ${v.bytes} | ${per1000(v.bytes)} |`);
  rows.push(``);
  rows.push(`Derived from the measurements above: message envelope / user text = ${derived.messageEnvelopeToTextRatio100Chars}x at 100 chars, ${derived.messageEnvelopeToTextRatio8000Chars}x at 8,000 chars (whole envelope, not padding); padding alone costs ${derived.messagePaddingOverheadPer1000Short} B / 1,000 short messages and ${derived.directoryPaddingOverheadPer1000Lookups} B / 1,000 8-query lookups.`);
  rows.push(``);
  rows.push(failures.length ? `FAILED INVARIANTS: ${failures.length}\n- ${failures.join("\n- ")}` : `All invariants held.`);
  console.log(rows.join("\n"));
}
console.log("\n===JSON===");
console.log(JSON.stringify(result, null, 2));
if (failures.length) {
  console.error(`\nFAIL: ${failures.length} invariant(s) failed`);
  process.exit(1);
}
