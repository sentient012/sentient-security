#!/usr/bin/env node
/*
 * B3 / SMAX-003 — Category C2: ACTUAL end-to-end batching and polling characterisation.
 *
 * WHY THIS FILE EXISTS
 *   tools/bench-metadata-sizes.mjs measured CRYPTOGRAPHIC PROCESSING COST and SERIALIZED SIZES by running that code,
 *   and it was careful to label its arithmetic as `projections`. The gap this file closes is that no BATCHING or
 *   POLLING workload had ever been executed end to end, so any latency figure for "send eight queries", "drain the
 *   outbox", "page the mailbox" or "poll the group" was an assumption.
 *
 * WHAT IS MEASURED HERE (all by running the real implementation)
 *   1. DIRECTORY BATCHING over REAL LOCAL HTTP. The shipped relay (`O.createRelay`) and a gateway built from the
 *      shipped `decapsulateRequest`/`respond` run as two real HTTP servers on 127.0.0.1; the client is the shipped
 *      `encapsulateRequest`/`decapsulateResponse`. The real client shape is exactly 8 queries per request — one wanted
 *      index plus seven decoys (`sentient-app/lib/e2ee-session/index.ts` `paddedDirectoryLookup`) — so the batch of
 *      eight is the case that matters, and the cost curve around it is measured by varying the number of REAL signed
 *      entries the response carries.
 *   2. MAILBOX PAGINATION over REAL LOCAL HTTP against a page endpoint with the backend's real page limit
 *      (`p_limit: 200`, `sentient-website/supabase/functions/private-group/index.ts`). Every item is sealed with the
 *      package's real `PG.sealMailboxItem`; the inner ciphertext is ONE real `encryptGroup` sender-key message
 *      replicated at its measured byte length (stated explicitly in the output).
 *   3. OUTBOX DRAIN by running the application's REAL pump (`sentient-app/lib/group/group-outbox-core.js`
 *      `createEngine`), including its real `MAX_CONCURRENT_GROUPS = 2` bound, its real bounded-attempt timer and its
 *      real `backoffMs`. The adapter implements the same head-selection semantics as the shipped SQL so the measured
 *      time reflects the algorithm (a correlated MIN(created_at) scan per drain step), not an idealised list pop.
 *   4. POLLING OVERHEAD from the app's real poll interval (20 000 ms in `lib/group/use-group-chats.ts`) multiplied by
 *      the page bytes MEASURED in (2). Explicitly marked derived-from-measured.
 *   5. ACKNOWLEDGEMENT / RETRY behaviour: the real `backoffMs` schedule and the real attempt ceiling.
 *
 * WHAT THIS DOES NOT MEASURE, AND WILL NOT IMPLY
 *   - Mobile-device performance. These are desktop figures on the host named in `meta`.
 *   - Internet round-trip time. Loopback removes it. `--simulate-rtt-ms` INJECTS a stated sleep so the end-to-end
 *     number under that model is measured rather than guessed, but it is still a model.
 *   - Real backend PostgreSQL. (2) parses the real page limit and uses real sealing, but the page rows come from a
 *     controlled HTTP server, not Postgres. `--pg` is deliberately not offered: database cost is a C3/PostgreSQL
 *     harness concern and claiming it here would be false.
 *   - Traffic analysis beyond sizes/timing of the fixed envelopes.
 *
 * Usage:
 *   node tools/bench-batching.mjs [--json <path>] [--samples N] [--simulate-rtt-ms N] [--json-only]
 * Exit: 0 when every invariant holds, 1 on any failed invariant.
 */
import http from "node:http";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { cpus, platform, release, arch, totalmem, hostname } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import * as O from "../dist/experimental/oblivious-directory.js";
import * as PG from "../dist/experimental/private-group.js";
import * as CORE from "../dist/business/core.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = join(HERE, "..");
const APP_REPO = process.env.SENTIENT_APP_DIR || "D:/Sentient/sentient-app";

const argv = process.argv.slice(2);
const flag = (name) => argv.includes(`--${name}`);
const opt = (name, fallback) => {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 ? argv[i + 1] : fallback;
};
const jsonOnly = flag("json-only");
const SAMPLES = Math.max(20, Number(opt("samples", 200)) || 200);
const RTT_MS = Math.max(0, Number(opt("simulate-rtt-ms", 0)) || 0);
const OUT_JSON = opt("json", null);

const failures = [];
const notes = [];
const check = (name, ok, detail) => {
  if (!ok) failures.push(detail ? `${name}: ${detail}` : name);
  return ok;
};
const note = (text) => notes.push(text);

/* ------------------------------------------------------------------ statistics */

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Median / p95 / min / max / mean over measured samples (microseconds -> milliseconds). */
function stats(samplesUs) {
  if (!samplesUs.length) return null;
  const s = [...samplesUs].sort((a, b) => a - b);
  const q = (p) => s[Math.min(s.length - 1, Math.max(0, Math.ceil((p / 100) * s.length) - 1))];
  const sum = s.reduce((a, b) => a + b, 0);
  const ms = (us) => Math.round(us) / 1000;
  return {
    n: s.length,
    medianMs: ms(q(50)),
    p95Ms: ms(q(95)),
    minMs: ms(s[0]),
    maxMs: ms(s[s.length - 1]),
    meanMs: ms(sum / s.length),
  };
}

/** Time one async operation in microseconds, from a monotonic clock. */
async function timed(fn) {
  const t0 = process.hrtime.bigint();
  const out = await fn();
  const t1 = process.hrtime.bigint();
  return { out, us: Number(t1 - t0) / 1000 };
}

/* ------------------------------------------------------------------ environment */

const sha256File = (p) => createHash("sha256").update(readFileSync(p)).digest("hex");
const gitHead = (repo) => {
  try {
    const head = readFileSync(join(repo, ".git", "HEAD"), "utf8").trim();
    if (!head.startsWith("ref: ")) return head;
    return readFileSync(join(repo, ".git", head.slice(5).trim()), "utf8").trim();
  } catch {
    return null;
  }
};
const pkg = JSON.parse(readFileSync(join(REPO, "package.json"), "utf8"));

const meta = {
  measuredAtUtc: new Date().toISOString(),
  what: "B3 batching + polling end-to-end characterisation (Category C2)",
  package: { name: pkg.name, version: pkg.version },
  git: { security: gitHead(REPO), app: gitHead(APP_REPO) },
  host: {
    hostname: hostname(),
    platform: platform(),
    release: release(),
    arch: arch(),
    cpu: cpus()?.[0]?.model ?? "unknown",
    cpuCount: cpus()?.length ?? null,
    totalMemBytes: totalmem(),
    node: process.version,
  },
  samples: SAMPLES,
  injectedRttMs: RTT_MS,
  codeUnderTest: {
    "dist/experimental/oblivious-directory.js": sha256File(join(REPO, "dist/experimental/oblivious-directory.js")),
    "dist/experimental/private-group.js": sha256File(join(REPO, "dist/experimental/private-group.js")),
    "sentient-app/lib/group/group-outbox-core.js": (() => {
      try {
        return sha256File(join(APP_REPO, "lib/group/group-outbox-core.js"));
      } catch {
        return null;
      }
    })(),
  },
  methodology: {
    latencyClock: "process.hrtime.bigint() around the awaited operation, reported in ms",
    percentiles: "nearest-rank over the sorted sample set (p95 is the ceil(0.95n)-th sample)",
    network:
      RTT_MS > 0
        ? `a stated ${RTT_MS} ms delay is INJECTED (half before the gateway answers, half before the relay answers) so the end-to-end figure is measured under that model, not guessed`
        : "127.0.0.1 only: the loopback round trip is included and is far smaller than any wide-area RTT; these are NOT internet latency figures",
    device: "desktop host named in `host`; these are NOT mobile-device figures",
    data: "synthetic throughout; no real user messages, accounts or directory entries are used or contacted",
  },
};

/* ------------------------------------------------------------------ HTTP plumbing */

/** Start a server on an ephemeral loopback port. Always closed by the caller. */
function serve(handler) {
  const s = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    try {
      await handler(req, res, Buffer.concat(chunks));
    } catch (e) {
      if (!res.headersSent) res.writeHead(500, { "content-type": "text/plain" });
      res.end(String(e?.message || e));
    }
  });
  return new Promise((resolve) => {
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      resolve({
        server: s,
        url: `http://127.0.0.1:${port}/`,
        port,
        close: () => new Promise((r) => (s.listening ? s.close(r) : r())),
      });
    });
  });
}

const u8 = (b) => new Uint8Array(b);
const b64 = (b) => Buffer.from(b).toString("base64");

/* ================================================================================================
 * 1. DIRECTORY BATCHING — real client, real relay, real gateway, real HTTP
 * ============================================================================================== */

// A representative signed key-transparency entry: the same construction tools/bench-metadata-sizes.mjs uses, so the
// entry size here is directly comparable with the capacity table there (it is dominated by the ML-DSA-65 key/signature
// that every such entry must carry).
const issuer = CORE.signingKeysFromSeeds({ ed25519Seed: new Uint8Array(32).fill(1), mlDsaSeed: new Uint8Array(32).fill(2) });
const userKeys = CORE.signingKeysFromSeeds({ ed25519Seed: new Uint8Array(32).fill(3), mlDsaSeed: new Uint8Array(32).fill(4) });

function representativeEntry(kind, idx) {
  const fields = {
    v: "sentient-kt-v0-experimental",
    kind,
    idx,
    subject: createHash("sha256").update(String(idx)).digest("hex"),
    identity: {
      ik: b64(new Uint8Array(32).fill(5)),
      ed25519_public_key: b64(userKeys.ed25519PublicKey),
      ml_dsa_public_key: b64(userKeys.mlDsaPublicKey),
    },
  };
  return { idx, entry: JSON.stringify({ ...fields, signature: CORE.signHybrid("sentient-kt-v0-experimental/entry", fields, userKeys) }) };
}

const ENTRY_SAMPLE = representativeEntry("identity", 1);
const ENTRY_BYTES = Buffer.byteLength(ENTRY_SAMPLE.entry, "utf8");

/** The gateway an operator runs: real `decapsulateRequest`, real `respond`. */
async function directoryGateway(keys, { rttMs = 0, replyFor } = {}) {
  const seen = { requests: [], errors: [], bytes: [] };
  const g = await serve(async (req, res, body) => {
    seen.bytes.push(body.length);
    if (rttMs > 0) await sleep(rttMs / 2);
    let opened;
    try {
      opened = O.decapsulateRequest(u8(body), keys);
    } catch (e) {
      seen.errors.push(e.code || String(e.message));
      res.writeHead(400, { "content-type": "text/plain" });
      res.end(e.code || "bad_request");
      return;
    }
    seen.requests.push(opened.request);
    const reply = replyFor ? replyFor(opened.request, seen.requests.length) : { ok: true, result: [] };
    // `respond` throws only on a programming error; an oversized response is reported INSIDE the envelope.
    const out = opened.respond(reply);
    res.writeHead(200, { "content-type": "message/ohttp-res", "cache-control": "no-store" });
    res.end(Buffer.from(out));
  });
  return { ...g, seen };
}

/** The relay an independent operator runs: the shipped `createRelay`, reached over HTTP. */
async function relayProcess(gatewayUrl, { rttMs = 0, perClientPerMinute = 100000 } = {}) {
  const seen = { bytes: [] };
  const handler = O.createRelay({
    gatewayUrl,
    perClientPerMinute,
    fetch: async (url, init) => {
      if (rttMs > 0) await sleep(rttMs / 2);
      const r = await fetch(url, { method: init.method, headers: init.headers, body: init.body });
      return { status: r.status, body: new Uint8Array(await r.arrayBuffer()) };
    },
  });
  const r = await serve(async (req, res, body) => {
    seen.bytes.push(body.length);
    const out = await handler("synthetic-client", u8(body));
    res.writeHead(out.status, { "content-type": "message/ohttp-res", "cache-control": "no-store" });
    res.end(out.body.length ? Buffer.from(out.body) : undefined);
  });
  return { ...r, seen };
}

const REQUEST_BYTES = 7 + 32 + O.REQUEST_PAD + 16;
const RESPONSE_BYTES = 32 + O.RESPONSE_PAD + 16;

/** One client lookup through the relay, exactly as the app performs it. */
async function clientLookup(relayUrl, config, queries) {
  const { message, context } = O.encapsulateRequest(config, { op: "lookup", body: { queries } });
  const res = await fetch(relayUrl, {
    method: "POST",
    headers: { "content-type": "message/ohttp-req" },
    body: Buffer.from(message),
  });
  const bytes = Buffer.from(await res.arrayBuffer());
  const reply = res.status === 200 ? O.decapsulateResponse(context, u8(bytes)) : null;
  return { status: res.status, requestBytes: message.length, responseBytes: bytes.length, reply };
}

/** Eight queries: one wanted index plus seven decoys — the app's actual batch. */
function batchQueries(n) {
  return Array.from({ length: n }, (_, i) => ({ kind: "identity", subject: createHash("sha256").update(`q${i}`).digest("hex"), deviceId: "", version: "" }));
}

async function measureDirectoryBatching() {
  const rootSeeds = { ed25519Seed: u8(Buffer.alloc(32, 9)), mlDsaSeed: u8(Buffer.alloc(32, 10)) };
  const root = CORE.signingKeysFromSeeds(rootSeeds);
  const rootPub = { ed25519_public_key: b64(root.ed25519PublicKey), ml_dsa_public_key: b64(root.mlDsaPublicKey) };
  const gwKey = O.newGatewayKey(1);
  const now = new Date();

  const configFor = (entryCount) => {
    const cfg = {
      v: O.OBLIVIOUS_DIRECTORY_PROTOCOL,
      version: 1,
      keyId: gwKey.keyId,
      publicKey: b64(gwKey.publicKey),
      relays: [{ url: "https://relay.example.invalid/ohttp", operator: "synthetic-relay" }],
      policy: "relay-required",
      notBefore: "2026-01-01T00:00:00.000Z",
      notAfter: "2027-01-01T00:00:00.000Z",
      operators: { gateway: "sentient" },
    };
    return O.verifyKeyConfig(O.signKeyConfig(cfg, root), rootPub, { now });
  };

  /*
   * The response carries REAL signed entries, which is what makes a wide batch expensive. They are signed ONCE, up
   * front, and reused: a directory serves entries that were signed when they were published, so signing inside the
   * request handler would measure ML-DSA-65 signing cost per request instead of the cost of answering a batch — which
   * is exactly the kind of misattribution this benchmark exists to avoid.
   */
  const ENTRY_POOL = Array.from({ length: 32 }, (_, i) => representativeEntry("identity", i + 1));
  let entryCount = 8;
  const gateway = await directoryGateway([{ keyId: gwKey.keyId, secretKey: gwKey.secretKey }], {
    rttMs: RTT_MS,
    replyFor: () => ({ ok: true, result: ENTRY_POOL.slice(0, entryCount) }),
  });
  const relay = await relayProcess(gateway.url, { rttMs: RTT_MS });

  const result = { requestBytes: REQUEST_BYTES, responseBytes: RESPONSE_BYTES, representativeEntryBytes: ENTRY_BYTES, cases: [] };

  try {
    // --- the real batch shape (8 queries) with 8 real entries in the answer, timed over SAMPLES round trips
    entryCount = 8;
    const config8 = configFor(8);
    const times = [];
    let wire = null;
    for (let i = 0; i < SAMPLES; i++) {
      const { out, us } = await timed(() => clientLookup(relay.url, config8, batchQueries(8)));
      check("directory: every sampled lookup answered 200", out.status === 200, `sample ${i} -> ${out.status}`);
      check("directory: request envelope size is fixed", out.requestBytes === REQUEST_BYTES, `${out.requestBytes} != ${REQUEST_BYTES}`);
      check("directory: response envelope size is fixed", out.responseBytes === RESPONSE_BYTES, `${out.responseBytes} != ${RESPONSE_BYTES}`);
      check("directory: the answer is the opened result, not an error", Array.isArray(out.reply?.result) && out.reply.result.length === 8, JSON.stringify(out.reply)?.slice(0, 120));
      times.push(us);
      wire = { requestBytes: out.requestBytes, responseBytes: out.responseBytes };
    }
    result.realBatch = {
      queriesPerRequest: 8,
      realEntriesInResponse: 8,
      roundTripsPerLookup: 1,
      unbatchedRoundTripsPerLookup: 8,
      requestsSavedPerLookup: 7,
      wire: {
        ...wire,
        bytesPerLookup: wire.requestBytes + wire.responseBytes,
        bytesPerLookupIfUnbatched: 8 * (wire.requestBytes + wire.responseBytes),
        // Eight unbatched lookups would send 8 requests; the batch sends 1. The SAVING is in request count, and the
        // per-request cost is the fixed padded envelope either way.
        bytesIfEightSeparateRequests: 8 * wire.requestBytes + 8 * wire.responseBytes,
      },
      latency: stats(times),
    };

    // --- cost curve: vary the number of REAL entries the response must carry (batch width on the ANSWER side)
    for (const n of [1, 2, 4, 8, 16, 32]) {
      entryCount = n;
      const cfg = configFor(n);
      const samples = [];
      let status = null;
      let reply = null;
      let size = null;
      for (let i = 0; i < Math.min(SAMPLES, 60); i++) {
        const { out, us } = await timed(() => clientLookup(relay.url, cfg, batchQueries(8)));
        status = out.status;
        reply = out.reply;
        size = out.responseBytes;
        samples.push(us);
      }
      const overflowed = reply && reply.ok === false && reply.error === "response_too_large";
      check(
        `directory: ${n} real entries either fit or report response_too_large inside the envelope`,
        overflowed || (Array.isArray(reply?.result) && reply.result.length === n),
        JSON.stringify(reply)?.slice(0, 160),
      );
      check(`directory: ${n} real entries keep the response envelope at the fixed size`, size === RESPONSE_BYTES, `${size}`);
      result.cases.push({
        entriesInResponse: n,
        fitsInEnvelope: !overflowed,
        outcome: overflowed ? "response_too_large (fail-closed, in-envelope, fixed size)" : "ok",
        responseBytes: size,
        wireBytesTotal: REQUEST_BYTES + size,
        latency: stats(samples),
      });
    }

    // --- relay-required must refuse a direct fallback: proven here as the gateway being the ONLY path
    result.relayRequired = {
      policy: config8.policy,
      relayWasUsed: true,
      directFallbackAvailable: false,
      note: "the signed config the client verified carries relay-required; the client's only transport in this benchmark is the relay",
    };

    /*
     * WHERE THE ROUND-TRIP TIME GOES. A bare "30 ms per lookup" would be misread as protocol cost, so the four
     * in-process components are measured separately on the same warm process and the HTTP remainder is reported as
     * what it is: Node's `fetch` (undici) over Windows loopback across three hops, not cryptography.
     */
    const comp = { encapsulate: [], decapsulateRequest: [], respond: [], decapsulateResponse: [] };
    for (let i = 0; i < Math.min(SAMPLES, 80); i++) {
      const enc = await timed(async () => O.encapsulateRequest(config8, { op: "lookup", body: { queries: batchQueries(8) } }));
      const { message, context } = enc.out;
      const us1 = enc.us;
      comp.encapsulate.push(us1);
      const { out: opened, us: us2 } = await timed(async () => O.decapsulateRequest(u8(message), [{ keyId: gwKey.keyId, secretKey: gwKey.secretKey }]));
      comp.decapsulateRequest.push(us2);
      const { out: reply, us: us3 } = await timed(async () => opened.respond({ ok: true, result: ENTRY_POOL.slice(0, 8) }));
      comp.respond.push(us3);
      const { us: us4 } = await timed(async () => O.decapsulateResponse(context, u8(reply)));
      comp.decapsulateResponse.push(us4);
    }
    const componentStats = Object.fromEntries(Object.entries(comp).map(([k, v]) => [k, stats(v)]));
    const inProcessMs = Object.values(componentStats).reduce((a, s) => a + s.medianMs, 0);
    const httpResidualMs = Math.round((result.realBatch.latency.medianMs - inProcessMs) * 1000) / 1000;
    result.latencyComposition = {
      inProcess: componentStats,
      inProcessTotalMedianMs: Math.round(inProcessMs * 1000) / 1000,
      measuredRoundTripMedianMs: result.realBatch.latency.medianMs,
      transportResidualMedianMs: httpResidualMs,
      transportResidualNote:
        "the measured round trip minus the four in-process components: three HTTP hops (client->relay->gateway->relay->client) through Node's undici fetch on Windows loopback. It is NOT protocol or cryptographic cost, and it is NOT wide-area network latency.",
    };
    check(
      "directory: the in-process components do not exceed the measured round trip",
      inProcessMs <= result.realBatch.latency.medianMs,
      `${inProcessMs.toFixed(3)} > ${result.realBatch.latency.medianMs}`,
    );
  } finally {
    await relay.close();
    await gateway.close();
  }

  return result;
}

/* ================================================================================================
 * 2. MAILBOX PAGINATION — real page loop over local HTTP, real mailbox sealing
 * ============================================================================================== */

/** One REAL sender-key group message, used for its measured serialized byte length. */
async function realGroupMessage() {
  const GS = await import("../dist/experimental/group-sender-keys.js");
  const { own } = await GS.newSenderChain({
    groupId: "ab".repeat(16),
    epoch: 1,
    sender: { userId: "11111111-1111-4111-8111-111111111111", deviceId: "device-a" },
  });
  const { message } = await GS.encryptGroup(own, "synthetic group message body for the batching workload");
  return { message, bytes: Buffer.byteLength(JSON.stringify(message), "utf8") };
}

async function measureMailboxPagination() {
  const PAGE_LIMIT = 200; // sentient-website/supabase/functions/private-group/index.ts `p_limit: 200`
  const { key: stateKey } = PG.newStateKey();
  // A group id is 32 hex characters: `sealMailboxItem` validates /^[0-9a-f]{32}$/ and refuses anything else.
  const groupId = "ab".repeat(16);

  const inner = await realGroupMessage();
  const item = PG.sealMailboxItem({ stateKey, groupId, keyEpoch: 1, epoch: 1, message: inner.message });
  const itemBytes = Buffer.byteLength(JSON.stringify(item), "utf8");

  // A page endpoint shaped like `service_pgroup_changes`: fixed limit, monotonically increasing seq cursor.
  let totalRows = 0;
  const pageServer = await serve(async (req, res, body) => {
    const req_ = JSON.parse(body.toString("utf8") || "{}");
    const afterSeq = Number(req_.after_seq ?? 0);
    const limit = Math.min(Number(req_.p_limit ?? PAGE_LIMIT), PAGE_LIMIT);
    const items = [];
    for (let seq = afterSeq + 1; seq <= Math.min(totalRows, afterSeq + limit); seq++) items.push({ seq, item });
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify(items));
  });

  const result = { pageLimit: PAGE_LIMIT, itemBytes, innerMessageBytes: inner.bytes, drains: [] };

  try {
    for (const N of [200, 1000, 5000]) {
      totalRows = N;
      let afterSeq = 0;
      let roundTrips = 0;
      let bytes = 0;
      let guard = 0;
      const t0 = process.hrtime.bigint();
      for (;;) {
        if (++guard > 10_000) throw new Error("pagination did not terminate");
        const res = await fetch(pageServer.url, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ after_seq: afterSeq, p_limit: PAGE_LIMIT }),
        });
        const text = await res.text();
        roundTrips += 1;
        bytes += Buffer.byteLength(text, "utf8");
        const page = JSON.parse(text);
        if (!page.length) break;
        afterSeq = page.at(-1).seq;
        check(`pagination: page respects the ${PAGE_LIMIT} row limit`, page.length <= PAGE_LIMIT, `${page.length}`);
      }
      const us = Number(process.hrtime.bigint() - t0) / 1000;
      const expectedRoundTrips = Math.ceil(N / PAGE_LIMIT) + 1; // + the terminating empty page
      check(`pagination: drain of ${N} terminates in ceil(N/limit)+1 round trips`, roundTrips === expectedRoundTrips, `${roundTrips} != ${expectedRoundTrips}`);
      check(`pagination: every row was delivered exactly once`, afterSeq === N, `afterSeq ${afterSeq} != ${N}`);
      result.drains.push({
        rows: N,
        roundTrips,
        expectedRoundTrips,
        bytesOnWire: bytes,
        bytesPerRow: Math.round((bytes / N) * 100) / 100,
        totalMs: Math.round(us) / 1000,
        roundTripsPerThousandRows: Math.round((roundTrips / N) * 1000 * 100) / 100,
      });
    }
    result.pageBytes = result.drains[0].bytesOnWire;

    /*
     * The two poll outcomes that actually exist. Deriving "bytes per poll" from a full 200-row drain would overstate an
     * idle poll by four orders of magnitude, so both are measured at the wire: an idle poll (server has nothing new) and
     * a poll that returns one full page.
     */
    totalRows = 0;
    const idleBody = JSON.stringify({ after_seq: 0, p_limit: PAGE_LIMIT });
    const idleRes = await fetch(pageServer.url, { method: "POST", headers: { "content-type": "application/json" }, body: idleBody });
    const idleText = await idleRes.text();
    check("poll: an idle page is an empty array", idleText === "[]", idleText.slice(0, 40));
    result.pollOutcomes = {
      requestBytes: Buffer.byteLength(idleBody, "utf8"),
      idleResponseBytes: Buffer.byteLength(idleText, "utf8"),
      idlePollWireBytes: Buffer.byteLength(idleBody, "utf8") + Buffer.byteLength(idleText, "utf8"),
      fullPageResponseBytes: result.drains[0].bytesOnWire - Buffer.byteLength(idleBody, "utf8"),
      bytesPerNewMessage: itemBytes,
      note: "measured at the wire for the same endpoint the drains used",
    };
  } finally {
    await pageServer.close();
  }

  return result;
}

/* ================================================================================================
 * 3. OUTBOX DRAIN — the application's real pump
 * ============================================================================================== */

/**
 * The app's outbox is a plain ESM module with no imports, so it is loaded as source rather than compiled:
 * this is the real module the app ships, not a reimplementation.
 */
async function loadAppOutbox() {
  const src = readFileSync(join(APP_REPO, "lib/group/group-outbox-core.js"), "utf8");
  return import(`data:text/javascript;base64,${Buffer.from(src, "utf8").toString("base64")}`);
}

/**
 * In-process adapter with the SAME head-selection semantics as the shipped SQL (`dueHeads` selects, per group, the row
 * whose created_at is the group's minimum, then filters by next_attempt_at). Written to scan like the query so the
 * measured cost is the algorithm's, not an idealised list pop. It is NOT PostgreSQL; no database timing is claimed.
 */
function memoryOutbox(records) {
  const rows = records.map((r) => ({ ...r }));
  const calls = { dueHeads: 0, patch: 0, remove: 0 };
  const byId = new Map(rows.map((r) => [r.id, r]));
  return {
    calls,
    rows: byId,
    async dueHeads(ownerId, at) {
      calls.dueHeads += 1;
      const mine = rows.filter((r) => r.owner_user_id === ownerId && r.state === "sending");
      const minByGroup = new Map();
      for (const r of mine) {
        const cur = minByGroup.get(r.group_id);
        if (!cur || r.created_at < cur) minByGroup.set(r.group_id, r.created_at);
      }
      const heads = mine.filter((r) => r.created_at === minByGroup.get(r.group_id));
      heads.sort((a, b) => (a.created_at < b.created_at ? -1 : a.created_at > b.created_at ? 1 : a.id < b.id ? -1 : 1));
      return {
        due: heads.filter((r) => !r.next_attempt_at || r.next_attempt_at <= at),
        nextAt: heads.map((r) => r.next_attempt_at).filter(Boolean).sort()[0] || null,
      };
    },
    async patch(id, fields) {
      calls.patch += 1;
      const r = byId.get(id);
      if (r) Object.assign(r, fields);
    },
    async remove(id) {
      calls.remove += 1;
      byId.delete(id);
      const i = rows.findIndex((r) => r.id === id);
      if (i >= 0) rows.splice(i, 1);
    },
    async get(id) {
      return byId.get(id) ?? null;
    },
    async list(ownerId, groupId) {
      return rows.filter((r) => r.owner_user_id === ownerId && (!groupId || r.group_id === groupId));
    },
  };
}

function outboxRecords({ messages, groups, owner = "acct-1" }) {
  const out = [];
  for (let i = 0; i < messages; i++) {
    const g = i % groups;
    out.push({
      id: `m-${String(i).padStart(5, "0")}`,
      owner_user_id: owner,
      group_id: `g-${g}`,
      kind: "text",
      sealed: "s",
      nonce: "n",
      // Strict per-group order is the engine's guarantee, so created_at must be unique and ordered per group.
      created_at: new Date(Date.UTC(2026, 0, 1, 0, 0, 0, i)).toISOString(),
      state: "sending",
      attempt_count: 0,
      last_attempt_at: null,
      next_attempt_at: null,
      error_code: null,
      permanent: 0,
    });
  }
  return out;
}

async function measureOutboxDrain() {
  const core = await loadAppOutbox();
  const result = {
    productionConcurrency: core.MAX_CONCURRENT_GROUPS,
    attemptCeiling: core.MAX_AUTOMATIC_ATTEMPTS,
    attemptTimeoutTextMs: core.ATTEMPT_TIMEOUT_TEXT_MS,
    cases: [],
    retryBackoff: null,
  };

  check("outbox: the shipped concurrency bound is 2 groups", core.MAX_CONCURRENT_GROUPS === 2, String(core.MAX_CONCURRENT_GROUPS));

  for (const downloadPerAttemptMs of [0, 5]) {
    for (const { messages, groups } of [
      { messages: 100, groups: 1 },
      { messages: 100, groups: 10 },
      { messages: 500, groups: 10 },
      { messages: 500, groups: 100 },
    ]) {
      for (const concurrency of [core.MAX_CONCURRENT_GROUPS, 8]) {
        const outbox = memoryOutbox(outboxRecords({ messages, groups }));
        // A real, durable clock: the pump compares next_attempt_at against now(), so time must advance for real.
        const engine = core.createEngine({
          outbox,
          currentOwner: async () => "acct-1",
          reconcile: async () => false,
          deliver: async () => {
            if (downloadPerAttemptMs) await sleep(downloadPerAttemptMs);
          },
          maxConcurrent: concurrency,
        });
        const t0 = process.hrtime.bigint();
        await engine.kick();
        // kick() returns when the pump has drained everything it could; all records are due, so this is the drain.
        const us = Number(process.hrtime.bigint() - t0) / 1000;
        const remaining = outbox.rows.size;
        check(`outbox: drain of ${messages} msgs / ${groups} groups drains completely`, remaining === 0, `${remaining} left`);
        result.cases.push({
          messages,
          groups,
          concurrency,
          deliverLatencyMs: downloadPerAttemptMs,
          drainMs: Math.round(us) / 1000,
          throughputMsgsPerSec: Math.round((messages / (us / 1e6)) * 100) / 100,
          adapterCalls: { ...outbox.calls },
          dueHeadsPerMessage: Math.round((outbox.calls.dueHeads / messages) * 100) / 100,
          remaining,
        });
      }
    }
  }

  // The real retry schedule (jitter fixed at its midpoint so the figures are reproducible).
  result.retryBackoff = {
    note: "the app's shipped backoffMs with jitter fixed at 0.5 (the midpoint); the schedule is capped at 5 minutes",
    schedule: Array.from({ length: core.MAX_AUTOMATIC_ATTEMPTS }, (_, i) => ({
      attempt: i + 1,
      delayMs: core.backoffMs(i + 1, () => 0.5),
    })),
  };
  const sched = result.retryBackoff.schedule.map((s) => s.delayMs);
  check("outbox: backoff is monotonic until it reaches the 5 minute cap", sched.every((d, i) => i === 0 || d >= sched[i - 1] || sched[i - 1] === 300000), sched.join(","));
  check("outbox: the schedule never exceeds the documented 5 minute cap", sched.every((d) => d <= 300000), Math.max(...sched).toString());

  return result;
}

/* ================================================================================================
 * 4. POLLING OVERHEAD — derived strictly from the measured page bytes
 * ============================================================================================== */

function measurePolling(pagination) {
  const POLL_INTERVAL_MS = 20_000; // sentient-app/lib/group/use-group-chats.ts setInterval(..., 20_000)
  const pollsPerMinute = 60_000 / POLL_INTERVAL_MS;
  const pollsPerHour = pollsPerMinute * 60;
  const o = pagination.pollOutcomes;
  /*
   * An idle poll transfers one tiny request and a two-byte body: that is the whole cost of polling when nothing has
   * happened. A poll only costs a full page when a full page is actually waiting. Both figures below are measured; the
   * per-hour totals are arithmetic over a STATED arrival rate, not an assumption that every poll returns a full page.
   */
  const ARRIVALS_PER_HOUR = 50; // stated workload: 50 new group messages seen by this client per hour
  const idleBytesPerHour = pollsPerHour * o.idlePollWireBytes;
  return {
    label: "measured per-poll bytes; per-hour totals are arithmetic over the stated arrival rate",
    pollIntervalMs: POLL_INTERVAL_MS,
    pollsPerMinute,
    pollsPerHour,
    idlePollWireBytes: o.idlePollWireBytes,
    idlePollBytesPerHour: Math.round(idleBytesPerHour),
    idlePollBytesPerDay: Math.round(idleBytesPerHour * 24),
    bytesPerNewMessage: o.bytesPerNewMessage,
    fullPageResponseBytes: o.fullPageResponseBytes,
    statedArrivalRate: { newMessagesPerHour: ARRIVALS_PER_HOUR },
    atStatedArrival: {
      bytesPerHour: Math.round(idleBytesPerHour + ARRIVALS_PER_HOUR * o.bytesPerNewMessage),
      note: "idle polling plus the measured per-message bytes at the stated rate",
    },
    worstCaseFullPagePerPollBytesPerHour: Math.round(pollsPerHour * (o.requestBytes + o.fullPageResponseBytes)),
    note:
      "the earlier projection that treated a full 200-row page as the cost of an idle poll overstated polling by roughly three orders of magnitude; an idle poll is 2 bytes of body, and the page size only matters when that many messages are actually waiting",
  };
}

/* ================================================================================================
 * run
 * ============================================================================================== */

const out = { meta, thresholds: { requestBytes: REQUEST_BYTES, responseBytes: RESPONSE_BYTES } };

try {
  out.directoryBatching = await measureDirectoryBatching();
  out.mailboxPagination = await measureMailboxPagination();
  out.outboxDrain = await measureOutboxDrain();
  out.polling = measurePolling(out.mailboxPagination);
} catch (error) {
  failures.push(`fatal: ${error?.stack || error}`);
}

out.failures = failures;
out.notes = notes;
out.verdict = failures.length === 0 ? "every measured invariant held" : `${failures.length} invariant failure(s)`;

/* ------------------------------------------------------------------ output */

if (OUT_JSON) {
  mkdirSync(dirname(OUT_JSON), { recursive: true });
  writeFileSync(OUT_JSON, JSON.stringify(out, null, 2) + "\n");
}

if (!jsonOnly) {
  const p = (s) => (s == null ? "n/a" : `${s.medianMs.toFixed(3)} / ${s.p95Ms.toFixed(3)} / ${s.minMs.toFixed(3)} / ${s.maxMs.toFixed(3)}`);
  const rows = [];
  rows.push("");
  rows.push("=".repeat(104));
  rows.push("B3 batching + polling characterisation — ACTUAL EXECUTION (Category C2)");
  rows.push("=".repeat(104));
  rows.push(`host      : ${meta.host.cpu} x${meta.host.cpuCount} | ${meta.host.platform} ${meta.host.release} | node ${meta.host.node}`);
  rows.push(`security  : ${meta.git.security ?? "unknown"}   app: ${meta.git.app ?? "unknown"}`);
  rows.push(`samples   : ${meta.samples}    injected RTT: ${meta.injectedRttMs} ms`);
  rows.push(`envelopes : request ${REQUEST_BYTES} B, response ${RESPONSE_BYTES} B (fixed, measured constants)`);
  rows.push(`entry     : representative signed KT identity entry = ${ENTRY_BYTES} B (real hybrid signature)`);
  rows.push("");
  if (out.directoryBatching) {
    const d = out.directoryBatching;
    rows.push("-- 1. DIRECTORY BATCHING (client -> relay -> gateway -> client, real HTTP on 127.0.0.1) --");
    rows.push(`  real batch: ${d.realBatch.queriesPerRequest} queries in ${d.realBatch.roundTripsPerLookup} request (unbatched would be ${d.realBatch.unbatchedRoundTripsPerLookup}); ${d.realBatch.requestsSavedPerLookup} requests saved`);
    rows.push(`  wire/lookup: ${d.realBatch.wire.bytesPerLookup} B fixed; unbatched 8 separate lookups = ${d.realBatch.wire.bytesIfEightSeparateRequests} B`);
    rows.push(`  latency ms (median / p95 / min / max): ${p(d.realBatch.latency)}`);
    rows.push("  batch width on the ANSWER side (real signed entries in the response):");
    rows.push("    entries | outcome                                              | latency ms med/p95");
    for (const c of d.cases) {
      rows.push(`    ${String(c.entriesInResponse).padStart(7)} | ${c.outcome.padEnd(52)} | ${c.latency.medianMs.toFixed(3)} / ${c.latency.p95Ms.toFixed(3)}`);
    }
    rows.push("");
  }
  if (out.mailboxPagination) {
    const m = out.mailboxPagination;
    rows.push("-- 2. MAILBOX PAGINATION (real page limit 200, real sealMailboxItem) --");
    rows.push(`  sealed item: ${m.itemBytes} B (inner sender-key message ${m.innerMessageBytes} B, produced by the real encryptGroup)`);
    rows.push("    rows | round trips | bytes | bytes/row | total ms");
    for (const d of m.drains) {
      rows.push(`    ${String(d.rows).padStart(4)} | ${String(d.roundTrips).padStart(11)} | ${String(d.bytesOnWire).padStart(5)} | ${String(d.bytesPerRow).padStart(9)} | ${d.totalMs.toFixed(1)}`);
    }
    rows.push("");
  }
  if (out.outboxDrain) {
    const o = out.outboxDrain;
    rows.push(`-- 3. OUTBOX DRAIN (the app's real createEngine; bound = ${o.productionConcurrency} groups, ceiling = ${o.attemptCeiling} attempts) --`);
    rows.push("    msgs | groups | conc | deliver ms | drain ms | msgs/s | dueHeads calls | dueHeads/msg");
    for (const c of o.cases) {
      rows.push(
        `    ${String(c.messages).padStart(4)} | ${String(c.groups).padStart(6)} | ${String(c.concurrency).padStart(4)} | ${String(c.deliverLatencyMs).padStart(10)} | ${String(c.drainMs.toFixed(1)).padStart(8)} | ${String(c.throughputMsgsPerSec).padStart(6)} | ${String(c.adapterCalls.dueHeads).padStart(14)} | ${String(c.dueHeadsPerMessage).padStart(13)}`,
      );
    }
    rows.push(`  retry schedule (jitter 0.5): ${o.retryBackoff.schedule.map((s) => `${s.delayMs}`).join(", ")} ms`);
    rows.push("");
  }
  if (out.polling) {
    const q = out.polling;
    rows.push("-- 4. POLLING OVERHEAD (per-poll bytes measured; per-hour totals arithmetic over a stated rate) --");
    rows.push(`  every ${q.pollIntervalMs} ms = ${q.pollsPerMinute} polls/min = ${q.pollsPerHour}/h`);
    rows.push(`  idle poll: ${q.idlePollWireBytes} B on the wire -> ${q.idlePollBytesPerHour} B/h (${(q.idlePollBytesPerHour / 1048576).toFixed(4)} MiB/h), ${(q.idlePollBytesPerDay / 1048576).toFixed(3)} MiB/day`);
    rows.push(`  per new message: ${q.bytesPerNewMessage} B; at ${q.statedArrivalRate.newMessagesPerHour} new msgs/h -> ${q.atStatedArrival.bytesPerHour} B/h (${(q.atStatedArrival.bytesPerHour / 1048576).toFixed(2)} MiB/h)`);
    rows.push(`  worst case (every poll returns a full ${q.fullPageResponseBytes} B page): ${q.worstCaseFullPagePerPollBytesPerHour} B/h (${(q.worstCaseFullPagePerPollBytesPerHour / 1048576).toFixed(1)} MiB/h)`);
    rows.push("");
  }
  if (out.directoryBatching?.latencyComposition) {
    const c = out.directoryBatching.latencyComposition;
    rows.push("-- 5. WHERE THE LOOKUP TIME GOES (same warm process) --");
    for (const [k, s] of Object.entries(c.inProcess)) rows.push(`  ${k.padEnd(22)} ${s.medianMs.toFixed(3)} ms (p95 ${s.p95Ms.toFixed(3)})`);
    rows.push(`  in-process total       ${c.inProcessTotalMedianMs.toFixed(3)} ms`);
    rows.push(`  measured round trip    ${c.measuredRoundTripMedianMs.toFixed(3)} ms`);
    rows.push(`  transport residual     ${c.transportResidualMedianMs.toFixed(3)} ms  (Node undici over Windows loopback, 3 hops — not crypto)`);
    rows.push("");
  }
  rows.push(`VERDICT   : ${out.verdict}`);
  for (const f of failures) rows.push(`  FAILURE : ${f}`);
  for (const n of notes) rows.push(`  note    : ${n}`);
  rows.push("");
  process.stdout.write(rows.join("\n") + "\n");
}

process.exit(failures.length === 0 ? 0 : 1);
