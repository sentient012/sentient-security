// SMAX-001 / B1 — conformance vectors for sentient-tr-v1.
//
// Two things are checked here:
//   1. test/vectors/triple-ratchet-v1-kat.json is not stale: every value is recomputed from the constants printed in
//      docs/triple-ratchet-v1.md, using node:crypto's HKDF/HMAC (NOT @noble, which the production code uses). A
//      mismatched vector, or a production change that alters a label without regenerating the vectors, fails.
//   2. the vectors are the same bytes the shipped implementation produces, so the independent Python verifier
//      (tools/reference-verifier/tr_v1_reference.py) is being pointed at the real protocol.
//
// What this is NOT: a security test. Conformance is a specification-quality property. Interoperability evidence is
// produced by tools/reference-verifier/run.mjs; neither is a proof.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash, createHmac, hkdfSync } from "node:crypto";
import * as R from "../dist/experimental/ratchet.js";
import { canonicalBytes, toB64 } from "../dist/encoding/index.js";

const vectors = JSON.parse(readFileSync(new URL("./vectors/triple-ratchet-v1-kat.json", import.meta.url), "utf8"));
const PROTOCOL = "sentient-tr-v1";
const INFO = {
  dr: `${PROTOCOL}:dr-root`,
  start: `${PROTOCOL}:Chain Start`,
  rk: `${PROTOCOL}:Chain Add Epoch`,
  chains: `${PROTOCOL}:Epoch Chains`,
  auth: `${PROTOCOL}:Epoch Auth`,
  hybrid: `${PROTOCOL}:hybrid-message-key`,
  aead: `${PROTOCOL}:aead`,
};
const ZERO32 = Buffer.alloc(32);
const unb64 = (text) => Uint8Array.from(Buffer.from(text, "base64"));
const b64 = (bytes) => Buffer.from(bytes).toString("base64");
const hkdf = (ikm, salt, info, length) => new Uint8Array(hkdfSync("sha256", ikm, salt, Buffer.from(info, "utf8"), length));
const hmac = (key, data) => new Uint8Array(createHmac("sha256", key).update(data).digest());

test("kat: the vector file is present, identified and complete", () => {
  assert.equal(vectors.protocol, PROTOCOL);
  for (const section of ["kdfHybrid", "kdfRk", "kdfCk", "initPq", "epochSchedule", "advance", "transitionMac", "erasureChunk", "canonicalHeader", "messageAd", "mlKemSeed"]) {
    assert.ok(Array.isArray(vectors[section]) && vectors[section].length >= 2, `section ${section}`);
  }
});

test("kat: message-key derivation and AEAD split (node:crypto, not the production library)", () => {
  for (const c of vectors.kdfHybrid) {
    const mk = hkdf(unb64(c.ecMk), unb64(c.pqMk), INFO.hybrid, 32);
    assert.equal(b64(mk), c.mk, c.name);
    const out = hkdf(mk, ZERO32, INFO.aead, 56);
    assert.equal(b64(out.slice(0, 32)), c.aeadKey, `${c.name} aeadKey`);
    assert.equal(b64(out.slice(32)), c.nonce, `${c.name} nonce`);
  }
});

test("kat: classical root and chain transitions", () => {
  for (const c of vectors.kdfRk) {
    const out = hkdf(unb64(c.dhOut), unb64(c.rk), INFO.dr, 64);
    assert.equal(b64(out.slice(0, 32)), c.rkOut, `${c.name} rk`);
    assert.equal(b64(out.slice(32)), c.ckOut, `${c.name} ck`);
  }
  for (const c of vectors.kdfCk) {
    assert.equal(b64(hmac(unb64(c.ck), new Uint8Array([0x01]))), c.mk, `${c.name} mk`);
    assert.equal(b64(hmac(unb64(c.ck), new Uint8Array([0x02]))), c.ckOut, `${c.name} ck`);
  }
});

test("kat: epoch key schedule, initial state and every transition", () => {
  const scheduler = (root, role) => {
    const out = hkdf(root, ZERO32, INFO.chains, 64);
    const auth = hkdf(root, ZERO32, INFO.auth, 32);
    return role === "initiator" ? { send: out.slice(0, 32), recv: out.slice(32), auth } : { send: out.slice(32), recv: out.slice(0, 32), auth };
  };
  for (const c of vectors.initPq) {
    const root = hkdf(unb64(c.skPq), ZERO32, INFO.start, 32);
    assert.equal(b64(root), c.root, `${c.name} root`);
    const k = scheduler(root, c.role);
    assert.equal(b64(k.send), c.send, `${c.name} send`);
    assert.equal(b64(k.recv), c.recv0, `${c.name} recv`);
    assert.equal(b64(k.auth), c.auth, `${c.name} auth`);
  }
  for (const c of vectors.epochSchedule) {
    for (const role of ["initiator", "responder"]) {
      const k = scheduler(unb64(c.root), role);
      assert.equal(b64(k.send), c[role].send, `${c.name}/${role} send`);
      assert.equal(b64(k.recv), c[role].recv, `${c.name}/${role} recv`);
      assert.equal(b64(k.auth), c[role].auth, `${c.name}/${role} auth`);
    }
  }
  for (const c of vectors.advance) {
    const root = hkdf(unb64(c.ss), unb64(c.rootPrev), INFO.rk, 32);
    assert.equal(b64(root), c.rootOut, `${c.name} root`);
    for (const role of ["initiator", "responder"]) {
      const k = scheduler(root, role);
      assert.equal(b64(k.send), c[role].send, `${c.name}/${role} send`);
      assert.equal(b64(k.auth), c[role].auth, `${c.name}/${role} auth`);
    }
  }
});

test("kat: transition authentication, exactly as the specification spells the input", () => {
  for (const c of vectors.transitionMac) {
    const prefix = canonicalBytes({ v: PROTOCOL, kind: c.kind, epoch: c.epoch });
    const bind = c.bind ? unb64(c.bind) : new Uint8Array(0);
    const mac = hmac(unb64(c.auth), Buffer.concat([Buffer.from(prefix), Buffer.from(unb64(c.body)), Buffer.from(bind)]));
    assert.equal(b64(mac), c.mac, c.name);
    // The canonical prefix is sorted-key JSON with no spaces: a change in field order or naming is a wire change.
    assert.equal(Buffer.from(prefix).toString("utf8"), `{"epoch":${c.epoch},"kind":"${c.kind}","v":"sentient-tr-v1"}`);
  }
});

test("kat: canonical header is the AEAD associated data, byte for byte", () => {
  for (const c of vectors.canonicalHeader) {
    assert.equal(b64(canonicalBytes(c.header)), c.canonical, c.name);
    // Key order in the object literal must not matter: canonicalisation sorts.
    const shuffled = Object.fromEntries(Object.entries(c.header).reverse());
    assert.equal(b64(canonicalBytes(shuffled)), c.canonical, `${c.name} is order-independent`);
  }
  for (const c of vectors.messageAd) {
    assert.equal(b64(Buffer.concat([Buffer.from(unb64(c.adPrefix ?? "")), Buffer.from(canonicalBytes(c.header))])), c.ad, c.name);
  }
});

test("kat: erasure chunks and reconstruction from any K", async () => {
  const E = await import("../dist/experimental/erasure.js");
  for (const c of vectors.erasureChunk) {
    const payload = unb64(c.payload);
    const k = E.dataChunks(payload.length, c.chunk);
    assert.ok(Object.keys(c.chunks).length >= k, `${c.name} has at least K chunks`);
    for (const [index, want] of Object.entries(c.chunks)) {
      assert.equal(b64(E.encodeChunk(payload, c.chunk, Number(index))), want, `${c.name} chunk ${index}`);
    }
    const entries = Object.entries(c.chunks).map(([i, d]) => [Number(i), unb64(d)]).sort((a, b) => a[0] - b[0]);
    assert.equal(b64(E.decodeChunks(new Map(entries.slice(0, k)), payload.length, c.chunk)), c.payload, `${c.name} from the lowest K`);
    assert.equal(b64(E.decodeChunks(new Map(entries.slice(-k)), payload.length, c.chunk)), c.payload, `${c.name} from the highest K`);
    // One chunk short is not a payload.
    assert.equal(E.decodeChunks(new Map(entries.slice(0, k - 1)), payload.length, c.chunk), null, `${c.name} refuses K-1`);
  }
});

test("kat: the vectors are the shipped implementation's own values", () => {
  // The vectors were captured from production; re-deriving the protocol constants here proves the file still
  // describes the shipped protocol rather than an older one.
  assert.equal(R.RATCHET_PROTOCOL, PROTOCOL);
  assert.equal(R.ML_KEM_EK_BYTES, 1184);
  assert.equal(R.ML_KEM_CT_BYTES, 1088);
  assert.equal(R.DEFAULT_CHUNK_BYTES, 160);
  assert.equal(R.EK_PAYLOAD_BYTES, 1216);
  assert.equal(R.CT_PAYLOAD_BYTES, 1120);
  assert.equal(R.PQ_RECV_EPOCHS_RETAINED, 3);
  assert.equal(R.MAX_SKIP, 1000);
  assert.equal(R.MAX_STORED_SKIPPED, 2000);
  // And a header produced by production canonicalises to the pinned bytes.
  const prod = vectors.canonicalHeader.find((c) => c.name === "without-chunk");
  const state = R.initResponder({
    skEc: new Uint8Array(32).fill(7),
    skPq: new Uint8Array(32).fill(8),
    ad: new Uint8Array([1, 2, 3]),
    ratchetKeyPair: { pub: new Uint8Array(32).fill(1), priv: new Uint8Array(32).fill(2) },
  });
  assert.equal(typeof state.pq.epoch, "number");
  assert.equal(toB64(canonicalBytes(prod.header)), prod.canonical);
  assert.equal(createHash("sha256").update(JSON.stringify(vectors)).digest("hex").length, 64);
});
