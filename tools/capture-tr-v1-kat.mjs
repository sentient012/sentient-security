// Captures test/vectors/triple-ratchet-v1-kat.json: primitive-level known answers for sentient-tr-v1.
//
// These are *conformance* vectors, not transcript digests. test/vectors/triple-ratchet-v1.json freezes whole-message
// digests from the production implementation; a digest can only be checked by running the production implementation,
// so it is not independent evidence. The vectors below pin the individual values the specification defines (the KDF
// outputs, the epoch schedule, the transition MAC inputs, the erasure-code chunks, the canonical header bytes), each of
// which an independent implementation can recompute from the specification alone -- which is exactly what
// tools/reference-verifier/tr_v1_reference.py does.
//
// Re-run ONLY for an intentional wire-format change (and bump the protocol id).
import { writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { x25519 } from "@noble/curves/ed25519.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { canonicalBytes, toB64 } from "../dist/encoding/index.js";
import * as E from "../dist/experimental/erasure.js";

const b = (bytes) => toB64(bytes);
const seq = (n, start = 1) => Uint8Array.from({ length: n }, (_, i) => (start + i * 7) & 0xff);
const fill = (n, v) => new Uint8Array(n).fill(v);

// The protocol's KDF labels, restated here so a change to a label is visible in this file (docs §3).
const PROTOCOL = "sentient-tr-v1";
const INFO = {
  dr: utf8ToBytes(`${PROTOCOL}:dr-root`),
  start: utf8ToBytes(`${PROTOCOL}:Chain Start`),
  rk: utf8ToBytes(`${PROTOCOL}:Chain Add Epoch`),
  chains: utf8ToBytes(`${PROTOCOL}:Epoch Chains`),
  auth: utf8ToBytes(`${PROTOCOL}:Epoch Auth`),
  hybrid: utf8ToBytes(`${PROTOCOL}:hybrid-message-key`),
  aead: utf8ToBytes(`${PROTOCOL}:aead`),
};
const ZERO32 = new Uint8Array(32);

const kdfHybrid = (ecMk, pqMk) => hkdf(sha256, ecMk, pqMk, INFO.hybrid, 32);
const aeadKeys = (mk) => {
  const out = hkdf(sha256, mk, ZERO32, INFO.aead, 56);
  return { key: out.slice(0, 32), nonce: out.slice(32) };
};
const kdfRk = (rk, dhOut) => {
  const out = hkdf(sha256, dhOut, rk, INFO.dr, 64);
  return { rk: out.slice(0, 32), ck: out.slice(32) };
};
const kdfCk = (ck) => ({ mk: hmac(sha256, ck, new Uint8Array([0x01])), ck: hmac(sha256, ck, new Uint8Array([0x02])) });
const epochKeys = (root, role) => {
  const out = hkdf(sha256, root, ZERO32, INFO.chains, 64);
  const auth = hkdf(sha256, root, ZERO32, INFO.auth, 32);
  const i2r = out.slice(0, 32);
  const r2i = out.slice(32);
  return role === "initiator" ? { send: i2r, recv: r2i, auth } : { send: r2i, recv: i2r, auth };
};
const transitionMac = (auth, kind, epoch, body, bind) =>
  hmac(sha256, auth, concatBytes(canonicalBytes({ v: PROTOCOL, kind, epoch }), body, bind ?? new Uint8Array(0)));

const out = { protocol: PROTOCOL, generatedBy: "tools/capture-tr-v1-kat.mjs", cases: {} };

// --- message-key derivation and AEAD split -------------------------------------------------
out.cases.kdfHybrid = [
  { name: "a", ecMk: b(seq(32)), pqMk: b(seq(32, 40)) },
  { name: "b", ecMk: b(fill(32, 0x00)), pqMk: b(fill(32, 0xff)) },
  { name: "c", ecMk: b(fill(32, 0xff)), pqMk: b(fill(32, 0x00)) },
  { name: "d", ecMk: b(seq(32, 200)), pqMk: b(seq(32, 17)) },
].map((c) => {
  const mk = kdfHybrid(Uint8Array.from(Buffer.from(c.ecMk, "base64")), Uint8Array.from(Buffer.from(c.pqMk, "base64")));
  const k = aeadKeys(mk);
  return { ...c, mk: b(mk), aeadKey: b(k.key), nonce: b(k.nonce) };
});

// --- classical root/chain transitions ------------------------------------------------------
out.cases.kdfRk = [
  { name: "a", rk: b(seq(32)), dhOut: b(seq(32, 3)) },
  { name: "b", rk: b(fill(32, 0x11)), dhOut: b(fill(32, 0x22)) },
].map((c) => {
  const r = kdfRk(Uint8Array.from(Buffer.from(c.rk, "base64")), Uint8Array.from(Buffer.from(c.dhOut, "base64")));
  return { ...c, rkOut: b(r.rk), ckOut: b(r.ck) };
});

out.cases.kdfCk = [
  { name: "a", ck: b(seq(32, 9)) },
  { name: "b", ck: b(fill(32, 0x5a)) },
].map((c) => {
  const r = kdfCk(Uint8Array.from(Buffer.from(c.ck, "base64")));
  return { ...c, mk: b(r.mk), ckOut: b(r.ck) };
});

// --- post-quantum epoch schedule ------------------------------------------------------------
out.cases.initPq = [
  { name: "a", role: "initiator", skPq: b(fill(32, 8)), chunk: 160 },
  { name: "b", role: "responder", skPq: b(fill(32, 8)), chunk: 160 },
  { name: "c", role: "initiator", skPq: b(seq(32, 5)), chunk: 96 },
].map((c) => {
  const root = hkdf(sha256, Uint8Array.from(Buffer.from(c.skPq, "base64")), ZERO32, INFO.start, 32);
  const k = epochKeys(root, c.role);
  return { ...c, root: b(root), send: b(k.send), recv0: b(k.recv), auth: b(k.auth) };
});

out.cases.epochSchedule = [
  { name: "epoch0", root: b(hkdf(sha256, fill(32, 8), ZERO32, INFO.start, 32)) },
  { name: "epoch1", root: b(hkdf(sha256, seq(32, 33), fill(32, 8), INFO.rk, 32)) },
  { name: "epoch2", root: b(hkdf(sha256, seq(32, 66), fill(32, 9), INFO.rk, 32)) },
].map((c) => {
  const root = Uint8Array.from(Buffer.from(c.root, "base64"));
  const i = epochKeys(root, "initiator");
  const r = epochKeys(root, "responder");
  return {
    ...c,
    initiator: { send: b(i.send), recv: b(i.recv), auth: b(i.auth) },
    responder: { send: b(r.send), recv: b(r.recv), auth: b(r.auth) },
  };
});

out.cases.advance = [
  { name: "epoch1", rootPrev: b(fill(32, 8)), ss: b(seq(32, 33)) },
  { name: "epoch2", rootPrev: b(seq(32, 33)), ss: b(seq(32, 77)) },
].map((c) => {
  const root = hkdf(sha256, Uint8Array.from(Buffer.from(c.ss, "base64")), Uint8Array.from(Buffer.from(c.rootPrev, "base64")), INFO.rk, 32);
  const i = epochKeys(root, "initiator");
  const r = epochKeys(root, "responder");
  return {
    ...c,
    rootOut: b(root),
    initiator: { send: b(i.send), recv: b(i.recv), auth: b(i.auth) },
    responder: { send: b(r.send), recv: b(r.recv), auth: b(r.auth) },
  };
});

// --- transition authentication -------------------------------------------------------------
const ek = Uint8Array.from({ length: 1184 }, (_, i) => i & 0xff);
const ct = Uint8Array.from({ length: 1088 }, (_, i) => (i * 3) & 0xff);
out.cases.transitionMac = [
  { name: "ek/e1", kind: "ek", epoch: 1, auth: fill(32, 0xa1), body: ek, bind: null },
  { name: "ct/e1", kind: "ct", epoch: 1, auth: fill(32, 0xa1), body: ct, bind: sha256(ek) },
  { name: "ek/e7", kind: "ek", epoch: 7, auth: seq(32, 12), body: ek, bind: null },
  { name: "ct/e8-bound", kind: "ct", epoch: 8, auth: seq(32, 12), body: ct, bind: sha256(ek) },
].map((c) => ({
  name: c.name,
  kind: c.kind,
  epoch: c.epoch,
  auth: b(c.auth),
  body: b(c.body),
  bind: c.bind ? b(c.bind) : null,
  mac: b(transitionMac(c.auth, c.kind, c.epoch, c.body, c.bind ?? undefined)),
}));

// --- erasure code --------------------------------------------------------------------------
const ekPayload = concatBytes(ek, fill(32, 0x5c));
const ctPayload = concatBytes(ct, fill(32, 0x5c));
out.cases.erasureChunk = [
  { name: "ek-160", chunk: 160, payload: b(ekPayload), indices: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 100, 254] },
  { name: "ct-160", chunk: 160, payload: b(ctPayload), indices: [0, 1, 2, 3, 4, 5, 6, 7, 8, 40] },
].map((c) => {
  const payload = Uint8Array.from(Buffer.from(c.payload, "base64"));
  const chunks = {};
  for (const i of c.indices) chunks[String(i)] = b(E.encodeChunk(payload, c.chunk, i));
  return { ...c, chunks };
});

// --- canonical header (AEAD associated data) ----------------------------------------------
const headerFull = { v: PROTOCOL, dh: b(x25519.getPublicKey(fill(32, 9))), pn: 3, n: 17, pqEpoch: 2, pqN: 5, pq: { e: 3, k: "ek", i: 4, d: b(E.encodeChunk(ekPayload, 160, 4)) } };
const headerBare = { v: PROTOCOL, dh: b(x25519.getPublicKey(fill(32, 9))), pn: 0, n: 0, pqEpoch: 0, pqN: 0 };
out.cases.canonicalHeader = [
  { name: "with-chunk", header: headerFull },
  { name: "without-chunk", header: headerBare },
].map((c) => ({ ...c, canonical: b(canonicalBytes(c.header)) }));

out.cases.messageAd = [
  { name: "session-a", ad: b(Uint8Array.from([1, 2, 3])), header: headerBare },
  { name: "session-b", ad: b(seq(48, 4)), header: headerFull },
].map((c) => ({ ...c, adPrefix: c.ad, ad: b(concatBytes(Uint8Array.from(Buffer.from(c.ad, "base64")), canonicalBytes(c.header))) }));

// --- ML-KEM-768 seed derivation (the production proposer stores only a 64-byte seed) -------
out.cases.mlKemSeed = [
  { name: "seed-1..64", seed: b(seq(64, 1)) },
  { name: "seed-ff", seed: b(fill(64, 0xff)) },
].map((c) => {
  const seed = Uint8Array.from(Buffer.from(c.seed, "base64"));
  const kp = ml_kem768.keygen(seed);
  return { ...c, ek: b(kp.publicKey), ekHash: b(sha256(kp.publicKey)) };
});

// Flatten: the reference verifier reads `vectors[section]` as an array.
const vectors = { protocol: PROTOCOL, generatedBy: out.generatedBy };
for (const [name, cases] of Object.entries(out.cases)) vectors[name] = cases;
writeFileSync(new URL("../test/vectors/triple-ratchet-v1-kat.json", import.meta.url), JSON.stringify(vectors, null, 1) + "\n");

const digest = createHash("sha256").update(JSON.stringify(vectors)).digest("hex");
console.log("sections:", Object.keys(out.cases).join(", "));
console.log("vector digest:", digest);
