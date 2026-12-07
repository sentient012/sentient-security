#!/usr/bin/env node
/*
 * Directory INDEX key operator tooling (session/directory-index-keys, Task F1).
 *
 * The lookup key is a VOPRF key whose public half is pinned through a signed, versioned configuration
 * (`sentient-kt-index-keys-v1`) signed by the SAME offline hybrid root that signs the gateway configuration
 * (tools/directory-operator.mjs). This tool produces the material; it never talks to a server and never prints a
 * secret.
 *
 *   node tools/directory-index-operator.mjs key <keyId> <indexVersion> <out-dir>
 *   node tools/directory-index-operator.mjs init <directoryId> <key.SECRET.json> <out-dir>
 *   node tools/directory-index-operator.mjs rotate <previous.signed.json> <next-key.SECRET.json> planned|emergency <out-dir> [compromisedKeyId]
 *   node tools/directory-index-operator.mjs retire <previous.signed.json> <out-dir>
 *   node tools/directory-index-operator.mjs sign <root.SECRET.json> <config.json> [rootId]
 *   node tools/directory-index-operator.mjs verify <root.public.json> <signed.json> [pinned.signed.json]
 *   node tools/directory-index-operator.mjs describe <signed.json>
 *
 * Rotation is offline by design: the root secret never leaves the operator machine, and the server only ever holds
 * index secrets plus the already-signed document (KT_DIRECTORY_INDEX_KEYS / KT_DIRECTORY_INDEX_CONFIG).
 *
 * `rotate ... planned`   keeps the previous key as `overlap` with a finite retirement deadline
 *                        (--overlap-days, default 14, maximum 90) so clients and entries can move without an outage.
 * `rotate ... emergency` revokes the named key with reason "compromise" in the same version and sets
 *                        legacyKeyId=null: every use of it fails closed immediately.
 * `retire`               ends an overlap: the previous key is revoked with reason "retirement" and no unnamed
 *                        evaluation is possible any more.
 */
import { readFileSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { signingKeysFromSeeds } from "../dist/business/core.js";
import * as K from "../dist/experimental/directory-index-keys.js";
import { newDirectoryOprfKeys } from "../dist/experimental/witness.js";

const argv = process.argv.slice(2);
const [cmd, p0, p1, p2, p3, p4] = argv;
const flags = Object.fromEntries(argv.filter((a) => a.startsWith("--")).map((a) => {
  const [k, v] = a.replace(/^--/, "").split("=");
  return [k, v === undefined ? true : v];
}));

const b64 = (u) => Buffer.from(u).toString("base64");
const u8 = (s) => new Uint8Array(Buffer.from(s, "base64"));
const now = () => new Date();
const iso = (d) => d.toISOString();
const DAY = 24 * 60 * 60 * 1000;
const read = (path) => JSON.parse(readFileSync(path, "utf8"));
const write = (path, value, secret) => {
  writeFileSync(path, JSON.stringify(value, null, 2) + "\n", { mode: secret ? 0o600 : 0o644 });
  console.log(`wrote ${path}${secret ? " (SECRET: keep offline)" : ""}`);
};
const die = (message) => {
  console.error(message);
  process.exit(2);
};
const rootId = (value) => String(value ?? "directory-root-1");
const publicRoot = (r) => ({ rootId: rootId(r.rootId), ed25519_public_key: r.ed25519_public_key, ml_dsa_public_key: r.ml_dsa_public_key });

if (cmd === "key") {
  const keyId = Number(p0);
  const indexVersion = Number(p1);
  if (!Number.isInteger(keyId) || !Number.isInteger(indexVersion) || !p2) die("usage: key <keyId> <indexVersion> <out-dir>");
  mkdirSync(p2, { recursive: true });
  const k = newDirectoryOprfKeys();
  write(join(p2, `directory-index-key-${keyId}.SECRET.json`), { keyId, indexVersion, secretKey: k.secretKey, publicKey: k.publicKey }, true);
  write(join(p2, `directory-index-key-${keyId}.public.json`), { keyId, indexVersion, publicKey: k.publicKey }, false);
} else if (cmd === "init") {
  if (!p0 || !p1 || !p2) die("usage: init <directoryId> <key.SECRET.json> <out-dir>");
  const secret = read(p1);
  mkdirSync(p2, { recursive: true });
  const issuedAt = now();
  write(join(p2, "directory-index-keys.v1.json"), {
    v: K.DIRECTORY_INDEX_KEYS_PROTOCOL,
    directoryId: p0,
    version: 1,
    prevHash: null,
    rotation: "planned",
    compromisedKeyId: null,
    activeKeyId: secret.keyId,
    legacyKeyId: null,
    keys: [{ keyId: secret.keyId, indexVersion: secret.indexVersion, publicKey: secret.publicKey, state: "active", notBefore: iso(issuedAt), notAfter: iso(new Date(issuedAt.getTime() + 365 * DAY)), revokedAt: null, revokedReason: null }],
    issuedAt: iso(issuedAt),
    expiresAt: iso(new Date(issuedAt.getTime() + 30 * DAY)),
  }, false);
} else if (cmd === "rotate") {
  if (!p0 || !p1 || (p2 !== "planned" && p2 !== "emergency") || !p3) die("usage: rotate <previous.signed.json> <next-key.SECRET.json> planned|emergency <out-dir> [compromisedKeyId]");
  const previous = K.indexKeyConfigBody(read(p0));
  const replacement = read(p1);
  const issuedAt = now();
  const emergency = p2 === "emergency";
  const compromisedKeyId = emergency ? Number(p4 ?? previous.activeKeyId) : null;
  const overlapDays = Math.min(Math.max(Number(flags["overlap-days"] ?? 14), 1), K.MAX_INDEX_KEY_OVERLAP_MS / DAY);
  if (!emergency && previous.keys.some((k) => k.indexVersion >= replacement.indexVersion)) {
    die("a planned rotation must use a HIGHER index version than every key in the previous configuration");
  }
  const keys = previous.keys.map((k) => {
    if (emergency && k.keyId === compromisedKeyId) {
      return { ...k, state: "revoked", revokedAt: iso(issuedAt), revokedReason: "compromise" };
    }
    if (k.state === "active" && k.keyId === previous.activeKeyId && k.keyId !== replacement.keyId) {
      return emergency
        ? { ...k, state: "revoked", revokedAt: iso(issuedAt), revokedReason: "compromise" }
        : { ...k, state: "overlap", notAfter: iso(new Date(issuedAt.getTime() + overlapDays * DAY)) };
    }
    if (k.state === "overlap" && Date.parse(k.notAfter) <= issuedAt.getTime()) {
      return { ...k, state: "revoked", revokedAt: iso(issuedAt), revokedReason: "retirement" };
    }
    return k;
  });
  const existing = keys.findIndex((k) => k.keyId === replacement.keyId);
  if (existing < 0) {
    keys.push({ keyId: replacement.keyId, indexVersion: replacement.indexVersion, publicKey: replacement.publicKey, state: "active", notBefore: iso(issuedAt), notAfter: iso(new Date(issuedAt.getTime() + 365 * DAY)), revokedAt: null, revokedReason: null });
  } else {
    keys[existing] = { ...keys[existing], state: "active" };
  }
  const body = {
    ...previous,
    version: previous.version + 1,
    prevHash: K.indexKeyConfigHash(previous),
    rotation: emergency ? "emergency" : "planned",
    compromisedKeyId,
    activeKeyId: replacement.keyId,
    legacyKeyId: emergency ? null : previous.activeKeyId === replacement.keyId ? previous.legacyKeyId : previous.activeKeyId,
    keys,
    issuedAt: iso(issuedAt),
    expiresAt: iso(new Date(issuedAt.getTime() + 30 * DAY)),
  };
  mkdirSync(p3, { recursive: true });
  write(join(p3, `directory-index-keys.v${body.version}.json`), body, false);
  console.log("draft written; `sign` checks every transition rule against the previous configuration before the root signs it");
} else if (cmd === "retire") {
  if (!p0 || !p1) die("usage: retire <previous.signed.json> <out-dir>");
  const previous = K.indexKeyConfigBody(read(p0));
  const issuedAt = now();
  const keys = previous.keys.map((k) => (k.state === "overlap" ? { ...k, state: "revoked", revokedAt: iso(issuedAt), revokedReason: "retirement" } : k));
  mkdirSync(p1, { recursive: true });
  write(join(p1, `directory-index-keys.v${previous.version + 1}.json`), {
    ...previous, version: previous.version + 1, prevHash: K.indexKeyConfigHash(previous), rotation: "planned",
    compromisedKeyId: null, legacyKeyId: null, keys, issuedAt: iso(issuedAt), expiresAt: iso(new Date(issuedAt.getTime() + 30 * DAY)),
  }, false);
} else if (cmd === "sign") {
  if (!p0 || !p1) die("usage: sign <root.SECRET.json> <config.json> [rootId]");
  const r = read(p0);
  const keys = signingKeysFromSeeds({ ed25519Seed: u8(r.ed25519Seed), mlDsaSeed: u8(r.mlDsaSeed) });
  const signed = K.signDirectoryIndexKeyConfig(read(p1), [{ rootId: rootId(p2 ?? r.rootId), keys }]);
  K.verifyDirectoryIndexKeyConfig(signed, { rootId: rootId(p2 ?? r.rootId), ed25519_public_key: b64(keys.ed25519PublicKey), ml_dsa_public_key: b64(keys.mlDsaPublicKey) }, { now: now() });
  write(p1.replace(/\.json$/, ".signed.json"), signed, false);
  console.log(`digest ${K.indexKeyConfigHash(signed)}`);
} else if (cmd === "verify") {
  if (!p0 || !p1) die("usage: verify <root.public.json> <signed.json> [pinned.signed.json]");
  const pinned = p2 ? read(p2) : null;
  const config = K.verifyDirectoryIndexKeyConfig(read(p1), publicRoot(read(p0)), { pinned, now: now() });
  const d = K.describeIndexKeyConfig(config);
  console.log(`valid: version ${d.version}, ${d.rotation}, active key ${d.activeKeyId} (index version ${d.activeIndexVersion}), digest ${d.digest}`);
  for (const k of d.keys) console.log(`  key ${k.keyId} index v${k.indexVersion} ${k.state} ${k.publicKey} until ${k.notAfter}`);
} else if (cmd === "describe") {
  if (!p0) die("usage: describe <signed.json>");
  console.log(JSON.stringify(K.describeIndexKeyConfig(read(p0)), null, 2));
} else {
  console.error("usage: key <keyId> <indexVersion> <out-dir> | init <directoryId> <key.SECRET.json> <out-dir> | rotate <previous.signed.json> <next-key.SECRET.json> planned|emergency <out-dir> [compromisedKeyId] | retire <previous.signed.json> <out-dir> | sign <root.SECRET.json> <config.json> [rootId] | verify <root.public.json> <signed.json> [pinned.signed.json] | describe <signed.json>");
  process.exit(2);
}
