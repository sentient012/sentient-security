#!/usr/bin/env node
// Directory privacy operator tooling (session/oblivious-directory, 0.10.0). Secrets are written to files with
// ".SECRET." in their name and never printed. Usage:
//   node tools/directory-operator.mjs root <out-dir>                         new config-signing root (hybrid)
//   node tools/directory-operator.mjs gateway-key <keyId> <out-dir>          new HPKE gateway key (X25519)
//   node tools/directory-operator.mjs sign <root.SECRET.json> <config.json>  signs a gateway key configuration
//   node tools/directory-operator.mjs verify <root.public.json> <signed.json> [pinned.json]
// A configuration names the gateway key, the relays (each operated by a NAMED organization), the policy
// ("relay-required" once an independent relay exists; "relay-preferred" before), a validity window and a version
// that must increase on every change (clients refuse older versions). Rotation: publish version+1 with the new
// keyId while the gateway still holds the previous key (OBLIVIOUS_GATEWAY_KEYS lists both) until clients updated.
import { randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { signingKeysFromSeeds } from "../dist/business/core.js";
import * as O from "../dist/experimental/oblivious-directory.js";

const [cmd, a, b, c] = process.argv.slice(2);
const b64 = (u) => Buffer.from(u).toString("base64");
const u8 = (s) => new Uint8Array(Buffer.from(s, "base64"));
const write = (path, value, secret) => {
  writeFileSync(path, JSON.stringify(value, null, 2) + "\n", { mode: secret ? 0o600 : 0o644 });
  console.log(`wrote ${path}${secret ? " (SECRET: keep offline)" : ""}`);
};

if (cmd === "root") {
  mkdirSync(a, { recursive: true });
  const seeds = { ed25519Seed: randomBytes(32), mlDsaSeed: randomBytes(32) };
  const keys = signingKeysFromSeeds(seeds);
  write(join(a, "directory-root.SECRET.json"), { ed25519Seed: b64(seeds.ed25519Seed), mlDsaSeed: b64(seeds.mlDsaSeed) }, true);
  write(join(a, "directory-root.public.json"), { ed25519_public_key: b64(keys.ed25519PublicKey), ml_dsa_public_key: b64(keys.mlDsaPublicKey) }, false);
} else if (cmd === "gateway-key") {
  mkdirSync(b, { recursive: true });
  const k = O.newGatewayKey(Number(a));
  write(join(b, `gateway-key-${k.keyId}.SECRET.json`), { keyId: k.keyId, secretKey: b64(k.secretKey) }, true);
  write(join(b, `gateway-key-${k.keyId}.public.json`), { keyId: k.keyId, publicKey: b64(k.publicKey) }, false);
} else if (cmd === "sign") {
  const r = JSON.parse(readFileSync(a, "utf8"));
  const keys = signingKeysFromSeeds({ ed25519Seed: u8(r.ed25519Seed), mlDsaSeed: u8(r.mlDsaSeed) });
  const config = JSON.parse(readFileSync(b, "utf8"));
  const signed = O.signKeyConfig(config, keys);
  O.verifyKeyConfig(signed, { ed25519_public_key: b64(keys.ed25519PublicKey), ml_dsa_public_key: b64(keys.mlDsaPublicKey) });
  write(b.replace(/\.json$/, ".signed.json"), signed, false);
  console.log(`digest ${O.keyConfigDigest(config)}`);
} else if (cmd === "verify") {
  const root = JSON.parse(readFileSync(a, "utf8"));
  const pinned = c ? JSON.parse(readFileSync(c, "utf8")).config : null;
  const config = O.verifyKeyConfig(JSON.parse(readFileSync(b, "utf8")), root, { pinned });
  console.log(`valid: version ${config.version}, key ${config.keyId}, policy ${config.policy}, relays ${config.relays.map((r) => r.operator).join(", ") || "none"}`);
} else {
  console.error("usage: root <dir> | gateway-key <keyId> <dir> | sign <root.SECRET.json> <config.json> | verify <root.public.json> <signed.json> [pinned.json]");
  process.exit(2);
}
