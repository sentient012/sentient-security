// Offline tooling for the KT witness trust configuration (sentient-kt-witness-config-v1, session/witness).
// Run on an offline machine holding the configuration root keys. Never commit root key files.
//
//   node tools/witness-config.mjs root-keygen <rootId> <out.json>            new root signing key (SECRET file)
//   node tools/witness-config.mjs root-public <root.json>                     public half for "roots.keys"
//   node tools/witness-config.mjs sign <body.json> <root.json>... > cfg.json  sign a configuration body
//   node tools/witness-config.mjs hash <cfg.json>                             hash to pin as the bootstrap
//   node tools/witness-config.mjs verify-update <current.json> <next.json>    check a successor before publishing
//   node tools/witness-config.mjs next-body <current.json> > body.json        template for the next version
// Independent operator onboarding: the operator runs `node tools/kt-witness-node.mjs keygen` and sends its PUBLIC key
// and organisation name; the roots add it with operator = that organisation and independent = true.
import { readFileSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import * as W from "../dist/experimental/witness.js";
import { signingKeysFromSeeds, toB64, fromB64 } from "../dist/business/core.js";

const [cmd, ...args] = process.argv.slice(2);
const read = (p) => JSON.parse(readFileSync(p, "utf8"));
const rootKeys = (r) => signingKeysFromSeeds({ ed25519Seed: fromB64(r.ed25519Seed), mlDsaSeed: fromB64(r.mlDsaSeed) });
const rootPublic = (r) => {
  const k = rootKeys(r);
  return { rootId: r.rootId, ed25519_public_key: toB64(k.ed25519PublicKey), ml_dsa_public_key: toB64(k.mlDsaPublicKey) };
};

if (cmd === "root-keygen") {
  const [rootId, out] = args;
  if (!rootId || !out) throw new Error("usage: root-keygen <rootId> <out.json>");
  writeFileSync(out, JSON.stringify({ rootId, ed25519Seed: toB64(randomBytes(32)), mlDsaSeed: toB64(randomBytes(32)) }), { mode: 0o600, flag: "wx" });
  console.log(JSON.stringify(rootPublic(read(out)), null, 1));
} else if (cmd === "root-public") {
  console.log(JSON.stringify(rootPublic(read(args[0])), null, 1));
} else if (cmd === "sign") {
  const [bodyPath, ...rootFiles] = args;
  const body = read(bodyPath);
  const cfg = W.signWitnessConfig(body, rootFiles.map((f) => ({ rootId: read(f).rootId, keys: rootKeys(read(f)) })));
  process.stdout.write(JSON.stringify(cfg, null, 1) + "\n");
} else if (cmd === "hash") {
  console.log(W.configHash(read(args[0])));
} else if (cmd === "verify-update") {
  const r = W.verifyWitnessConfigUpdate(read(args[0]), read(args[1]));
  console.log(JSON.stringify(r.ok ? { ok: true } : r));
  process.exit(r.ok ? 0 : 1);
} else if (cmd === "next-body") {
  const c = read(args[0]);
  const { signatures: _s, ...body } = c;
  process.stdout.write(JSON.stringify({ ...body, version: c.version + 1, prevHash: W.configHash(c), issuedAt: new Date().toISOString() }, null, 1) + "\n");
} else {
  console.error("commands: root-keygen | root-public | sign | hash | verify-update | next-body");
  process.exit(2);
}
