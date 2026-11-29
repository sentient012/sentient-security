// Offline signing of SAC issuer key sets (sentient-sac-keyset-v1). Root key files use the same format as
// tools/witness-config.mjs root-keygen (SECRET; keep offline).
//   node tools/sac-keyset.mjs body <keys.json> <version> <validFrom> <validUntil> > body.json
//   node tools/sac-keyset.mjs sign <body.json> <root.json>... > keyset.json
// keys.json: the public keys from privacy-tokens { action: "sac-keys-quarters", quarters: [...] }.
import { readFileSync } from "node:fs";
import * as C from "../dist/experimental/anon-credential.js";
import { signingKeysFromSeeds, fromB64 } from "../dist/business/core.js";
const [cmd, ...a] = process.argv.slice(2);
const read = (p) => JSON.parse(readFileSync(p, "utf8"));
if (cmd === "body") {
  const keys = read(a[0]).keys;
  process.stdout.write(JSON.stringify({ v: C.SAC_KEYSET_PROTOCOL, version: Number(a[1]), validFrom: a[2], validUntil: a[3], keys, revokedKids: [] }, null, 1) + "\n");
} else if (cmd === "sign") {
  const [bodyPath, ...roots] = a;
  const signers = roots.map((f) => { const r = read(f); return { rootId: r.rootId, keys: signingKeysFromSeeds({ ed25519Seed: fromB64(r.ed25519Seed), mlDsaSeed: fromB64(r.mlDsaSeed) }) }; });
  process.stdout.write(JSON.stringify(C.signIssuerKeySet(read(bodyPath), signers), null, 1) + "\n");
} else {
  console.error("commands: body | sign");
  process.exit(2);
}
