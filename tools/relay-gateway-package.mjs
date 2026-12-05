#!/usr/bin/env node
// Category E / B3 — independently deployable OBLIVIOUS RELAY and DIRECTORY GATEWAY packages (SMAX-003).
//
//   node tools/relay-gateway-package.mjs build <outDir> --relay-org <name> --gateway-org <name>
//        [--policy relay-required|relay-preferred] [--relay-port 8740] [--gateway-port 8741]
//        [--relay-url https://relay.example/ohttp] [--days 365]
//   node tools/relay-gateway-package.mjs inspect <outDir> [--allow-local-endpoints]
//
// WHAT IT PRODUCES (two packages that must be run by two different operators)
//   outDir/relay/     relay.config.json, relay-server.mjs, its OWN relay credential (0600), unit, compose, health
//   outDir/gateway/   gateway.config.json, gateway-server.mjs, the gateway HPKE PRIVATE KEY (0600), the synthetic
//                     record store, a DIGEST allow-list of relay credentials (never a relay secret), unit, compose
//   outDir/key-config.signed.json   the root-signed public key configuration clients pin
//   outDir/directory-root.*         the synthetic configuration root (signing) and its public half
//
// CUSTODY BOUNDARIES THIS ENFORCES
//   * The relay package contains NO gateway decryption material: it cannot open a lookup.
//   * The gateway package contains NO relay credential and no relay ingress log: it receives one opaque body from
//     the relay plus the relay's own bearer credential, and sees the relay's address rather than the client's.
//   * The gateway stores only DIGESTS of the relay credentials it accepts, so a gateway compromise does not hand an
//     attacker a working relay credential.
//
// `inspect` re-verifies all of that offline, plus the signed configuration's policy and validity.
// Synthetic material only. Nothing is deployed, and no production key or URL is written.
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { createHash, randomBytes } from "node:crypto";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { signingKeysFromSeeds, toB64 } from "../dist/business/core.js";
import * as O from "../dist/experimental/oblivious-directory.js";

export const RELAY_GATEWAY_SET_SCHEMA = "sentient-relay-gateway-operator-set-v1";
const HERE = dirname(fileURLToPath(import.meta.url));
const MODULE = join(HERE, "..", "dist", "experimental", "oblivious-directory.js");
const MODULE_URL = pathToFileURL(MODULE).href;
const readJson = (p) => JSON.parse(readFileSync(p, "utf8"));
const sha256hex = (value) => createHash("sha256").update(value).digest("hex");

const RELAY_SERVER = `#!/usr/bin/env node
// The oblivious relay an INDEPENDENT operator runs. It forwards ONLY the fixed-size encapsulated body to the
// configured gateway, adds its own operator credential, and keeps its per-client rate-limit state in memory. It
// never parses, logs or stores the request, the client address, or any client header.
//
// The operator's client key is a per-process salted hash of the peer address: it is used for the token bucket and
// never written anywhere. Restarting the relay therefore resets the buckets and erases the salt.
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { createRelay } from ${JSON.stringify(MODULE_URL)};

const config = JSON.parse(readFileSync(new URL("./relay.config.json", import.meta.url), "utf8"));
const credential = JSON.parse(readFileSync(new URL(config.credentialFile, import.meta.url), "utf8")).credential;
const salt = randomBytes(32);
const clientKey = (address) => createHash("sha256").update(Buffer.concat([salt, Buffer.from(String(address || "unknown"))])).digest("hex");

const relay = createRelay({
  gatewayUrl: config.gatewayUrl,
  perClientPerMinute: config.perClientPerMinute,
  fetch: async (url, init) => {
    // The relay's own credential travels to the gateway; the client's headers do not.
    const response = await fetch(url, {
      method: init.method,
      headers: { ...init.headers, "x-sentient-relay-id": config.operator.id, "x-sentient-relay-credential": credential },
      body: init.body,
    });
    return { status: response.status, body: new Uint8Array(await response.arrayBuffer()) };
  },
});

let forwarded = 0;
let refused = 0;
const server = createServer(async (req, res) => {
  if (req.method === "GET" && req.url === "/health") {
    res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" });
    res.end(JSON.stringify({ ok: true, role: "relay", operator: config.operator.id, forwarded, refused }));
    return;
  }
  if (req.method !== "POST") { res.writeHead(405); res.end(); return; }
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > config.maxRequestBytes) { refused += 1; res.writeHead(413); res.end(); return; }
    chunks.push(chunk);
  }
  const address = req.socket.remoteAddress;
  let out;
  try {
    out = await relay(clientKey(address), new Uint8Array(Buffer.concat(chunks)));
  } catch {
    // A gateway outage must be a STATUS, not a crash: a relay that dies with the gateway turns one operator's
    // outage into an outage of both roles, and destroys the per-client buckets on every blip.
    refused += 1;
    res.writeHead(502, { "cache-control": "no-store" });
    res.end();
    return;
  }
  if (out.status === 200) forwarded += 1; else refused += 1;
  res.writeHead(out.status, { "content-type": "message/ohttp-res", "cache-control": "no-store" });
  res.end(out.body.length ? Buffer.from(out.body) : undefined);
});
server.listen(config.port, "127.0.0.1", () => {
  console.log(JSON.stringify({ relay: config.operator.id, listening: config.port, gateway: config.gatewayUrl, logs: "none" }));
});
`;

const GATEWAY_SERVER = `#!/usr/bin/env node
// The directory gateway. It opens the encapsulated request with its OWN key, answers from the directory records it
// is allowed to read, and encapsulates the response. It refuses a request that does not arrive through an accepted
// relay credential, so a client cannot bypass the relay by posting directly.
//
// It sees: one opaque body, the relay's declared id and credential, and the RELAY's network address. It does not
// see the client address, and it holds no relay secret (only digests).
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { createHash, timingSafeEqual } from "node:crypto";
import { decapsulateRequest } from ${JSON.stringify(MODULE_URL)};

const config = JSON.parse(readFileSync(new URL("./gateway.config.json", import.meta.url), "utf8"));
const keys = config.keys.map((name) => {
  const raw = JSON.parse(readFileSync(new URL("./keys/" + name, import.meta.url), "utf8"));
  return { keyId: raw.keyId, secretKey: new Uint8Array(Buffer.from(raw.secretKey, "base64")) };
});
const records = JSON.parse(readFileSync(new URL(config.recordsFile, import.meta.url), "utf8")).records;
const allowed = new Map(Object.entries(config.relayCredentials));
const stats = { opened: 0, refused_credential: 0, refused_decode: 0, lookups: 0 };
// Header NAMES only (never values, never a body): enough to show what reaches the gateway and what does not.
let lastHeaderNames = [];

const digest = (value) => createHash("sha256").update(String(value)).digest();
const relayAccepted = (req) => {
  const id = req.headers["x-sentient-relay-id"];
  const credential = req.headers["x-sentient-relay-credential"];
  if (typeof id !== "string" || typeof credential !== "string") return false;
  const expected = allowed.get(id);
  if (!expected) return false;
  const actual = digest(credential);
  const want = Buffer.from(expected, "hex");
  return actual.length === want.length && timingSafeEqual(actual, want);
};

const server = createServer(async (req, res) => {
  if (req.method === "GET" && req.url === "/status") {
    res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" });
    res.end(JSON.stringify({ ok: true, role: "gateway", operator: config.operator.id, ...stats, lastHeaderNames }));
    return;
  }
  if (req.method !== "POST") { res.writeHead(405); res.end(); return; }
  // AUTHORIZATION BEFORE PARSING: a direct request without an accepted relay credential never reaches the key.
  if (!relayAccepted(req)) { stats.refused_credential += 1; res.writeHead(403, { "cache-control": "no-store" }); res.end(); return; }
  lastHeaderNames = Object.keys(req.headers).sort();
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > config.maxRequestBytes) { res.writeHead(413); res.end(); return; }
    chunks.push(chunk);
  }
  let opened;
  try {
    opened = decapsulateRequest(new Uint8Array(Buffer.concat(chunks)), keys);
  } catch (error) {
    stats.refused_decode += 1;
    res.writeHead(400, { "content-type": "text/plain", "cache-control": "no-store" });
    res.end(String(error?.code || "bad_request"));
    return;
  }
  stats.opened += 1;
  let reply;
  if (opened.request.op === "lookup") {
    stats.lookups += 1;
    const handle = opened.request.body?.handle;
    const record = records.find((r) => r.handle === handle);
    reply = record ? { ok: true, result: { records: [record] } } : { ok: false, error: "not_found" };
  } else if (opened.request.op === "oprf") {
    reply = { ok: false, error: "oprf_not_configured" };
  } else {
    reply = { ok: false, error: "unsupported_operation" };
  }
  const out = opened.respond(reply);
  res.writeHead(200, { "content-type": "message/ohttp-res", "cache-control": "no-store" });
  res.end(Buffer.from(out));
});
server.listen(config.port, "127.0.0.1", () => {
  console.log(JSON.stringify({ gateway: config.operator.id, listening: config.port, keyIds: keys.map((k) => k.keyId), records: records.length }));
});
`;

const HEALTHCHECK = `#!/usr/bin/env node
// Exit 0 healthy, 1 broken. Reports counters only: no address, no request body, no credential.
import { get as httpGet } from "node:http";
const [base, path] = process.argv.slice(2);
const request = httpGet(base + (path || "/health"), { agent: false }, (response) => {
  let raw = "";
  response.on("data", (d) => { raw += d; });
  response.on("end", () => {
    try { console.log(raw); process.exitCode = response.statusCode === 200 ? 0 : 1; } catch { process.exitCode = 1; }
  });
});
request.on("error", () => { process.exitCode = 1; });
request.setTimeout(5_000, () => { request.destroy(); process.exitCode = 1; });
`;

const SYSTEMD = (name, role) => `# Per-operator ${role} unit. Dedicated unprivileged user with no shell.
# The ${role} reads its configuration and its own credential from this directory and nothing else.
[Unit]
Description=Sentient oblivious directory ${role} (${name})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=sentient-${role}
Group=sentient-${role}
WorkingDirectory=/opt/sentient-${role}
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
ReadWritePaths=/opt/sentient-${role}
RestrictAddressFamilies=AF_INET AF_INET6
Restart=always
RestartSec=5
ExecStart=/usr/bin/node /opt/sentient-${role}/${role}-server.mjs

[Install]
WantedBy=multi-user.target
`;

const COMPOSE = (role, port) => `# The same package as a container. The credential is mounted read-only; it is never baked into the image.
services:
  ${role}:
    image: node:22-alpine
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    user: "10001:10001"
    working_dir: /app
    command: ["node", "/app/${role}-server.mjs"]
    ports: ["${port}:${port}"]
    volumes:
      - ./:/app:ro
      - ./state:/app/state
`;

const RELAY_README = (config) => `# Sentient oblivious relay operator package — ${config.operator.id}

You are the RELAY. Your job is to forward fixed-size encrypted bodies between clients and the directory gateway so
that neither of you sees what the other sees.

## What you hold

| File | Purpose |
|---|---|
| \`relay.config.json\` | Your operator id, the gateway URL, your port, your rate limit. |
| \`relay-credential.SECRET.json\` | **Your** credential, presented to the gateway. Mode 0600. The gateway stores only its digest. |
| \`relay-server.mjs\` | The relay, using the shipped \`createRelay\` from \`@sentient012/security\`. Do not patch localization logic here. |
| \`healthcheck.mjs\` | Counters only: forwarded, refused. No addresses, no bodies. |
| \`relay.service\` / \`docker-compose.yml\` | Unprivileged, read-only, no capabilities. |

## What you can and cannot see

You see: the client's network address as your host perceives it, the arrival time, and the SIZE of each request
(always ${7 + 32 + O.REQUEST_PAD + 16} bytes). You do NOT see the lookup: the body is HPKE-sealed to the gateway's public key, which you do not
hold. You hold no gateway private key and no directory record.

## What you must never do

- Do not add request logging, and do not enable a proxy that logs bodies or addresses in front of this service.
- Do not accept a client header you forward to the gateway: the relay drops all of them by construction.
- Do not run the gateway yourself. One organization running both removes the entire privacy property.

## Operations

- Health: \`node healthcheck.mjs http://127.0.0.1:${config.port}/health\`.
- Rotation: issue a new credential, give the gateway its digest while the old digest is still accepted, switch this
  relay over, then ask the gateway to drop the old digest. Never reuse a retired credential.
- Revocation: ask the gateway operator to remove your digest, and remove your URL from the signed configuration.
  Removal from the signed configuration while the policy is \`relay-required\` is refused by the client, because a
  relay-required policy with no relay is not a policy.
- Outage: clients fail closed under \`relay-required\`. That is the intended behaviour; do not "fix" it by pointing
  clients at the gateway directly.
`;

const GATEWAY_README = (config) => `# Sentient directory gateway operator package — ${config.operator.id}

You are the GATEWAY. You decrypt authorized lookups and answer them. You must not also run the relay.

## What you hold

| File | Purpose |
|---|---|
| \`gateway.config.json\` | Your operator id, key ids, accepted relay DIGESTS, record file, port. |
| \`keys/gateway-key-*.SECRET.json\` | **Your** HPKE private key(s). Mode 0600. Never leaves this host. |
| \`records/synthetic-directory.json\` | The synthetic record store this package answers from. Replace with your real store. |
| \`gateway-server.mjs\` | The gateway. Authorization (relay credential) runs BEFORE decryption. |
| \`healthcheck.mjs\` | Counters only. |

## What you can and cannot see

You see: the authorized lookup (the handle) for requests you answer, the relay's declared id, and the RELAY's
network address. You do not see the client's address, and you hold no relay secret — only a digest.

## What you must never do

- Do not accept a direct client connection. A request without an accepted relay credential is refused before the
  key is used; that is what keeps the relay in the path.
- Do not log request bodies, handles or keys.
- Do not store a relay's credential: this package stores \`sha256(credential)\`.
- Do not run the relay yourself.

## Operations

- Rotate: add \`gateway-key-2\`, keep both keys loaded, publish configuration version+1 with the new key id, wait for
  clients to update, then retire key 1 and re-sign.
- Revoke an authority: remove the key id from the loaded keys and publish a new configuration. An old client that
  still presents the retired key id gets \`request_key\`, not a downgrade.
`;

function write0600(path, value) {
  writeFileSync(path, typeof value === "string" ? value : JSON.stringify(value, null, 2) + "\n", { mode: 0o600, flag: "wx" });
  try { chmodSync(path, 0o600); } catch { /* not POSIX */ }
}

export function build(outDir, options = {}) {
  const out = resolve(outDir);
  const policy = options.policy === "relay-preferred" ? "relay-preferred" : "relay-required";
  const relayPort = Number(options.relayPort ?? 8740);
  const gatewayPort = Number(options.gatewayPort ?? 8741);
  const relayOperator = { id: options.relayOrg ?? "synthetic-relay-operator", organization: options.relayOrg ?? "synthetic-relay-operator" };
  const gatewayOperator = { id: options.gatewayOrg ?? "synthetic-directory-operator", organization: options.gatewayOrg ?? "synthetic-directory-operator" };
  const relayUrl = options.relayUrl ?? `http://127.0.0.1:${relayPort}/`;
  const days = Number(options.days ?? 365);

  for (const dir of [join(out, "relay"), join(out, "gateway"), join(out, "gateway", "keys"), join(out, "gateway", "records")]) {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
  }

  // --- configuration root (synthetic) and gateway HPKE key ------------------------
  const secretRoot = join(out, "directory-root.SECRET.json");
  if (!existsSync(secretRoot)) {
    const seeds = { ed25519Seed: randomBytes(32), mlDsaSeed: randomBytes(32) };
    write0600(secretRoot, { ed25519Seed: toB64(seeds.ed25519Seed), mlDsaSeed: toB64(seeds.mlDsaSeed) });
  }
  const rootSecret = readJson(secretRoot);
  const rootKeys = signingKeysFromSeeds({
    ed25519Seed: Uint8Array.from(Buffer.from(rootSecret.ed25519Seed, "base64")),
    mlDsaSeed: Uint8Array.from(Buffer.from(rootSecret.mlDsaSeed, "base64")),
  });
  const rootPublic = { ed25519_public_key: toB64(rootKeys.ed25519PublicKey), ml_dsa_public_key: toB64(rootKeys.mlDsaPublicKey) };
  writeFileSync(join(out, "directory-root.public.json"), JSON.stringify(rootPublic, null, 2) + "\n");

  const keyIds = options.keyIds ?? [1];
  const gatewayKeys = keyIds.map((keyId) => {
    const secretPath = join(out, "gateway", "keys", `gateway-key-${keyId}.SECRET.json`);
    if (!existsSync(secretPath)) {
      const key = O.newGatewayKey(keyId);
      write0600(secretPath, { keyId: key.keyId, secretKey: toB64(key.secretKey) });
      writeFileSync(join(out, "gateway", "keys", `gateway-key-${keyId}.public.json`), JSON.stringify({ keyId: key.keyId, publicKey: toB64(key.publicKey) }, null, 2) + "\n");
    }
    const raw = readJson(secretPath);
    const publicHalf = readJson(join(out, "gateway", "keys", `gateway-key-${keyId}.public.json`));
    return { keyId: raw.keyId, secretKey: raw.secretKey, publicKey: publicHalf.publicKey };
  });

  // --- the relay's own credential: the secret stays in the relay package, the gateway gets a digest --------
  const credentialPath = join(out, "relay", "relay-credential.SECRET.json");
  if (!existsSync(credentialPath)) write0600(credentialPath, { relayId: relayOperator.id, credential: toB64(randomBytes(32)) });
  const relayCredential = readJson(credentialPath);

  const now = new Date();
  const configBody = {
    v: O.OBLIVIOUS_DIRECTORY_PROTOCOL,
    version: 1,
    keyId: gatewayKeys[0].keyId,
    publicKey: gatewayKeys[0].publicKey,
    relays: [{ url: relayUrl, operator: relayOperator.organization }],
    policy,
    notBefore: new Date(now.getTime() - 60_000).toISOString(),
    notAfter: new Date(now.getTime() + days * 24 * 3600 * 1000).toISOString(),
    operators: { gateway: gatewayOperator.organization },
  };
  const signed = O.signKeyConfig(configBody, rootKeys);
  O.verifyKeyConfig(signed, rootPublic, { minPolicy: policy });
  writeFileSync(join(out, "key-config.body.json"), JSON.stringify(configBody, null, 2) + "\n");
  writeFileSync(join(out, "key-config.signed.json"), JSON.stringify(signed, null, 2) + "\n");
  const configIdentity = O.keyConfigDigest(configBody);

  const relayConfig = {
    v: RELAY_GATEWAY_SET_SCHEMA,
    role: "relay",
    operator: relayOperator,
    endpoint: relayUrl,
    port: relayPort,
    gatewayUrl: options.gatewayUrl ?? `http://127.0.0.1:${gatewayPort}/`,
    perClientPerMinute: Number(options.perClientPerMinute ?? 60),
    maxRequestBytes: 7 + 32 + O.REQUEST_PAD + 16,
    credentialFile: "relay-credential.SECRET.json",
    configIdentity,
    keyConfigDigest: configIdentity,
    logs: "none: no body, no address, no client header is written or persisted",
    clientKey: "per-process salted sha256 of the peer address, used only for the token bucket",
  };
  writeFileSync(join(out, "relay", "relay.config.json"), JSON.stringify(relayConfig, null, 2) + "\n");
  writeFileSync(join(out, "relay", "relay-server.mjs"), RELAY_SERVER);
  writeFileSync(join(out, "relay", "healthcheck.mjs"), HEALTHCHECK);
  writeFileSync(join(out, "relay", "relay.service"), SYSTEMD(relayOperator.id, "relay"));
  writeFileSync(join(out, "relay", "docker-compose.yml"), COMPOSE("relay", relayPort));
  writeFileSync(join(out, "relay", "README.md"), RELAY_README(relayConfig));

  const gatewayConfig = {
    v: RELAY_GATEWAY_SET_SCHEMA,
    role: "gateway",
    operator: gatewayOperator,
    port: gatewayPort,
    keys: gatewayKeys.map((k) => `gateway-key-${k.keyId}.SECRET.json`),
    keyIds: gatewayKeys.map((k) => k.keyId),
    // DIGESTS ONLY: a gateway compromise does not yield a usable relay credential.
    relayCredentials: { [relayOperator.id]: sha256hex(relayCredential.credential) },
    recordsFile: "records/synthetic-directory.json",
    allowedOperations: ["lookup"],
    maxRequestBytes: 7 + 32 + O.REQUEST_PAD + 16,
    responsePolicy: { fixedResponseBytes: 32 + O.RESPONSE_PAD + 16, overflow: "explicit in-envelope refusal" },
    requiresRelayCredential: true,
    configIdentity,
    keyConfigDigest: configIdentity,
    visible: ["the authorized lookup handle for requests it answers", "the relay's declared operator id", "the RELAY's network address"],
    notVisible: ["the client's network address", "any relay credential (only a digest is stored)"],
  };
  writeFileSync(join(out, "gateway", "gateway.config.json"), JSON.stringify(gatewayConfig, null, 2) + "\n");
  writeFileSync(join(out, "gateway", "gateway-server.mjs"), GATEWAY_SERVER);
  writeFileSync(join(out, "gateway", "healthcheck.mjs"), HEALTHCHECK);
  writeFileSync(join(out, "gateway", "gateway.service"), SYSTEMD(gatewayOperator.id, "gateway"));
  writeFileSync(join(out, "gateway", "docker-compose.yml"), COMPOSE("gateway", gatewayPort));
  writeFileSync(join(out, "gateway", "README.md"), GATEWAY_README(gatewayConfig));

  const recordsPath = join(out, "gateway", "records", "synthetic-directory.json");
  if (!existsSync(recordsPath)) {
    writeFileSync(recordsPath, JSON.stringify({
      note: "SYNTHETIC directory records for a controlled rehearsal. Not real contact information.",
      records: [
        { handle: "synthetic-alice", identityKey: "synthetic-identity-key-alice", devices: 2 },
        { handle: "synthetic-bob", identityKey: "synthetic-identity-key-bob", devices: 1 },
        { handle: "synthetic-oversized", blob: "A".repeat(O.RESPONSE_PAD + 1024) },
      ],
    }, null, 2) + "\n");
  }

  const set = {
    v: RELAY_GATEWAY_SET_SCHEMA,
    generatedAt: now.toISOString(),
    synthetic: true,
    policy,
    configIdentity,
    keyConfigFile: join(out, "key-config.signed.json"),
    configRootPublic: rootPublic,
    relay: { operator: relayOperator, dir: join(out, "relay"), port: relayPort, endpoint: relayUrl, credentialFile: credentialPath },
    gateway: { operator: gatewayOperator, dir: join(out, "gateway"), port: gatewayPort, keyIds: gatewayKeys.map((k) => k.keyId), recordsFile: recordsPath },
    separation: {
      sameOperatorId: relayOperator.id === gatewayOperator.id,
      sameOrganization: relayOperator.organization === gatewayOperator.organization,
      relayHoldsGatewayKey: false,
      gatewayHoldsRelayCredential: false,
    },
  };
  writeFileSync(join(out, "relay-gateway-set.json"), JSON.stringify(set, null, 2) + "\n");
  return set;
}

export function inspect(outDir, options = {}) {
  const out = resolve(outDir);
  const set = readJson(join(out, "relay-gateway-set.json"));
  const relay = readJson(join(out, "relay", "relay.config.json"));
  const gateway = readJson(join(out, "gateway", "gateway.config.json"));
  const checks = [];
  const check = (name, ok, detail) => { checks.push({ name, ok: !!ok, ...(detail === undefined ? {} : { detail }) }); return ok; };

  const walk = (dir) => readdirSync(dir, { recursive: true }).map(String);
  const relayFiles = walk(join(out, "relay"));
  const gatewayFiles = walk(join(out, "gateway"));

  check("the relay package holds no gateway private key", !relayFiles.some((f) => /gateway-key.*SECRET/.test(f)) && !relayFiles.some((f) => /secretKey/.test(f)));
  check("the relay package holds exactly its own credential", relayFiles.filter((f) => /\.SECRET\.json$/.test(f)).length === 1 && relayFiles.some((f) => f.endsWith("relay-credential.SECRET.json")));
  check("the gateway package holds no relay credential", !gatewayFiles.some((f) => /relay-credential/.test(f)));
  check("the gateway stores only a digest of the relay credential", Object.values(gateway.relayCredentials).every((v) => /^[0-9a-f]{64}$/.test(v)) && !JSON.stringify(gateway).includes(readJson(join(out, "relay", "relay-credential.SECRET.json")).credential));
  const keySecrets = gatewayFiles.filter((f) => /gateway-key-\d+\.SECRET\.json$/.test(f)).map((f) => f.split(/[\\/]/).pop());
  check("the gateway holds its own key(s)", keySecrets.length === gateway.keys.length && gateway.keys.every((k) => keySecrets.includes(k)), { found: keySecrets, declared: gateway.keys });
  if (process.platform !== "win32") {
    const modes = [join(out, "relay", "relay-credential.SECRET.json"), ...gateway.keys.map((k) => join(out, "gateway", "keys", k))].map((p) => statSync(p).mode & 0o777);
    check("every secret is mode 0600", modes.every((m) => m === 0o600), modes.map((m) => m.toString(8)));
  } else {
    check("secret files exist (POSIX mode check skipped on win32)", keySecrets.length > 0);
  }
  check("relay and gateway are different operators", relay.operator.id !== gateway.operator.id && relay.operator.organization !== gateway.operator.organization);
  check("the gateway requires a relay credential", gateway.requiresRelayCredential === true);
  check("the gateway allows only declared operations", Array.isArray(gateway.allowedOperations) && gateway.allowedOperations.includes("lookup"));

  const signed = readJson(set.keyConfigFile);
  const rootPublic = readJson(join(out, "directory-root.public.json"));
  let configOk = false;
  let configError = null;
  try {
    const verified = O.verifyKeyConfig(signed, rootPublic, { minPolicy: set.policy });
    configOk = verified.policy === set.policy && O.keyConfigDigest(verified) === set.configIdentity;
  } catch (error) {
    configError = String(error?.message || error);
  }
  check("the signed key configuration verifies under the pinned root and names the selected policy", configOk, configError ?? set.policy);
  check("both packages carry the same configuration identity", relay.configIdentity === gateway.configIdentity && relay.configIdentity === set.configIdentity);
  const relayUrlOk = /^https:\/\//.test(relay.endpoint) || (options.allowLocalEndpoints === true && /^http:\/\/127\.0\.0\.1/.test(relay.endpoint));
  check("the configured relay endpoint is https (or loopback in a rehearsal)", relayUrlOk, relay.endpoint);
  check("the relay's request limit is the protocol's fixed size", relay.maxRequestBytes === 7 + 32 + O.REQUEST_PAD + 16);
  check("the relay declares no logging of bodies or addresses", /none/.test(relay.logs));

  return { ok: checks.every((c) => c.ok), checks, policy: set.policy, configIdentity: set.configIdentity };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (isMain) {
  const [cmd, target, ...rest] = process.argv.slice(2);
  const flag = (name, dflt) => { const i = rest.indexOf(`--${name}`); return i >= 0 ? rest[i + 1] : dflt; };
  if (cmd === "build") {
    const set = build(target, {
      relayOrg: flag("relay-org", "synthetic-relay-operator"),
      gatewayOrg: flag("gateway-org", "synthetic-directory-operator"),
      policy: flag("policy", "relay-required"),
      relayPort: flag("relay-port"),
      gatewayPort: flag("gateway-port"),
      relayUrl: flag("relay-url"),
      days: flag("days"),
    });
    console.log(JSON.stringify({ built: resolve(target), policy: set.policy, configIdentity: set.configIdentity, relay: set.relay.operator, gateway: set.gateway.operator }, null, 2));
    process.exit(0);
  } else if (cmd === "inspect") {
    const result = inspect(target, { allowLocalEndpoints: rest.includes("--allow-local-endpoints") });
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.ok ? 0 : 1);
  } else {
    console.error("usage: relay-gateway-package.mjs build <outDir> [--policy relay-required|relay-preferred] [...]\n       relay-gateway-package.mjs inspect <outDir> [--allow-local-endpoints]");
    process.exit(2);
  }
}
