#!/usr/bin/env node
// Independently deployable witness package (B4 / SMAX-002): one operator, one directory.
//
//   node node_modules/@sentient012/security/tools/kt-witness-operator-package.mjs <outDir> <witnessId>
//        --log <log URL> --log-key <log public key JSON> [--port 8787] [--interval 60]
//   node .../kt-witness-operator-package.mjs verify <outDir>
//
// `build` writes a package an operator can run WITHOUT Sentient: its own state directory, its own signing key
// (generated here, 0600, never printed), its own port, a systemd unit, a compose file, a healthcheck and a README with
// the operational requirements (minimum permissions, secret custody, rotation, revocation, outage, backup, incident
// response). The package runs the witness tool FROM THE INSTALLED PUBLISHED PACKAGE by absolute path, so the code that
// cosigns is the reviewed code and an upgrade is a package upgrade, not an edit here.
//
// `verify` executes the package in a CONTROLLED LOCAL environment: it starts a local log, starts the package's witness
// against it with the package's own state, checks its health, restarts it, and confirms the accepted checkpoint
// survived. It does not contact the operator's real log.
//
// Independence is an ORGANIZATIONAL property. This produces software separation (own key, own state, own process, own
// endpoint). It cannot produce separately governed organizations, and nothing here claims it does.
import { existsSync, mkdirSync, readFileSync, writeFileSync, chmodSync } from "node:fs";
import { spawn } from "node:child_process";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const INSTALL = dirname(HERE);
const TOOL = join(HERE, "kt-witness-node.mjs");
const args = process.argv.slice(2);
const opt = (name, dflt) => { const i = args.indexOf(`--${name}`); return i >= 0 ? args[i + 1] : dflt; };

const SCHEMA = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  title: "sentient-kt-witness-operator-package-v1",
  type: "object",
  additionalProperties: false,
  required: ["v", "witnessId", "tool", "modules", "log", "logKeyFile", "stateDir", "port", "intervalSeconds", "healthcheck"],
  properties: {
    v: { const: "sentient-kt-witness-operator-package-v1" },
    witnessId: { type: "string", pattern: "^[a-z0-9][a-z0-9.-]{2,63}$" },
    tool: { type: "string" },
    modules: { type: "object", required: ["core", "transparency"], properties: { core: { type: "string" }, transparency: { type: "string" } } },
    log: { type: "string" },
    logKeyFile: { type: "string" },
    stateDir: { type: "string" },
    port: { type: "integer", minimum: 1024, maximum: 65535 },
    intervalSeconds: { type: "integer", minimum: 15 },
    healthcheck: { type: "string" },
    secrets: { type: "array", items: { type: "string" } },
  },
};

const SYSTEMD = (o) => `# Per-operator witness unit. Run as a dedicated unprivileged user with no shell.
[Unit]
Description=Sentient key-transparency witness ${o.witnessId}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=sentient-witness
Group=sentient-witness
# Read/write ONLY the state directory: the signing key, the accepted checkpoint and the evidence live there.
ReadWritePaths=${o.stateDir}
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6
Restart=always
RestartSec=5
ExecStart=/usr/bin/node ${o.tool} serve ${o.stateDir} --log ${o.log} --log-key ${o.logKeyFile} --port ${o.port} --interval ${o.intervalSeconds}

[Install]
WantedBy=multi-user.target
`;

const COMPOSE = (o) => `# The same package as a container. Mount the state directory; never bake the key into the image.
services:
  witness:
    image: node:22-alpine
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    user: "10001:10001"
    command: ["node", "${o.tool}", "serve", "${o.stateDir}", "--log", "${o.log}", "--log-key", "${o.logKeyFile}", "--port", "${o.port}", "--interval", "${o.intervalSeconds}"]
    ports: ["${o.port}:${o.port}"]
    volumes:
      - ${INSTALL}:${INSTALL}:ro
      - ./state:${o.stateDir}
`;

const HEALTHCHECK = `#!/usr/bin/env node
// Package healthcheck: the witness answers, its key is the configured one, and it has accepted a checkpoint.
// Exit 0 healthy, 2 not ready yet (the log has not served a head it could cosign), 1 broken.
//
// Requests are one-shot with no keep-alive agent, and the exit status is set rather than forced: a pooled socket
// or a forced exit with a pending handle would fail the process on Windows, reporting a crash instead of the health.
import { get as httpGet } from "node:http";

const [base] = process.argv.slice(2);
const get = (path) => new Promise((resolve) => {
  const request = httpGet(base + path, { agent: false }, (response) => {
    let raw = "";
    response.on("data", (d) => { raw += d; });
    response.on("end", () => {
      if (response.statusCode !== 200) return resolve(null);
      try { resolve(JSON.parse(raw)); } catch { resolve(null); }
    });
  });
  request.on("error", () => resolve(null));
  request.setTimeout(5_000, () => { request.destroy(); resolve(null); });
});

const main = async () => {
  const witness = await get("/witness");
  if (!witness?.witness?.witnessId) return 1;
  const checkpoint = await get("/checkpoint");
  if (!checkpoint?.checkpoint?.size) return 2;
  const evidence = await get("/evidence");
  if (!Array.isArray(evidence?.evidence)) return 1;
  console.log(JSON.stringify({ ok: true, witness: witness.witness.witnessId, size: checkpoint.checkpoint.size, evidence: evidence.evidence.length }));
  return 0;
};
process.exitCode = await main().catch(() => 1);
`;

const README = (o) => `# Sentient witness operator package — ${o.witnessId}

This directory is a complete, executable witness deployment for ONE operator. It runs the witness tool from the
installed \`@sentient012/security\` package (${o.tool}), so the signing, consistency and refusal behaviour is the
behaviour that was reviewed and tested. Do not patch witness logic here; upgrade the package instead.

## What is here

| File | Purpose |
|---|---|
| \`operator.json\` | This operator's configuration; validated by \`operator.schema.json\`. |
| \`operator.schema.json\` | Machine-readable requirements for the file above. |
| \`state/witness.seed\` | **The operator's signing key. Mode 0600. Generated here; never leaves this host.** |
| \`state/witness-id\` | The \`witnessId\` this key belongs to. |
| \`state/log-key.json\` | The **public** key of the log this witness cosigns, pinned by the operator. |
| \`witness.service\` | systemd unit: unprivileged user, write access only to the state directory. |
| \`docker-compose.yml\` | The same package as a container. |
| \`healthcheck.mjs\` | Exit 0 healthy, 2 not ready, 1 broken. |
| \`verify.mjs\` | Runs the package against a local log and checks the checkpoint survives a restart. |

## Minimum requirements to run it

- **One unprivileged user with no shell**, owning only this directory and the state directory.
- **Egress to the log URL only**, plus inbound on port ${o.port} from the peers and monitors the operator chooses.
- **The signing key stays on this host.** It is generated here and is not escrowed by Sentient. Losing it means
  revoking this \`witnessId\` and onboarding a new one: a lost witness key cannot be recovered.
- **The log's public key is pinned by the operator.** This package never trusts a key the log serves at runtime.
- **Disk**: the state directory holds the accepted checkpoint and every evidence record. Treat evidence as
  security-critical and exempt it from routine log rotation.

## Operations

- **Health**: \`node healthcheck.mjs http://127.0.0.1:${o.port}\`.
- **Controlled run**: \`node verify.mjs ${o.stateDir === "state" ? "." : o.stateDir}\` — starts a local log, runs this
  package's witness against it, checks the checkpoint survives a restart. No real log is contacted.
- **Rotation**: generate a NEW \`witnessId\` in a new directory, have it pinned by clients next to the old one, then
  retire the old one. Never move an existing key to a new id, and never restore an id whose key was replaced.
- **Revocation**: revoking a \`witnessId\` is permanent for that id. Remove it from the pinned configuration, stop the
  service, and keep its state directory for the evidence it produced.
- **Outage**: the witness refuses rather than cosigns a head it cannot verify, so a log outage reports "not ready"
  (exit 2) — never a healthy witness that cosigned nothing. Do not "fix" an outage by disabling consistency checks.
- **Evidence**: on a conflicting or rolled-back checkpoint the witness writes signed evidence, refuses further
  cosignatures for that log, and creates \`state/HALTED\`. Keep \`state/evidence.jsonl\`, report it, and do not restart
  the service until it is preserved.
- **Backup**: back up \`state/witness.seed\` offline and \`state/checkpoint.json\` with it. Restoring an OLDER checkpoint
  than the newest cosignature this witness issued is a rollback by this operator, which clients detect.
- **Upgrade**: upgrade \`@sentient012/security\` and restart. The state directory is forward-compatible; never downgrade
  the package under an existing state directory.

## Independence

Software separation (own key, own state, own process, own endpoint) is what this package provides. Organizational
independence is a governance property of the operator that runs it, and no file here can establish or claim it.
`;

function build(outDir, witnessId) {
  const log = opt("log");
  const logKey = opt("log-key");
  if (!log || !logKey) { console.error("--log <URL> and --log-key <public key JSON file> are required"); process.exit(2); }
  const out = resolve(outDir);
  const stateDir = join(out, "state");
  if (existsSync(join(stateDir, "witness.seed"))) {
    console.error("A witness key already exists in this package; refusing to overwrite it.");
    process.exit(1);
  }
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const logKeyFile = join(stateDir, "log-key.json");
  writeFileSync(logKeyFile, readFileSync(resolve(logKey)));

  const port = Number(opt("port", "8787"));
  const operator = {
    v: "sentient-kt-witness-operator-package-v1",
    witnessId,
    tool: TOOL,
    modules: { core: join(INSTALL, "dist", "business", "core.js"), transparency: join(INSTALL, "dist", "experimental", "transparency.js") },
    log,
    logKeyFile,
    stateDir,
    port,
    intervalSeconds: Math.max(15, Number(opt("interval", "60"))),
    healthcheck: `node healthcheck.mjs http://127.0.0.1:${port}`,
    secrets: ["state/witness.seed"],
  };

  // Real key generation with the tool that will run: the public half is the output, the seed stays 0600 on disk.
  const keygen = spawn(process.execPath, [TOOL, "keygen", stateDir, witnessId], { stdio: ["ignore", "pipe", "pipe"] });
  let out2 = "";
  let err = "";
  keygen.stdout.on("data", (d) => { out2 += d; });
  keygen.stderr.on("data", (d) => { err += d; });
  keygen.on("exit", (code) => {
    if (code !== 0) { console.error(`keygen failed: ${err || code}`); process.exit(1); }
    const publicKey = JSON.parse(out2);
    writeFileSync(join(out, "operator.json"), JSON.stringify(operator, null, 2) + "\n");
    writeFileSync(join(out, "operator.schema.json"), JSON.stringify(SCHEMA, null, 2) + "\n");
    writeFileSync(join(out, "witness.service"), SYSTEMD(operator));
    writeFileSync(join(out, "docker-compose.yml"), COMPOSE(operator));
    writeFileSync(join(out, "healthcheck.mjs"), HEALTHCHECK);
    writeFileSync(join(out, "verify.mjs"), readFileSync(join(HERE, "kt-witness-package-verify.mjs")));
    writeFileSync(join(out, "README.md"), README(operator));
    try { chmodSync(join(stateDir, "witness.seed"), 0o600); } catch { /* not POSIX */ }
    console.log(JSON.stringify({ package: out, witnessId, publicKey, port }, null, 2));
  });
}

if (args[0] === "verify") {
  const pkg = resolve(args[1] || "");
  if (!existsSync(join(pkg, "operator.json"))) { console.error("verify <packageDir> where operator.json exists"); process.exit(2); }
  const verify = (await import(new URL("./kt-witness-package-verify.mjs", import.meta.url).href)).default;
  process.exit(await verify(pkg));
} else if (args[0] && args[1]) {
  build(args[0], args[1]);
} else {
  console.error("usage: kt-witness-operator-package.mjs <outDir> <witnessId> --log <URL> --log-key <file> [--port N] [--interval S]\n       kt-witness-operator-package.mjs verify <outDir>");
  process.exit(2);
}
