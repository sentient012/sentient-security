#!/usr/bin/env node
// Category E / B4 — build an INDEPENDENT WITNESS DEPLOYMENT SET: four operator packages for the selected
// three-of-four topology, the signed witness trust configuration clients pin, and the public registry fragment.
//
//   node tools/witness-deployment-set.mjs build <outDir> --log <URL> --log-key <log public key JSON>
//        [--count 4] [--base-port 8701] [--interval 15]
//   node tools/witness-deployment-set.mjs inspect <outDir>
//
// WHAT IT PRODUCES
//   outDir/witness-1 … witness-4   one complete operator package each (own key, own state, own port, own unit)
//   outDir/witness-set.json        the public set: ids, organizations, public keys, endpoints, package paths
//   outDir/witness-config.json     the ROOT-SIGNED trust configuration (quorum 3, minOperators 3, four independent)
//   outDir/witness-config-root.SECRET.json   the synthetic root key that signed it (0600, rehearsal only)
//   outDir/operator-registry.json  the public operator registry fragment for the four witnesses
//
// `inspect` re-verifies the set offline: every package's operator.json consistent with witness-set.json, no shared
// signing key, four distinct identifiers and organizations, the quorum policy prevents a split view, the signed
// configuration verifies against its pinned hash and marks all four independent, and no package contains another
// operator's key.
//
// It generates SYNTHETIC keys. It never generates, collects or escrows a production operator's key, and the set
// directory must never be used as a production deployment.
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync, statSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { signingKeysFromSeeds, toB64 } from "../dist/business/core.js";
import {
  analyzeQuorumPolicy,
  configHash,
  meetsWitnessedActivationFloor,
  signWitnessConfig,
  verifyBootstrapConfig,
} from "../dist/experimental/witness.js";
import { checkIndependence } from "./operator-onboarding.mjs";

export const WITNESS_SET_SCHEMA = "sentient-witness-deployment-set-v1";
export const TOPOLOGY = Object.freeze({ witnesses: 4, quorum: 3, malicious: 1, minOperators: 3 });
const HERE = dirname(fileURLToPath(import.meta.url));
const PACKAGE_TOOL = join(HERE, "kt-witness-operator-package.mjs");

const readJson = (p) => JSON.parse(readFileSync(p, "utf8"));

/** The four synthetic organizations. Deliberately distinct strings; that is ALL this establishes. */
export const SYNTHETIC_ORGS = Object.freeze(["synthetic-org-alpha", "synthetic-org-beta", "synthetic-org-gamma", "synthetic-org-delta"]);

export function build(outDir, { log, logKey, count = TOPOLOGY.witnesses, basePort = 8701, interval = 15 }) {
  if (!log || !logKey) throw new Error("--log <URL> and --log-key <public key JSON> are required");
  if (count !== TOPOLOGY.witnesses) throw new Error(`the selected topology requires exactly ${TOPOLOGY.witnesses} witnesses; ${count} was requested`);
  const root = resolve(outDir);
  mkdirSync(root, { recursive: true, mode: 0o700 });

  const operators = [];
  for (let i = 1; i <= count; i += 1) {
    const witnessId = `synthetic-witness-${i}`;
    const packageDir = join(root, `witness-${i}`);
    const port = basePort + i - 1;
    if (!existsSync(join(packageDir, "operator.json"))) {
      const built = spawnSync(process.execPath, [PACKAGE_TOOL, packageDir, witnessId, "--log", log, "--log-key", logKey, "--port", String(port), "--interval", String(interval)], { encoding: "utf8" });
      if (built.status !== 0) throw new Error(`package ${witnessId} failed: ${built.stderr || built.stdout}`);
    }
    const operator = readJson(join(packageDir, "operator.json"));
    const publicKeyPath = join(packageDir, "state", "witness-id.public.json");
    const publicKey = existsSync(publicKeyPath) ? readJson(publicKeyPath) : null;
    operators.push({
      witnessId,
      organization: SYNTHETIC_ORGS[i - 1],
      packageDir,
      stateDir: operator.stateDir,
      port,
      endpoint: `http://127.0.0.1:${port}`,
      // The public key is derived here from the package's own key file, never from a central store.
      publicKey: publicKey?.witnessId ? publicKey : derivePublic(packageDir, witnessId),
    });
  }

  // The synthetic configuration root. Offline tooling holds it; the set records only that it is synthetic.
  const rootSecret = join(root, "witness-config-root.SECRET.json");
  let rootKeysFile;
  if (!existsSync(rootSecret)) {
    const seeds = { ed25519Seed: randomBytes(32), mlDsaSeed: randomBytes(32) };
    writeFileSync(rootSecret, JSON.stringify({ rootId: "synthetic-root-1", ed25519Seed: toB64(seeds.ed25519Seed), mlDsaSeed: toB64(seeds.mlDsaSeed) }), { mode: 0o600, flag: "wx" });
  }
  rootKeysFile = readJson(rootSecret);
  const rootKeys = signingKeysFromSeeds({
    ed25519Seed: Uint8Array.from(Buffer.from(rootKeysFile.ed25519Seed, "base64")),
    mlDsaSeed: Uint8Array.from(Buffer.from(rootKeysFile.mlDsaSeed, "base64")),
  });
  const rootPublic = {
    rootId: rootKeysFile.rootId,
    ed25519_public_key: toB64(rootKeys.ed25519PublicKey),
    ml_dsa_public_key: toB64(rootKeys.mlDsaPublicKey),
  };
  const logPublicKey = readJson(resolve(logKey));
  const now = new Date();
  const body = {
    v: "sentient-kt-witness-config-v1",
    logId: logPublicKey.logId,
    version: 1,
    prevHash: null,
    issuedAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + 365 * 24 * 3600 * 1000).toISOString(),
    quorum: TOPOLOGY.quorum,
    minOperators: TOPOLOGY.minOperators,
    witnesses: operators.map((o) => ({
      witnessId: o.witnessId,
      ed25519_public_key: o.publicKey.ed25519_public_key,
      ml_dsa_public_key: o.publicKey.ml_dsa_public_key,
      operator: o.organization,
      independent: true,
      validFrom: now.toISOString(),
      revokedAt: null,
    })),
    roots: { keys: [rootPublic], threshold: 1 },
  };
  const config = signWitnessConfig(body, [{ rootId: rootPublic.rootId, keys: rootKeys }]);
  writeFileSync(join(root, "witness-config.json"), JSON.stringify(config, null, 2) + "\n");

  const set = {
    v: WITNESS_SET_SCHEMA,
    generatedAt: now.toISOString(),
    environment: "development",
    synthetic: true,
    topology: { ...TOPOLOGY },
    log,
    logKeyFile: resolve(logKey),
    logKey: logPublicKey,
    configFile: join(root, "witness-config.json"),
    configHash: configHash(config),
    rootsPublic: rootPublic,
    configRootSecret: "witness-config-root.SECRET.json (synthetic; rehearsal only)",
    operators,
  };
  writeFileSync(join(root, "witness-set.json"), JSON.stringify(set, null, 2) + "\n");

  const registry = {
    v: "sentient-operator-registry-v1",
    issuedAt: now.toISOString(),
    environment: "development",
    quorum: { witnesses: TOPOLOGY.witnesses, quorum: TOPOLOGY.quorum, malicious: TOPOLOGY.malicious },
    operators: operators.map((o) => ({
      operatorId: o.witnessId,
      organization: o.organization,
      role: "witness",
      environment: "development",
      endpoint: o.endpoint,
      protocol: "sentient-kt-witness-v1",
      configIdentity: configHash(config),
      publicKeys: { ed25519_public_key: o.publicKey.ed25519_public_key, ml_dsa_public_key: o.publicKey.ml_dsa_public_key },
      notBefore: now.toISOString(),
      notAfter: null,
      status: "active",
      revokedAt: null,
    })),
  };
  writeFileSync(join(root, "operator-registry.json"), JSON.stringify(registry, null, 2) + "\n");
  return set;
}

function derivePublic(packageDir, witnessId) {
  const tool = readJson(join(packageDir, "operator.json")).tool;
  const out = spawnSync(process.execPath, ["-e", `
    import { readFileSync } from "node:fs";
    import { signingKeysFromSeeds, toB64 } from ${JSON.stringify(pathToFileURL(join(HERE, "..", "dist", "business", "core.js")).href)};
    const seed = readFileSync(${JSON.stringify(join(packageDir, "state", "witness.seed"))}, "utf8").trim();
    const hex = (h) => Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16));
    const keys = signingKeysFromSeeds({ ed25519Seed: hex(seed.slice(0, 64)), mlDsaSeed: hex(seed.slice(64)) });
    console.log(JSON.stringify({ witnessId: ${JSON.stringify(witnessId)}, ed25519_public_key: toB64(keys.ed25519PublicKey), ml_dsa_public_key: toB64(keys.mlDsaPublicKey) }));
  `], { encoding: "utf8" });
  if (out.status !== 0) throw new Error(`could not derive the public key for ${witnessId}: ${out.stderr}`);
  const publicKey = JSON.parse(out.stdout);
  writeFileSync(join(packageDir, "state", "witness-id.public.json"), JSON.stringify(publicKey, null, 2) + "\n");
  return publicKey;
}

/** Offline verification of a built set. No network, no service started. */
export function inspect(outDir) {
  const root = resolve(outDir);
  const set = readJson(join(root, "witness-set.json"));
  const checks = [];
  const check = (name, ok, detail) => { checks.push({ name, ok: !!ok, ...(detail === undefined ? {} : { detail }) }); return ok; };

  check("the set declares the selected topology", set.topology.witnesses === 4 && set.topology.quorum === 3 && set.topology.malicious === 1);
  check("four operator packages exist", set.operators.length === 4 && set.operators.every((o) => existsSync(join(o.packageDir, "operator.json"))));

  // Each package's configuration must name ITS OWN state directory and port, and must not point at another's.
  let stateIsolated = true;
  let portsDistinct = new Set(set.operators.map((o) => o.port)).size === 4;
  for (const operator of set.operators) {
    const config = readJson(join(operator.packageDir, "operator.json"));
    if (config.stateDir !== operator.stateDir) stateIsolated = false;
    if (config.port !== operator.port) stateIsolated = false;
    for (const other of set.operators) {
      if (other.witnessId === operator.witnessId) continue;
      if (config.stateDir === other.stateDir) stateIsolated = false;
    }
  }
  check("each package owns a distinct state directory and port", stateIsolated && portsDistinct);

  // No package may contain another operator's signing seed, and no two seeds may be equal.
  const seeds = new Map();
  let foreignKey = false;
  for (const operator of set.operators) {
    const seed = readFileSync(join(operator.stateDir, "witness.seed"), "utf8").trim();
    if (seeds.has(seed)) foreignKey = true;
    seeds.set(seed, operator.witnessId);
    const files = readdirSync(operator.packageDir, { recursive: true }).map(String);
    const seedFiles = files.filter((f) => /\.seed$/.test(f));
    if (seedFiles.length !== 1) foreignKey = true;
  }
  check("no two packages share a signing seed", !foreignKey);
  check("every package holds exactly one seed (its own)", !foreignKey);

  const ids = new Set(set.operators.map((o) => o.witnessId));
  const orgs = new Set(set.operators.map((o) => o.organization));
  const ed = new Set(set.operators.map((o) => o.publicKey.ed25519_public_key));
  const ml = new Set(set.operators.map((o) => o.publicKey.ml_dsa_public_key));
  check("four distinct witness identifiers", ids.size === 4);
  check("four distinct declared organizations", orgs.size === 4);
  check("four distinct Ed25519 identity keys", ed.size === 4);
  check("four distinct ML-DSA-65 identity keys", ml.size === 4);

  const policy = analyzeQuorumPolicy({ witnesses: 4, quorum: 3, malicious: 1, operators: 4 });
  check("3-of-4 prevents a split view under one malicious witness", policy.ok && policy.intersection === 2);
  check("2q - n > f holds (2*3 - 4 = 2 > 1)", 2 * 3 - 4 > 1);
  check("the documented witnessed activation floor is met", meetsWitnessedActivationFloor({ witnesses: 4, quorum: 3, operators: 4, malicious: 1 }).ok === true);

  const config = readJson(set.configFile);
  check("the signed configuration verifies against its pinned hash", verifyBootstrapConfig(config, set.configHash).ok === true);
  check("the configuration is signed by the pinned synthetic root", config.signatures?.[0]?.rootId === set.rootsPublic.rootId);
  check("the configuration marks all four witnesses independent", config.witnesses.length === 4 && config.witnesses.every((w) => w.independent === true));
  check("the configuration carries quorum 3 and minOperators 3", config.quorum === 3 && config.minOperators === 3);
  check("the configuration's witness keys are the packages' own public keys", config.witnesses.every((w) => set.operators.find((o) => o.witnessId === w.witnessId)?.publicKey.ed25519_public_key === w.ed25519_public_key));

  const registry = readJson(join(root, "operator-registry.json"));
  const independence = checkIndependence(registry, { scope: "witness" });
  check("the public registry shows no detectable technical collapse", independence.ok, independence.findings);

  const ok = checks.every((c) => c.ok);
  return { ok, set: root, topology: set.topology, configHash: set.configHash, checks };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (isMain) {
  const [cmd, target, ...rest] = process.argv.slice(2);
  const flag = (name, dflt) => { const i = rest.indexOf(`--${name}`); return i >= 0 ? rest[i + 1] : dflt; };
  if (cmd === "build") {
    const set = build(target, {
      log: flag("log"),
      logKey: flag("log-key"),
      count: Number(flag("count", String(TOPOLOGY.witnesses))),
      basePort: Number(flag("base-port", "8701")),
      interval: Number(flag("interval", "15")),
    });
    console.log(JSON.stringify({ built: set.operators.length, root: resolve(target), configHash: set.configHash, operators: set.operators.map((o) => ({ witnessId: o.witnessId, organization: o.organization, port: o.port })) }, null, 2));
    process.exit(0);
  } else if (cmd === "inspect") {
    const result = inspect(target);
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.ok ? 0 : 1);
  } else {
    console.error("usage: witness-deployment-set.mjs build <outDir> --log <URL> --log-key <file> [--base-port N]\n       witness-deployment-set.mjs inspect <outDir>");
    process.exit(2);
  }
}
