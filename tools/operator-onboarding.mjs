#!/usr/bin/env node
// Category E — operator onboarding and independence validation (SMAX-009 operational privilege, SMAX-013 custody).
//
//   node tools/operator-onboarding.mjs template <out.json>
//   node tools/operator-onboarding.mjs keygen <outDir> <operatorId>
//   node tools/operator-onboarding.mjs register <manifest.json> --key <key.json> --out <registration.json>
//   node tools/operator-onboarding.mjs verify <registry.json> [--allow-local-endpoints]
//   node tools/operator-onboarding.mjs independence <registry.json> [--allow-local-endpoints] [--json]
//
// WHAT THIS IS
//   A machine-checkable registration and independence validator for the operator roles Category E exists for. A
//   registry is the public record an operator is onboarded into: public identity keys only, never private material.
//   `verify` refuses an incomplete or internally invalid registry, and `independence` refuses the technical
//   independence failures that ARE detectable (duplicate identifier, duplicate signing key, duplicate declared
//   organization, the platform operator standing in for an independent role, fewer witnesses or a weaker quorum than
//   the selected topology).
//
// WHAT THIS IS NOT
//   Two different strings in an `organization` field are not two organizations. A registry that passes says the
//   record is coherent and that no obvious technical collapse is present. It says nothing about who controls the
//   hosts, the accounts or the people, and nothing here may be reported as established organizational independence.
//   `describeIndependenceLimits()` returns that list so a report cannot quietly omit it.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import {
  signHybrid,
  verifyHybrid,
  signingKeysFromSeeds,
} from "../dist/business/core.js";
import { analyzeQuorumPolicy, meetsWitnessedActivationFloor } from "../dist/experimental/witness.js";

export const REGISTRY_SCHEMA = "sentient-operator-registry-v1";
export const REGISTRATION_CONTEXT = "sentient-operator-registration-v1";
export const CONFIG_IDENTITY_CONTEXT = "sentient-operator-configuration-v1";

export const ENVIRONMENTS = Object.freeze(["development", "staging", "production"]);

/** The selected topology. Never reduced by a caller: `independence` refuses a weaker one. */
export const WITNESS_TOPOLOGY = Object.freeze({ witnesses: 4, quorum: 3, malicious: 1 });

export const OPERATOR_ROLES = Object.freeze([
  "witness",
  "relay",
  "gateway",
  "restoration-authority",
  "franking-issuer",
  "franking-stamper",
  "franking-opener",
  "franking-administrator",
  "franking-auditor",
  "auditor",
]);

/**
 * What each role must publish. `hybrid` = an Ed25519 + ML-DSA-65 identity key (public halves only). A `gateway` also
 * publishes the X25519 key its clients encapsulate to; a franking role publishes the operational `keyId` the
 * deployment loaded, never the material.
 */
const ROLE_SPEC = Object.freeze({
  witness: { protocol: "sentient-kt-witness-v1", identity: "hybrid", mayBePlatformOperated: false },
  relay: { protocol: "sentient-oblivious-directory-v1", identity: "hybrid", mayBePlatformOperated: false },
  gateway: { protocol: "sentient-oblivious-directory-v1", identity: "hybrid", mayBePlatformOperated: true, gatewayKey: true },
  "restoration-authority": { protocol: "sentient-restoration-checkpoint-v1", identity: "hybrid", mayBePlatformOperated: false },
  "franking-issuer": { protocol: "sentient-franking-v1", identity: "hybrid", mayBePlatformOperated: true, operationalKey: true },
  "franking-stamper": { protocol: "sentient-franking-v1", identity: "hybrid", mayBePlatformOperated: true, operationalKey: true },
  "franking-opener": { protocol: "sentient-franking-v1", identity: "hybrid", mayBePlatformOperated: true, operationalKey: true },
  "franking-administrator": { protocol: "sentient-franking-v1", identity: "hybrid", mayBePlatformOperated: true, operationalKey: true },
  "franking-auditor": { protocol: "sentient-franking-v1", identity: "hybrid", mayBePlatformOperated: true, operationalKey: true },
  auditor: { protocol: "sentient-kt-witness-v1", identity: "hybrid", mayBePlatformOperated: true },
});

const B64 = /^[A-Za-z0-9+/]{20,}={0,2}$/;
const ID = /^[a-z0-9][a-z0-9._-]{2,63}$/;
const HEX64 = /^[0-9a-f]{64}$/;

const toBytes = (value, length) => {
  if (typeof value !== "string") return null;
  if (HEX64.test(value)) return Uint8Array.from(value.match(/../g), (h) => parseInt(h, 16));
  try {
    const bytes = new Uint8Array(Buffer.from(value, "base64"));
    return bytes.length === length ? bytes : null;
  } catch {
    return null;
  }
};

/** The exact body an operator signs about itself. No secrets, no private material, no mutable status. */
export function registrationBody(operator) {
  return {
    v: REGISTRY_SCHEMA,
    operatorId: operator.operatorId,
    organization: operator.organization,
    role: operator.role,
    environment: operator.environment,
    endpoint: operator.endpoint,
    protocol: operator.protocol,
    configIdentity: operator.configIdentity,
    publicKeys: {
      ed25519_public_key: operator.publicKeys?.ed25519_public_key ?? null,
      ml_dsa_public_key: operator.publicKeys?.ml_dsa_public_key ?? null,
    },
    gatewayPublicKey: operator.gatewayPublicKey ?? null,
    operationalKeyId: operator.operationalKeyId ?? null,
    notBefore: operator.notBefore ?? null,
    notAfter: operator.notAfter ?? null,
  };
}

/** Sign one operator's own registration with its own identity key. Run by the OPERATOR, not by Sentient. */
export function signRegistration(operator, keys) {
  return signHybrid(REGISTRATION_CONTEXT, registrationBody(operator), keys);
}

/** Verify an operator's self-registration. A registration that does not verify is not an onboarding. */
export function verifyRegistration(operator, now = new Date()) {
  if (!operator?.publicKeys?.ed25519_public_key || !operator?.publicKeys?.ml_dsa_public_key) {
    return { ok: false, reason: "no_public_identity" };
  }
  if (!operator.registration?.signature) return { ok: false, reason: "unsigned_registration" };
  const verified = verifyHybrid(REGISTRATION_CONTEXT, registrationBody(operator), operator.registration.signature, {
    ed25519_public_key: operator.publicKeys.ed25519_public_key,
    ml_dsa_public_key: operator.publicKeys.ml_dsa_public_key,
  });
  if (verified?.both !== true) return { ok: false, reason: "registration_signature_invalid" };
  if (operator.notAfter && Date.parse(operator.notAfter) <= now.getTime()) return { ok: false, reason: "registration_expired" };
  return { ok: true, reason: "registration_verified" };
}

/** Structural validation. Every problem is a refusal: an incomplete record is not a lower-confidence one. */
export function validateRegistry(registry, options = {}) {
  const allowLocal = options.allowLocalEndpoints === true;
  const problems = [];
  const push = (code, detail) => problems.push({ code, detail });
  if (!registry || typeof registry !== "object" || Array.isArray(registry)) {
    return { ok: false, problems: [{ code: "registry_not_object", detail: "registry must be an object" }] };
  }
  if (registry.v !== REGISTRY_SCHEMA) push("registry_schema", `v must be ${REGISTRY_SCHEMA}`);
  if (!ENVIRONMENTS.includes(registry.environment)) push("environment_unknown", String(registry.environment));
  if (!Number.isFinite(Date.parse(registry.issuedAt))) push("issued_at", "issuedAt must be a timestamp");
  if (!Array.isArray(registry.operators) || registry.operators.length === 0) {
    return { ok: false, problems: [...problems, { code: "operators_missing", detail: "operators must be a non-empty array" }] };
  }
  // The quorum block may only ever name the selected topology here.
  const q = registry.quorum ?? {};
  if (q.witnesses !== WITNESS_TOPOLOGY.witnesses || q.quorum !== WITNESS_TOPOLOGY.quorum || q.malicious !== WITNESS_TOPOLOGY.malicious) {
    push("quorum_not_selected_topology", `registry quorum must be ${JSON.stringify(WITNESS_TOPOLOGY)}`);
  }
  const ids = new Set();
  for (const [index, operator] of registry.operators.entries()) {
    const where = `operators[${index}]`;
    if (!ID.test(String(operator?.operatorId ?? ""))) push("operator_id_invalid", `${where}.operatorId`);
    if (ids.has(operator?.operatorId)) push("operator_id_duplicate", `${where}.operatorId ${operator?.operatorId} appears twice`);
    ids.add(operator?.operatorId);
    if (!ID.test(String(operator?.organization ?? ""))) push("organization_invalid", `${where}.organization`);
    const spec = ROLE_SPEC[operator?.role];
    if (!spec) push("role_invalid", `${where}.role ${String(operator?.role)}`);
    if (!ENVIRONMENTS.includes(operator?.environment)) push("operator_environment_invalid", `${where}.environment`);
    if (operator.environment !== registry.environment) push("environment_mismatch", `${where} is ${operator.environment}, registry is ${registry.environment}`);
    if (spec && operator.protocol !== spec.protocol) push("protocol_mismatch", `${where} role ${operator.role} requires ${spec.protocol}`);
    if (!operator.publicKeys || !B64.test(String(operator.publicKeys.ed25519_public_key ?? ""))) push("ed25519_public_missing", `${where}.publicKeys.ed25519_public_key`);
    if (!operator.publicKeys || !B64.test(String(operator.publicKeys.ml_dsa_public_key ?? ""))) push("ml_dsa_public_missing", `${where}.publicKeys.ml_dsa_public_key`);
    if (!HEX64.test(String(operator.configIdentity ?? ""))) push("config_identity_invalid", `${where}.configIdentity must be a sha256 hex digest`);
    if (spec?.gatewayKey) {
      const bytes = toBytes(operator.gatewayPublicKey, 32);
      if (!bytes) push("gateway_public_key_invalid", `${where}.gatewayPublicKey must be a base64 X25519 public key`);
    }
    if (spec?.operationalKey && !ID.test(String(operator.operationalKeyId ?? ""))) push("operational_key_id_invalid", `${where}.operationalKeyId`);
    // A private key, a seed or anything that looks like one in a PUBLIC registry is a refusal, not a warning.
    for (const forbidden of ["ed25519Seed", "mlDsaSeed", "secretKey", "privateKey", "seed", "credential"]) {
      if (operator[forbidden] !== undefined) push("private_material_in_registry", `${where}.${forbidden} must never appear in a public registry`);
    }
    if (!Number.isFinite(Date.parse(operator.notBefore))) push("not_before_invalid", `${where}.notBefore`);
    if (operator.notAfter != null && !Number.isFinite(Date.parse(operator.notAfter))) push("not_after_invalid", `${where}.notAfter`);
    if (operator.notAfter != null && Date.parse(operator.notAfter) <= Date.parse(operator.notBefore)) push("empty_validity_window", `${where}`);
    if (!["active", "revoked"].includes(operator.status ?? "active")) push("status_invalid", `${where}.status`);
    if ((operator.status ?? "active") === "revoked" && !Number.isFinite(Date.parse(operator.revokedAt))) {
      push("revoked_without_timestamp", `${where} is revoked but carries no revokedAt`);
    }
    const url = String(operator.endpoint ?? "");
    const localOk = allowLocal && /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?(\/|$)/.test(url);
    if (!/^https:\/\/[a-z0-9.-]+(:\d+)?(\/|$)/i.test(url) && !localOk) {
      push("endpoint_not_https", `${where}.endpoint must be https (or loopback with --allow-local-endpoints)`);
    }
    if (operator.declaresPlatformOperated === true && spec && spec.mayBePlatformOperated === false) {
      push("independent_role_platform_operated", `${where} is a ${operator.role} and may not be platform operated`);
    }
  }
  return { ok: problems.length === 0, problems };
}

/**
 * Technical independence checks. Each finding says what was actually observed, and `unverifiable` says what software
 * cannot conclude. Nothing here returns "independent": at most it returns "no detectable technical collapse".
 */
export function checkIndependence(registry, options = {}) {
  const findings = [];
  const add = (severity, code, detail) => findings.push({ severity, code, detail });
  const operators = Array.isArray(registry?.operators) ? registry.operators : [];
  // `witness` scope checks only the witness topology, for a rehearsal that exercises one operator class.
  // It is never a substitute for the full check: the reports state the scope they were run with.
  const scope = options.scope === "witness" ? "witness" : "full";

  // 1. Duplicate material across ANY two operators: a shared signing key is one operator wearing two names.
  const byEd = new Map();
  const byMl = new Map();
  const byOrg = new Map();
  const byId = new Map();
  for (const operator of operators) {
    if (operator.operatorId) {
      if (byId.has(operator.operatorId)) add("failure", "operator_id_duplicate", `${operator.operatorId} is registered more than once`);
      else byId.set(operator.operatorId, true);
    }
    for (const [map, key, label] of [[byEd, operator.publicKeys?.ed25519_public_key, "ed25519"], [byMl, operator.publicKeys?.ml_dsa_public_key, "ml_dsa"]]) {
      if (!key) continue;
      if (map.has(key)) add("failure", "duplicate_signing_key", `${operator.operatorId} and ${map.get(key)} share a ${label} identity key`);
      else map.set(key, operator.operatorId);
    }
    if (operator.organization) {
      const list = byOrg.get(operator.organization) ?? [];
      list.push(operator);
      byOrg.set(operator.organization, list);
    }
  }

  // 2. A shared credential reference: the detectable subset of "one person holds two roles".
  const byCredential = new Map();
  for (const operator of operators) {
    const ref = operator.credentialRef;
    if (!ref) continue;
    if (byCredential.has(ref)) {
      add("failure", "shared_credential_reference", `${operator.operatorId} and ${byCredential.get(ref)} both reference credential ${ref}`);
    } else byCredential.set(ref, operator.operatorId);
  }

  // 3. The platform operator may not stand in for a role that exists to be independent of it.
  for (const operator of operators) {
    const spec = ROLE_SPEC[operator.role];
    if (!spec) continue;
    if (spec.mayBePlatformOperated) continue;
    if (operator.declaresPlatformOperated === true || operator.organization === "sentient") {
      add("failure", "platform_operated_independent_role", `${operator.operatorId} (${operator.role}) is operated by the platform it must be independent of`);
    }
  }

  // 4. Witness topology: four operators, three-of-four, one malicious, and 2q - n > f.
  const witnesses = operators.filter((o) => o.role === "witness" && (o.status ?? "active") === "active");
  const witnessOrgs = new Set(witnesses.map((o) => o.organization));
  const policy = analyzeQuorumPolicy({
    witnesses: witnesses.length,
    quorum: Number(registry?.quorum?.quorum ?? 0),
    malicious: Number(registry?.quorum?.malicious ?? 0),
    operators: witnessOrgs.size,
  });
  if (witnesses.length !== WITNESS_TOPOLOGY.witnesses) {
    add("failure", "witness_count", `${witnesses.length} active witness operators; the selected topology requires ${WITNESS_TOPOLOGY.witnesses}`);
  }
  if (!policy.ok) add("failure", "quorum_policy", `${policy.reason ?? "split_view_possible"}: n=${witnesses.length} q=${registry?.quorum?.quorum} f=${registry?.quorum?.malicious} intersection=${policy.intersection}`);
  const floor = meetsWitnessedActivationFloor({ witnesses: witnesses.length, quorum: Number(registry?.quorum?.quorum ?? 0), operators: witnessOrgs.size, malicious: Number(registry?.quorum?.malicious ?? 0) });
  if (!floor.ok) add("failure", "witnessed_activation_floor", floor.reason ?? "structure");
  if (witnessOrgs.size < witnesses.length) {
    add("failure", "witness_organization_reused", `${witnesses.length} witnesses declare only ${witnessOrgs.size} distinct organization identifiers`);
  }

  if (scope === "witness") {
    const failures = findings.filter((f) => f.severity === "failure");
    return { ok: failures.length === 0, scope, findings, limits: describeIndependenceLimits() };
  }

  // 5. Relay and gateway must not be the same operator, nor the platform's own directory.
  const relay = operators.find((o) => o.role === "relay" && (o.status ?? "active") === "active");
  const gateway = operators.find((o) => o.role === "gateway" && (o.status ?? "active") === "active");
  if (!relay) add("failure", "relay_missing", "no active relay operator is registered");
  if (!gateway) add("failure", "gateway_missing", "no active gateway operator is registered");
  if (relay && gateway) {
    if (relay.operatorId === gateway.operatorId) add("failure", "relay_gateway_same_operator", `${relay.operatorId} is both relay and gateway: no privacy boundary exists`);
    if (relay.organization === gateway.organization) add("failure", "relay_gateway_same_organization", `${relay.organization} declares both the relay and the gateway`);
  }

  // 6. Restoration authority must not be the operator whose database it validates.
  const authority = operators.find((o) => o.role === "restoration-authority" && (o.status ?? "active") === "active");
  if (!authority) add("failure", "restoration_authority_missing", "no active restoration checkpoint authority is registered");
  if (authority && authority.declaresPlatformOperated === true) {
    add("failure", "restoration_authority_platform_operated", "the checkpoint authority may not run under the platform's own administration");
  }

  // 7. The franking roles that exist so that no single holder opens evidence.
  const roleMap = new Map(operators.filter((o) => (o.status ?? "active") === "active").map((o) => [o.role, o]));
  const issuer = roleMap.get("franking-issuer");
  const opener = roleMap.get("franking-opener");
  const administrator = roleMap.get("franking-administrator");
  const auditor = roleMap.get("franking-auditor");
  if (!issuer) add("failure", "franking_issuer_missing", "no active franking issuer is registered");
  if (!opener) add("failure", "franking_opener_missing", "no active franking opener is registered");
  if (issuer && opener && issuer.operatorId === opener.operatorId) add("failure", "issuer_is_opener", "one operator holds both issuing and opening authority");
  if (opener && administrator && opener.operatorId === administrator.operatorId) add("failure", "opener_is_administrator", "the administrator that rotates credentials also opens evidence");
  if (auditor && administrator && auditor.operatorId === administrator.operatorId) add("failure", "auditor_is_administrator", "the auditor holds state-changing authority");
  if (issuer?.operationalKeyId && opener?.operationalKeyId && issuer.operationalKeyId === opener.operationalKeyId) {
    add("failure", "shared_operational_key", "issuer and opener publish the same operational key id");
  }

  // 8. Revoked and expired registrations remain in the record but never count as capacity.
  for (const operator of operators) {
    if ((operator.status ?? "active") === "revoked") add("warning", "revoked_operator_present", `${operator.operatorId} (${operator.role}) is revoked and counts toward no quorum`);
    if (operator.notAfter && Date.parse(operator.notAfter) <= Date.now()) add("warning", "expired_operator_present", `${operator.operatorId} (${operator.role}) is past notAfter`);
  }

  const failures = findings.filter((f) => f.severity === "failure");
  return {
    ok: failures.length === 0,
    scope,
    findings,
    limits: describeIndependenceLimits(),
    verifiedBySoftware: [
      "distinct operator identifiers and distinct published identity keys",
      "distinct declared organization identifiers (not distinct organizations)",
      "witness count, quorum and the 2q-n>f intersection for the selected topology",
      "relay and gateway not the same operator or declared organization",
      "restoration authority not declared platform operated",
      "franking issuer/opener/administrator/auditor role collapse",
      "shared credential references where the registry exposes them",
      "no private material in the public registry",
    ],
  };
}

/** The properties no local tool can establish. Returned by `checkIndependence` so a report cannot omit them. */
export function describeIndependenceLimits() {
  return [
    "that two declared organization identifiers are two separately governed organizations",
    "that a host, cloud account or administrator is not shared despite separate endpoints",
    "that a person holding one credential is a different person from the holder of another",
    "that an operator's private key is not escrowed, copied or held by the platform",
    "that a provider's IAM actually denies the shared service credential that can bypass a role boundary",
    "that a witness is operated by a party with no commercial or personal relationship to the log operator",
  ];
}

/** Assemble a registry. It never signs: each operator signs its own block with its own key. */
export function buildRegistry({ operators, environment, issuedAt = new Date().toISOString(), quorum = WITNESS_TOPOLOGY }) {
  return { v: REGISTRY_SCHEMA, issuedAt, environment, quorum: { ...quorum }, operators };
}

/** Build the exact public registration an operator publishes, from its own identity keys. */
export function buildOperatorRecord(input, keys) {
  const record = {
    operatorId: input.operatorId,
    organization: input.organization,
    role: input.role,
    environment: input.environment,
    endpoint: input.endpoint,
    protocol: input.protocol ?? ROLE_SPEC[input.role]?.protocol,
    configIdentity: input.configIdentity,
    publicKeys: { ed25519_public_key: input.publicKeys.ed25519_public_key, ml_dsa_public_key: input.publicKeys.ml_dsa_public_key },
    ...(input.gatewayPublicKey ? { gatewayPublicKey: input.gatewayPublicKey } : {}),
    ...(input.operationalKeyId ? { operationalKeyId: input.operationalKeyId } : {}),
    notBefore: input.notBefore ?? new Date().toISOString(),
    notAfter: input.notAfter ?? null,
    status: "active",
    revokedAt: null,
    ...(input.credentialRef ? { credentialRef: input.credentialRef } : {}),
    ...(input.declaresPlatformOperated ? { declaresPlatformOperated: true } : {}),
  };
  return { ...record, registration: { signature: signRegistration(record, keys) } };
}

/* ------------------------ CLI ------------------------ */

const isMain = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;

if (isMain) {
  const [cmd, ...rest] = process.argv.slice(2);
  const flag = (name, dflt) => {
    const i = rest.indexOf(`--${name}`);
    return i >= 0 ? rest[i + 1] : dflt;
  };
  const read = (p) => JSON.parse(readFileSync(resolve(p), "utf8"));

  if (cmd === "template") {
    const out = resolve(rest[0] ?? "operator-registry.json");
    const now = new Date();
    const later = new Date(now.getTime() + 365 * 24 * 3600 * 1000);
    const operators = [];
    for (let i = 1; i <= 4; i += 1) {
      const keys = signingKeysFromSeeds({ ed25519Seed: randomBytes(32), mlDsaSeed: randomBytes(32) });
      const id = `synthetic-witness-${i}`;
      operators.push(
        buildOperatorRecord(
          {
            operatorId: id,
            organization: `synthetic-org-${String.fromCharCode(96 + i)}`,
            role: "witness",
            environment: "development",
            endpoint: `http://127.0.0.1:${8700 + i}`,
            configIdentity: randomBytes(32).toString("hex"),
            publicKeys: {
              ed25519_public_key: Buffer.from(keys.ed25519PublicKey).toString("base64"),
              ml_dsa_public_key: Buffer.from(keys.mlDsaPublicKey).toString("base64"),
            },
            notAfter: later.toISOString(),
          },
          keys,
        ),
      );
    }
    const registry = buildRegistry({ operators, environment: "development" });
    writeFileSync(out, JSON.stringify(registry, null, 2) + "\n");
    console.log(JSON.stringify({ wrote: out, operators: operators.length, schema: REGISTRY_SCHEMA, note: "synthetic identities for a controlled local rehearsal only" }, null, 2));
    process.exit(0);
  } else if (cmd === "keygen") {
    const dir = resolve(rest[0] ?? ".");
    const operatorId = rest[1] ?? "synthetic-operator";
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const seeds = { ed25519Seed: randomBytes(32), mlDsaSeed: randomBytes(32) };
    const keys = signingKeysFromSeeds(seeds);
    const secretPath = join(dir, `${operatorId}.SECRET.json`);
    if (existsSync(secretPath)) {
      console.error(`${secretPath} exists; refusing to overwrite an operator key`);
      process.exit(1);
    }
    writeFileSync(secretPath, JSON.stringify({ operatorId, ed25519Seed: Buffer.from(seeds.ed25519Seed).toString("base64"), mlDsaSeed: Buffer.from(seeds.mlDsaSeed).toString("base64") }), { mode: 0o600, flag: "wx" });
    const publicKeys = { ed25519_public_key: Buffer.from(keys.ed25519PublicKey).toString("base64"), ml_dsa_public_key: Buffer.from(keys.mlDsaPublicKey).toString("base64") };
    writeFileSync(join(dir, `${operatorId}.public.json`), JSON.stringify({ operatorId, publicKeys }, null, 2) + "\n", { mode: 0o644 });
    console.log(JSON.stringify({ operatorId, publicKeys, secret: `${operatorId}.SECRET.json (0600, never published)` }, null, 2));
    process.exit(0);
  } else if (cmd === "register") {
    const manifest = read(rest[0]);
    const keyFile = read(flag("key"));
    const keys = signingKeysFromSeeds({
      ed25519Seed: toBytes(keyFile.ed25519Seed, 32),
      mlDsaSeed: toBytes(keyFile.mlDsaSeed, 32),
    });
    const record = buildOperatorRecord(manifest, keys);
    const out = resolve(flag("out", `${manifest.operatorId}.registration.json`));
    writeFileSync(out, JSON.stringify(record, null, 2) + "\n");
    const check = verifyRegistration(record);
    console.log(JSON.stringify({ wrote: out, operatorId: record.operatorId, ...check }, null, 2));
    process.exit(check.ok ? 0 : 1);
  } else if (cmd === "verify" || cmd === "independence") {
    const registry = read(rest[0]);
    const allowLocalEndpoints = rest.includes("--allow-local-endpoints");
    const structural = validateRegistry(registry, { allowLocalEndpoints });
    const independence = checkIndependence(registry, { allowLocalEndpoints });
    const registrations = (registry.operators ?? []).map((o) => ({ operatorId: o.operatorId, ...verifyRegistration(o) }));
    const badRegistrations = registrations.filter((r) => !r.ok);
    const report = {
      schema: REGISTRY_SCHEMA,
      operators: registry.operators?.length ?? 0,
      structural,
      independence,
      registrations,
    };
    if (rest.includes("--json")) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`operators: ${report.operators}`);
      console.log(`structural: ${structural.ok ? "ok" : "REFUSED"}`);
      for (const problem of structural.problems) console.log(`  - ${problem.code}: ${problem.detail}`);
      console.log(`independence: ${independence.ok ? "no detectable technical collapse" : "REFUSED"}`);
      for (const finding of independence.findings) console.log(`  - [${finding.severity}] ${finding.code}: ${finding.detail}`);
      console.log(`registrations: ${registrations.length - badRegistrations.length}/${registrations.length} verified`);
      for (const bad of badRegistrations) console.log(`  - ${bad.operatorId}: ${bad.reason}`);
      console.log("not verifiable by software:");
      for (const limit of independence.limits) console.log(`  - ${limit}`);
    }
    process.exit(structural.ok && independence.ok && badRegistrations.length === 0 ? 0 : 1);
  } else {
    console.error(
      "usage: operator-onboarding.mjs template <out.json>\n" +
        "       operator-onboarding.mjs keygen <outDir> <operatorId>\n" +
        "       operator-onboarding.mjs register <manifest.json> --key <key.json> --out <registration.json>\n" +
        "       operator-onboarding.mjs verify|independence <registry.json> [--allow-local-endpoints] [--json]",
    );
    process.exit(2);
  }
}
