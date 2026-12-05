#!/usr/bin/env node
// Category E — OPERATOR BACKUP AND AUTHENTICATED RESTORATION (SMAX-015 restore drills, SMAX-013 custody).
//
//   node tools/operator-backup-restore.mjs backup <operatorDir> --kind witness|authority|configuration --out <file> [--include-private] [--key <secret.json>]
//   node tools/operator-backup-restore.mjs verify <archive.json>
//   node tools/operator-backup-restore.mjs currentness <archive.json>
//   node tools/operator-backup-restore.mjs restore <archive.json> --into <dir> [--require-current <size:root|seq:id>] [--require-revoked <id>]
//   node tools/operator-backup-restore.mjs scenarios <tmpRoot>
//
// WHAT THIS IS
//   A backup is a signed, digest-manifested copy of an operator's persistent state. Verification recomputes every
//   digest and checks the hybrid signature, so a tampered or truncated archive is refused rather than restored. The
//   archive also carries the state's CURRENTNESS (the checkpoint's size and root for a witness, the committed
//   sequence and checkpoint id for the authority), because an authentic old backup is not current state: `restore
//   --require-current` refuses it, and `--require-revoked` refuses an archive that predates a revocation.
//
// WHAT THIS IS NOT
//   A backup of the message database, and never a way to reuse an old position. Restoring an old archive into a
//   running witness or authority is exactly what those services' own monotonic rules refuse; this tool only makes
//   the refusal happen BEFORE an operator wires the old state back in.
//
// PRIVATE MATERIAL
//   Excluded by default (`*.SECRET.json`, `*.seed`) and listed in `privateExcluded`. A state-only backup restores
//   state but not signing ability, which is the safer default: it cannot be used to impersonate the operator. A full
//   backup needs `--include-private`, and the resulting archive IS a private key holder.
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { createHash, randomBytes } from "node:crypto";
import { basename, dirname, join, relative, resolve, sep } from "node:path";
import { pathToFileURL } from "node:url";
import { signHybrid, signingKeysFromSeeds, toB64, fromB64, verifyHybrid } from "../dist/business/core.js";

export const BACKUP_SCHEMA = "sentient-operator-backup-v1";
export const BACKUP_CONTEXT = "sentient-operator-backup-v1";

const PRIVATE_PATTERNS = [/\.SECRET\.json$/, /\.seed$/, /^backup-key\.SECRET\.json$/];

const sha256 = (buffer) => createHash("sha256").update(buffer).digest("hex");

function walk(dir, base = dir) {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(full, base));
    else if (entry.isFile()) out.push(relative(base, full).split(sep).join("/"));
    else out.push(`${relative(base, full).split(sep).join("/")}~symlink`);
  }
  return out.sort();
}

/** The currentness marker of a state directory. `null` means the directory carries no position at all. */
export function readCurrentness(kind, dir) {
  if (kind === "authority") {
    const file = join(dir, "state", "state.json");
    if (!existsSync(file)) return null;
    const state = JSON.parse(readFileSync(file, "utf8"));
    if (typeof state.sequence !== "number" || state.sequence < 0) return null;
    return {
      kind,
      token: `${state.sequence}:${state.checkpointId ?? state.stateDigest ?? state.chainHead}`,
      sequence: state.sequence,
      checkpointId: state.checkpointId ?? null,
      chainHead: state.chainHead ?? null,
      stateDigest: state.stateDigest ?? null,
      revoked: Array.isArray(state.revoked) ? state.revoked : [],
      witnessRoot: state.witness?.root ?? null,
      witnessSize: state.witness?.size ?? null,
    };
  }
  if (kind === "witness") {
    const file = join(dir, "checkpoint.json");
    if (!existsSync(file)) return null;
    const checkpoint = JSON.parse(readFileSync(file, "utf8"));
    const size = checkpoint.tree_size ?? checkpoint.size;
    const root = checkpoint.root_hash ?? checkpoint.root;
    if (typeof size !== "number" || typeof root !== "string") return null;
    return { kind, token: `${size}:${root}`, size, root };
  }
  return null;
}

/**
 * Compare an archived position to the position that must be current. `behind` is the only refusal the caller needs
 * to distinguish from `incomparable`: a witness size and an authority sequence are not comparable to each other.
 */
export function compareCurrentness(archived, required) {
  if (!archived) return "absent";
  if (!required) return "unrequired";
  if (!required.token || !archived.token) return "incomparable";
  if (archived.token === required.token) return "current";
  const first = Number(String(archived.token).split(":")[0]);
  const second = Number(String(required.token).split(":")[0]);
  if (!Number.isFinite(first) || !Number.isFinite(second)) return "incomparable";
  return first < second ? "behind" : first > second ? "ahead" : "conflict";
}

function keyMaterial(dir, explicitKey) {
  if (explicitKey) {
    const secret = JSON.parse(readFileSync(resolve(explicitKey), "utf8"));
    return { secret, path: resolve(explicitKey) };
  }
  const candidates = ["backup-key.SECRET.json"];
  for (const name of readdirSync(dir)) if (/^authority-key-\d+\.SECRET\.json$/.test(name)) candidates.push(name);
  candidates.push("witness.seed");
  for (const name of candidates) {
    const file = join(dir, name);
    if (!existsSync(file)) continue;
    const parsed = JSON.parse(readFileSync(file, "utf8"));
    const seed = parsed.ed25519Seed ? parsed
      : parsed.seed ? { ed25519Seed: parsed.seed, mlDsaSeed: parsed.mlDsaSeed ?? parsed.seed }
      : null;
    if (seed) return { secret: { ed25519Seed: seed.ed25519Seed, mlDsaSeed: seed.mlDsaSeed }, path: file };
  }
  const secret = {
    ed25519Seed: toB64(randomBytes(32)),
    mlDsaSeed: toB64(randomBytes(32)),
  };
  const file = join(dir, "backup-key.SECRET.json");
  writeFileSync(file, JSON.stringify(secret, null, 2) + "\n", { mode: 0o600, flag: "wx" });
  return { secret, path: file };
}

const keysOf = (secret) => signingKeysFromSeeds({ ed25519Seed: fromB64(secret.ed25519Seed), mlDsaSeed: fromB64(secret.mlDsaSeed) });

export function backup(dir, options = {}) {
  const root = resolve(dir);
  if (!statSync(root).isDirectory()) throw new Error(`not_a_directory:${root}`);
  const kind = options.kind ?? "configuration";
  const includePrivate = options.includePrivate === true;
  const currentness = readCurrentness(kind, root);
  const privateExcluded = [];
  const files = [];
  for (const rel of walk(root)) {
    if (rel.endsWith("~symlink")) { privateExcluded.push(`${rel} (symlink, not archived)`); continue; }
    const privateFile = PRIVATE_PATTERNS.some((pattern) => pattern.test(rel));
    if (privateFile && !includePrivate) { privateExcluded.push(rel); continue; }
    const data = readFileSync(join(root, rel));
    files.push({ path: rel, sha256: sha256(data), size: data.length, mode: privateFile ? 0o600 : 0o644, dataB64: data.toString("base64") });
  }
  const material = keyMaterial(root, options.key);
  const body = {
    v: BACKUP_SCHEMA,
    kind,
    operator: options.operator ?? basename(root),
    createdAt: new Date().toISOString(),
    currentness,
    includesPrivateMaterial: includePrivate,
    privateExcluded,
    files,
    signedBy: basename(material.path),
    // The verification interface in the shipped library takes the snake_case public-key fields.
    publicKey: {
      ed25519_public_key: toB64(keysOf(material.secret).ed25519PublicKey),
      ml_dsa_public_key: toB64(keysOf(material.secret).mlDsaPublicKey),
    },
  };
  const archive = { ...body, signature: signHybrid(BACKUP_CONTEXT, body, keysOf(material.secret)) };
  const out = resolve(options.out ?? `${basename(root)}.backup.json`);
  writeFileSync(out, JSON.stringify(archive) + "\n");
  return { ok: true, out, kind, files: files.length, currentness, privateExcluded, includesPrivateMaterial: includePrivate };
}

export function verifyArchive(archive) {
  const problems = [];
  if (!archive || archive.v !== BACKUP_SCHEMA) problems.push(`schema must be ${BACKUP_SCHEMA}`);
  if (!Array.isArray(archive?.files) || archive.files.length === 0) problems.push("archive holds no files");
  for (const file of archive?.files ?? []) {
    const data = Buffer.from(String(file.dataB64 ?? ""), "base64");
    if (sha256(data) !== file.sha256) problems.push(`${file.path}: digest mismatch`);
    if (data.length !== file.size) problems.push(`${file.path}: size mismatch`);
    if (file.path.includes("..") || file.path.startsWith("/")) problems.push(`${file.path}: unsafe path`);
  }
  if (!archive?.signature) problems.push("archive is unsigned");
  else {
    const body = { ...archive };
    delete body.signature;
    const verdict = verifyHybrid(BACKUP_CONTEXT, body, archive.signature, {
      ed25519_public_key: archive.publicKey?.ed25519_public_key ?? "",
      ml_dsa_public_key: archive.publicKey?.ml_dsa_public_key ?? "",
    });
    if (!verdict?.both) problems.push("archive signature does not verify");
  }
  return { ok: problems.length === 0, problems, files: archive?.files?.length ?? 0, currentness: archive?.currentness ?? null };
}

/** Restore an archive. Refuses an old position when the caller names the position that must be current. */
export function restore(archive, options = {}) {
  const verified = verifyArchive(archive);
  if (!verified.ok) return { ok: false, reason: "archive_invalid", ...verified };
  const required = options.requireCurrent ? { token: options.requireCurrent } : null;
  const comparison = compareCurrentness(archive.currentness, required);
  if (required && comparison !== "current") {
    return { ok: false, reason: "archive_not_current", comparison, archived: archive.currentness?.token ?? null, required: required.token };
  }
  if (options.requireRevoked) {
    const revoked = archive.currentness?.revoked ?? [];
    if (!Array.isArray(revoked) || !revoked.includes(options.requireRevoked)) {
      return { ok: false, reason: "archive_predates_revocation", missing: options.requireRevoked, archived: revoked };
    }
  }
  const target = resolve(options.into ?? "restored");
  const written = [];
  for (const file of archive.files) {
    const destination = join(target, file.path);
    mkdirSync(dirname(destination), { recursive: true });
    const data = Buffer.from(String(file.dataB64), "base64");
    // The digest is rechecked on the way out so nothing between verification and the write can change the bytes.
    if (sha256(data) !== file.sha256) return { ok: false, reason: "archive_invalid", problems: [`${file.path}: digest mismatch during restore`] };
    writeFileSync(destination, data);
    try { chmodSync(destination, file.mode ?? 0o600); } catch { /* windows */ }
    written.push(file.path);
  }
  return { ok: true, into: target, written, comparison, restoredCurrentness: archive.currentness };
}

// ------------------------
// The controlled scenarios. Each one is a real archive and a real restore call.
// ------------------------
export function scenarios(tmpRoot) {
  const root = resolve(tmpRoot);
  mkdirSync(root, { recursive: true });
  const steps = [];
  const record = (id, title, ok, detail) => { steps.push({ id, title, ok, detail }); };

  // An authority state with two committed positions, the second of which adds a revocation.
  const authorityDir = join(root, "authority");
  mkdirSync(join(authorityDir, "state"), { recursive: true });
  const authorityState = (sequence, revoked) => ({
    v: "sentient-restoration-authority-state-v1", rootId: "synthetic-backup-authority", keyGeneration: 1,
    revokedAt: null, sequence, stateDigest: createHash("sha256").update(`state-${sequence}`).digest("hex"),
    checkpointId: `rcp-${sequence}`, floors: { "session-freshness": sequence }, revoked,
    witness: { size: 10 + sequence, root: createHash("sha256").update(`witness-${sequence}`).digest("hex"), quorumMet: true },
    historyLength: sequence + 1, chainHead: `rcp-${sequence}`, committedAt: "2026-01-01T00:00:00Z",
  });
  writeFileSync(join(authorityDir, "authority-key-1.SECRET.json"), JSON.stringify({ id: "authority", ed25519Seed: toB64(randomBytes(32)), mlDsaSeed: toB64(randomBytes(32)) }, null, 2));
  writeFileSync(join(authorityDir, "authority.public.json"), JSON.stringify({ rootId: "synthetic-backup-authority" }, null, 2));
  writeFileSync(join(authorityDir, "state", "state.json"), JSON.stringify(authorityState(1, []), null, 2));
  writeFileSync(join(authorityDir, "state", "history.jsonl"), "{\"sequence\":1}\n");
  const historical = backup(authorityDir, { kind: "authority", out: join(root, "authority-seq1.backup.json") });
  const historicalArchive = JSON.parse(readFileSync(historical.out, "utf8"));
  writeFileSync(join(authorityDir, "state", "state.json"), JSON.stringify(authorityState(2, ["device-credential-7"]), null, 2));
  const current = backup(authorityDir, { kind: "authority", out: join(root, "authority-seq2.backup.json") });
  const currentArchive = JSON.parse(readFileSync(current.out, "utf8"));

  // 1. a current backup restores.
  const restoredCurrent = restore(currentArchive, { into: join(root, "restore", "current"), requireCurrent: currentArchive.currentness.token });
  record("backup-1", "valid current backup restores", restoredCurrent.ok && restoredCurrent.written.includes("state/state.json"), restoredCurrent);

  // 2. an authentic historical backup is refused when the current position is required.
  const restoredOld = restore(historicalArchive, { into: join(root, "restore", "old"), requireCurrent: currentArchive.currentness.token });
  record("backup-2", "authentic HISTORICAL backup refused when current is required", restoredOld.ok === false && restoredOld.reason === "archive_not_current", restoredOld);

  // 3. a state directory with no checkpoint cannot be treated as current.
  const noCheckpointDir = join(root, "config-only");
  mkdirSync(noCheckpointDir, { recursive: true });
  writeFileSync(join(noCheckpointDir, "config.json"), JSON.stringify({ quorum: 3 }, null, 2));
  const noCheckpoint = backup(noCheckpointDir, { kind: "witness", out: join(root, "no-checkpoint.backup.json") });
  const noCheckpointArchive = JSON.parse(readFileSync(noCheckpoint.out, "utf8"));
  const missing = restore(noCheckpointArchive, { into: join(root, "restore", "missing"), requireCurrent: currentArchive.currentness.token });
  record("backup-3", "missing checkpoint is never assumed current", noCheckpointArchive.currentness === null && missing.ok === false, missing);

  // 4. an archive whose bytes were changed after signing is refused.
  const tampered = JSON.parse(JSON.stringify(currentArchive));
  tampered.files[0].dataB64 = Buffer.from("tampered").toString("base64");
  const tamperedResult = restore(tampered, { into: join(root, "restore", "tampered") });
  record("backup-4", "an incorrect checkpoint (changed bytes) is refused", tamperedResult.ok === false && tamperedResult.reason === "archive_invalid", tamperedResult);

  // 5. an archive that predates a revocation cannot resurrect the revoked credential.
  const resurrect = restore(historicalArchive, { into: join(root, "restore", "revoked"), requireCurrent: historicalArchive.currentness.token, requireRevoked: "device-credential-7" });
  record("backup-5", "an archive that predates a revocation is refused", resurrect.ok === false && resurrect.reason === "archive_predates_revocation", resurrect);

  // 6. an interrupted write (truncated archive) is refused.
  const truncated = join(root, "truncated.backup.json");
  writeFileSync(truncated, JSON.stringify(currentArchive).slice(0, 120));
  let interrupted;
  try { interrupted = restore(JSON.parse(readFileSync(truncated, "utf8")), { into: join(root, "restore", "truncated") }); }
  catch (error) { interrupted = { ok: false, reason: "archive_unreadable", detail: String(error.message) }; }
  record("backup-6", "an interrupted backup (truncated archive) is refused", interrupted.ok === false, interrupted);

  // 7. a valid controlled recovery: the operator chooses the current archive explicitly, and the restored files match.
  const recovered = restore(currentArchive, { into: join(root, "restore", "recovered"), requireCurrent: currentArchive.currentness.token });
  const recoveredState = recovered.ok ? JSON.parse(readFileSync(join(root, "restore", "recovered", "state", "state.json"), "utf8")) : null;
  record("backup-7", "valid authorized recovery restores the current position", recovered.ok && recoveredState?.sequence === 2 && recoveredState.revoked.includes("device-credential-7"), { recovered, sequence: recoveredState?.sequence ?? null });

  record("backup-8", "private material is excluded from a default backup", historical.privateExcluded.includes("authority-key-1.SECRET.json") && historical.includesPrivateMaterial === false, historical.privateExcluded);

  return { ok: steps.every((step) => step.ok), steps, root };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (isMain) {
  const [cmd, target, ...rest] = process.argv.slice(2);
  const flag = (name, dflt) => { const i = rest.indexOf(`--${name}`); return i >= 0 ? rest[i + 1] : dflt; };
  const has = (name) => rest.includes(`--${name}`);
  const print = (value, code) => { console.log(JSON.stringify(value, null, 2)); process.exit(code); };
  if (cmd === "backup") {
    const result = backup(target, { kind: flag("kind", "configuration"), out: flag("out", undefined), includePrivate: has("include-private"), key: flag("key", undefined), operator: flag("operator", undefined) });
    print(result, 0);
  } else if (cmd === "verify") {
    const result = verifyArchive(JSON.parse(readFileSync(resolve(target), "utf8")));
    print(result, result.ok ? 0 : 1);
  } else if (cmd === "currentness") {
    const archive = JSON.parse(readFileSync(resolve(target), "utf8"));
    print({ currentness: archive.currentness ?? null, includesPrivateMaterial: archive.includesPrivateMaterial === true }, 0);
  } else if (cmd === "restore") {
    const result = restore(JSON.parse(readFileSync(resolve(target), "utf8")), { into: flag("into", "restored"), requireCurrent: flag("require-current", undefined), requireRevoked: flag("require-revoked", undefined) });
    print(result, result.ok ? 0 : 1);
  } else if (cmd === "scenarios") {
    const result = scenarios(target ?? join(process.cwd(), "backup-scenarios"));
    print(result, result.ok ? 0 : 1);
  } else {
    console.error("usage: operator-backup-restore.mjs backup|verify|currentness|restore|scenarios ...");
    process.exit(2);
  }
}
