#!/usr/bin/env node
/*
 * B2 requirement 4 — CONTROLLED MIXED-VERSION CONSUMER verification.
 *
 * A compatibility POLICY is not verification. This runner stages the two REAL published/candidate archives into two
 * separate throwaway prefixes outside every repository, and executes real protocol code from each against the other:
 *
 *   historical  sentient012-security-0.12.0-final-native-boundary.tgz   (the published package)
 *   current     candidate-0.13.0-category-c-integration/…-0.13.0.tgz    (the development candidate)
 *
 * Nothing here is a hand-written model of either protocol. Every byte decrypted in this file was produced by the
 * other version's shipped implementation, and every refusal is the other version's own error code.
 *
 * WHAT IT ESTABLISHES, and what it does not
 *   - It establishes package-level mixed-version behaviour: which capabilities each build actually ships, whether the
 *     WIRE protocols still interoperate, and what an old consumer actually does when handed a state row written by a
 *     newer storage schema.
 *   - It does NOT run an installed historical mobile application. `compatibility-0.13.0.json` and the Category G
 *     mixed-version matrix concern an on-device client; a Node process importing the published archive is the same
 *     protocol code, not the same application. Every claim below is scoped to the package.
 *
 * Usage
 *   node tools/mixed-version-compat.mjs \
 *     --old  D:/Sentient/npm-release/sentient012-security-0.12.0-final-native-boundary.tgz \
 *     --new  D:/Sentient/npm-release/candidate-0.13.0-category-c-integration/sentient012-security-0.13.0.tgz \
 *     --work <throwaway dir outside the repositories> \
 *     --json D:/Sentient/audit-reports/evidence-0.13.0-category-c2/logs/40-b2-mixed-version.json
 *
 * Exit code 0 only when every scenario met its expectation. Any unexpected outcome is a failure, not a warning.
 */
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";

function arg(name, fallback = null) {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : fallback;
}

const repo = path.resolve(arg("repo", path.join(path.dirname(new URL(import.meta.url).pathname).replace(/^\/([A-Za-z]:)/, "$1"), "..")));
const oldArchive = arg("old");
const newArchive = arg("new");
const expectOld = String(arg("expect-old-sha256", "")).toLowerCase();
const expectNew = String(arg("expect-new-sha256", "")).toLowerCase();
const workDir = path.resolve(arg("work", path.join(os.tmpdir(), "sentient-mixed-version-compat")));
const jsonPath = arg("json");

const sha256 = (file) => createHash("sha256").update(fs.readFileSync(file)).digest("hex");

const receipt = {
  protocol: "sentient-mixed-version-consumer-verification-v1",
  at: new Date().toISOString(),
  runtime: { node: process.version, platform: `${process.platform} ${process.arch}`, cpus: os.cpus()[0]?.model ?? "unknown" },
  archives: {},
  capabilities: {},
  scenarios: [],
  ok: false,
};

const scenario = (id, ok, detail, extra = {}) => {
  receipt.scenarios.push({ id, ok, detail, ...extra });
  return ok;
};

function die(message) {
  receipt.failure = message;
  finish(1);
}

function finish(code) {
  receipt.ok = code === 0 && receipt.scenarios.every((s) => s.ok);
  if (jsonPath) {
    fs.mkdirSync(path.dirname(jsonPath), { recursive: true });
    fs.writeFileSync(jsonPath, `${JSON.stringify(receipt, null, 2)}\n`);
  }
  const failed = receipt.scenarios.filter((s) => !s.ok);
  for (const s of receipt.scenarios) console.log(`${s.ok ? "PASS" : "FAIL"}  ${s.id}  ${s.detail}`);
  if (receipt.failure) console.log(`FAILED: ${receipt.failure}`);
  console.log(`\n${receipt.scenarios.length - failed.length}/${receipt.scenarios.length} scenarios passed${jsonPath ? ` (receipt: ${jsonPath})` : ""}`);
  process.exit(receipt.ok ? 0 : 1);
}

/* ------------------------------------------------------------------------------------------
 * 1. Verify the actual artifacts, then install each into its OWN prefix.
 * ---------------------------------------------------------------------------------------- */

for (const [label, archive, expected] of [["old", oldArchive, expectOld], ["new", newArchive, expectNew]]) {
  if (!archive) die(`--${label} <archive.tgz> is required`);
  if (!fs.existsSync(archive)) die(`${label} archive not found: ${archive}`);
  const digest = sha256(archive);
  if (expected && digest !== expected) die(`${label} archive SHA-256 ${digest} != expected ${expected}`);
  receipt.archives[label] = { path: path.resolve(archive), sha256: digest, bytes: fs.statSync(archive).size };
}

const prefixFor = (label) => path.join(workDir, label);
function install(label, archive) {
  const prefix = prefixFor(label);
  const pkgDir = path.join(prefix, "node_modules", "@sentient012", "security");
  if (fs.existsSync(pkgDir)) return pkgDir;
  fs.mkdirSync(prefix, { recursive: true });
  const result = spawnSync(
    "npm",
    ["install", "--no-save", "--no-package-lock", "--ignore-scripts", "--no-audit", "--no-fund", path.resolve(archive)],
    { cwd: prefix, encoding: "utf8", shell: true },
  );
  if (result.status !== 0) die(`${label} install failed (exit ${result.status}): ${String(result.stderr ?? "").split("\n").slice(-3).join(" ")}`);
  if (!fs.existsSync(pkgDir)) die(`${label} install produced no package directory`);
  return pkgDir;
}

fs.mkdirSync(workDir, { recursive: true });
const oldDir = install("old", oldArchive);
const newDir = install("new", newArchive);
receipt.installed = {
  old: { dir: oldDir, version: JSON.parse(fs.readFileSync(path.join(oldDir, "package.json"), "utf8")).version },
  new: { dir: newDir, version: JSON.parse(fs.readFileSync(path.join(newDir, "package.json"), "utf8")).version },
};

const mod = (dir, name) => import(pathToFileURL(path.join(dir, "dist", "experimental", `${name}.js`)).href);
// Resolved through the installed package's own position, so it works whether npm hoisted the dependency to the
// prefix root or nested it inside the package.
const noble = (dir, spec) => import(pathToFileURL(createRequire(path.join(dir, "package.json")).resolve(spec)).href);

const [NEW_R, OLD_R, NEW_ST, NEW_G, OLD_G, NEW_PG, OLD_PG] = await Promise.all([
  mod(newDir, "ratchet"), mod(oldDir, "ratchet"), mod(newDir, "ratchet-state"),
  mod(newDir, "group-sender-keys"), mod(oldDir, "group-sender-keys"),
  mod(newDir, "private-group"), mod(oldDir, "private-group"),
]);
const { x25519 } = await noble(newDir, "@noble/curves/ed25519.js");
const { randomBytes } = await noble(newDir, "@noble/hashes/utils.js");
receipt.resolvedDependencies = {
  curves: createRequire(path.join(newDir, "package.json")).resolve("@noble/curves/ed25519.js"),
  hashes: createRequire(path.join(newDir, "package.json")).resolve("@noble/hashes/utils.js"),
};

/* ------------------------------------------------------------------------------------------
 * 2. Capability matrix — measured from the installed package.json exports, not from documentation.
 * ---------------------------------------------------------------------------------------- */

const exported = (dir) => Object.keys(JSON.parse(fs.readFileSync(path.join(dir, "package.json"), "utf8")).exports || {}).sort();
const oldExports = exported(oldDir);
const newExports = exported(newDir);
const added = newExports.filter((k) => !oldExports.includes(k));
const removed = oldExports.filter((k) => !newExports.includes(k));
receipt.capabilities = { old: { count: oldExports.length, exports: oldExports }, new: { count: newExports.length, exports: newExports }, added, removed };

scenario("capability-delta", JSON.stringify(added) === JSON.stringify(["./session/checkpoint-state", "./session/ratchet-state", "./session/retention"]) && removed.length === 0,
  `0.12.0 ${oldExports.length} exports, 0.13.0 ${newExports.length}: added ${added.join(", ")}; removed ${removed.length}`);

scenario("old-lacks-capability-modules",
  ["ratchet-state", "checkpoint-state", "retention"].every((n) => !fs.existsSync(path.join(oldDir, "dist", "experimental", `${n}.js`)))
  && ["ratchet-state", "checkpoint-state", "retention"].every((n) => fs.existsSync(path.join(newDir, "dist", "experimental", `${n}.js`))),
  "the three 0.13.0 modules are absent from 0.12.0 and present in 0.13.0");

/* ------------------------------------------------------------------------------------------
 * 3. A real cross-version sentient-tr-v1 session, built from each side's own primitives.
 * ---------------------------------------------------------------------------------------- */

const ad = new TextEncoder().encode("sentient-mixed-version|ad");
const skEc = randomBytes(32);
const skPq = randomBytes(32);
const ratchetPriv = x25519.utils.randomSecretKey();
const ratchetPub = x25519.getPublicKey(ratchetPriv);

const newState0 = NEW_R.initInitiator({ skEc, skPq, ad, responderRatchetPub: ratchetPub });
const oldState0 = OLD_R.initResponder({ skEc, skPq, ad, ratchetKeyPair: { pub: ratchetPub, priv: ratchetPriv } });

scenario("session-protocol-identity", newState0.protocol === oldState0.protocol && newState0.protocol === "sentient-tr-v1",
  `both builds negotiate ${newState0.protocol}`);

const m1 = NEW_R.encrypt(newState0, "from-the-0.13.0-side");
const d1 = OLD_R.decrypt(oldState0, m1.message);
const m2 = OLD_R.encrypt(d1.state, "from-the-0.12.0-side");
const d2 = NEW_R.decrypt(m1.state, m2.message);

scenario("session-cross-version-interop", d1.plaintext === "from-the-0.13.0-side" && d2.plaintext === "from-the-0.12.0-side",
  `0.13.0→0.12.0 "${d1.plaintext}", 0.12.0→0.13.0 "${d2.plaintext}"`);

receipt.states = { newAfterReceive: m1.state.gen ?? null, oldAfterReceive: d1.state.gen ?? null };

/* ------------------------------------------------------------------------------------------
 * 4. THE KEY MIXED-VERSION RESULT — a session row in the 0.13.0 storage schema, in the hands of 0.12.0.
 *
 * 0.12.0's consumer did `JSON.parse(row)` and handed the result to the ratchet. That is exactly what is done here,
 * so the refusal below is the old consumer's real behaviour, not a test artifact.
 * ---------------------------------------------------------------------------------------- */

const envelope = NEW_ST.serializeRatchetState(d1.state);
const envelopeDoc = JSON.parse(envelope);
scenario("versioned-row-shape", envelopeDoc.schema === 2 && envelopeDoc.protocol === "sentient-tr-v1" && !!envelopeDoc.state,
  `0.13.0 writes {schema:${envelopeDoc.schema},protocol:"${envelopeDoc.protocol}",state:{…}}`);

// Control: the same state, written the way 0.12.0 itself writes it, still opens an unconsumed message.
const control = NEW_R.encrypt(m1.state, "control-for-the-bare-row");
let bareOk = null;
try {
  bareOk = OLD_R.decrypt(JSON.parse(JSON.stringify(d1.state)), control.message).plaintext;
} catch (error) {
  bareOk = `ERR ${error?.code ?? ""} ${error?.message ?? error}`;
}
scenario("legacy-bare-row-still-opens", bareOk === "control-for-the-bare-row",
  `0.12.0 with a bare schema-1 row: ${JSON.stringify(bareOk)}`);

// The envelope, on a message nobody has consumed yet: the ONLY reason to refuse is the newer storage schema.
const probe = NEW_R.encrypt(m1.state, "unconsumed");
let oldDecryptOnEnvelope;
try {
  oldDecryptOnEnvelope = { accepted: true, plaintext: OLD_R.decrypt(envelopeDoc, probe.message).plaintext };
} catch (error) {
  oldDecryptOnEnvelope = { accepted: false, name: error?.name, code: error?.code ?? null, message: error?.message ?? String(error) };
}
scenario("versioned-row-old-consumer-decrypt",
  oldDecryptOnEnvelope.accepted === false,
  oldDecryptOnEnvelope.accepted
    ? `DEFECT: 0.12.0 opened a message from a 0.13.0 envelope row: ${JSON.stringify(oldDecryptOnEnvelope.plaintext)}`
    : `0.12.0 REFUSED (${oldDecryptOnEnvelope.name} code=${oldDecryptOnEnvelope.code}): ${oldDecryptOnEnvelope.message}`);
receipt.mixedVersionRow = { envelopePrefix: envelope.slice(0, 48), oldConsumerDecrypt: oldDecryptOnEnvelope };

let oldEncryptOnEnvelope;
try {
  oldEncryptOnEnvelope = { accepted: true, nonce: OLD_R.encrypt(envelopeDoc, "should-not-happen").message.nonce };
} catch (error) {
  oldEncryptOnEnvelope = { accepted: false, name: error?.name, code: error?.code ?? null, message: error?.message ?? String(error) };
}
scenario("versioned-row-old-consumer-encrypt",
  oldEncryptOnEnvelope.accepted === false,
  oldEncryptOnEnvelope.accepted
    ? `DEFECT: 0.12.0 encrypted on a state it cannot parse (nonce ${oldEncryptOnEnvelope.nonce})`
    : `0.12.0 REFUSED to send on it (${oldEncryptOnEnvelope.name} code=${oldEncryptOnEnvelope.code})`);

// The new build reads BOTH forms — that is what makes a delayed upgrade possible at all.
const backToNew = NEW_ST.readRatchetState(JSON.stringify(d1.state));
scenario("dual-read-single-write",
  backToNew.verdict.schema === 1 && typeof backToNew.write === "string" && JSON.parse(backToNew.write).schema === 2,
  `0.13.0 reads the legacy row as schema ${backToNew.verdict.schema} and yields a schema-2 rewrite`);

/* ------------------------------------------------------------------------------------------
 * 5. Group sender keys — the private-group message path, both directions.
 * ---------------------------------------------------------------------------------------- */

const sender = { userId: "mixed-user", deviceId: "mixed-device" };
const newChain = await NEW_G.newSenderChain({ groupId: "group-epoch-7", epoch: 7, sender });
const newGroupMsg = await NEW_G.encryptGroup(newChain.own, "group-message-from-0.13.0");
const oldMember = OLD_G.acceptDistribution(newChain.distribution, sender, { groupId: "group-epoch-7", epoch: 7 });
let oldReadsNew;
try {
  oldReadsNew = OLD_G.decryptGroupSync(oldMember, newGroupMsg.message).plaintext;
} catch (error) {
  oldReadsNew = `ERR ${error?.code ?? ""} ${error?.message ?? error}`;
}

const oldChain = await OLD_G.newSenderChain({ groupId: "group-epoch-7", epoch: 7, sender });
const oldGroupMsg = await OLD_G.encryptGroup(oldChain.own, "group-message-from-0.12.0");
const newMember = NEW_G.acceptDistribution(oldChain.distribution, sender, { groupId: "group-epoch-7", epoch: 7 });
let newReadsOld;
try {
  newReadsOld = NEW_G.decryptGroupSync(newMember, oldGroupMsg.message).plaintext;
} catch (error) {
  newReadsOld = `ERR ${error?.code ?? ""} ${error?.message ?? error}`;
}

scenario("group-sender-key-cross-version",
  oldReadsNew === "group-message-from-0.13.0" && newReadsOld === "group-message-from-0.12.0",
  `0.13.0→0.12.0 "${oldReadsNew}", 0.12.0→0.13.0 "${newReadsOld}" (protocol ${NEW_G.GROUP_SK_PROTOCOL})`);

/* ------------------------------------------------------------------------------------------
 * 6. Refusals a mixed fleet must produce: an old client that is behind must not skip forward, and must not learn
 *    membership from the attempt.
 * ---------------------------------------------------------------------------------------- */

const epoch8 = await NEW_G.newSenderChain({ groupId: "group-epoch-7", epoch: 8, sender });
let aheadRefusal;
try {
  OLD_G.acceptDistribution(epoch8.distribution, sender, { groupId: "group-epoch-7", epoch: 7 });
  aheadRefusal = null;
} catch (error) {
  aheadRefusal = { code: error?.code ?? null, message: error?.message ?? String(error) };
}
scenario("old-client-refuses-epoch-ahead", aheadRefusal?.code === "wrong_chain",
  aheadRefusal ? `0.12.0 offered epoch 8 while at 7 → ${aheadRefusal.code}` : "DEFECT: 0.12.0 accepted an epoch-8 chain while at epoch 7");

const newEpoch8 = await NEW_G.newSenderChain({ groupId: "group-epoch-7", epoch: 8, sender });
const newEpoch8Msg = await NEW_G.encryptGroup(newEpoch8.own, "epoch-8-only");
let staleMessageRefusal;
try {
  OLD_G.decryptGroupSync(oldMember, newEpoch8Msg.message);
  staleMessageRefusal = null;
} catch (error) {
  staleMessageRefusal = { code: error?.code ?? null, message: error?.message ?? String(error) };
}
scenario("offline-old-client-cannot-read-new-epoch", staleMessageRefusal?.code === "wrong_chain",
  staleMessageRefusal
    ? `an epoch-7 chain cannot open an epoch-8 message: ${staleMessageRefusal.code} (no membership disclosed, no chain skipped)`
    : "DEFECT: an epoch-7 chain decrypted an epoch-8 message");

/* ------------------------------------------------------------------------------------------
 * 7. The sealed mailbox item — the outer layer a private-group post actually travels in.
 * ---------------------------------------------------------------------------------------- */

const stateKey = Buffer.from(randomBytes(32)).toString("base64");
const groupId = Buffer.from(randomBytes(16)).toString("hex");
const mailboxParams = { stateKey, groupId, keyEpoch: 3, epoch: 7, message: newGroupMsg.message, rand: (n) => randomBytes(n) };
const sealedByNew = NEW_PG.sealMailboxItem(mailboxParams);
const sealedByOld = OLD_PG.sealMailboxItem(mailboxParams);
const sameOnes = { stateKey, groupId, keyEpoch: 3, epoch: 7 };

let oldOpensNew, newOpensOld, wrongEpoch;
try { oldOpensNew = OLD_PG.openMailboxItem({ ...sameOnes, item: sealedByNew }).iteration; } catch (error) { oldOpensNew = `ERR ${error?.code ?? error}`; }
try { newOpensOld = NEW_PG.openMailboxItem({ ...sameOnes, item: sealedByOld }).iteration; } catch (error) { newOpensOld = `ERR ${error?.code ?? error}`; }
try { NEW_PG.openMailboxItem({ ...sameOnes, epoch: 8, item: sealedByNew }); wrongEpoch = null; } catch (error) { wrongEpoch = error?.code ?? String(error); }

scenario("mailbox-cross-version", oldOpensNew === 0 && newOpensOld === 0,
  `0.13.0 seal → 0.12.0 open iteration ${oldOpensNew}; 0.12.0 seal → 0.13.0 open iteration ${newOpensOld} (${NEW_PG.MAILBOX_PROTOCOL})`);
scenario("mailbox-refuses-replayed-epoch", wrongEpoch === "mailbox",
  `the same item replayed under another epoch's metadata → ${wrongEpoch}`);

/* ------------------------------------------------------------------------------------------
 * 8. Honest scope statement, recorded in the receipt so a reader cannot mistake it for on-device evidence.
 * ---------------------------------------------------------------------------------------- */

receipt.scope = {
  established: [
    "the shipped 0.12.0 protocol code and the 0.13.0 candidate protocol code interoperate on the sentient-tr-v1 session wire protocol, in both directions",
    "the sentient-group-sk-v1 sender-key message format and the sentient-pg-mailbox-v1 seal interoperate in both directions",
    "a state row in the 0.13.0 storage schema is explicitly REFUSED by the 0.12.0 build for both decrypt and encrypt, and never misinterpreted",
    "0.12.0 lacks three 0.13.0 capability modules and is told so by resolution, which is the capability-negotiation fact",
    "a 0.12.0 client behind by one epoch refuses to advance and cannot read the newer epoch",
  ],
  notEstablished: [
    "no INSTALLED historical mobile application was executed; this is the published package's protocol code in Node",
    "no on-device storage layer, native vault or platform keychain was involved",
    "the on-device client matrix (delayed upgrade, offline reconnect, stale credential, UI-level refusal) remains a Category G physical-device requirement",
  ],
};

finish(0);
