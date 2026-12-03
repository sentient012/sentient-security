// SMAX-012 — documentation claim gate.
//
// The audit found current documents asserting states the source contradicts, and the dangerous case is
// not a typo: it is a document that reads as though an unproven, disabled or externally-dependent
// property were already established. Each assertion below protects one such claim, so a later edit that
// reintroduces it fails here instead of shipping.
//
// It deliberately does not try to parse prose. It checks the specific phrases and the specific documents
// where these claims actually appeared, which is what makes the gate able to fail.
import test from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";

const root = join(import.meta.dirname, "..");
const read = (p) => readFileSync(join(root, p), "utf8");

/** Every Markdown file that states something about the CURRENT security state. */
function currentDocs(dir = root, found = []) {
  for (const entry of readdirSync(dir)) {
    if (["node_modules", "dist", "test", ".git", ".github"].includes(entry)) continue;
    const full = join(dir, entry);
    const rel = relative(root, full).split(sep).join("/");
    if (statSync(full).isDirectory()) currentDocs(full, found);
    else if (entry.endsWith(".md")) found.push(rel);
  }
  return found;
}

const docs = currentDocs();

test("no current document makes a claim the implementation cannot support", () => {
  // Each phrase is a claim this project has explicitly decided it may not make. They are checked across
  // every current Markdown file because the failure mode is a stray paragraph in a secondary doc.
  const forbidden = [
    ["Signal-equivalent", "the ratchet is custom and unreviewed, so equivalence may not be claimed"],
    ["perfect security", "no system has it"],
    ["complete anonymity", "the metadata matrix documents residual traffic analysis"],
    ["proven secure", "no formal proof or specialist assessment exists"],
    ["independently operated witnesses", "no independent witness operator is enrolled"],
    ["anonymous membership is enabled", "PGM_MEMBERSHIP_ENABLED is off by design"],
  ];
  for (const [phrase, why] of forbidden) {
    const offenders = docs.filter((file) => new RegExp(phrase.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i").test(read(file)));
    assert.deepEqual(offenders, [], `"${phrase}" may not appear in current docs: ${why}`);
  }
});

test("the ratchet claim stays qualified and the stand is not overstated", () => {
  const model = read("THREAT_MODEL.md");
  // The one thing the threat model must keep saying, because it is the parity result. Markdown emphasis sits
  // between "not" and "compatible", so match the phrase rather than the exact spacing.
  assert.match(model, /compatible with or equivalent to/i, "the SPQR non-equivalence statement is retained");
  assert.match(model, /\*\*not\*\*\s*compatible|not\s+compatible/i, "and it is stated as a negation, not a parity claim");
  // And the specification must not present a property as proven when it is only tested or argued.
  const spec = read("docs/triple-ratchet-v1.md");
  assert.match(spec, /unasserted|argued/i, "the specification keeps its per-property status markings");
  assert.doesNotMatch(spec, /\bformally verified\b/i, "no formal verification result may be claimed");
});

test("the metadata statement matches the deployed sealed path", () => {
  // The audit's SMAX-012 example: THREAT_MODEL claimed metadata protection was not provided while the
  // modern delivery path had no sender column. The corrected statement and its dated note must stay.
  const model = read("THREAT_MODEL.md");
  // The stale claim was a BULLET in the current position list. The correction note quotes it deliberately, so the
  // check is that it is no longer asserted as the current position, not that the words never appear.
  assert.doesNotMatch(model, /^- Not provided: metadata protection/m, "the stale bullet is gone from the current position");
  assert.match(model, /sealed mailbox/i, "the current sender-metadata position is stated");
  assert.match(model, /2026-12-03 — correction to the metadata statement/, "and the correction is dated");
  assert.match(model, /does \*not\* provide|not\s+anonymity/i, "and it does not overclaim anonymity");
});

test("the native vault documentation describes the record format that actually ships", () => {
  // SMAX-005 changed the on-disk record. Documentation that still describes the old
  // {kind,sealed,pub} record would misdescribe the confidentiality boundary.
  const vault = read("docs/key-vault.md");
  assert.match(vault, /snt-key-vault-record-v2/, "the v2 record is documented");
  assert.match(vault, /constant[- ]time/i, "the re-derivation comparison is documented");
  assert.match(vault, /vault_record_mismatch/, "the fail-closed error is documented");
  assert.match(vault, /migration/i, "the legacy migration is documented");
});

test("release-root continuity is never claimed", () => {
  const transition = read("docs/release-trust-transition.md");
  assert.match(transition, /not established/i, "continuity is explicitly disclaimed");
  assert.match(transition, /sentient-release-2/, "the actual signing root is named");
  // A statement signed only by the replacement root cannot prove anything about the old one.
  assert.match(transition, /signed only by `?sentient-release-2`?/i, "the limit of a replacement-signed statement is stated");
});

test("every operational document carries a date, because an operational claim decays", () => {
  const operational = docs.filter((file) => file.startsWith("docs/operations/"));
  assert.ok(operational.length >= 4, `the operational documents are present (found ${operational.join(", ")})`);
  for (const file of operational) {
    assert.match(read(file), /2026-\d\d-\d\d/, `${file} carries a date`);
  }
});

test("no current document presents an external requirement as met", () => {
  // The specific external dependencies: specialist review, independent operators, penetration test,
  // cloud/IAM assessment, physical-device verification.
  const externalDocs = docs.filter((file) => /operator|custody|trust-transition|operations\//.test(file));
  assert.ok(externalDocs.length > 0, "the operator and custody documents exist");
  for (const file of externalDocs) {
    const text = read(file);
    // Wherever independence is claimed, the document must also say it is not yet achieved.
    if (/independent operator/i.test(text)) {
      assert.match(text, /no independent operator|not (yet )?enrolled|remain(s)? outstanding|must be (an )?independent/i,
        `${file} claims independence without stating what is outstanding`);
    }
  }
});
