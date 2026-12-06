/*
 * Consolidated remediation — I13-AUD-05 (High) regression control for lemma FORM.
 *
 * The audit showed that `not (Ex ... SessionKey(..sk..)@i & KU(sk)@i)` (and the fs/hybrid variants that pin KU to
 * the SAME timepoint as the protocol action) is vacuous: a protocol-rule node and an adversary-deduction node can
 * never be the same node, so Tamarin "verifies" it even for a model that publishes the key
 * (formal/pqxdh/controls/ku-same-timepoint.spthy). I3 replaced those claims with ProVerif attacker queries and
 * non-vacuity witnesses; the superseded Tamarin models still contain the old lemmas as history.
 *
 * This test makes the form itself a regression: any lemma under formal/ in which a K/KU fact and a non-adversary
 * action fact share one timepoint variable fails, except in the explicitly listed superseded/control files (whose
 * results must never be reported as proofs). A NEW file using the form — in any formal tree — fails here.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const FORMAL = path.join(ROOT, "formal");

/** Superseded (history, never to be cited as proofs) and the deliberate control. */
const KNOWN = new Set([
  "formal/pqxdh/sentient-pqxdh-tamarin.spthy",
  "formal/pqxdh/sentient-pqxdh-tamarin-core.spthy",
  "formal/pqxdh/sentient-pqxdh-tamarin-fs.spthy",
  "formal/pqxdh/sentient-pqxdh-tamarin-hybrid.spthy",
  "formal/pqxdh/scenario/core.part",
  "formal/pqxdh/scenario/fs.part",
  "formal/pqxdh/scenario/hybrid.part",
  "formal/pqxdh/diagnostics/failed-full-v1.spthy",
  "formal/pqxdh/controls/ku-same-timepoint.spthy",
]);

function walk(dir, out = []) {
  for (const name of readdirSync(dir)) {
    const p = path.join(dir, name);
    if (statSync(p).isDirectory()) { if (name !== "out" && name !== "node_modules") walk(p, out); }
    else if (/\.(spthy|part)$/.test(name)) out.push(p);
  }
  return out;
}

/** Lemma bodies: the first quoted formula after each `lemma name:` header. */
function lemmas(text) {
  const out = [];
  for (const m of text.matchAll(/lemma\s+([A-Za-z0-9_]+)[^:]*:\s*(?:all-traces|exists-trace)?\s*"([^"]*)"/g)) out.push({ name: m[1], body: m[2] });
  return out;
}

/** A lemma pins an adversary-knowledge fact and a protocol action to the same timepoint variable. */
export function sameTimepointKnowledge(body) {
  const facts = [...body.matchAll(/([A-Za-z][A-Za-z0-9_]*)\s*\([^()]*(?:\([^()]*\)[^()]*)*\)\s*@\s*#?([A-Za-z][A-Za-z0-9_]*)/g)]
    .map((m) => ({ fact: m[1], at: m[2] }));
  const knowledgeAt = new Set(facts.filter((f) => f.fact === "KU" || f.fact === "K").map((f) => f.at));
  return facts.some((f) => f.fact !== "KU" && f.fact !== "K" && knowledgeAt.has(f.at));
}

test("I13-AUD-05: no lemma outside the superseded/control set pins K/KU to a protocol action's timepoint", () => {
  const offenders = [];
  const knownSeen = [];
  for (const file of walk(FORMAL)) {
    const rel = path.relative(ROOT, file).split(path.sep).join("/");
    for (const l of lemmas(readFileSync(file, "utf8"))) {
      if (!sameTimepointKnowledge(l.body)) continue;
      if (KNOWN.has(rel)) knownSeen.push(`${rel}:${l.name}`);
      else offenders.push(`${rel}:${l.name}`);
    }
  }
  assert.deepEqual(offenders, [], "vacuous same-timepoint secrecy form used in a non-superseded model");
  // The detector must still see the forms it exists to catch (not vacuous itself).
  assert.ok(knownSeen.some((s) => s.startsWith("formal/pqxdh/controls/ku-same-timepoint.spthy:freebuff_form_secrecy")), JSON.stringify(knownSeen));
  assert.ok(knownSeen.some((s) => s.includes("tamarin-fs.spthy")), "fs variant (j<i & KU@i) not recognised");
  assert.ok(knownSeen.some((s) => s.includes("tamarin-hybrid.spthy")), "hybrid variant not recognised");
});

test("detector controls: the standard form and exists-trace reachability are not flagged; the vacuous forms are", () => {
  assert.equal(sameTimepointKnowledge("All k #i. SessionKey(k)@i ==> not (Ex #j. K(k)@j)"), false);
  assert.equal(sameTimepointKnowledge("Ex k #i #j. SessionKey(k)@i & K(k)@j"), false);
  assert.equal(sameTimepointKnowledge("not (Ex k #i. SessionKey(k)@i & KU(k)@i)"), true);
  assert.equal(sameTimepointKnowledge("not (Ex A B sk #i #j. SessionKey(A,B,sk)@i & RevealAfter(A,DA)@j & j<i & KU(sk)@i)"), true);
  assert.equal(sameTimepointKnowledge("not (Ex A B sk #i. SessionKey(A,B,sk) @ #i & KU(sk) @ #i)"), true);
});
