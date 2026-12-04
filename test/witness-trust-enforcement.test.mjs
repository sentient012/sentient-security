// SMAX-002 — the runtime authorization decision, as executable tests.
//
// `evaluateDirectoryTrust` says whether a head may be accepted. It does not say what that acceptance MEANS, and the
// audit's finding was exactly that gap: a deployment could pass the check with one operator's witnesses and still be
// described as independently witnessed. `enforceDirectoryTrust` is the single decision consumers branch on, and these
// tests pin the two properties that make it enforcement rather than telemetry:
//
//   1. a refusal is never turned into an allow, in either mode;
//   2. the mode is named by the caller, `witnessed` fails closed while independent operators are not enrolled, and a
//      `pinned-log` pass can never be reported as independent.
import test from "node:test";
import assert from "node:assert/strict";
import * as W from "../dist/experimental/witness.js";
import * as T from "../dist/experimental/transparency.js";
import { newDeviceSeeds, signingKeysFromSeeds, toB64 } from "../dist/business/core.js";

const keys = () => signingKeysFromSeeds(newDeviceSeeds());
const pub = (id, k, field = "witnessId") => ({ [field]: id, ed25519_public_key: toB64(k.ed25519PublicKey), ml_dsa_public_key: toB64(k.mlDsaPublicKey) });
const logKeys = keys();
const logKey = { logId: "log-1", ed25519_public_key: toB64(logKeys.ed25519PublicKey), ml_dsa_public_key: toB64(logKeys.mlDsaPublicKey) };
const witnesses = { a: keys(), b: keys(), c: keys(), d: keys() };
const roots = { r1: keys(), r2: keys() };
const now = new Date();
const later = (d) => new Date(now.getTime() + d * 86400e3).toISOString();
const sth = (size, root) => T.signTreeHead({ logId: "log-1", size, root, timestamp: now.toISOString() }, logKeys);

/** `independent`/`operator` are the only knobs these cases need. */
function config({ quorum = 2, minOperators = 2, witnessesSpec } = {}) {
  const body = {
    v: W.WITNESS_CONFIG_PROTOCOL, logId: "log-1", version: 1, prevHash: null, issuedAt: now.toISOString(), expiresAt: later(90),
    quorum, minOperators,
    witnesses: witnessesSpec ?? [
      { ...pub("a", witnesses.a), operator: "sentient", independent: false, validFrom: later(-1) },
      { ...pub("b", witnesses.b), operator: "org-b", independent: true, validFrom: later(-1) },
      { ...pub("c", witnesses.c), operator: "org-c", independent: true, validFrom: later(-1) },
    ],
    roots: { keys: [pub("r1", roots.r1, "rootId"), pub("r2", roots.r2, "rootId")], threshold: 2 },
  };
  return W.signWitnessConfig(body, [{ rootId: "r1", keys: roots.r1 }, { rootId: "r2", keys: roots.r2 }]);
}

const signedHead = (() => {
  const size = 8;
  const tree = new T.MerkleTree(Array.from({ length: size }, (_, i) => T.leafHash(`entry-${i + 1}`)));
  const next = sth(size, T.hashToHex(tree.root(size)));
  const cosignatureFor = (id) => {
    const d = W.witnessCosign({ witnessId: id, witnessKeys: witnesses[id], logKey, last: null, next, consistency: [] });
    assert.equal(d.status, "cosigned");
    return d.cosignature;
  };
  return { next, cosignatureFor };
})();

const enforce = ({ cosigners = ["a", "b"], cfg = config(), mode, over = {} } = {}) =>
  W.enforceDirectoryTrust({
    head: signedHead.next,
    cosignatures: cosigners.map((id) => signedHead.cosignatureFor(id)),
    config: cfg,
    pinnedHead: null,
    consistency: [],
    logKey,
    mode,
    now,
    ...over,
  });

test("enforcement: pinned-log mode allows a real quorum but never reports independence", () => {
  const d = enforce({ mode: "pinned-log" });
  assert.equal(d.allow, true);
  assert.equal(d.mode, "pinned-log");
  assert.equal(d.basis, "first_contact", "TOFU against the pinned log key is not a verified continuation");
  assert.equal(d.independence, "single_operator", "the supported mode must not claim independent witnesses");
  // Only b cosigned here, so exactly one independent operator counted. pinned-log does not require more; it just
  // records the fact instead of describing it as independent witnessing.
  assert.equal(d.independentOperators, 1);
  assert.deepEqual([...d.witnesses].sort(), ["a", "b"]);
});

test("enforcement: witnessed mode fails closed while independent operators are not enrolled", () => {
  // Every witness is Sentient's. The head is genuinely signed and genuinely cosigned, the quorum is really met, and
  // the stronger mode still refuses: independence is the property it is being asked to prove, and it is absent.
  const cfg = config({
    quorum: 2,
    minOperators: 1,
    witnessesSpec: [
      { ...pub("a", witnesses.a), operator: "sentient", independent: false, validFrom: later(-1) },
      { ...pub("b", witnesses.b), operator: "sentient", independent: false, validFrom: later(-1) },
      { ...pub("c", witnesses.c), operator: "sentient", independent: false, validFrom: later(-1) },
    ],
  });
  const d = enforce({ mode: "witnessed", cfg });
  assert.equal(d.allow, false);
  assert.equal(d.reason, "independence_required");
  assert.equal(d.detail.independentOperators, 0);
  assert.equal(d.detail.required, W.MIN_INDEPENDENT_OPERATORS);
  // The same configuration in the supported mode is a legitimate pass — it simply is not independent.
  const bootstrap = enforce({ mode: "pinned-log", cfg });
  assert.equal(bootstrap.allow, true);
  assert.equal(bootstrap.independence, "single_operator");
});

test("enforcement: a configuration one operator runs cannot even claim an independent quorum", () => {
  // Structural protection that predates this wrapper: quorum 2 over a single operator cannot be signed at all.
  assert.throws(() => config({
    quorum: 2,
    minOperators: 2,
    witnessesSpec: [
      { ...pub("a", witnesses.a), operator: "sentient", independent: false, validFrom: later(-1) },
      { ...pub("b", witnesses.b), operator: "sentient", independent: false, validFrom: later(-1) },
      { ...pub("c", witnesses.c), operator: "sentient", independent: false, validFrom: later(-1) },
    ],
  }), /operators_unreachable/);
});

test("enforcement: witnessed mode refuses when the quorum is met by non-independent cosigners", () => {
  // quroum 2 is met by a (sentient) and b (org-b) — only ONE independent operator actually cosigned.
  const d = enforce({ mode: "witnessed", cosigners: ["a", "b"], cfg: config({ minOperators: 1 }) });
  assert.equal(d.allow, false);
  assert.equal(d.reason, "independence_required");
  assert.equal(d.detail.independentOperators, 1, "one independent operator is not the documented floor of two");
});

/** Four witnesses on four operator strings: the shape that can actually prevent a split view. */
const fourOperators = (quorum = 3, minOperators = 3) => config({
  quorum,
  minOperators,
  witnessesSpec: [
    { ...pub("a", witnesses.a), operator: "sentient", independent: false, validFrom: later(-1) },
    { ...pub("b", witnesses.b), operator: "org-b", independent: true, validFrom: later(-1) },
    { ...pub("c", witnesses.c), operator: "org-c", independent: true, validFrom: later(-1) },
    { ...pub("d", witnesses.d), operator: "org-d", independent: true, validFrom: later(-1) },
  ],
});

test("enforcement: witnessed mode allows only with the documented independent operator floor", () => {
  const d = enforce({ mode: "witnessed", cosigners: ["b", "c", "d"], cfg: fourOperators() });
  assert.equal(d.allow, true, "b, c and d are three distinct operators marked independent");
  assert.equal(d.independence, "independent_witnesses");
  assert.ok(d.independentOperators >= W.MIN_INDEPENDENT_OPERATORS);
  assert.equal(d.preventsSplitView, true, "a 3-of-4 over three independent operators prevents a split view");
  assert.equal(d.quorumIntersection, 2);
});

test("enforcement: the quorum analysis DECIDES - a 2-of-3 that cannot prevent a split view is refused in witnessed mode", () => {
  // This is the SMAX-002 gap closed at runtime: before, this configuration was accepted as
  // "independently witnessed" even though one malicious witness plus either honest signer is a quorum,
  // so two conflicting heads can both be cosigned. `analyzeQuorumPolicy` said so; nothing acted on it.
  const cfg = config();
  const analysis = W.analyzeWitnessConfig(cfg, now);
  assert.equal(analysis.preventsEquivocation, false, "the analysis is unchanged and still truthful");

  const witnessed = enforce({ mode: "witnessed", cosigners: ["b", "c"], cfg });
  assert.equal(witnessed.allow, false, "the independent-operator floor alone is not a split-view guarantee");
  assert.equal(witnessed.reason, "quorum_policy_insufficient");
  assert.equal(witnessed.detail.witnesses, 3);
  assert.equal(witnessed.detail.quorum, 2);
  assert.equal(witnessed.detail.intersection, 1);
  assert.equal(witnessed.detail.preventsEquivocation, false);

  // `pinned-log` is unchanged: it never claimed prevention, and it must keep working.
  const pinned = enforce({ mode: "pinned-log", cosigners: ["b", "c"], cfg });
  assert.equal(pinned.allow, true);
  assert.equal(pinned.independence, "single_operator");
  assert.equal(pinned.preventsSplitView, false, "pinned-log does not inherit a prevention claim");
});

test("enforcement: three operators are not enough on their own - the quorum threshold must also intersect honestly", () => {
  // 4 witnesses, 3 operators, but quorum 2: 2q - n = 0, so no witness is guaranteed common.
  const cfg = fourOperators(2, 3);
  const d = enforce({ mode: "witnessed", cosigners: ["b", "c", "d"], cfg });
  assert.equal(d.allow, false);
  assert.equal(d.reason, "quorum_policy_insufficient");
  assert.equal(d.detail.intersection, 0);
});

test("enforcement: an unknown mode authorizes nothing", () => {
  const d = enforce({ mode: "trust-me" });
  assert.equal(d.allow, false);
  assert.equal(d.reason, "mode_invalid");
});

test("enforcement: a refusal below the wrapper stays a refusal in both modes", () => {
  const pinned = enforce({ mode: "pinned-log", cosigners: ["a"] });
  const witnessed = enforce({ mode: "witnessed", cosigners: ["a"] });
  assert.equal(pinned.allow, false);
  assert.equal(pinned.reason, "quorum_short", "an insufficient quorum is reported as such, not as independence");
  assert.equal(witnessed.allow, false);
  assert.equal(witnessed.reason, "quorum_short", "the stronger mode does not mask a real quorum failure");
});

test("enforcement: a changed identity key is refused by the evaluator, not by a caller's own comparison", () => {
  const changed = enforce({ mode: "pinned-log", over: { identityKey: "ik-new", expectedIdentityKey: "ik-pinned" } });
  assert.equal(changed.allow, false);
  assert.equal(changed.reason, "identity_changed");
  const same = enforce({ mode: "pinned-log", over: { identityKey: "ik-pinned", expectedIdentityKey: "ik-pinned" } });
  assert.equal(same.allow, true);
  // First contact presents no expectation: it is allowed and labelled, never silently treated as verified.
  const first = enforce({ mode: "pinned-log", over: { identityKey: "ik-new", expectedIdentityKey: null } });
  assert.equal(first.allow, true);
  assert.equal(first.basis, "first_contact");
});

test("enforcement: independence is counted over the witnesses that actually cosigned", () => {
  const cfg = config({
    quorum: 1,
    minOperators: 1,
    witnessesSpec: [
      { ...pub("a", witnesses.a), operator: "sentient", independent: false, validFrom: later(-1) },
      { ...pub("b", witnesses.b), operator: "org-b", independent: true, validFrom: later(-1) },
      { ...pub("c", witnesses.c), operator: "org-c", independent: true, validFrom: later(-1) },
    ],
  });
  // b and c are configured independent but were not the cosigners here: configuration alone proves nothing.
  assert.equal(W.independentOperatorCount(cfg, ["b", "c"], now), 2);
  assert.equal(W.independentOperatorCount(cfg, ["a"], now), 0);
  const d = enforce({ mode: "witnessed", cosigners: ["a"], cfg });
  assert.equal(d.allow, false);
  assert.equal(d.reason, "independence_required");
});

test("enforcement: an expired configuration is a refusal in both modes", () => {
  // The configuration itself expired a day ago; the head is current, so it is the CONFIGURATION that is refused.
  const past = new Date(now.getTime() - 30 * 86400e3);
  const expired = W.signWitnessConfig({
    v: W.WITNESS_CONFIG_PROTOCOL, logId: "log-1", version: 1, prevHash: null,
    issuedAt: past.toISOString(), expiresAt: new Date(now.getTime() - 86400e3).toISOString(),
    quorum: 2, minOperators: 2,
    witnesses: [
      { ...pub("a", witnesses.a), operator: "sentient", independent: false, validFrom: past.toISOString() },
      { ...pub("b", witnesses.b), operator: "org-b", independent: true, validFrom: past.toISOString() },
      { ...pub("c", witnesses.c), operator: "org-c", independent: true, validFrom: past.toISOString() },
    ],
    roots: { keys: [pub("r1", roots.r1, "rootId"), pub("r2", roots.r2, "rootId")], threshold: 2 },
  }, [{ rootId: "r1", keys: roots.r1 }, { rootId: "r2", keys: roots.r2 }]);
  for (const mode of ["pinned-log", "witnessed"]) {
    const d = enforce({ mode, cfg: expired });
    assert.equal(d.allow, false, `${mode} must refuse an expired configuration`);
    assert.equal(d.reason, "config_expired");
  }
});
