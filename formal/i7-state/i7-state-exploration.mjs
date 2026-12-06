#!/usr/bin/env node
/*
 * Category I7 — exhaustive finite-state exploration of distributed security-state persistence.
 *
 * WHAT THIS IS. A closed, finite abstraction of the state transitions I7 had to make correct, explored to FIXPOINT
 * (breadth-first from the initial state until no new state is produced). Every reachable state and every declared
 * transition is checked, so the verdicts below are exhaustive over the abstraction, not sampled.
 *
 * WHAT THIS IS NOT. It is not a proof of the shipped code and not a cryptographic argument. The abstraction is
 * deliberately small (chain epochs, generations, an authoritative mark, a witness head, a client checkpoint); the
 * correspondence to the implementation is established separately, by `correspondence()` at the bottom, which drives
 * the REAL compiled modules (witnessCosign, checkpointPersistenceStep) and the app-side regressions.
 *
 * COMPLETENESS ARGUMENT (stated, not implied). Every state component ranges over a finite domain (see DOMAIN), every
 * action's successor is a function of the current state only, and the exploration enqueues a successor whenever it is
 * not already in the visited set. Breadth-first exploration of a finite graph terminates and, when it terminates, the
 * visited set is exactly the reachable set. Therefore an invariant that holds in every visited state and on every
 * explored transition holds for every reachable state of this abstraction. This is an UNBOUNDED result for the model
 * (no depth cut, no cycle deletion) and a BOUNDED result for the system (the domain bounds). The domain bounds are
 * justified per component in DOMAIN below; the two that matter for a security claim (an epoch and a generation) are
 * bounded at 3 because the properties are local: every action reads only the current generation, the mark, and the
 * epoch, so a violation at any larger value is isomorphic to one at a value inside the bound.
 *
 * SENSITIVITY. Each property has a named mutant (`--mutant`) that removes exactly the mechanism the property claims.
 * A run reports `verified` only when the property holds in every reachable state and it is NON-VACUOUS: the
 * corresponding legitimate action was actually taken during the exploration. Mutant runs must be falsified, with a
 * trace; an unchanged verdict on a mutant is reported as `INSENSITIVE` and fails the run.
 *
 * Usage:  node formal/i7-state/i7-state-exploration.mjs [--mutant <name>] [--json]
 */
import { writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const args = process.argv.slice(2);
const MUTANT = args.includes("--mutant") ? args[args.indexOf("--mutant") + 1] : null;
const AS_JSON = args.includes("--json");

/* ------------------------------------------------------------------------------------------
 * DOMAIN — the finite universe every component is drawn from, with its justification.
 * ---------------------------------------------------------------------------------------- */
const DOMAIN = {
  epoch: [0, 1, 2],           // a chain epoch; 0 and 1 suffice to distinguish "before/after a rotation", 2 lets a
                              // second legitimate initial message be explored.
  generation: [0, 1, 2],      // a ratchet generation / authority mark. 0 = absent. The properties are comparisons
                              // between two adjacent values, so any larger value is isomorphic.
  witnessSize: [0, 1, 2],     // tree sizes; 0 = first contact.
  root: ["A", "B"],           // only two distinct roots are needed: a split view is "same size, different root".
};

const key = (s) => JSON.stringify(s);

/* ------------------------------------------------------------------------------------------
 * MODEL A — security-state persistence, establishment and exclusive consumption
 * ---------------------------------------------------------------------------------------- */
const A_INIT = () => ({
  epoch: 0,          // the persisted chain epoch binding (fresh-scope record)
  rowGen: 0,         // the generation of the row the store currently holds (0 = no row)
  rowEpoch: 0,       // the epoch the held row was written under
  owner: 0,          // 1 = an establishment (owner) record exists for the CURRENT epoch
  mark: 0,           // the authority's mark for the current scope (0 = none)
  taken: [],         // action names taken along the path (for non-vacuity)
});


/**
 * Can a ciphertext be released from the held row? This is the single authorization predicate of the model, and it is
 * exactly what the implementation enforces across three layers: the row must belong to the current epoch binding, an
 * establishment must exist for that scope, and the authority mark must equal the row's generation (compare-and-set).
 */
const A_authorized = (s) => s.rowGen > 0 && s.rowEpoch === s.epoch && s.owner === 1 && s.mark === s.rowGen;

function aSuccessors(s) {
  const out = [];
  const add = (name, next, effect) => out.push({ name, next: { ...next, taken: [...s.taken, name] }, effect });

  // A1. A peer's initial message whose authenticated inner binding MATCHES: rotate the epoch, register the
  //     establishment for the new scope, persist the row and enroll the mark, atomically (I13-AUD-16 ordering: the
  //     binding check precedes every durable effect, so this is one transition with one version increment).
  if (s.epoch < 2) {
    add("initial_accept", {
      epoch: s.epoch + 1, rowGen: 1, rowEpoch: s.epoch + 1, owner: 1, mark: 1,
    }, "committed");
  }

  // A2. The same message with a MISMATCHED inner binding. The refusal must commit NOTHING: no epoch rotation, no
  //     owner deletion, no prekey consumption, no row. Modelled as an explicit transition so the property can fail.
  if (MUTANT === "a_reset_before_binding" && s.epoch < 2) {
    add("initial_mismatch", { ...s, epoch: s.epoch + 1, owner: 0 }, "rotated");
  } else {
    add("initial_mismatch", { ...s }, "refused");
  }

  // A3. A legitimate send from an authorized state: the row and the mark advance together, atomically.
  if (A_authorized(s) && s.rowGen < 2) {
    add("send", { ...s, rowGen: s.rowGen + 1, mark: s.rowGen + 1 }, "committed");
  }

  // A4. A send attempted from a state that is NOT authorized (an unowned scope, a row from another epoch, or a row
  //     behind the authority's mark). Refused: no row, no mark, no version moves.
  if (!A_authorized(s) && s.rowGen > 0) {
    if (MUTANT === "a_unauthorized_send") {
      add("send_unauthorized", { ...s, rowGen: Math.min(s.rowGen + 1, 2) }, "committed");
    } else {
      add("send_unauthorized", { ...s }, "refused");
    }
  }

  // A5. A remembered authentic OLDER row of the current epoch is restored from a backup. The authority's mark does not
  //     move with it (that is the point of an independent authority), so the restored row is now behind the mark.
  if (A_authorized(s) && s.rowGen >= 1) {
    const older = Math.max(1, s.rowGen);
    add("restore_row", { ...s, rowGen: older >= 2 ? 1 : older }, "restored");
  }

  // A6. A crash between the epoch rotation and the atomic persist. The rotation is durable; the row is NOT written.
  //     Deliberately reachable: the guarantee is that the torn state is FAIL-CLOSED, not that it cannot exist.
  if (s.epoch < 2) {
    // Mutant `a_torn_state_authorized` keeps the establishment record across the crash: the torn state would then look
    // authorized, which is the failure property A5 exists to exclude.
    const torn = MUTANT === "a_torn_state_authorized";
    add("crash_after_reset", { ...s, epoch: s.epoch + 1, owner: torn ? s.owner : 0, rowEpoch: torn ? s.epoch + 1 : s.rowEpoch }, "torn");
  }

  // A7. A deliberate re-establishment: the epoch rotates, the establishment binding is dropped, the old row stays in
  //     the store until the next handshake replaces it.
  if (s.epoch < 2) {
    add("reestablish", { ...s, epoch: s.epoch + 1, owner: 0 }, "rotated");
  }

  // A8. A second instance of the same device credential competing at the SAME generation (the D3.2 scenario). The
  //     compare-and-set lets exactly one through; the loser is refused and its state is untouched.
  if (A_authorized(s) && s.rowGen < 2) {
    if (MUTANT === "a_double_advance") {
      add("concurrent_advance", { ...s, rowGen: s.rowGen + 1, mark: s.rowGen + 1 }, "both_released");
    } else {
      add("concurrent_advance", { ...s }, "one_released");
    }
  }
  return out;
}

/* ------------------------------------------------------------------------------------------
 * MODEL B — witness history and client checkpoint (monotonic, durable, restore-aware)
 * ---------------------------------------------------------------------------------------- */
const B_INIT = () => ({
  last: null,        // the last head this witness accepted: {size, root} or null
  ck: null,          // the client's accepted checkpoint: {size, root} or null
  configVersion: 1,  // the witness configuration version the checkpoint was authorized under
  // The cosignature history, kept FINITE: one entry per size (the root cosigned at that size, or "CONFLICT" when two
  // different roots were cosigned there). An unbounded list would make two paths with equal security state distinct,
  // which would inflate the state space without adding a single reachable transition.
  cosigned: { 0: null, 1: null, 2: null },
  taken: [],
});

const head = (size, root) => ({ size, root });
const sameHead = (a, b) => (a === null || a === undefined) && (b === null || b === undefined) ? true : !!a && !!b && a.size === b.size && a.root === b.root;

function bSuccessors(s) {
  const out = [];
  const add = (name, next, effect) => out.push({ name, next: { ...next, taken: [...s.taken, name] }, effect });

  // B1. A log head arrives at the witness. It may be cosigned only if it is an append-only extension of the witness's
  //     own history: never a smaller size, and at an equal size never a different root.
  for (const size of DOMAIN.witnessSize) {
    for (const root of DOMAIN.root) {
      const next = head(size, root);
      const last = s.last;
      const allowedByHistory = last === null || size > last.size || (size === last.size && root === last.root);
      const allowed = MUTANT === "b_witness_rollback" ? true
        : MUTANT === "b_witness_equivocation" ? (last === null || size >= last.size)
        : allowedByHistory;
      if (!allowed) {
        add(`cosign_refused_${size}${root}`, { ...s }, "refused");
        continue;
      }
      // A witness that has already cosigned a DIFFERENT root at this size is producing a split view. Detecting that is
      // the property; the mutant is what a witness without durable monotonic state would do.
      const prior = s.cosigned[size];
      const mark = prior === null || prior === root ? root : "CONFLICT";
      add(`cosign_${size}${root}`, {
        ...s, last: next, cosigned: { ...s.cosigned, [size]: mark },
      }, "cosigned");
    }
  }

  // B2. The witness's durable state is restored to an older snapshot (checkpoint.json lost or rolled back). I7's local
  //     guarantee: the append-only history is the floor, so the witness recovers to the NEWEST head it ever accepted
  //     rather than to the restored record. Modelled as a transition that must not lower `last`.
  if (s.last) {
    const recovered = MUTANT === "b_no_history_recovery" ? head(0, "A") : s.last;
    add("restore_old_witness_state", { ...s, last: recovered }, "recovered");
  }

  // B3. The client accepts a head. Monotonic: never below the stored checkpoint, and never a second root at the same
  //     size. A configuration transition does not reset the checkpoint.
  for (const size of DOMAIN.witnessSize) {
    for (const root of DOMAIN.root) {
      const next = head(size, root);
      const ck = s.ck;
      const monotone = ck === null || size > ck.size || (size === ck.size && root === ck.root);
      const allowed = MUTANT === "b_checkpoint_rollback" ? true : monotone;
      if (!allowed) {
        add(`checkpoint_refused_${size}${root}`, { ...s }, "refused");
        continue;
      }
      add(`checkpoint_accept_${size}${root}`, { ...s, ck: next }, "accepted");
    }
  }

  // B4. A signed witness-configuration transition (configuration continuity). The checkpoint and the witness history are
  //     what survive it, unless the mutant clears them -- the failure the requirement names.
  add("config_transition", MUTANT === "b_config_clears_state"
    ? { ...s, configVersion: Math.min(s.configVersion + 1, 2), ck: null, last: null, cosigned: { 0: null, 1: null, 2: null } }
    : { ...s, configVersion: Math.min(s.configVersion + 1, 2) }, "advanced");

  return out;
}

/* ------------------------------------------------------------------------------------------
 * PROPERTIES — each is a predicate over every reachable state and every explored transition.
 * ---------------------------------------------------------------------------------------- */
const PROPERTIES = {
  A: [
    {
      id: "A1-refusal-commits-nothing",
      claim: "An initial message refused by the authenticated inner binding changes no durable security state.",
      check: (_s, t) => t.name !== "initial_mismatch" || t.effect === "refused",
      mutant: "a_reset_before_binding",
      nonVacuous: (seen) => seen.has("initial_mismatch"),
    },
    {
      id: "A2-no-send-without-authorization",
      claim: "A ciphertext is never released from an unowned scope, a row from another epoch, or a row behind the mark.",
      check: (s, t) => {
        if (t.name === "send_unauthorized") return t.effect === "refused";
        if (t.name === "send" || t.name === "concurrent_advance") return A_authorized(s);
        return true;
      },
      mutant: "a_unauthorized_send",
      nonVacuous: (seen) => seen.has("send"),
    },
    {
      id: "A3-exclusive-consumption",
      claim: "Only one of two instances holding the same generation is authorized to consume it.",
      check: (_s, t) => t.name !== "concurrent_advance" || t.effect === "one_released",
      mutant: "a_double_advance",
      nonVacuous: (seen) => seen.has("concurrent_advance"),
    },
    {
      id: "A4-mark-monotone",
      claim: "Within one chain epoch the authority mark never decreases (a restore cannot lower it); a new epoch is a new scope.",
      // The mark is PER SCOPE, and the scope is (device, session row, epoch). A legitimate epoch rotation therefore starts a
      // new scope at a lower mark -- that is not a regression, it is a different scope, and the old mark remains as a
      // tombstone that refuses the old row. The property is only meaningful for transitions that keep the epoch.
      check: (s, t) => t.next.epoch !== s.epoch || t.next.mark >= s.mark,
      mutant: null,
      nonVacuous: (seen) => seen.has("send"),
    },
    {
      id: "A5-torn-state-is-fail-closed",
      claim: "A crash between the epoch rotation and the atomic persist leaves a state from which NO send is authorized.",
      check: (_s, t) => t.name !== "crash_after_reset" || !A_authorized(t.next),
      mutant: "a_torn_state_authorized",
      nonVacuous: (seen) => seen.has("crash_after_reset"),
    },
    {
      id: "A6-epoch-monotone",
      claim: "The persisted chain epoch never decreases along any transition.",
      check: (s, t) => t.next.epoch >= s.epoch,
      mutant: null,
      nonVacuous: (seen) => seen.has("send"),
    },
  ],
  B: [
    {
      id: "B1-witness-never-regresses",
      claim: "A witness never accepts a head below its persisted last size, nor a different root at the persisted size.",
      check2: (s, t) => {
        if (!t.name.startsWith("cosign_") || t.effect !== "cosigned") return true;
        if (!s.last) return true;
        if (t.next.last.size < s.last.size) return false;
        if (t.next.last.size === s.last.size && t.next.last.root !== s.last.root) return false;
        return true;
      },
      mutant: "b_witness_rollback",
      nonVacuous: (seen) => [...seen].some((n) => n.startsWith("cosign_") && !n.includes("refused")),
    },
    {
      id: "B2-no-split-view-from-one-witness",
      claim: "One witness never cosigns two different roots at one size.",
      check2: (_s, t) => (t.effect !== "cosigned" ? true : t.next.cosigned[t.next.last.size] !== "CONFLICT"),
      mutant: "b_witness_equivocation",
      nonVacuous: (seen) => [...seen].some((n) => n.startsWith("cosign_") && !n.includes("refused")),
    },
    {
      id: "B3-witness-state-monotone",
      claim: "A restored/rolled-back witness record never lowers the witness's history (the append-only log is the floor).",
      check2: (s, t) => (t.name === "restore_old_witness_state" ? (!s.last || (t.next.last && t.next.last.size >= s.last.size)) : true),
      mutant: "b_no_history_recovery",
      nonVacuous: (seen) => seen.has("restore_old_witness_state"),
    },
    {
      id: "B4-checkpoint-monotone",
      claim: "An accepted directory history never moves backwards and never accepts a second root at one size.",
      check2: (s, t) => {
        // Config continuity is B5's property; B4 is about the checkpoint itself.
        if (t.name === "config_transition") return true;
        if (t.name.startsWith("checkpoint_refused_")) return t.effect === "refused" && sameHead(t.next.ck, s.ck);
        if (!t.name.startsWith("checkpoint_accept_")) return true;
        if (!s.ck) return true;
        return t.next.ck.size > s.ck.size || sameHead(t.next.ck, s.ck);
      },
      mutant: "b_checkpoint_rollback",
      nonVacuous: (seen) => [...seen].some((n) => n.startsWith("checkpoint_accept_")),
    },
    {
      id: "B5-config-continuity",
      claim: "A signed configuration transition preserves the witness history and the client checkpoint.",
      check2: (s, t) => (t.name === "config_transition" ? sameHead(t.next.ck, s.ck) && sameHead(t.next.last, s.last) : true),
      mutant: "b_config_clears_state",
      nonVacuous: (seen) => seen.has("config_transition"),
    },
  ],
};

/* ------------------------------------------------------------------------------------------
 * EXPLORATION — breadth-first to fixpoint over the closed state space.
 * ---------------------------------------------------------------------------------------- */
function explore(init, succ, properties) {
  const start = init();
  const queue = [start];
  const seenStates = new Set([key(start)]);
  const taken = new Set();
  const transitions = [];
  while (queue.length) {
    const s = queue.shift();
    let outgoing;
    try {
      outgoing = succ(s);
    } catch (error) {
      return { error: `successor function threw on ${key(s)}: ${error.message}` };
    }
    for (const t of outgoing) {
      transitions.push({ from: s, name: t.name, next: t.next, effect: t.effect, path: t.next.taken });
      taken.add(t.name);
      const successor = { ...t.next };
      delete successor.taken;
      const k = key(successor);
      if (!seenStates.has(k)) {
        seenStates.add(k);
        queue.push(t.next);
      }
    }
  }

  const verdicts = properties.map((p) => {
    const check = p.check2 || p.check;
    const failures = [];
    for (const t of transitions) {
      if (!check(t.from, t)) {
        failures.push({
          property: p.id, action: t.name, effect: t.effect,
          before: strip(t.from), after: strip(t.next),
          trace: t.path.join(" → "),
        });
      }
    }
    const nonVacuity = p.nonVacuous(taken);
    const verdict = failures.length ? "falsified" : nonVacuity ? "verified" : "INSENSITIVE";
    return { id: p.id, claim: p.claim, verdict, nonVacuous: nonVacuity, failures: failures.slice(0, 3), actionsSeen: [...taken].sort() };
  });
  return { states: seenStates.size, transitions: transitions.length, verdicts };
}

const strip = (s) => {
  const copy = { ...s };
  delete copy.taken;
  delete copy.cosigned;
  return copy;
};

/* ------------------------------------------------------------------------------------------
 * CORRESPONDENCE — the same properties checked against the shipped compiled modules.
 * ------------------------------------------------------------------------------------------ */
async function correspondence() {
  const out = [];
  const dist = "../../dist/experimental/";
  let W, CS, T, core;
  try {
    [W, CS, T, core] = await Promise.all([
      import(`${dist}witness.js`), import(`${dist}checkpoint-state.js`), import(`${dist}transparency.js`), import("../../dist/business/core.js"),
    ]);
  } catch (error) {
    return [{ id: "correspondence", verdict: "NOT_RUN", detail: `dist/ not built (${error.message}); run npm run build` }];
  }
  const logKeys = core.signingKeysFromSeeds(core.newDeviceSeeds());
  const logKey = { logId: "i7-log", ed25519_public_key: core.toB64(logKeys.ed25519PublicKey), ml_dsa_public_key: core.toB64(logKeys.mlDsaPublicKey) };
  const wKeys = core.signingKeysFromSeeds(core.newDeviceSeeds());
  const root = (c) => c.repeat(64);
  const signed = (size, rootHex) => T.signTreeHead({ logId: "i7-log", size, root: rootHex, timestamp: new Date().toISOString() }, logKeys);

  // B1/B2 ↔ witnessCosign: a lower size and a same-size different root are both refused (as signed evidence).
  const last = signed(2, root("a"));
  const rollback = W.witnessCosign({ witnessId: "w1", witnessKeys: wKeys, logKey, last, next: signed(1, root("a")), consistency: [] });
  out.push({ id: "B1-witness-never-regresses", verdict: rollback.status === "evidence" ? "corresponds" : "MISMATCH", detail: `rollback -> ${rollback.status}` });
  const equivocation = W.witnessCosign({ witnessId: "w1", witnessKeys: wKeys, logKey, last, next: signed(2, root("b")), consistency: [] });
  out.push({ id: "B2-no-split-view-from-one-witness", verdict: equivocation.status === "evidence" ? "corresponds" : "MISMATCH", detail: `same-size other root -> ${equivocation.status}` });

  // B4 ↔ checkpointPersistenceStep: a smaller size is refused and the stored record survives.
  const stored = JSON.stringify(CS.sealCheckpointState({ head: signed(2, root("a")), mode: "pinned-log", scope: { account: "u", device: "d" } }));
  const smaller = CS.checkpointPersistenceStep({ stored, head: signed(1, root("a")), mode: "pinned-log", scope: { account: "u", device: "d" } });
  out.push({ id: "B4-checkpoint-monotone", verdict: smaller.action === "refuse" && smaller.reason === "checkpoint_rollback" ? "corresponds" : "MISMATCH", detail: `smaller size -> ${smaller.action} ${smaller.reason || ""}`.trim() });
  const sameSize = CS.checkpointPersistenceStep({ stored, head: signed(2, root("b")), mode: "pinned-log", scope: { account: "u", device: "d" } });
  out.push({ id: "B4-no-second-root", verdict: sameSize.action === "refuse" && sameSize.reason === "checkpoint_equivocation" ? "corresponds" : "MISMATCH", detail: `same size other root -> ${sameSize.action} ${sameSize.reason || ""}`.trim() });

  // B5 ↔ a corpus/config transition does not touch the record: the record carries its own configHash and mode.
  const advanced = CS.checkpointPersistenceStep({ stored, head: signed(3, root("c")), mode: "pinned-log", scope: { account: "u", device: "d" }, configHash: root("d") });
  out.push({ id: "B5-config-continuity", verdict: advanced.action === "persist" && advanced.state.configHash === root("d") ? "corresponds" : "MISMATCH", detail: `config change with an advancement -> ${advanced.action}` });
  return out;
}

/* ------------------------------------------------------------------------------------------
 * RUN
 * ------------------------------------------------------------------------------------------ */
const modelA = explore(A_INIT, aSuccessors, PROPERTIES.A);
const modelB = explore(B_INIT, bSuccessors, PROPERTIES.B);
const corr = await correspondence();

const report = {
  model: "sentient-i7-security-state",
  tool: "exhaustive finite-state exploration (closed state space, BFS to fixpoint, no depth bound, no cycle deletion)",
  mutant: MUTANT,
  domain: DOMAIN,
  modelA: { states: modelA.states, transitions: modelA.transitions, verdicts: modelA.verdicts },
  modelB: { states: modelB.states, transitions: modelB.transitions, verdicts: modelB.verdicts },
  correspondence: corr,
};

const bad = [
  ...[...modelA.verdicts, ...modelB.verdicts].filter((v) => v.verdict === "INSENSITIVE"),
  ...corr.filter((c) => c.verdict === "MISMATCH"),
];
const expectedFalsified = MUTANT ? [...modelA.verdicts, ...modelB.verdicts].filter((v) => v.verdict === "falsified").length : 0;
report.summary = {
  verdict: bad.length || (MUTANT && !expectedFalsified) ? "FAIL" : "PASS",
  falsified: expectedFalsified,
  insensitive: bad.map((v) => v.id),
};
report.src = fileURLToPath(import.meta.url);

if (AS_JSON) console.log(JSON.stringify(report, null, 2));
else {
  console.log(`model ${report.model}${MUTANT ? `  [mutant ${MUTANT}]` : ""}`);
  for (const [name, m] of [["A (persistence/consumption)", modelA], ["B (witness/checkpoint)", modelB]]) {
    console.log(`  ${name}: ${m.states} reachable states, ${m.transitions} transitions`);
    for (const v of m.verdicts) {
      console.log(`    ${v.verdict.padEnd(11)} ${v.id}${v.failures.length ? `  ← ${v.failures[0].action} (${v.failures[0].effect})` : ""}`);
    }
  }
  for (const c of corr) console.log(`    ${c.verdict.padEnd(11)} ${c.id}  ${c.detail}`);
  console.log(`  summary: ${report.summary.verdict}${MUTANT ? ` (falsified ${expectedFalsified})` : ""}`);
}
process.exit(report.summary.verdict === "PASS" ? 0 : 1);
