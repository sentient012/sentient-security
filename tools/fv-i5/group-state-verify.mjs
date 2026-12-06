#!/usr/bin/env node
/*
 * Category I5 - decision procedure for formal/anon-membership/pg-apply-change-v2.spthy
 * (and its three mutants).
 *
 * WHY A SECOND PROGRAM. tools/fv-i5/group-state-enumerate.mjs decided the FIRST
 * model by enumerating simple paths, and its completeness argument ("a cycle
 * between two occurrences of the same canonical state can be deleted") is sound
 * only for exists-trace lemmas. For the order-dependent all-traces lemmas it is
 * NOT sound: deleting a cycle can delete the `Removed(x)` event that a violation
 * depends on, so a violating trace need not have a cycle-free counterpart. The
 * FALSIFIED verdicts it produced are still sound (a found trace is a real trace);
 * its HOLDS verdicts were not established by a sound argument. That program is
 * left untouched as historical evidence and is superseded by this one.
 *
 * THIS PROGRAM'S COMPLETENESS ARGUMENT.
 *   The lemmas are safety properties of the event trace. Every rule is a function
 *   of (canonical state, rule) for its successor state and its action facts, and
 *   the only history they depend on is:
 *       authority provenance          (AuthHeld, monotone)
 *       "x is currently removed and not yet re-admitted"   (cleared by a readmission)
 *       "B is currently departed and not yet re-admitted"  (cleared by a readmission)
 *       "an administrator invitation for x has been seen"  (monotone)
 *   Adding those booleans to the canonical state gives a FINITE product
 *   automaton - 648 canonical states x 2^8 flag vectors - whose transitions and
 *   violation conditions are exactly the model's. A violating trace exists iff a
 *   violating transition is reachable there, and breadth-first search over a
 *   finite graph decides reachability exhaustively. Hence:
 *
 *     COMPLETE for these lemmas over this transcribed model, and BOUNDED to it:
 *     it is not a Tamarin theorem, it says nothing about traces the transcription
 *     cannot express, and it says nothing about the production code except
 *     through the correspondence table in the I5 report.
 *
 *   chain_continuity is decided differently, by a TEXT check on the model: every
 *   `Applied(<...>, X, ch2)` must consume the current token `ch`. A rule that
 *   consumes a literal predecessor is exactly what the `-stale` mutant does, so
 *   the check makes the continuity claim attributable to the file text.
 *
 * The program refuses to run when the model's rule or lemma inventory does not
 * match what it implements, so a drifted model can never be reported as verified.
 *
 * Usage: node tools/fv-i5/group-state-verify.mjs [model.spthy]
 * Exit 0 = every lemma decided.
 */
import { readFileSync } from "node:fs";

const MODEL = process.argv[2] ?? "formal/anon-membership/pg-apply-change-v2.spthy";
const src = readFileSync(MODEL, "utf8");

/* ------------------------- inventory guard ------------------------- */

const ruleNames = [...src.matchAll(/^rule\s+([A-Za-z0-9_]+)\s*:/gm)].map((m) => m[1]);
const lemmaNames = [...src.matchAll(/^lemma\s+([A-Za-z0-9_]+)\s*:/gm)].map((m) => m[1]);

const BASE_RULES = [
  "Genesis",
  "Invite_B", "Invite_C",
  "Accept_B", "Accept_C",
  "Invite_B_Readmit", "Invite_C_Readmit",
  "Accept_B_Readmit", "Accept_C_Readmit",
  "Remove_B", "Remove_C", "Leave_B",
  "Promote_B", "Remove_C_by_B",
  "Rekey_A", "Dissolve_A",
];
const MUTANT_RULES = [
  "MUTANT_Remove_C_by_member",
  "MUTANT_Record_by_absent_C",
  "MUTANT_Apply_against_stale_state",
];
const BASE_LEMMAS = [
  "executable_legit",
  "executable_readmission",
  "authority_provenance",
  "dissolve_provenance",
  "chain_continuity",
  "no_action_after_removal",
  "no_action_after_leave",
  "no_authorship_while_removed",
  "no_authorship_while_departed",
  "readmission_requires_admin",
  "no_action_after_dissolve",
];
const missingRules = BASE_RULES.filter((r) => !ruleNames.includes(r));
const missingLemmas = BASE_LEMMAS.filter((l) => !lemmaNames.includes(l));
const unknownRules = ruleNames.filter((r) => !BASE_RULES.includes(r) && !MUTANT_RULES.includes(r));
if (missingRules.length || missingLemmas.length || unknownRules.length) {
  console.error(`MODEL DRIFT: missing rules ${JSON.stringify(missingRules)}`);
  console.error(`MODEL DRIFT: missing lemmas ${JSON.stringify(missingLemmas)}`);
  console.error(`MODEL DRIFT: unimplemented rules ${JSON.stringify(unknownRules)}`);
  console.error(`found rules  ${JSON.stringify(ruleNames)}`);
  console.error(`found lemmas ${JSON.stringify(lemmaNames)}`);
  process.exit(2);
}

/* ------------------- the rules, transcribed 1:1 -------------------- */
/*
 * Membership slots: 'adm' | 'mem' | 'abs' (never a member) | 'pend' (invited,
 * first admission) | 'read' (invited after a previous membership) | 'was'
 * (previously a member, now absent).
 * Phase: 'live' | 'due' (rekey due) | 'dissolved' (terminal).
 */
const R = (name, opts) => ({ name, ...opts });

const RULES = [
  R("Genesis", {
    /* genesis holds exactly ONE member: applyWith refuses ids.length !== 1 */
    to: { a: "adm", b: "abs", c: "abs", phase: "live" },
    events: () => [{ e: "Gen" }, { e: "AuthHeld", who: "A" }, { e: "Member", who: "A" }],
  }),

  /* ---- first admission ---- */
  R("Invite_B", {
    match: (s) => s.a === "adm" && s.b === "abs" && s.phase === "live",
    to: (s) => ({ ...s, b: "pend" }),
    events: () => [
      { e: "Invited", actor: "A", target: "B" }, { e: "SignedChange", who: "A" }, { e: "AdminActed", who: "A" },
    ],
    applied: "<invite,B>",
  }),
  R("Invite_C", {
    match: (s) => s.a === "adm" && s.c === "abs" && s.phase === "live",
    to: (s) => ({ ...s, c: "pend" }),
    events: () => [
      { e: "Invited", actor: "A", target: "C" }, { e: "SignedChange", who: "A" }, { e: "AdminActed", who: "A" },
    ],
    applied: "<invite,C>",
  }),
  R("Accept_B", {
    match: (s) => s.a === "adm" && s.b === "pend" && s.phase === "live",
    to: (s) => ({ ...s, b: "mem" }),
    events: () => [{ e: "Accepted", who: "B" }, { e: "SignedChange", who: "B" }],
    applied: "<accept,B>",
  }),
  R("Accept_C", {
    match: (s) => s.a === "adm" && s.c === "pend" && s.phase === "live",
    to: (s) => ({ ...s, c: "mem" }),
    events: () => [{ e: "Accepted", who: "C" }, { e: "SignedChange", who: "C" }],
    applied: "<accept,C>",
  }),

  /* ---- re-admission: the only path back in for a former member ---- */
  R("Invite_B_Readmit", {
    match: (s) => s.a === "adm" && s.b === "was" && s.phase === "live",
    to: (s) => ({ ...s, b: "read" }),
    events: () => [
      { e: "Invited", actor: "A", target: "B" }, { e: "SignedChange", who: "A" }, { e: "AdminActed", who: "A" },
    ],
    applied: "<invite,B>",
    adminInviteFor: "B",
  }),
  R("Invite_C_Readmit", {
    match: (s) => s.a === "adm" && s.c === "was" && s.phase === "live",
    to: (s) => ({ ...s, c: "read" }),
    events: () => [
      { e: "Invited", actor: "A", target: "C" }, { e: "SignedChange", who: "A" }, { e: "AdminActed", who: "A" },
    ],
    applied: "<invite,C>",
    adminInviteFor: "C",
  }),
  R("Accept_B_Readmit", {
    match: (s) => s.a === "adm" && s.b === "read" && s.phase === "live",
    to: (s) => ({ ...s, b: "mem" }),
    events: () => [
      { e: "Accepted", who: "B" }, { e: "Readmitted", who: "B" }, { e: "SignedChange", who: "B" },
    ],
    applied: "<accept,B>",
  }),
  R("Accept_C_Readmit", {
    match: (s) => s.a === "adm" && s.c === "read" && s.phase === "live",
    to: (s) => ({ ...s, c: "mem" }),
    events: () => [
      { e: "Accepted", who: "C" }, { e: "Readmitted", who: "C" }, { e: "SignedChange", who: "C" },
    ],
    applied: "<accept,C>",
  }),

  /* ---- removal and voluntary departure ---- */
  R("Remove_B", {
    match: (s) => s.a === "adm" && s.b === "mem" && s.phase === "live",
    to: (s) => ({ ...s, b: "was" }),
    events: () => [
      { e: "RemovalApplied", actor: "A", target: "B" }, { e: "Removed", who: "B" },
      { e: "SignedChange", who: "A" }, { e: "AdminActed", who: "A" },
    ],
    applied: "<remove,B,rekey>",
  }),
  R("Remove_C", {
    match: (s) => s.a === "adm" && s.c === "mem" && s.phase === "live",
    to: (s) => ({ ...s, c: "was" }),
    events: () => [
      { e: "RemovalApplied", actor: "A", target: "C" }, { e: "Removed", who: "C" },
      { e: "SignedChange", who: "A" }, { e: "AdminActed", who: "A" },
    ],
    applied: "<remove,C,rekey>",
  }),
  R("Leave_B", {
    match: (s) => s.b === "mem" && s.phase === "live",
    to: (s) => ({ ...s, b: "was", phase: "due" }),
    events: () => [{ e: "Left", who: "B" }, { e: "SignedChange", who: "B" }],
    applied: "<leave,B>",
  }),

  /* ---- authority ---- */
  R("Promote_B", {
    match: (s) => s.a === "adm" && s.b === "mem" && s.phase === "live",
    to: (s) => ({ ...s, b: "adm" }),
    events: () => [
      { e: "Promoted", who: "B" }, { e: "AuthHeld", who: "B" },
      { e: "SignedChange", who: "A" }, { e: "AdminActed", who: "A" },
    ],
    applied: "<promote,B>",
  }),
  R("Remove_C_by_B", {
    match: (s) => s.b === "adm" && s.c === "mem" && s.phase === "live",
    to: (s) => ({ ...s, c: "was" }),
    events: () => [
      { e: "RemovalApplied", actor: "B", target: "C" }, { e: "Removed", who: "C" },
      { e: "SignedChange", who: "B" }, { e: "AdminActed", who: "B" },
    ],
    applied: "<remove,C,rekey>",
  }),

  /* ---- rekey and dissolve ---- */
  R("Rekey_A", {
    match: (s) => s.a === "adm" && s.phase === "due",
    to: (s) => ({ ...s, phase: "live" }),
    events: () => [{ e: "Rekeyed" }, { e: "SignedChange", who: "A" }, { e: "AdminActed", who: "A" }],
    applied: "<rekey>",
  }),
  R("Dissolve_A", {
    match: (s) => s.a === "adm" && s.phase === "live",
    to: (s) => ({ ...s, phase: "dissolved" }),
    events: () => [{ e: "Dissolved", who: "A" }, { e: "SignedChange", who: "A" }, { e: "AdminActed", who: "A" }],
    applied: "<dissolve>",
  }),

  /* ================= mutant rules (present only in a mutant) ========= */
  R("MUTANT_Remove_C_by_member", {
    mutant: true,
    match: (s) => s.a === "adm" && s.b === "mem" && s.c === "mem" && s.phase === "live",
    to: (s) => ({ ...s, c: "was" }),
    events: () => [
      { e: "RemovalApplied", actor: "B", target: "C" }, { e: "Removed", who: "C" },
      { e: "SignedChange", who: "B" },
    ],
    applied: "<remove,C,rekey>",
  }),
  R("MUTANT_Record_by_absent_C", {
    mutant: true,
    match: (s) => s.c === "was" && s.phase === "live",
    to: (s) => ({ ...s }),
    events: () => [{ e: "SignedChange", who: "C" }],
    applied: "<record,C>",
  }),
  R("MUTANT_Apply_against_stale_state", {
    mutant: true,
    match: (s) => s.a === "adm" && s.phase === "live",
    to: (s) => ({ ...s }),
    events: () => [{ e: "SignedChange", who: "A" }],
    applied: "<rekey>",
  }),
];

const ACTIVE = RULES.filter((r) => ruleNames.includes(r.name));

/* --------------------------- flags -------------------------------- */

const flagKeys = ["authA", "authB", "pendRemB", "pendRemC", "pendLeftB", "inviteAdminB", "inviteAdminC", "spare"];
const zeroFlags = () => Object.fromEntries(flagKeys.map((k) => [k, false]));
const flagKey = (f) => flagKeys.map((k) => (f[k] ? "1" : "0")).join("");

function applyEvent(flags, rule, ev) {
  const next = { ...flags };
  if (ev.e === "AuthHeld") next[`auth${ev.who}`] = true;
  if (ev.e === "Invited" && rule.adminInviteFor) next[`inviteAdmin${rule.adminInviteFor}`] = true;
  return next;
}

/* Removal / departure / readmission are TIMEPOINT-level: two action facts emitted
   by one rule share a timepoint, so `#i < #j` cannot hold between them. A
   readmission clears a pending removal because the covering form allows
   `#k <= #j` (the change that re-admits a member is authored by that member). */
function stepFlags(flags, rule, events) {
  let next = { ...flags };
  for (const ev of events) next = applyEvent(next, rule, ev);
  const removed = new Set(events.filter((e) => e.e === "Removed").map((e) => e.who));
  const readmit = new Set(events.filter((e) => e.e === "Readmitted").map((e) => e.who));
  for (const who of ["B", "C"]) {
    let pending = flags[`pendRem${who}`] || removed.has(who);
    if (readmit.has(who)) pending = false;
    next[`pendRem${who}`] = pending;
  }
  let pendingLeft = flags.pendLeftB || events.some((e) => e.e === "Left");
  if (readmit.has("B")) pendingLeft = false;
  next.pendLeftB = pendingLeft;
  return next;
}

/* --------------- violation tests on a single transition ------------ */
function violationsFor(flags, rule, events) {
  const out = [];
  const cleared = new Set();
  for (const ev of events) {
    if (ev.e === "Readmitted") cleared.add(ev.who);
    if (ev.e === "RemovalApplied" && !flags[`auth${ev.actor}`]) {
      out.push(["authority_provenance", `RemovalApplied by ${ev.actor} with no prior AuthHeld(${ev.actor})`]);
    }
    if (ev.e === "Dissolved" && !flags[`auth${ev.who}`]) {
      out.push(["dissolve_provenance", `Dissolved by ${ev.who} with no prior AuthHeld(${ev.who})`]);
    }
    if (ev.e === "SignedChange") {
      const who = ev.who;
      if (flags[`pendRem${who}`] && !cleared.has(who)) {
        out.push(["no_authorship_while_removed", `SignedChange by ${who} after Removed(${who}) with no covering Readmitted(${who})`]);
        out.push(["no_action_after_removal", `SignedChange by ${who} after Removed(${who})`]);
      }
      if (who === "B" && flags.pendLeftB && !cleared.has(who)) {
        out.push(["no_authorship_while_departed", `SignedChange by B after Left(B) with no covering Readmitted(B)`]);
        out.push(["no_action_after_leave", `SignedChange by B after Left(B)`]);
      }
    }
    if (ev.e === "Readmitted" && !flags[`inviteAdmin${ev.who}`]) {
      out.push(["readmission_requires_admin", `Readmitted(${ev.who}) with no preceding administrator invitation`]);
    }
  }
  return out;
}

/* --------------------------- the search ---------------------------- */

const LEMMAS = [
  "authority_provenance",
  "dissolve_provenance",
  "no_action_after_removal",
  "no_action_after_leave",
  "no_authorship_while_removed",
  "no_authorship_while_departed",
  "readmission_requires_admin",
  "no_action_after_dissolve",
  "chain_continuity",
  "executable_legit",
  "executable_readmission",
];
const results = { violatingTransitions: 0, lemmas: {} };
for (const name of LEMMAS) results.lemmas[name] = { verdict: "HOLDS", witness: null, violations: 0 };

const key = (s, f) => `${s.a}|${s.b}|${s.c}|${s.phase}#${flagKey(f)}`;
const seen = new Map();
const witnessSeq = new Map();
const queue = [];
let productStates = 0;
let transitions = 0;

{
  const g = RULES.find((r) => r.name === "Genesis");
  const s0 = g.to;
  const f0 = stepFlags(zeroFlags(), g, g.events());
  const k0 = key(s0, f0);
  seen.set(k0, true);
  witnessSeq.set(k0, ["Genesis"]);
  queue.push({ state: s0, flags: f0, path: ["Genesis"] });
}

while (queue.length) {
  const { state, flags, path } = queue.shift();
  productStates++;
  for (const rule of ACTIVE) {
    if (!rule.match) continue; // Genesis has no predecessor
    if (!rule.match(state)) continue;
    const events = rule.events(state);
    transitions++;
    let violated = false;
    /* a dissolved group is terminal: no rule may fire from it */
    if (state.phase === "dissolved") {
      violated = true;
      const r = results.lemmas.no_action_after_dissolve;
      r.violations++;
      if (r.verdict === "HOLDS") {
        r.verdict = "FALSIFIED";
        r.witness = { rule: rule.name, why: `rule ${rule.name} fired from a dissolved group`, path: [...path, rule.name] };
      }
    }
    for (const [lemma, why] of violationsFor(flags, rule, events)) {
      violated = true;
      const r = results.lemmas[lemma];
      r.violations++;
      if (r.verdict === "HOLDS") {
        r.verdict = "FALSIFIED";
        r.witness = { rule: rule.name, why, path: [...path, rule.name] };
      }
    }
    if (violated) results.violatingTransitions++;
    const nextState = rule.to(state);
    const nextFlags = stepFlags(flags, rule, events);
    const nk = key(nextState, nextFlags);
    if (seen.has(nk)) continue;
    seen.set(nk, true);
    const nextPath = [...path, rule.name];
    witnessSeq.set(nk, nextPath);
    queue.push({ state: nextState, flags: nextFlags, path: nextPath });
  }
}

/* ------------- chain continuity: a TEXT check on the model ------------- */

const ruleBlocks = new Map();
{
  const marks = [...src.matchAll(/^rule\s+([A-Za-z0-9_]+)\s*:/gm)];
  marks.forEach((m, i) => {
    const end = i + 1 < marks.length ? marks[i + 1].index : src.length;
    ruleBlocks.set(m[1], src.slice(m.index, end));
  });
}
const predecessors = [];
const offenders = [];
for (const [name, block] of ruleBlocks) {
  const apps = [...block.matchAll(/Applied\(<[^>]*>,\s*([^,()]+?),\s*ch2\)/g)].map((m) => m[1].trim());
  for (const p of apps) {
    predecessors.push({ rule: name, predecessor: p });
    if (p !== "ch") offenders.push({ rule: name, predecessor: p });
  }
}
results.lemmas.chain_continuity =
  offenders.length === 0
    ? { verdict: "HOLDS", witness: null, violations: 0, method: "text: every Applied consumes the current token ch", checked: predecessors.length }
    : {
        verdict: "FALSIFIED",
        witness: { rule: offenders[0].rule, why: `Applied extends the literal predecessor ${offenders[0].predecessor}, not the current token ch` },
        violations: offenders.length,
        method: "text: every Applied must consume the current token ch",
        checked: predecessors.length,
      };

/* ------------- witnesses for the exists-trace lemmas ------------------ */

function pathHas(path, needles) {
  let at = 0;
  for (const r of path) if (r === needles[at]) at++;
  return at === needles.length;
}
let legitWitness = null;
let readmitWitness = null;
for (const [, path] of witnessSeq) {
  if (!legitWitness && pathHas(path, ["Genesis", "Invite_B", "Accept_B", "Remove_B", "Dissolve_A"])) legitWitness = path;
  if (!readmitWitness && pathHas(path, ["Genesis", "Invite_B", "Accept_B", "Remove_B", "Invite_B_Readmit", "Accept_B_Readmit"])) readmitWitness = path;
}
results.lemmas.executable_legit = { verdict: legitWitness ? "HOLDS" : "FALSIFIED", witness: legitWitness, violations: legitWitness ? 0 : 1 };
results.lemmas.executable_readmission = { verdict: readmitWitness ? "HOLDS" : "FALSIFIED", witness: readmitWitness, violations: readmitWitness ? 0 : 1 };

/* --------------------------- report ------------------------------- */

const CANON = 6 * 6 * 6 * 3;

console.log(
  JSON.stringify(
    {
      model: MODEL,
      rulesImplemented: ACTIVE.map((r) => r.name),
      rulesInModel: ruleNames,
      lemmasInModel: lemmaNames,
      stateSpace: {
        canonicalStates: CANON,
        membershipValues: ["adm", "mem", "abs", "pend", "read", "was"],
        phases: ["live", "due", "dissolved"],
        flagBits: flagKeys.length,
        productUpperBound: CANON * 2 ** flagKeys.length,
        reachableProductStates: productStates,
        transitionsExplored: transitions,
      },
      completeness: {
        argument:
          "Every rule is a function of (canonical state, rule) for its successor and its action facts. The lemmas depend only on authority provenance, the currently-pending removal/departure flags and the seen-admin-invitation flags. The product (canonical state, flag vector) is finite, so breadth-first search over it decides reachability of a violating transition exhaustively.",
        scope:
          "COMPLETE for these lemmas over THIS TRANSCRIBED MODEL (648 canonical states x 2^8 flag vectors). BOUNDED to the model: not a Tamarin theorem, not a statement about unbounded production behaviour, and not a proof about the implementation except through the correspondence table.",
        supersedes:
          "tools/fv-i5/group-state-enumerate.mjs enumerated simple paths only. Its FALSIFIED verdicts are sound; its HOLDS verdicts (authority_provenance, dissolve_provenance, chain_continuity) were not, because deleting a cycle can delete a violation's premise. This run re-decides them.",
        literal_lemma_note:
          "no_action_after_removal / no_action_after_leave (preserved verbatim from the previous model) are reported beside their covering forms no_authorship_while_removed / no_authorship_while_departed. The literal phrasing (a Readmitted anywhere in the trace) is weaker than the covering form, so HOLDS for the covering form implies the literal lemma.",
      },
      perLemma: results.lemmas,
      violatingTransitions: results.violatingTransitions,
    },
    null,
    2,
  ),
);
process.exit(0);
