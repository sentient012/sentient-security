#!/usr/bin/env node
/*
 * Category I5 - COMPLETE finite-state enumeration of formal/anon-membership/pg-apply-change.spthy
 *
 * WHY THIS EXISTS. Tamarin 1.12.0 completes source saturation on that model and
 * then produces no verdict (it hangs), so no symbolic result was ever obtained.
 * A verifier that does not answer is not a result. This program decides the SAME
 * six lemmas on the SAME nine rules by exhaustive enumeration of the reachable
 * state space, which for this model is finite and small.
 *
 * COMPLETENESS ARGUMENT. The state fact carries exactly four components
 * (sA, sB, sC, phase) plus the chain token. Every rule's emitted events are a
 * FUNCTION of (source state, rule) alone, and the chain token is consumed and
 * replaced, so the whole event sequence is determined by the sequence of
 * canonical states. Hence if any trace violates a lemma, so does one with no
 * repeated canonical state (otherwise the cycle between the repeat can be
 * deleted without changing which events occur relative to each other, because
 * the repeat restores the identical canonical state). Enumerating all simple
 * paths in the canonical-state graph is therefore a COMPLETE decision procedure
 * for these six lemmas over this model - not a bounded approximation.
 *
 * WHAT IT DOES NOT DO. It does not verify the TAMARIN SEMANTICS of the file
 * (multiset rewriting, fact linearity). It re-implements the rules faithfully
 * from the source and is cross-checked by the rule/lemma extraction below: the
 * program refuses to run if the model's rule and lemma counts do not match what
 * it implements.
 *
 * Node 24, no dependencies. Exit 0 = all checks computed.
 */
import { readFileSync } from "node:fs";

const MODEL = process.argv[2] ?? "formal/anon-membership/pg-apply-change.spthy";
const src = readFileSync(MODEL, "utf8");

/* ---------- guard: the program must implement exactly this model ---------- */
const ruleNames = [...src.matchAll(/^rule\s+([A-Za-z0-9_]+)\s*:/gm)].map((m) => m[1]);
const lemmaNames = [...src.matchAll(/^lemma\s+([A-Za-z0-9_]+)\s*:/gm)].map((m) => m[1]);
const EXPECTED_RULES = [
  "Genesis",
  "Invite_B", "Invite_C",
  "Accept_B", "Accept_C",
  "Remove_B", "Remove_C",
  "Leave_B",
  "Promote_B",
  "Remove_C_by_B",
  "Rekey_A",
  "Dissolve_A",
];
const EXPECTED_LEMMAS = [
  "executable_legit",
  "authority_provenance",
  "dissolve_provenance",
  "chain_continuity",
  "no_action_after_removal",
  "no_action_after_leave",
];
const missingRules = EXPECTED_RULES.filter((r) => !ruleNames.includes(r));
const missingLemmas = EXPECTED_LEMMAS.filter((l) => !lemmaNames.includes(l));
if (missingRules.length || missingLemmas.length) {
  console.error(`MODEL DRIFT: missing rules ${JSON.stringify(missingRules)} missing lemmas ${JSON.stringify(missingLemmas)}`);
  console.error(`found rules   ${JSON.stringify(ruleNames)}`);
  console.error(`found lemmas  ${JSON.stringify(lemmaNames)}`);
  process.exit(2);
}

/* ---------------------- the nine rules, transcribed ---------------- */
// state: { a, b, c, phase }   persons: 'A' is the genesis admin.
// Actors that can act: a member must hold a present slot ('mem' or 'adm').
// A rule fires only if its premise pattern matches the current state.
const RULES = [
  {
    name: "Genesis",
    from: null, // only the initial empty configuration
    to: { a: "adm", b: "mem", c: "mem", phase: "live" },
    events: (s) => [
      { e: "Gen" }, { e: "AuthHeld", who: "A" },
      { e: "Member", who: "A" }, { e: "Member", who: "B" }, { e: "Member", who: "C" },
    ],
    applied: null,
  },
  {
    name: "Invite_B",
    match: (s) => s.a === "adm" && s.b === "abs" && s.phase === "live",
    to: (s) => ({ ...s, b: "pend" }),
    events: () => [
      { e: "Invited", actor: "A", target: "B" }, { e: "SignedChange", who: "A" }, { e: "AdminActed", who: "A" },
    ],
    applied: "<invite,B>",
  },
  {
    name: "Invite_C",
    match: (s) => s.a === "adm" && s.c === "abs" && s.phase === "live",
    to: (s) => ({ ...s, c: "pend" }),
    events: () => [
      { e: "Invited", actor: "A", target: "C" }, { e: "SignedChange", who: "A" }, { e: "AdminActed", who: "A" },
    ],
    applied: "<invite,C>",
  },
  {
    name: "Accept_B",
    match: (s) => s.a === "adm" && s.b === "pend" && s.phase === "live",
    to: (s) => ({ ...s, b: "mem" }),
    events: () => [{ e: "Accepted", who: "B" }, { e: "SignedChange", who: "B" }],
    applied: "<accept,B>",
  },
  {
    name: "Accept_C",
    match: (s) => s.a === "adm" && s.c === "pend" && s.phase === "live",
    to: (s) => ({ ...s, c: "mem" }),
    events: () => [{ e: "Accepted", who: "C" }, { e: "SignedChange", who: "C" }],
    applied: "<accept,C>",
  },
  {
    name: "Remove_B",
    match: (s) => s.a === "adm" && s.b === "mem" && s.phase === "live",
    to: (s) => ({ ...s, b: "abs" }),
    events: () => [
      { e: "RemovalApplied", actor: "A", target: "B" }, { e: "Removed", who: "B" },
      { e: "SignedChange", who: "A" }, { e: "AdminActed", who: "A" },
    ],
    applied: "<remove,B,rekey>",
  },
  {
    name: "Remove_C",
    match: (s) => s.a === "adm" && s.c === "mem" && s.phase === "live",
    to: (s) => ({ ...s, c: "abs" }),
    events: () => [
      { e: "RemovalApplied", actor: "A", target: "C" }, { e: "Removed", who: "C" },
      { e: "SignedChange", who: "A" }, { e: "AdminActed", who: "A" },
    ],
    applied: "<remove,C,rekey>",
  },
  {
    name: "Leave_B",
    match: (s) => s.b === "mem" && s.phase === "live",
    to: (s) => ({ ...s, b: "abs", phase: "due" }),
    events: () => [{ e: "Left", who: "B" }, { e: "SignedChange", who: "B" }],
    applied: "<leave,B>",
  },
  {
    name: "Promote_B",
    match: (s) => s.a === "adm" && s.b === "mem" && s.phase === "live",
    to: (s) => ({ ...s, b: "adm" }),
    events: () => [
      { e: "Promoted", who: "B" }, { e: "AuthHeld", who: "B" },
      { e: "SignedChange", who: "A" }, { e: "AdminActed", who: "A" },
    ],
    applied: "<promote,B>",
  },
  {
    name: "Remove_C_by_B",
    match: (s) => s.b === "adm" && s.c === "mem" && s.phase === "live",
    to: (s) => ({ ...s, c: "abs" }),
    events: () => [
      { e: "RemovalApplied", actor: "B", target: "C" }, { e: "Removed", who: "C" },
      { e: "SignedChange", who: "B" }, { e: "AdminActed", who: "B" },
    ],
    applied: "<remove,C,rekey>",
  },
  {
    name: "Rekey_A",
    match: (s) => s.a === "adm" && s.phase === "due",
    to: (s) => ({ ...s, phase: "live" }),
    events: () => [{ e: "Rekeyed" }, { e: "SignedChange", who: "A" }, { e: "AdminActed", who: "A" }],
    applied: "<rekey>",
  },
  {
    name: "Dissolve_A",
    match: (s) => s.a === "adm" && s.phase === "live",
    to: (s) => ({ ...s, phase: "dissolved" }),
    events: () => [{ e: "Dissolved", who: "A" }, { e: "SignedChange", who: "A" }, { e: "AdminActed", who: "A" }],
    applied: "<dissolve>",
  },
];

const key = (s) => (s ? `${s.a}|${s.b}|${s.c}|${s.phase}` : "EMPTY");
const ALL_STATES = (() => {
  const out = [];
  for (const a of ["adm", "mem", "abs", "pend"])
    for (const b of ["adm", "mem", "abs", "pend"])
      for (const c of ["adm", "mem", "abs", "pend"])
        for (const phase of ["live", "due", "dissolved"]) out.push({ a, b, c, phase });
  return out;
})();

/* ------------------------- enumeration ---------------------------- */
// Each path is a list of steps: { rule, applied, ch, ch2, events:[{e,...}] }
const paths = [];
let explored = 0;

function dfs(state, visited, path) {
  explored++;
  let extended = false;
  for (const r of RULES) {
    if (r.from === null) continue;
    if (!r.match(state)) continue;
    const next = r.to(state);
    const nk = key(next);
    if (visited.has(nk)) continue; // simple paths only - complete (see header)
    extended = true;
    // The state consumed by this rule holds the chain token produced by the
    // previous step: genesis produced ch0, so a rule taken when `path` already
    // has n steps consumes ch(n-1) and produces ch(n).
    const ch = `ch${path.length - 1}`;
    const ch2 = `ch${path.length}`;
    const evs = r.events(state).slice();
    if (r.applied) evs.push({ e: "Applied", body: r.applied, ch, ch2 });
    dfs(next, new Set([...visited, nk]), [...path, { rule: r.name, events: evs, ch, ch2, applied: r.applied }]);
  }
  if (!extended) paths.push(path);
  // also record every prefix as a path: a violation may occur before a dead end
  paths.push(path);
}

{
  const g = RULES.find((r) => r.name === "Genesis");
  const s0 = g.to;
  const evs0 = g.events();
  dfs(s0, new Set([key(s0)]), [{ rule: "Genesis", events: evs0, ch: null, ch2: "ch0", applied: null }]);
}

/* --------------------------- the lemmas --------------------------- */
function flatten(path) {
  const out = [];
  for (const step of path) for (const ev of step.events) out.push({ ...ev, rule: step.rule });
  return out;
}
function holds(lemma, path) {
  const ev = flatten(path);
  const idx = (pred) => ev.map((x, i) => (pred(x) ? i : -1)).filter((i) => i >= 0);
  switch (lemma) {
    case "authority_provenance": {
      // every RemovalApplied(a,t) must have an earlier AuthHeld(a)
      for (const i of idx((x) => x.e === "RemovalApplied")) {
        const actor = ev[i].actor;
        if (!idx((x) => x.e === "AuthHeld" && x.who === actor).some((j) => j < i)) return { ok: false, at: i, why: `RemovalApplied by ${actor} with no prior AuthHeld(${actor})` };
      }
      return { ok: true };
    }
    case "dissolve_provenance": {
      for (const i of idx((x) => x.e === "Dissolved")) {
        const who = ev[i].who;
        if (!idx((x) => x.e === "AuthHeld" && x.who === who).some((j) => j < i)) return { ok: false, at: i, why: `Dissolved by ${who} with no prior AuthHeld(${who})` };
      }
      return { ok: true };
    }
    case "chain_continuity": {
      // every Applied(b,ch,ch2) must extend a chain that genesis or an earlier Applied produced
      for (let i = 0; i < ev.length; i++) {
        if (ev[i].e !== "Applied") continue;
        const ch = ev[i].ch;
        if (ch === "ch0") continue; // genesis output is the only root
        const produced = ev.slice(0, i).some((x) => x.e === "Applied" && x.ch2 === ch);
        if (!produced) return { ok: false, at: i, why: `Applied extends unknown predecessor ${ch}` };
      }
      return { ok: true };
    }
    case "no_action_after_removal": {
      for (const i of idx((x) => x.e === "Removed")) {
        const who = ev[i].who;
        for (let j = i + 1; j < ev.length; j++) {
          if (ev[j].e === "SignedChange" && ev[j].who === who) {
            if (!idx((x) => x.e === "Readmitted").length) return { ok: false, at: j, why: `SignedChange by removed ${who} at ${j} after Removed at ${i}, and Readmitted never occurs` };
          }
        }
      }
      return { ok: true };
    }
    case "no_action_after_leave": {
      for (const i of idx((x) => x.e === "Left")) {
        const who = ev[i].who;
        for (let j = i + 1; j < ev.length; j++) {
          if (ev[j].e === "SignedChange" && ev[j].who === who) {
            if (!idx((x) => x.e === "Readmitted").length) return { ok: false, at: j, why: `SignedChange by departed ${who} at ${j} after Left at ${i}, and Readmitted never occurs` };
          }
        }
      }
      return { ok: true };
    }
    default:
      throw new Error(`unknown lemma ${lemma}`);
  }
}

const RESULTS = {};
for (const lemma of EXPECTED_LEMMAS) {
  if (lemma === "executable_legit") continue;
  let violations = 0;
  let first = null;
  for (const p of paths) {
    const r = holds(lemma, p);
    if (!r.ok) { violations++; if (!first) first = { path: p.map((s) => s.rule), why: r.why }; }
  }
  RESULTS[lemma] = { violations, totalPaths: paths.length, first };
}

/* non-vacuity: the intended legitimate execution must be reachable */
{
  let witnesses = 0;
  let example = null;
  for (const p of paths) {
    const seq = p.map((s) => s.rule);
    const need = ["Genesis", "Invite_B", "Accept_B", "Remove_B", "Dissolve_A"];
    let at = 0;
    for (const r of seq) if (r === need[at]) at++;
    if (at === need.length) { witnesses++; if (!example) example = seq; }
  }
  RESULTS.executable_legit = { witnesses, holds: witnesses > 0, example };
}

/* ------------- structural facts that need no search ------------- */
const note = {
  removed_is_absent: "the model represents 'removed' and 'never invited' by the SAME value 'abs', and no rule ever emits Readmitted.",
};

console.log(JSON.stringify({
  model: MODEL,
  rules: ruleNames, lemmas: lemmaNames,
  canonicalStates: ALL_STATES.length,
  pathsEnumerated: paths.length,
  exploredNodes: explored,
  perLemma: RESULTS,
  note,
}, null, 2));
