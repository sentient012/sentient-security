#!/usr/bin/env python3
"""Category I5 - generate the mutants of the CORRECTED group-state model.

Each mutant is pg-apply-change-v2.spthy plus EXACTLY ONE inserted rule, and the
script refuses to write a file unless its insertion anchor matched exactly once,
so a mutant can never be "the base model with a comment changed" (a silent no-op
that would make a sensitivity control look like a detected failure). This is the
same discipline as make-mutants.py, which is kept unchanged for the historical
(first) model.

    pg-apply-change-v2-mutant-noadmin.spthy  an unguarded removal by a member
    pg-apply-change-v2-mutant-ghost.spthy    an absent former member authors
    pg-apply-change-v2-mutant-stale.spthy    a change applied to an unaccepted
                                             predecessor

Usage: python make-mutants-v2.py [--check]
  --check  verify each insertion still matches exactly once; write nothing
"""
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
BASE = HERE / "pg-apply-change-v2.spthy"
ANCHOR = "/* ---------------- lemmas ---------------- */"

MUTANTS = {
    "pg-apply-change-v2-mutant-noadmin.spthy": (
        ANCHOR,
        """/* MUTATION (noadmin): a plain member performs an administrator removal
 * without holding administrator authority. applyWith() guards every removal
 * with `if (!isAdmin) throw "not_admin"`; this rule models that guard missing. */
rule MUTANT_Remove_C_by_member:
  let ch2 = h(<ch, 'remove', 'C', 'rekey'>) in
  [ St(ch, 'adm', 'mem', 'mem', 'live') ]
  --[ RemovalApplied('B', 'C'), Removed('C'), Applied(<'remove', 'C', 'rekey'>, ch, ch2), SignedChange('B') ]->
  [ St(ch2, 'adm', 'mem', 'was', 'live') ]

"""
        + ANCHOR,
    ),
    "pg-apply-change-v2-mutant-ghost.spthy": (
        ANCHOR,
        """/* MUTATION (ghost): an ABSENT FORMER MEMBER authors an accepted change.
 * This is the state the corrected model distinguishes from 'abs' ('never a
 * member'). applyWith() requires state.members[c.actor] to exist and hold a valid
 * member key; this rule models a server that accepts a change from a member it
 * has already removed, with no re-admission. */
rule MUTANT_Record_by_absent_C:
  let ch2 = h(<ch, 'record', 'C'>) in
  [ St(ch, sA, sB, 'was', 'live') ]
  --[ Applied(<'record', 'C'>, ch, ch2), SignedChange('C') ]->
  [ St(ch2, sA, sB, 'was', 'live') ]

"""
        + ANCHOR,
    ),
    "pg-apply-change-v2-mutant-stale.spthy": (
        ANCHOR,
        """/* MUTATION (stale): a change is applied against a predecessor that was never
 * an accepted state. applyWith() rejects this with `fork` (prevHash mismatch) and
 * `replay_or_rollback` (version mismatch); this rule models a client or server
 * that applies a change without checking the chain. */
rule MUTANT_Apply_against_stale_state:
  let ch2 = h(<'stale', 'rekey'>) in
  [ St(ch, 'adm', sB, sC, 'live') ]
  --[ Applied(<'rekey'>, 'stale', ch2), SignedChange('A') ]->
  [ St(ch2, 'adm', sB, sC, 'live') ]

"""
        + ANCHOR,
    ),
}


def main() -> int:
    check = "--check" in sys.argv[1:]
    base = BASE.read_text(encoding="utf-8")
    if base.count(ANCHOR) != 1:
        print(f"REFUSE: anchor appears {base.count(ANCHOR)} times in {BASE.name}")
        return 2
    failures = 0
    for name, (old, new) in MUTANTS.items():
        if base.count(old) != 1:
            print(f"REFUSE: {name}: insertion anchor matched {base.count(old)} times")
            failures += 1
            continue
        mutated = base.replace(old, new, 1)
        if mutated == base or len(mutated) <= len(base):
            print(f"REFUSE: {name}: insertion produced no growth")
            failures += 1
            continue
        if check:
            print(f"OK (check only): {name} would be written, {len(mutated)} bytes")
            continue
        (HERE / name).write_text(mutated, encoding="utf-8")
        print(f"WROTE: {name} ({len(mutated)} bytes)")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
