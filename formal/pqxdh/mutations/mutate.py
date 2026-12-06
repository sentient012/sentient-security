#!/usr/bin/env python3
"""
=============================================================================
SENTIENT PQXDH — MUTATION ENGINE  (Category I3 §11)
=============================================================================

WHY THIS FILE EXISTS
--------------------
The previous `RUN.sh` applied its eight mutations as `perl -pe` substitutions
written against SUPERSEDED model text. The current structural models contain no
`Eq(...)` premises at all, so every substitution matched ZERO times, `perl`
copied the input unchanged, and the runner went on to prove the UNMUTATED model
and report "verified". That is a false negative control: it would have been
mis-read as "no counterexample, so defence in depth".

A mutation harness must therefore PROVE that it mutated. This engine makes every
mutation a declared, checked operation and refuses to emit anything unless all
of the following hold:

  1. the target rule exists in the model,
  2. the target text occurs EXACTLY the declared number of times IN THAT RULE,
  3. the target text occurs ZERO times outside that rule (so the wrong rule can
     never be modified),
  4. the replacement is not a no-op (output differs from input),
  5. every other rule in the file is byte-identical after the mutation,
  6. the theory name matches the declared expectation.

Any violation raises MutationError and the run aborts. An unchanged model can
never be handed to a verifier as a mutation.

Usage (library):
    from mutate import Mutator, MutationError
    m = Mutator(open(model).read(), expect_theory="SentientPQXDH")
    mutated = m.apply(rule="Resp", find="...", replace="...", expect=1)

Usage (CLI, used by run.sh):
    mutate.py --spec spec.json --outdir DIR [--only ID ...]
prints one JSON object per mutation on stdout.
=============================================================================
"""

import hashlib
import json
import os
import re
import sys


class MutationError(Exception):
    """Raised when a mutation cannot be proven to have applied as intended."""

    def __init__(self, code, detail):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


# Boundaries that terminate a rule block. A rule block must run to the next
# rule/lemma/restriction/equivariance/end, so a replacement inside "rule Resp"
# can never leak into a lemma or into the next rule.
_BOUNDARY = re.compile(
    r"^(?:"
    r"rule\s+([A-Za-z0-9_]+)\s*:"
    r"|lemma\s+([A-Za-z0-9_]+)\s*:"
    r"|restriction\s+([A-Za-z0-9_]+)\s*:"
    r"|equivariance\s+([A-Za-z0-9_]+)"
    r"|end\b"
    r")",
    re.M,
)

_THEORY = re.compile(r"^\s*theory\s+([A-Za-z0-9_]+)\s*$", re.M)


def sha256_text(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _boundaries(text):
    marks = []
    for m in _BOUNDARY.finditer(text):
        if m.group(1):
            marks.append((m.start(), "rule", m.group(1)))
        elif m.group(2):
            marks.append((m.start(), "lemma", m.group(2)))
        elif m.group(3):
            marks.append((m.start(), "restriction", m.group(3)))
        elif m.group(4):
            marks.append((m.start(), "equivariance", m.group(4)))
        else:
            marks.append((m.start(), "end", "end"))
    return marks


def rule_spans(text):
    """Map rule name -> (start, end) character span of that rule block."""
    marks = _boundaries(text)
    spans = {}
    for i, (pos, kind, name) in enumerate(marks):
        if kind != "rule":
            continue
        end = marks[i + 1][0] if i + 1 < len(marks) else len(text)
        spans[name] = (pos, end)
    return spans


class Mutator:
    def __init__(self, text, expect_theory=None):
        self.text = text
        self.expect_theory = expect_theory
        self._check_theory()

    def _check_theory(self):
        if not self.expect_theory:
            return
        found = _THEORY.search(self.text)
        if not found:
            raise MutationError(
                "theory_missing",
                f"model declares no theory; expected {self.expect_theory!r}",
            )
        if found.group(1) != self.expect_theory:
            raise MutationError(
                "unexpected_model_version",
                f"model declares theory {found.group(1)!r}; "
                f"expected {self.expect_theory!r} (wrong model version)",
            )

    def apply(self, rule, find, replace, expect=1):
        """Apply one mutation, proving it applied exactly as declared."""
        if find == replace:
            raise MutationError(
                "no_op_replacement",
                "replacement is identical to the target text, so the model "
                "would be unchanged and the mutation meaningless",
            )

        spans = rule_spans(self.text)
        if rule not in spans:
            raise MutationError(
                "missing_rule",
                f"rule {rule!r} not found in model; rules present: "
                f"{', '.join(sorted(spans))}",
            )

        start, end = spans[rule]
        block = self.text[start:end]

        in_block = block.count(find)
        if in_block == 0:
            raise MutationError(
                "missing_mutation_target",
                f"target text not present in rule {rule!r}. The mutation would "
                f"match zero targets (this is exactly the defect that made the "
                f"previous suite a no-op).",
            )
        if in_block != expect:
            raise MutationError(
                "duplicate_mutation_target",
                f"target text occurs {in_block}x in rule {rule!r}, expected "
                f"{expect}x",
            )

        outside = self.text.count(find) - in_block
        if outside != 0:
            raise MutationError(
                "target_outside_intended_rule",
                f"target text also occurs {outside}x outside rule {rule!r}; "
                f"the mutation would modify the wrong rule",
            )

        new_block = block.replace(find, replace)
        mutated = self.text[:start] + new_block + self.text[end:]

        if mutated == self.text:
            raise MutationError(
                "unchanged_output",
                "mutation produced a model identical to the baseline",
            )

        # Every other rule must be untouched, byte for byte.
        before = rule_spans(self.text)
        after = rule_spans(mutated)
        if set(before) != set(after):
            raise MutationError(
                "rule_set_changed",
                "the mutation added or removed a rule; unrelated protocol "
                "rules must be preserved",
            )
        for name, (s, e) in before.items():
            if name == rule:
                continue
            if self.text[s:e] != mutated[after[name][0]:after[name][1]]:
                raise MutationError(
                    "collateral_change",
                    f"rule {name!r} changed although only {rule!r} was targeted",
                )

        return mutated


# --------------------------------------------------------------------------
# Self-checks that do not need a prover, exposed for the self-test suite.
# --------------------------------------------------------------------------

def assert_distinct(baseline_text, mutated_text):
    if baseline_text == mutated_text:
        raise MutationError(
            "unchanged_output", "mutated model is byte-identical to baseline"
        )
    return {
        "baseline_sha256": sha256_text(baseline_text),
        "mutated_sha256": sha256_text(mutated_text),
    }


def main(argv):
    import argparse

    ap = argparse.ArgumentParser()
    ap.add_argument("--spec", required=True)
    ap.add_argument("--outdir", required=True)
    ap.add_argument("--only", nargs="*")
    args = ap.parse_args(argv)

    with open(args.spec, "r", encoding="utf-8") as fh:
        spec = json.load(fh)

    os.makedirs(args.outdir, exist_ok=True)
    records = []

    for mut in spec["mutations"]:
        mid = mut["id"]
        if args.only and mid not in args.only:
            continue
        with open(mut["baseline"], "r", encoding="utf-8") as fh:
            baseline = fh.read()

        rec = {
            "id": mid,
            "description": mut["description"],
            "baseline": mut["baseline"],
            "target_rule": mut["rule"],
            "expected_lemma": mut["lemma"],
            "purpose": mut.get("purpose", "negative"),
            "baseline_sha256": sha256_text(baseline),
        }

        try:
            m = Mutator(baseline, expect_theory=mut.get("expect_theory"))
            mutated = m.apply(
                rule=mut["rule"],
                find=mut["find"],
                replace=mut["replace"],
                expect=mut.get("expect", 1),
            )
            hashes = assert_distinct(baseline, mutated)
            out = os.path.join(args.outdir, f"{mid}.spthy")
            with open(out, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(mutated)
            rec.update(hashes)
            rec["mutated_model"] = out
            rec["applied"] = True
            rec["exact_diff"] = {"find": mut["find"], "replace": mut["replace"]}
        except MutationError as exc:
            rec["applied"] = False
            rec["error_code"] = exc.code
            rec["error_detail"] = exc.detail

        records.append(rec)
        print(json.dumps(rec))

    applied = sum(1 for r in records if r["applied"])
    print(
        json.dumps(
            {
                "id": "__summary__",
                "declared": len(records),
                "applied": applied,
                "failed_application": len(records) - applied,
            }
        )
    )
    # A mutation that cannot be proven to have applied is a hard failure.
    return 0 if applied == len(records) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
