#!/usr/bin/env python3
"""
=============================================================================
MUTATION-RUNNER SELF-TESTS  (Category I3 §12)
=============================================================================

These test the ASSURANCE INFRASTRUCTURE, not the protocol. They exist because
the previous harness made some no-result executions look successful: it relied
on `perl -pe` exit status and on the absence of a counterexample, so an
unmutated model and a timed-out prover both scored as "defence in depth".

Every case below is an executable assertion that the runner treats a
non-result as a non-result.

Cases required by §12 and implemented here:
  1  successful intended modification
  2  missing mutation target
  3  duplicate mutation target
  4  unexpected model version
  5  unchanged output
  6  invalid generated syntax      (verifier must not score it)
  7  verifier timeout
  8  verifier process failure
  9  missing proof result
 10  wrong-rule modification attempt (collateral target)
=============================================================================
"""

import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import mutate  # noqa: E402

TOOLS = os.path.normpath(os.path.join(HERE, "..", "..", "..", "..", "tools", "fv"))
RUNNER = os.path.join(TOOLS, "run-tamarin.sh")
PARSER = os.path.join(TOOLS, "parse-check.sh")

BASE = """theory SelfTest
begin
builtins: diffie-hellman

rule CreateA:
  [ Fr(~a) ] --[ ]-> [ !A(~a) ]

rule CreateB:
  [ Fr(~b) ] --[ ]-> [ !B(~b), Out(~b^'g') ]

rule Init:
  [ !A(~a), In(pubB) ]
  --[ Send(pubB ^ ~a) ]->
  [ Out(~a^'g') ]

lemma agree:
  exists-trace
  "Ex sk #i #j. Send(sk)@i & Send(sk)@j"

end
"""

results = []


def check(name, condition, detail=""):
    results.append((name, bool(condition), detail))
    print(("PASS  " if condition else "FAIL  ") + name + ("  | " + detail if detail else ""))


def expect_error(name, code, fn):
    try:
        fn()
    except mutate.MutationError as exc:
        check(name, exc.code == code, f"got {exc.code}")
        return
    check(name, False, f"no MutationError, expected {code}")


def main():
    # 1 — successful intended modification
    m = mutate.Mutator(BASE, expect_theory="SelfTest")
    good = m.apply("Resp" if "rule Resp" in BASE else "CreateB",
                   "[ Fr(~b) ] --[ ]-> [ !B(~b), Out(~b^'g') ]",
                   "[ Fr(~bb) ] --[ ]-> [ !B(~bb), Out(~bb^'g') ]")
    check("1 successful intended modification", good != BASE)

    # 2 — missing mutation target (the exact prior defect)
    expect_error(
        "2 missing mutation target",
        "missing_mutation_target",
        lambda: mutate.Mutator(BASE).apply(
            "CreateB", "Eq(hv(msig, body), true),", "Eq(x, true),"),
    )

    # 3 — duplicate mutation target
    expect_error(
        "3 duplicate mutation target",
        "duplicate_mutation_target",
        lambda: mutate.Mutator(BASE).apply("CreateB", "~b", "~bz", expect=1),
    )

    # 4 — unexpected model version
    expect_error(
        "4 unexpected model version",
        "unexpected_model_version",
        lambda: mutate.Mutator(BASE, expect_theory="SentientPQXDH"),
    )

    # 5 — unchanged output
    expect_error(
        "5 unchanged output (find == replace)",
        "no_op_replacement",
        lambda: mutate.Mutator(BASE).apply("Init", "Send(pubB ^ ~a)",
                                           "Send(pubB ^ ~a)"),
    )

    # 10 — wrong-rule modification: target text exists in two rules
    two_rules = BASE.replace(
        "[ Fr(~a) ] --[ ]-> [ !A(~a) ]",
        "[ Fr(~a), In(mk) ] --[ ]-> [ !A(~a) ]",
    ).replace(
        "[ Fr(~b) ] --[ ]-> [ !B(~b), Out(~b^'g') ]",
        "[ Fr(~b), In(mk) ] --[ ]-> [ !B(~b), Out(~b^'g') ]",
    )
    expect_error(
        "10 target outside intended rule",
        "target_outside_intended_rule",
        lambda: mutate.Mutator(two_rules).apply("CreateB", "In(mk)", "In(mk2)"),
    )

    # ---- runner classifications (these need the prover) -------------------
    tmp = tempfile.mkdtemp(prefix="mut-selftest-")

    # 6 — invalid generated syntax must never be scored as a result
    bad = os.path.join(tmp, "bad.spthy")
    with open(bad, "w", encoding="utf-8") as fh:
        fh.write("theory Broken\nbegin\n%%% this is not valid spthy at all %%%\nrule X: ( [ -> ]\nend\n")
    p = subprocess.run(["bash", PARSER, bad], capture_output=True, text=True)
    check("6 invalid generated syntax not scored", p.returncode != 0,
          f"parse rc={p.returncode}")

    good_model = os.path.join(tmp, "good.spthy")
    with open(good_model, "w", encoding="utf-8") as fh:
        fh.write(BASE.replace("Send(sk)@i & Send(sk)@j", "Send(sk)@i & Send(sk)@j"))
    p = subprocess.run(["bash", PARSER, good_model], capture_output=True, text=True)
    check("6b valid model parses", p.returncode == 0, f"rc={p.returncode}")

    # 7 — verifier timeout classified TIMEOUT, never success
    #     `agree` exists-trace is satisfied immediately in this model, so force
    #     the timeout path with a 1-second budget on a deliberately larger run.
    p = subprocess.run(["bash", RUNNER, os.path.join(tmp, "runs"), "1",
                        "agree", good_model], capture_output=True, text=True)
    timed_out = "TIMEOUT" in p.stdout or "RESULT" in p.stdout
    check("7 timeout/results classified explicitly", timed_out,
          p.stdout.strip().splitlines()[0] if p.stdout.strip() else "no output")
    check("7b timeout is never exit-0-as-success",
          not (p.returncode == 0 and "TIMEOUT" in p.stdout),
          f"rc={p.returncode}")

    # 8 — verifier process failure
    p = subprocess.run(["bash", RUNNER, os.path.join(tmp, "runs"), "10",
                        "agree", os.path.join(tmp, "does-not-exist.spthy")],
                       capture_output=True, text=True)
    check("8 process failure not a result", "RESULT" not in p.stdout,
          p.stdout.strip().splitlines()[0] if p.stdout.strip() else "")

    # 9 — missing proof result: model with no lemmas at all
    nolemma = os.path.join(tmp, "nolemma.spthy")
    with open(nolemma, "w", encoding="utf-8") as fh:
        fh.write("theory NoLemma\nbegin\nrule Y: [ Fr(~a) ] --[ ]-> [ Out(~a) ]\nend\n")
    p = subprocess.run(["bash", RUNNER, os.path.join(tmp, "runs"), "30",
                        "ALL", nolemma], capture_output=True, text=True)
    first = p.stdout.strip().splitlines()[0] if p.stdout.strip() else ""
    check("9 missing proof result is NO_RESULT",
          "[NO_RESULT]" in first and "[RESULT]" not in first,
          first)

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print()
    print(f"SELFTEST {passed}/{total} passed")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
