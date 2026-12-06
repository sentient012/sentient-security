#!/usr/bin/env python3
"""
=============================================================================
MUTATION DRIVER  (Category I3 §11 + §24)
=============================================================================

Applies each declared mutation, PROVES it applied (via mutate.py), parses the
resulting model with the verifier, runs the property it is supposed to violate,
and classifies the outcome.

Classification rules — the whole point of this file:
  * exit code 0 alone is NEVER success
  * a missing result line is NO_RESULT, never success
  * a timeout is TIMEOUT and is INCONCLUSIVE, never success
  * a parse failure is PARSE_FAILURE, never success
  * an unchanged model is refused before a verifier is ever started

Verdicts per mutation:
  DETECTED        purpose=negative/ sensitivity, and the lemma was FALSIFIED
  NOT_DETECTED    purpose=negative, lemma VERIFIED (another control still holds)
  CONTROL_OK      purpose=non-sensitivity, lemma VERIFIED
  CONTROL_BROKEN  purpose=non-sensitivity, lemma FALSIFIED (suite is too blunt)
  INCONCLUSIVE    TIMEOUT / NO_RESULT / parse or process failure
  NOT_APPLIED     the mutation could not be proven to apply
=============================================================================
"""

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import mutate  # noqa: E402


def parse_result(log_path, lemma):
    """Extract the verbatim lemma result line. Returns (status, line)."""
    try:
        with open(log_path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                s = line.strip()
                if s.startswith(lemma + " (") and ": " in s:
                    if "falsified" in s:
                        return "falsified", s
                    if "verified" in s:
                        return "verified", s
    except OSError:
        pass
    return "none", ""


def run_one(rec, spec_mut, outdir, timeout):
    model = rec["mutated_model"]

    # Parse check first, so an invalid generated model is never scored as a
    # security result. `--output-module=msr` makes tamarin parse and translate.
    parse = subprocess.run(
        ["bash", os.path.join(HERE, "..", "..", "..", "..",
                              "tools", "fv", "parse-check.sh"), model],
        capture_output=True, text=True,
    )
    rec["parse_check_rc"] = parse.returncode
    rec["parse_ok"] = parse.returncode == 0
    if not rec["parse_ok"]:
        rec["verdict"] = "INCONCLUSIVE"
        rec["reason"] = "generated model does not parse"
        return rec

    cli = os.path.join(HERE, "..", "..", "..", "..", "tools", "fv",
                       "run-tamarin.sh")
    logdir = os.path.join(outdir, "runs")
    os.makedirs(logdir, exist_ok=True)
    proc = subprocess.run(
        ["bash", os.path.abspath(cli), logdir, str(timeout),
         spec_mut["lemma"], model],
        capture_output=True, text=True,
    )
    rec["runner_rc"] = proc.returncode
    rec["runner_stdout"] = proc.stdout.strip()

    classif = "UNKNOWN"
    for line in proc.stdout.splitlines():
        if line.startswith("[") and "]" in line:
            classif = line[1:line.index("]")]
            break
    rec["classification"] = classif

    log = None
    for line in proc.stdout.splitlines():
        pass
    # find the produced log for the verbatim lemma line
    newest = None
    for name in sorted(os.listdir(logdir)):
        if name.endswith(".log"):
            p = os.path.join(logdir, name)
            if newest is None or os.path.getmtime(p) > os.path.getmtime(newest):
                newest = p
    status, verbatim = ("none", "")
    if newest:
        status, verbatim = parse_result(newest, spec_mut["lemma"])
        rec["verifier_log"] = newest
    rec["verifier_status"] = status
    rec["verifier_line"] = verbatim

    purpose = spec_mut.get("purpose", "negative")
    if classif != "RESULT":
        rec["verdict"] = "INCONCLUSIVE"
        rec["reason"] = f"verifier classification {classif}"
    elif purpose == "non-sensitivity":
        rec["verdict"] = "CONTROL_OK" if status == "verified" else "CONTROL_BROKEN"
        rec["reason"] = f"non-sensitivity control: lemma {status}"
    else:
        rec["verdict"] = "DETECTED" if status == "falsified" else "NOT_DETECTED"
        rec["reason"] = f"expected falsified, got {status}"
    return rec


def main(argv):
    spec_path = os.path.join(HERE, "spec.json")
    outdir = argv[1] if len(argv) > 1 else os.path.join(HERE, "out")
    timeout = int(argv[2]) if len(argv) > 2 else 120
    os.makedirs(os.path.join(outdir, "models"), exist_ok=True)

    with open(spec_path, "r", encoding="utf-8") as fh:
        spec = json.load(fh)
    by_id = {m["id"]: m for m in spec["mutations"]}

    results = []
    summary = {"declared": 0, "applied": 0, "DETECTED": 0, "NOT_DETECTED": 0,
               "CONTROL_OK": 0, "CONTROL_BROKEN": 0, "INCONCLUSIVE": 0,
               "NOT_APPLIED": 0}

    for mut in spec["mutations"]:
        summary["declared"] += 1
        with open(mut["baseline"], "r", encoding="utf-8") as fh:
            baseline = fh.read()
        rec = {
            "id": mut["id"],
            "description": mut["description"],
            "purpose": mut.get("purpose", "negative"),
            "target_rule": mut["rule"],
            "lemma": mut["lemma"],
            "expected_outcome": mut.get("expected_outcome"),
            "baseline": mut["baseline"],
            "baseline_sha256": mutate.sha256_text(baseline),
            "exact_diff": {"find": mut["find"], "replace": mut["replace"]},
        }
        try:
            m = mutate.Mutator(baseline, expect_theory=mut.get("expect_theory"))
            mutated = m.apply(mut["rule"], mut["find"], mut["replace"],
                              mut.get("expect", 1))
            hashes = mutate.assert_distinct(baseline, mutated)
            out = os.path.join(outdir, "models", mut["id"] + ".spthy")
            with open(out, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(mutated)
            rec.update(hashes)
            rec["mutated_model"] = out
            rec["applied"] = True
            summary["applied"] += 1
        except mutate.MutationError as exc:
            rec["applied"] = False
            rec["error_code"] = exc.code
            rec["error_detail"] = exc.detail
            rec["verdict"] = "NOT_APPLIED"
            rec["reason"] = f"{exc.code}: {exc.detail}"
            summary["NOT_APPLIED"] += 1
            results.append(rec)
            print(f"NOT_APPLIED  {rec['id']}  {exc.code}")
            continue

        rec = run_one(rec, mut, outdir, timeout)
        summary[rec["verdict"]] += 1
        print(f"{rec['verdict']:<13} {rec['id']:<30} {rec['reason']}")
        results.append(rec)

    with open(os.path.join(outdir, "results.json"), "w", encoding="utf-8") as fh:
        json.dump({"summary": summary, "results": results}, fh, indent=2)
        fh.write("\n")
    print()
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
