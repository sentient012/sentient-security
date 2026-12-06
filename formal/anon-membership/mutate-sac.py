#!/usr/bin/env python3
"""Category I5 - sensitivity mutants for the sac-v1 model (pv-i5-sac.pv).

Each mutant is the base file plus EXACTLY ONE marked change, and the script
refuses to write unless every replacement matched exactly once, so a mutant can
never be a silent no-op. The three mutations target the three properties this
model claims:

    pv-i5-sac-mutant-substitution.pv  the issuer signs attributes the CLIENT
                                      supplied, next to a policy it evaluated for
                                      different attributes -> P1 must fail
    pv-i5-sac-mutant-nobinding.pv     the verifier accepts a presentation without
                                      checking the proof -> P2 must fail
    pv-i5-sac-mutant-noblind.pv       the holder sends its secret in the clear ->
                                      P4 must fail

Usage: python mutate-sac.py [--check]
"""
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
BASE = HERE / "pv-i5-sac.pv"

MUTANTS = {
    "pv-i5-sac-mutant-substitution.pv": [
        (
            "in(c, (cm: bitstring, acct: bitstring));",
            "in(c, (cm: bitstring, acct: bitstring, aReq: attrs));  (* MUTATION: client-chosen attributes *)",
        ),
        (
            "out(c, (attested, bbsign(attested, cm, issuerSk))) )",
            "out(c, (aReq, bbsign(aReq, cm, issuerSk))) )  (* MUTATION: signs what the client supplied *)",
        ),
    ],
    "pv-i5-sac-mutant-nobinding.pv": [
        (
            "if zkverify(pfT, (aT, sigT, reqT), nT) = (aT, sigT, reqT) then",
            "(* MUTATION (holder binding removed): the stolen-credential verifier no longer requires the ZK proof, only an authentic signature. *)",
        )
    ],
    "pv-i5-sac-mutant-noblind.pv": [
        (
            "out(c, commit(holderSecret));",
            "out(c, (commit(holderSecret), holderSecret));  (* MUTATION: secret sent in the clear *)",
        )
    ],
}


def main() -> int:
    check = "--check" in sys.argv[1:]
    base = BASE.read_text(encoding="utf-8")
    failures = 0
    for name, edits in MUTANTS.items():
        text = base
        ok = True
        for old, new in edits:
            if text.count(old) != 1:
                print(f"REFUSE: {name}: an anchor matched {text.count(old)} times")
                ok = False
                break
            text = text.replace(old, new, 1)
        if not ok:
            failures += 1
            continue
        if text == base:
            print(f"REFUSE: {name}: mutation produced no change")
            failures += 1
            continue
        if check:
            print(f"OK (check only): {name} would be written, {len(text)} bytes")
            continue
        (HERE / name).write_text(text, encoding="utf-8")
        print(f"WROTE: {name} ({len(text)} bytes)")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
