#!/usr/bin/env python3
"""Category I5 - sensitivity mutants for the anon-token-v1 models.

    pv-i5-token-mutant-nobinding.pv    the PRF input omits the binding field, so
                                       T3 must fail
    pv-i5-token-blind-mutant.pv        the client sends the blinding factor, so
                                       blindness must fail

Every replacement must match exactly once or the script refuses to write, so a
mutant can never be a silent no-op.

Usage: python mutate-token.py [--check]
"""
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
BASE = HERE / "pv-i5-token.pv"
BLIND = HERE / "pv-i5-token-blind.pv"

MUTANTS = {
    "pv-i5-token-mutant-nobinding.pv": (
        BASE,
        [
            (
                "let inpY = tokeninput(p1, e1, b2, no, h((p1, e1, b2, no))) in",
                "let inpY = tokeninput(p1, e1, b1, no, h((p1, e1, b1, no))) in  (* MUTATION: the redeemer does not bind the claimed binding *)",
            ),
        ],
    ),
    "pv-i5-token-blind-mutant.pv": (
        BLIND,
        [
            (
                "out(c, (p1, e1, blind(inp, blindFactor)));",
                "out(c, (p1, e1, blind(inp, blindFactor), blindFactor));  (* MUTATION: the blinding factor is revealed *)",
            ),
        ],
    ),
}


def main() -> int:
    check = "--check" in sys.argv[1:]
    failures = 0
    for name, (path, edits) in MUTANTS.items():
        base = path.read_text(encoding="utf-8")
        text = base
        ok = True
        for old, new in edits:
            if text.count(old) != 1:
                print(f"REFUSE: {name}: an anchor matched {text.count(old)} times")
                ok = False
                break
            text = text.replace(old, new, 1)
        if not ok or text == base:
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
