#!/usr/bin/env python3
"""Category I5 - sensitivity mutants for the anon-token-v1 models.

    pv-i5-token-mutant-nobinding.pv     the PRF input omits the binding field, so
                                        T3 (binding integrity) must fail
    pv-i5-token-blind-mutant.pv         the client sends the blinding factor, so
                                        blindness must fail
    pv-i5-token-mutant-keyleak.pv       the issuer discloses the (purpose, epoch)
                                        key, so T1 (unforgeability of an unissued
                                        input) must fail — the control pv-i5-token.pv
                                        itself cannot carry
    pv-i5-token-pin-mutant-nopin.pv     the client drops the pin comparison, so
                                        I5-TOK-03 (key pinning) must fail

Every replacement must match exactly once or the script refuses to write, so a
mutant can never be a silent no-op.

Usage: python mutate-token.py [--check]
"""
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
BASE = HERE / "pv-i5-token.pv"
BLIND = HERE / "pv-i5-token-blind.pv"
PIN = HERE / "pv-i5-token-pin.pv"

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
    # T1 sensitivity. The unforgeability query in pv-i5-token.pv holds because the
    # evaluation key of (purpose, epoch) is a private derived term. The only
    # mutation that can move it WITHOUT weakening the requirement is a disclosure
    # of that key: with k known, the adversary constructs prf(input, k) for an
    # unissued input itself, so redemption of a forged token becomes reachable.
    # (A mutation of the input encoding, the binding field or the key derivation
    # index does not move T1 and is therefore not a control for it.)
    "pv-i5-token-mutant-keyleak.pv": (
        BASE,
        [
            (
                "process\n  out(c, targetInput)\n",
                "process\n  out(c, targetInput)\n  |\n  (* MUTATION: the issuer discloses the key of (p1, e1) *)\n  out(c, derive(master, (p1, e1)))\n",
            ),
        ],
    ),
    # I5-TOK-03 sensitivity. The pin comparison is the only client-side mechanism
    # that separates the honest key from a rogue key announced for the same
    # (purpose, epoch); removing it is exactly the failure the property forbids.
    "pv-i5-token-pin-mutant-nopin.pv": (
        PIN,
        [
            (
                "     if pk = pin then\n"
                "       if verify(raw, bl, pk) = ok() then\n"
                "         if pk = rogueKey then out(c, crossKeyPayload) else out(c, honestPayload) )",
                "     (* MUTATION: the client no longer compares the announced key with its pin *)\n"
                "     if verify(raw, bl, pk) = ok() then\n"
                "       if pk = rogueKey then out(c, crossKeyPayload) else out(c, honestPayload) )",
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
