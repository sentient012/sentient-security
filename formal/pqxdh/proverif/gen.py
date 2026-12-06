#!/usr/bin/env python3
"""Expand sentient-pqxdh.template.pv into one concrete ProVerif model per scenario.

Only conditional IF/ENDIF comment blocks differ between scenarios (they may nest); the protocol
processes are shared verbatim. Writes generated/<scenario>.pv and prints the sha256 of the template
and of every output. Exits non-zero on any unknown flag or unbalanced block.
"""
import hashlib
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
TEMPLATE = HERE / "sentient-pqxdh.template.pv"
SCENARIOS = {
    # name: enabled flags. Query groups are split per model run (witnesses are in every run): a single
    # group with every query was measured NOT to saturate within 40 min (base-ot, base-lr, 2026-12-05).
    "base-ot-sec":        {"dishonest_ids", "lt_compromise", "ot", "reduced_ot_input", "secrecy_queries"},
    "base-ot-auth":       {"dishonest_ids", "lt_compromise", "ot", "reduced_ot_input", "auth_queries"},
    "base-ot-inj":        {"dishonest_ids", "lt_compromise", "ot", "reduced_ot_input", "inj_queries"},
    "base-lr-sec":        {"dishonest_ids", "lt_compromise", "lr", "secrecy_queries"},
    "base-lr-auth":       {"dishonest_ids", "lt_compromise", "lr", "auth_queries"},
    "fs-ot":              {"dishonest_ids", "lt_compromise", "ot", "reduced_ot_input", "fs", "fs_queries"},
    "fs-lr":              {"dishonest_ids", "lt_compromise", "lr", "fs", "fs_queries"},
    "classical-break-ot-sec":  {"dishonest_ids", "lt_compromise", "ot", "reduced_ot_input", "classical_break", "secrecy_queries"},
    "classical-break-ot-auth": {"dishonest_ids", "lt_compromise", "ot", "reduced_ot_input", "classical_break", "auth_queries"},
    "pq-break-ot-sec":    {"dishonest_ids", "lt_compromise", "ot", "reduced_ot_input", "pq_break", "secrecy_queries"},
    "pq-break-ot-auth":   {"dishonest_ids", "lt_compromise", "ot", "reduced_ot_input", "pq_break", "auth_queries"},
    "both-break-ot":      {"dishonest_ids", "lt_compromise", "ot", "reduced_ot_input", "classical_break", "pq_break", "secrecy_queries"},
    "base-lr-authlight":  {"dishonest_ids", "lt_compromise", "lr", "auth_light_queries"},
    "base-ot-authlight":  {"dishonest_ids", "lt_compromise", "ot", "reduced_ot_input", "auth_light_queries"},
    "base-ot-injlight":   {"dishonest_ids", "lt_compromise", "ot", "reduced_ot_input", "inj_light_queries"},
    "classical-break-lr-sec":       {"dishonest_ids", "lt_compromise", "lr", "classical_break", "secrecy_queries"},
    "pq-break-lr-sec":              {"dishonest_ids", "lt_compromise", "lr", "pq_break", "secrecy_queries"},
    "both-break-lr":                {"dishonest_ids", "lt_compromise", "lr", "classical_break", "pq_break", "secrecy_queries"},
    "classical-break-lr-authlight": {"dishonest_ids", "lt_compromise", "lr", "classical_break", "auth_light_queries"},
    "pq-break-lr-authlight":        {"dishonest_ids", "lt_compromise", "lr", "pq_break", "auth_light_queries"},
    "classical-break-lr-sec-ssin":  {"dishonest_ids", "lt_compromise", "lr", "classical_break", "secrecy_queries", "ss_after_input"},
    "classical-break-lr-authlight-ssin": {"dishonest_ids", "lt_compromise", "lr", "classical_break", "auth_light_queries", "ss_after_input"},
    # attacker-capability split for the auth group (measured: the combined auth group does not saturate)
    "base-ot-auth-dis":   {"no_dishonest_ids", "lt_compromise", "ot", "reduced_ot_input", "auth_queries"},
    "base-ot-auth-nocomp":{"dishonest_ids", "ot", "reduced_ot_input", "auth_queries"},
    "base-ot-inj-nocomp": {"dishonest_ids", "ot", "reduced_ot_input", "inj_queries"},
    # superseded single-group forms (did not saturate in 40 min); kept generable for the record
    "base-ot":            {"dishonest_ids", "lt_compromise", "ot", "reduced_ot_input", "secrecy_queries", "auth_queries", "inj_queries"},
    "base-lr":            {"dishonest_ids", "lt_compromise", "lr", "secrecy_queries", "auth_queries"},
    # ---- amendment 2 (2026-12-06): FOCUSED models, one property family per run ----
    # resp_nokdf  : responder key derivation / AEAD check removed (only ever rejects) - responder-premise auth only
    # no_responder: responder deleted (it never outputs)                              - initiator-premise queries only
    "focus-ot-p4inj":     {"dishonest_ids", "lt_compromise", "ot", "reduced_ot_input", "focus", "resp_nokdf", "q_witness_resp", "q_p4inj"},
    "focus-ot-p4o":       {"dishonest_ids", "lt_compromise", "ot", "reduced_ot_input", "focus", "resp_nokdf", "q_witness_resp", "q_p4o"},
    "focus-ot-p3t":       {"dishonest_ids", "lt_compromise", "ot", "reduced_ot_input", "focus", "resp_nokdf", "q_witness_resp", "q_p3t"},
    "focus-lr-p3t":       {"dishonest_ids", "lt_compromise", "lr", "focus", "resp_nokdf", "q_witness_resp", "q_p3t"},
    "focus-ot-p6":        {"dishonest_ids", "lt_compromise", "ot", "reduced_ot_input", "focus", "no_responder", "q_witness_init", "q_witness_p6", "q_p6"},
    "focus-lr-p6":        {"dishonest_ids", "lt_compromise", "lr", "focus", "no_responder", "q_witness_init", "q_witness_p6", "q_p6"},
    "cb-focus-ot-p6":     {"dishonest_ids", "lt_compromise", "ot", "reduced_ot_input", "classical_break", "focus", "no_responder", "q_witness_init", "q_witness_p6", "q_p6"},
    "pqb-focus-ot-p6":    {"dishonest_ids", "lt_compromise", "ot", "reduced_ot_input", "pq_break", "focus", "no_responder", "q_witness_init", "q_witness_p6", "q_p6"},
    "bb-focus-ot-p6":     {"dishonest_ids", "lt_compromise", "ot", "reduced_ot_input", "classical_break", "pq_break", "focus", "no_responder", "q_witness_init", "q_witness_p6", "q_p6"},
    "cb-focus-lr-p6":     {"dishonest_ids", "lt_compromise", "lr", "classical_break", "focus", "no_responder", "q_witness_init", "q_witness_p6", "q_p6"},
    "pqb-focus-lr-p6":    {"dishonest_ids", "lt_compromise", "lr", "pq_break", "focus", "no_responder", "q_witness_init", "q_witness_p6", "q_p6"},
    "bb-focus-lr-p6":     {"dishonest_ids", "lt_compromise", "lr", "classical_break", "pq_break", "focus", "no_responder", "q_witness_init", "q_witness_p6", "q_p6"},
    "cb-focus-ot-p3t":    {"dishonest_ids", "lt_compromise", "ot", "reduced_ot_input", "classical_break", "focus", "resp_nokdf", "q_witness_resp", "q_p3t"},
    "pqb-focus-ot-p3t":   {"dishonest_ids", "lt_compromise", "ot", "reduced_ot_input", "pq_break", "focus", "resp_nokdf", "q_witness_resp", "q_p3t"},
    "fs-focus-ot-init":   {"dishonest_ids", "lt_compromise", "ot", "reduced_ot_input", "fs", "focus", "no_responder", "q_witness_key", "q_p8init"},
    "fs-focus-ot-init-ssin": {"dishonest_ids", "lt_compromise", "ot", "reduced_ot_input", "fs", "focus", "no_responder", "q_witness_key", "q_p8init", "ss_after_input"},
    "fs-focus-ot-resp":   {"dishonest_ids", "lt_compromise", "ot", "reduced_ot_input", "fs", "focus", "q_witness_resp", "q_witness_rkey", "q_p8resp"},
    # fidelity variant: every production check compiled in (not part of the default run set)
    "base-ot-full":       {"dishonest_ids", "lt_compromise", "ot", "full_checks", "secrecy_queries", "auth_queries"},
}
IF = re.compile(r"^\(\*#IF(NOT)? ([a-z0-9_]+)\*\)$")
ENDIF = "(*#ENDIF*)"


def expand(text, flags):
    out, stack = [], []
    for line in text.split("\n"):
        m = IF.match(line.strip())
        if m:
            stack.append((m.group(2) in flags) != bool(m.group(1)))   # IFNOT negates
            continue
        if line.startswith(ENDIF):
            if not stack:
                raise SystemExit("unbalanced ENDIF")
            stack.pop()
            rest = line[len(ENDIF):]
            if rest.strip() and all(stack):
                out.append(rest)
            continue
        if all(stack):
            out.append(line)
    if stack:
        raise SystemExit("unbalanced IF")
    return "\n".join(out)


def main():
    text = TEMPLATE.read_text(encoding="utf-8")
    if "\r" in text:
        sys.exit("template contains CR characters")
    known = {f for fl in SCENARIOS.values() for f in fl}
    used = set(re.findall(r"\(\*#IF(?:NOT)? ([a-z0-9_]+)\*\)", text))
    if used - known:
        sys.exit(f"unknown flags in template: {sorted(used - known)}")
    out = HERE / "generated"
    out.mkdir(exist_ok=True)
    only = set(sys.argv[1:])
    print(f"{hashlib.sha256(text.encode()).hexdigest()}  {TEMPLATE.name}")
    for name, flags in SCENARIOS.items():
        if only and name not in only:
            continue
        body = expand(text, flags)
        if "(*#IF" in body or "(*#ENDIF" in body:
            sys.exit(f"unexpanded marker in {name}")
        p = out / f"{name}.pv"
        p.write_text(body, encoding="utf-8", newline="\n")
        print(f"{hashlib.sha256(body.encode()).hexdigest()}  generated/{p.name}")


if __name__ == "__main__":
    main()
