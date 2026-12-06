#!/usr/bin/env python3
"""Expand authcore.template.pv (amendment 2) into one model per scenario, using gen.py's expander.
Writes focused/generated/<name>.pv and prints sha256 of the template and every output."""
import hashlib, importlib.util, pathlib, sys
HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("gen", HERE.parent / "gen.py")
gen = importlib.util.module_from_spec(spec); spec.loader.exec_module(gen)
T = HERE / "authcore.template.pv"
S = {
    "authcore-p3id":    {"q_p3id"},
    "authcore-p3t":     {"q_p3t"},
    "authcore-p4o":     {"q_p4wit", "q_p4o"},
    "authcore-p4inj":   {"q_p4wit", "q_p4inj"},
    "authcore-p6":      {"q_p6"},
    "authcore-p6b":     {"q_p6b"},
    "authcore-p4inj2":  {"q_p4inj2"},
    "authcore-tf-bind": {"tfields", "q_tfbind"},
    "authcore-tf-peer": {"tfields", "q_tfpeer"},
    "authcore-tf-spk": {"tfields", "q_tfspk"},
    "authcore-tf-opk": {"tfields", "q_tfopk"},
    "authcore-tf-pq": {"tfields", "q_tfpq"},
    "authcore-tf-ct": {"tfields", "q_tfct"},
    "authcore-tf-first": {"tfields", "q_tffirst"},
    "authcore-p6s":     {"q_p6s"},
    "cb-authcore-p6s":  {"classical_break", "q_p6s"},
    "pqb-authcore-p6s": {"pq_break", "q_p6s"},
    "bb-authcore-p6s":  {"classical_break", "pq_break", "q_p6s"},
    "cb-authcore-p6b":  {"classical_break", "q_p6b"},
    "pqb-authcore-p6b": {"pq_break", "q_p6b"},
    "bb-authcore-p6b":  {"classical_break", "pq_break", "q_p6b"},
    "cb-authcore-p3t":  {"classical_break", "q_p3t"},
    "pqb-authcore-p3t": {"pq_break", "q_p3t"},
    "bb-authcore-p3t":  {"classical_break", "pq_break", "q_p3t"},
    "cb-authcore-p6":   {"classical_break", "q_p6"},
    "pqb-authcore-p6":  {"pq_break", "q_p6"},
    "bb-authcore-p6":   {"classical_break", "pq_break", "q_p6"},
}
text = T.read_text(encoding="utf-8")
if "\r" in text: sys.exit("CR in template")
out = HERE / "generated"; out.mkdir(exist_ok=True)
print(f"{hashlib.sha256(text.encode()).hexdigest()}  {T.name}")
for n, f in S.items():
    b = gen.expand(text, f)
    if "(*#IF" in b or "(*#ENDIF" in b: sys.exit(f"unexpanded in {n}")
    p = out / f"{n}.pv"; p.write_text(b, encoding="utf-8", newline="\n")
    print(f"{hashlib.sha256(b.encode()).hexdigest()}  focused/generated/{p.name}")
