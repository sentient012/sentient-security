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
    "authcore-p3t-nore": {"q_p3t", "nore"},
    "authcore-p6-nore": {"q_p6", "nore"},
    "authcore-tf-spk-nore": {"tfields", "q_tfspk", "nore"},
    "authcore-tf-pq-nore": {"tfields", "q_tfpq", "nore"},
    "authcore-tf-ct-nore": {"tfields", "q_tfct", "nore"},
    "authcore-tf-first-nore": {"tfields", "q_tffirst", "nore"},
    "authcore-p6s-nore": {"q_p6s", "nore"},
    "cb-authcore-p6s-nore": {"classical_break", "q_p6s", "nore"},
    "pqb-authcore-p6s-nore": {"pq_break", "q_p6s", "nore"},
    "bb-authcore-p6s-nore": {"classical_break", "pq_break", "q_p6s", "nore"},
    "cb-authcore-p3t-nore": {"classical_break", "q_p3t", "nore"},
    "pqb-authcore-p3t-nore": {"pq_break", "q_p3t", "nore"},
    "bb-authcore-p3t-nore": {"classical_break", "pq_break", "q_p3t", "nore"},
    "cb-authcore-p6-nore": {"classical_break", "q_p6", "nore"},
    "pqb-authcore-p6-nore": {"pq_break", "q_p6", "nore"},
    "bb-authcore-p6-nore": {"classical_break", "pq_break", "q_p6", "nore"},
    "authcore-tf-first-fn-nore": {"tfields", "q_tffirst", "first_nonce", "nore"},
    "authcore-tf-first-fn":      {"tfields", "q_tffirst", "first_nonce"},
    "authcore-p3t-fn-nore":      {"q_p3t", "first_nonce", "nore"},
    "cb-authcore-p3t-fn-nore":   {"classical_break", "q_p3t", "first_nonce", "nore"},
    "pqb-authcore-p3t-fn-nore":  {"pq_break", "q_p3t", "first_nonce", "nore"},
    "bb-authcore-p3t-fn-nore":   {"classical_break", "pq_break", "q_p3t", "first_nonce", "nore"},
    "cb-authcore-tf-bind-nore": {"classical_break", "tfields", "q_tfbind", "nore"},
    "cb-authcore-tf-peer-nore": {"classical_break", "tfields", "q_tfpeer", "nore"},
    "cb-authcore-tf-spk-nore": {"classical_break", "tfields", "q_tfspk", "nore"},
    "cb-authcore-tf-opk-nore": {"classical_break", "tfields", "q_tfopk", "nore"},
    "cb-authcore-tf-pq-nore": {"classical_break", "tfields", "q_tfpq", "nore"},
    "cb-authcore-tf-ct-nore": {"classical_break", "tfields", "q_tfct", "nore"},
    "cb-authcore-tf-first-fn-nore": {"classical_break", "tfields", "q_tffirst", "first_nonce", "nore"},
    "pqb-authcore-tf-bind-nore": {"pq_break", "tfields", "q_tfbind", "nore"},
    "pqb-authcore-tf-peer-nore": {"pq_break", "tfields", "q_tfpeer", "nore"},
    "pqb-authcore-tf-spk-nore": {"pq_break", "tfields", "q_tfspk", "nore"},
    "pqb-authcore-tf-opk-nore": {"pq_break", "tfields", "q_tfopk", "nore"},
    "pqb-authcore-tf-pq-nore": {"pq_break", "tfields", "q_tfpq", "nore"},
    "pqb-authcore-tf-ct-nore": {"pq_break", "tfields", "q_tfct", "nore"},
    "pqb-authcore-tf-first-fn-nore": {"pq_break", "tfields", "q_tffirst", "first_nonce", "nore"},
    "bb-authcore-tf-spk-nore": {"classical_break", "pq_break", "tfields", "q_tfspk", "nore"},
    "bb-authcore-tf-first-fn-nore": {"classical_break", "pq_break", "tfields", "q_tffirst", "first_nonce", "nore"},
    "mx-authcore-p3id-nore": {"mixed", "q_p3id", "first_nonce", "nore"},
    "mx-authcore-tf-bind-nore": {"mixed", "tfields", "q_tfbind", "first_nonce", "nore"},
    "mx-authcore-tf-peer-nore": {"mixed", "tfields", "q_tfpeer", "first_nonce", "nore"},
    "mx-authcore-tf-spk-nore": {"mixed", "tfields", "q_tfspk", "first_nonce", "nore"},
    "mx-authcore-tf-opk-nore": {"mixed", "tfields", "q_tfopk", "first_nonce", "nore"},
    "mx-authcore-tf-pq-nore": {"mixed", "tfields", "q_tfpq", "first_nonce", "nore"},
    "mx-authcore-tf-ct-nore": {"mixed", "tfields", "q_tfct", "first_nonce", "nore"},
    "mx-authcore-tf-first-nore": {"mixed", "tfields", "q_tffirst", "first_nonce", "nore"},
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
