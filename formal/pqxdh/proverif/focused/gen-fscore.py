#!/usr/bin/env python3
"""Expand fscore.template.pv (amendment 2) into one model per scenario, using gen.py's expander."""
import hashlib, importlib.util, pathlib, sys
HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("gen", HERE.parent / "gen.py")
gen = importlib.util.module_from_spec(spec); spec.loader.exec_module(gen)
T = HERE / "fscore.template.pv"
T2 = HERE / "fscore2.template.pv"
S = {
    "fscore-ot":          set(),
    "fscore-ot-ec":       {"ss_public"},
    "fscore-ot-opkrev":   {"opk_revealed", "ss_after"},
    "fscore-ot-bothrev":  {"both_revealed"},
    "fscore-ot-nd":          {"no_dishonest"},
    "fscore-ot-ec-nd":       {"ss_public", "no_dishonest"},
    "fscore-ot-opkrev-nd":   {"opk_revealed", "ss_after", "no_dishonest"},
    "fscore-ot-bothrev-nd":  {"both_revealed", "no_dishonest"},
    "fscore-ot-nore": {"nore"},
    "fscore-ot-ec-nore": {"ss_public", "nore"},
    "fscore-ot-opkrev-nore": {"opk_revealed", "ss_after", "nore"},
    "fscore-ot-bothrev-nore": {"both_revealed", "nore"},
}
S2 = {
    "fscore2-ot":              set(),
    "fscore2-ot-ec":           {"ss_public"},
    "fscore2-ot-opkrev":       {"opk_revealed"},
    "fscore2-ot-bothrev":      {"both_revealed"},
    "fscore2-ot-nore":         {"nore"},
    "fscore2-ot-ec-nore":      {"ss_public", "nore"},
    "fscore2-ot-opkrev-nore":  {"opk_revealed", "nore"},
    "fscore2-ot-bothrev-nore": {"both_revealed", "nore"},
    "fscore2-ot-resp":         {"resp"},
    "fscore2-ot-resp-ec":      {"resp", "ss_public"},
    "fscore2-ot-resp-opkrev":  {"resp", "opk_revealed"},
    "fscore2-ot-resp-bothrev": {"resp", "both_revealed"},
    "fscore2-mx1":             {"shape_mx1"},
    "fscore2-mx2":             {"shape_mx2"},
    "fscore2-mx1-opkrev":      {"shape_mx1", "opk_revealed"},
    "fscore2-mx2-bothrev":     {"shape_mx2", "both_revealed"},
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
text2 = T2.read_text(encoding="utf-8")
if chr(13) in text2: sys.exit("CR in template 2")
print(f"{hashlib.sha256(text2.encode()).hexdigest()}  {T2.name}")
for n, f in S2.items():
    b = gen.expand(text2, f)
    if "(*#IF" in b or "(*#ENDIF" in b: sys.exit(f"unexpanded in {n}")
    p = out / f"{n}.pv"; p.write_text(b, encoding="utf-8", newline=chr(10))
    print(f"{hashlib.sha256(b.encode()).hexdigest()}  focused/generated/{p.name}")
