#!/usr/bin/env python3
"""Expand fscore.template.pv (amendment 2) into one model per scenario, using gen.py's expander."""
import hashlib, importlib.util, pathlib, sys
HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("gen", HERE.parent / "gen.py")
gen = importlib.util.module_from_spec(spec); spec.loader.exec_module(gen)
T = HERE / "fscore.template.pv"
S = {
    "fscore-ot":          set(),
    "fscore-ot-ec":       {"ss_public"},
    "fscore-ot-opkrev":   {"opk_revealed", "ss_after"},
    "fscore-ot-bothrev":  {"both_revealed"},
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
