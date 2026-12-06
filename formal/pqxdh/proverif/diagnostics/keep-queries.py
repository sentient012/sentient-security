#!/usr/bin/env python3
"""Diagnostic (amendment 2): from a generated model keep ONLY the named queries (plus SENTINEL); protocol
processes untouched. Usage: keep-queries.py <model.pv> <out.pv> <label> [<label> ...]"""
import re, sys
src, out, keep = sys.argv[1], sys.argv[2], set(sys.argv[3:]) | {"SENTINEL"}
s = open(src, encoding="utf-8").read()
qs = s.index("query br:"); qe = s.index("(* ============================== processes")
head, body, tail = s[:qs], s[qs:qe], s[qe:]
parts = re.split(r"(?=  \(\*@Q )", body)
found = {re.match(r"  \(\*@Q (\S+) ", p).group(1) for p in parts[1:]}
if keep - found:
    sys.exit(f"labels not found: {sorted(keep - found)}")
kept = [parts[0]] + [p for p in parts[1:] if re.match(r"  \(\*@Q (\S+) ", p).group(1) in keep]
open(out, "w", encoding="utf-8", newline="\n").write(head + "".join(kept) + tail)
