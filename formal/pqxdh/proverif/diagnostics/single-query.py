#!/usr/bin/env python3
"""Diagnostic: from a generated model keep the witness queries (N*) plus ONE named query and the sentinel.
Usage: single-query.py <model.pv> <label> <out.pv>. Query blocks are delimited by the (*@Q ...*) markers."""
import re, sys
src, keep, out = sys.argv[1], sys.argv[2], sys.argv[3]
s = open(src, encoding="utf-8").read()
qs = s.index("query br:"); qe = s.index("(* ============================== processes")
head, body, tail = s[:qs], s[qs:qe], s[qe:]
parts = re.split(r"(?=  \(\*@Q )", body)
kept = [parts[0]] + [p for p in parts[1:] if re.match(r"  \(\*@Q (N\d|SENTINEL|" + re.escape(keep) + r") ", p)]
if not any(re.match(r"  \(\*@Q " + re.escape(keep) + " ", p) for p in parts[1:]):
    sys.exit(f"label {keep} not found")
open(out, "w", encoding="utf-8", newline="\n").write(head + "".join(kept) + tail)
