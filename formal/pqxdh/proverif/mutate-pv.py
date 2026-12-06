#!/usr/bin/env python3
"""Apply pv-mutants.json to generated/<base>.pv; write <outdir>/<id>.pv and a manifest of hashes.

Refuses (exit 2) unless every find-text occurs exactly once, the output differs from the base, and the
target query marker exists exactly once. Usage: mutate-pv.py <outdir>
"""
import hashlib, json, pathlib, re, sys

HERE = pathlib.Path(__file__).resolve().parent
out = pathlib.Path(sys.argv[1]).resolve(); out.mkdir(parents=True, exist_ok=True)
spec = json.loads((HERE / "pv-mutants.json").read_text(encoding="utf-8"))
manifest, bad = [], 0
for m in spec["mutants"]:
    base = (HERE / m["base"]).read_text(encoding="utf-8")
    txt, err = base, None
    for find, repl in m["edits"]:
        n = txt.count(find)
        if n != 1:
            err = f"find-text occurs {n} times"; break
        txt = txt.replace(find, repl)
    marker = re.compile(r"\(\*@Q " + re.escape(m["target"]) + r" expect=\S+ \*\)")
    if not err and len(marker.findall(txt)) != 1:
        err = "target marker not unique"
    if not err and txt == base:
        err = "no-op"
    if err:
        bad += 1; manifest.append(dict(id=m["id"], applied=False, error=err)); print(m["id"], "NOT_APPLIED", err); continue
    if m["purpose"] == "negative":
        txt = marker.sub(f"(*@Q {m['target']} expect=false-mutant *)", txt)
    p = out / f"{m['id']}.pv"; p.write_text(txt, encoding="utf-8", newline="\n")
    rec = dict(id=m["id"], applied=True, base=m["base"], target=m["target"], purpose=m["purpose"], removes=m["removes"],
               base_sha256=hashlib.sha256(base.encode()).hexdigest(), mutant_sha256=hashlib.sha256(txt.encode()).hexdigest())
    manifest.append(rec); print(m["id"], "APPLIED", rec["base_sha256"][:12], "->", rec["mutant_sha256"][:12])
(out / "mutation-manifest.json").write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8", newline="\n")
sys.exit(2 if bad else 0)
