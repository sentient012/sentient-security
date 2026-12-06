#!/usr/bin/env python3
"""Run the stateful Tamarin model (baseline lemmas + negative-control mutants) and classify outcomes.

Rules: a lemma counts only from its verbatim tamarin summary line. TIMEOUT / missing line = INCONCLUSIVE.
A mutant is refused unless its find-text occurs exactly once and the output differs from the baseline.
Usage: run-stateful.py <outdir> [timeout_s] [spec.json]   (default spec: mutants.json)
"""
import hashlib, json, pathlib, re, subprocess, sys, time

HERE = pathlib.Path(__file__).resolve().parent
OUT = pathlib.Path(sys.argv[1]).resolve(); OUT.mkdir(parents=True, exist_ok=True)
TO = int(sys.argv[2]) if len(sys.argv) > 2 else 90
spec = json.loads((HERE / (sys.argv[3] if len(sys.argv) > 3 else "mutants.json")).read_text())   # optional spec file (amendment 2)
base_text = (HERE / spec["baseline"]).read_text()
LEMMAS = re.findall(r"^lemma (\w+)", base_text, re.M)

def wslpath(p):
    s = str(p).replace("\\", "/")
    return "/mnt/" + s[0].lower() + s[2:]

def tamarin(model, lemma, heur=None):
    hflag = f"--heuristic={heur} " if heur else ""
    cmd = f'export PATH=$HOME/maude:$PATH; timeout {TO} $HOME/tamarin-prover {hflag}--prove={lemma} "{wslpath(model)}"'
    t0 = time.time()
    p = subprocess.run(["wsl", "-e", "bash", "-lc", cmd], capture_output=True, text=True, encoding="utf-8", errors="replace")
    dt = time.time() - t0
    log = p.stdout + p.stderr
    m = re.search(rf"^\s*{lemma} \((all-traces|exists-trace)\): (verified|falsified[^\n]*?)\s*\((\d+) steps\)", log, re.M)
    if p.returncode == 124: status = "TIMEOUT"
    elif m: status = "verified" if m.group(2) == "verified" else "falsified"
    else: status = "NO_RESULT"
    return status, (m.group(0).strip() if m else ""), p.returncode, dt, log

results = []
def record(kind, ident, model, lemma, expect, heur=None):
    st, line, rc, dt, log = tamarin(model, lemma, heur)
    (OUT / f"{ident}__{lemma}{('__h' + heur) if heur else ''}.log").write_text(log, encoding="utf-8", newline="\n")
    h = hashlib.sha256(pathlib.Path(model).read_bytes()).hexdigest()
    ok = (st == expect)
    verdict = ("PASS" if ok else "FAIL") if st in ("verified", "falsified") else "INCONCLUSIVE"
    if kind == "mutant":
        verdict = "DETECTED" if st == "falsified" else ("NOT_DETECTED" if st == "verified" else "INCONCLUSIVE")
    r = dict(kind=kind, id=ident, lemma=lemma, heuristic=heur or "default", model_sha256=h, expected=expect, status=st, line=line, rc=rc, seconds=round(dt, 1), verdict=verdict)
    results.append(r); print(json.dumps(r))

base = HERE / spec["baseline"]
for l in LEMMAS:
    record("baseline", "baseline", base, l, "verified")
for m in spec["mutants"]:
    txt, bad = base_text, None
    for find, repl in m["edits"]:
        n = txt.count(find)
        if n != 1:
            bad = n; break
        txt = txt.replace(find, repl)
    if bad is not None:
        results.append(dict(kind="mutant", id=m["id"], verdict="NOT_APPLIED", occurrences=bad)); print(results[-1]); continue
    if txt == base_text:
        results.append(dict(kind="mutant", id=m["id"], verdict="NOT_APPLIED", reason="no-op")); continue
    mp = OUT / f"{m['id']}.spthy"; mp.write_text(txt, encoding="utf-8", newline="\n")
    if m.get("heuristic"):
        record("paired-baseline", "baseline", base, m["lemma"], "verified", m["heuristic"])
    record("mutant", m["id"], mp, m["lemma"], "falsified", m.get("heuristic"))
(OUT / "stateful-results.json").write_text(json.dumps(results, indent=1) + "\n", encoding="utf-8", newline="\n")
