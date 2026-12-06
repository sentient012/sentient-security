#!/usr/bin/env python3
"""Run generated ProVerif models and classify every query result against its declared expectation.

Usage: run-pv.py <outdir> <timeout_s> <jobs> <model.pv> [<model.pv> ...]

Classification (never inferred from an exit code alone):
  * a query counts only from the verbatim "RESULT ... is true./is false./cannot be proved." lines of the
    final "Verification summary"; results are mapped to queries by the (*@Q label expect=...*) markers,
    in declaration order, and the runner REFUSES to classify if the counts differ;
  * "cannot be proved" = INCONCLUSIVE; timeout / missing summary / parse error = INCONCLUSIVE (whole model);
  * a `false` reachability witness counts only if ProVerif reports that a trace was found for it.
Writes <outdir>/<model>.log, <model>.meta.json and pv-results.json (all LF, UTF-8).
"""
import concurrent.futures as cf
import datetime
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import time

PROVERIF = r"D:\Sentient\tools\proverif\proverif2.05\proverif.exe"
# scenario-level expectation overrides (the model is deliberately weakened: a FALSE is the correct answer)
OVERRIDES = {
    "both-break-ot": {"P1-ec": "false-expected-control", "P1-pq": "false-expected-control",
                      "P2-ec": "false-expected-control", "P2-pq": "false-expected-control"},
}


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run(model, outdir, timeout):
    model = pathlib.Path(model).resolve()
    name = model.stem
    text = model.read_text(encoding="utf-8")
    labels = re.findall(r"\(\*@Q (\S+) expect=(\S+) \*\)", text)
    log = outdir / f"{name}.log"
    meta = dict(model=str(model), model_sha256=hashlib.sha256(model.read_bytes()).hexdigest(),
                verifier="ProVerif 2.05", argv=[PROVERIF, str(model)], timeout_s=timeout, start=now())
    t0 = time.time()
    with open(log, "w", encoding="utf-8", newline="\n") as fh:
        p = subprocess.Popen([PROVERIF, str(model)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        meta["pid"] = p.pid
        try:
            out, _ = p.communicate(timeout=timeout)
            rc = p.returncode
        except subprocess.TimeoutExpired:
            p.kill()  # this exact child only
            out, _ = p.communicate()
            rc = "TIMEOUT"
        fh.write(out.decode("utf-8", "replace").replace("\r\n", "\n"))
    meta.update(end=now(), seconds=round(time.time() - t0, 1), rc=rc)
    body = log.read_text(encoding="utf-8")
    summ = body.split("Verification summary:")
    queries = []
    if rc != 0 or len(summ) < 2:
        status = "INCONCLUSIVE"
        for lab, exp in labels:
            queries.append(dict(label=lab, expected=exp, result="NO_RESULT", verdict="INCONCLUSIVE"))
    else:
        status = "COMPLETED"
        res = re.findall(r"^Query (.*?) (is true|is false|cannot be proved)\.?$", summ[-1], re.M)
        if len(res) != len(labels):
            status = "MISMATCH"
        # witnesses: did ProVerif reconstruct a trace for each false query? (per-query section)
        sections = re.split(r"^-- Query ", body, flags=re.M)[1:]
        for idx, (lab, exp) in enumerate(labels):
            exp = OVERRIDES.get(name, {}).get(lab, exp)
            if idx >= len(res):
                queries.append(dict(label=lab, expected=exp, result="NO_RESULT", verdict="INCONCLUSIVE"))
                continue
            q, r = res[idx]
            r = {"is true": "true", "is false": "false", "cannot be proved": "cannot-be-proved"}[r]
            trace = None
            if r == "false":
                sec = next((s for s in sections if s.startswith(q[:60])), "")
                trace = ("A trace has been found." in sec) or ("trace has been found" in sec)
            if r == "cannot-be-proved":
                v = "INCONCLUSIVE"
            elif exp.startswith("false"):
                v = ("PASS" if trace else "INCONCLUSIVE(no-trace)") if r == "false" else "FAIL"
            else:
                v = "PASS" if r == "true" else "FAIL"
            queries.append(dict(label=lab, expected=exp, result=r, trace_found=trace, verdict=v, query=q))
    meta.update(status=status, queries=queries)
    (outdir / f"{name}.meta.json").write_text(json.dumps(meta, indent=1) + "\n", encoding="utf-8", newline="\n")
    return meta


def main():
    outdir = pathlib.Path(sys.argv[1]).resolve()
    outdir.mkdir(parents=True, exist_ok=True)
    timeout, jobs, models = int(sys.argv[2]), int(sys.argv[3]), sys.argv[4:]
    allm = []
    with cf.ThreadPoolExecutor(max_workers=jobs) as ex:
        for m in ex.map(lambda x: run(x, outdir, timeout), models):
            allm.append(m)
            print(f"{pathlib.Path(m['model']).stem}: {m['status']} rc={m['rc']} {m['seconds']}s", flush=True)
            for q in m["queries"]:
                print(f"   {q['label']:12} expect={q['expected']:26} result={q['result']:16} {q['verdict']}", flush=True)
    agg = outdir / "pv-results.json"
    prev = json.loads(agg.read_text()) if agg.exists() else []
    prev = [p for p in prev if p["model"] not in {m["model"] for m in allm}] + allm
    agg.write_text(json.dumps(prev, indent=1) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
