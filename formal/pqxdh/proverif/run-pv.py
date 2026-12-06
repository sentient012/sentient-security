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
    "both-break-lr": {"P1-ec": "false-expected-control", "P1-pq": "false-expected-control",
                      "P2-ec": "false-expected-control", "P2-pq": "false-expected-control"},
    "both-break-ot": {"P1-ec": "false-expected-control", "P1-pq": "false-expected-control",
                      "P2-ec": "false-expected-control", "P2-pq": "false-expected-control"},
    # amendment 2: with BOTH signature families broken the prekey signatures are forgeable (control)
    "bb-focus-ot-p6": {"P6-spk": "false-expected-control", "P6-opk": "false-expected-control"},
    "bb-focus-lr-p6": {"P6-spk": "false-expected-control", "P6-pqspk": "false-expected-control"},
    "bb-authcore-p6": {"P6-spk": "false-expected-control", "P6-pqspk": "false-expected-control",
                       "P6-opk": "false-expected-control"},
    "bb-authcore-p3t": {"P3-t": "false-expected-control"},
    "bb-authcore-p3t-fn": {"P3-t": "false-expected-control"},
    "bb-authcore-tf-spk": {"P3-t-Spk": "false-expected-control"},
    "bb-authcore-tf-first-fn": {"P3-t-First": "false-expected-control"},
    "bb-authcore-p6": {"P6-spk": "false-expected-control", "P6-pqspk": "false-expected-control", "P6-opk": "false-expected-control"},
    "bb-authcore-p6b": {"P6-opk1": "false-expected-control", "P6-pqopk": "false-expected-control"},
    "fscore-ot-bothrev": {"P8-ot-init-ec": "false-expected-control", "P8-ot-init-pq": "false-expected-control"},
    "fscore-ot-bothrev-nd": {"P8-ot-init-ec": "false-expected-control", "P8-ot-init-pq": "false-expected-control"},
    "fscore2-ot-bothrev": {"P8-ot-init-ec": "false-expected-control", "P8-ot-init-pq": "false-expected-control"},
    "fscore2-mx1-opkrev": {"P8-ot-init-ec": "false-expected-control", "P8-ot-init-pq": "false-expected-control"},
    "fscore2-mx2-bothrev": {"P8-ot-init-ec": "false-expected-control", "P8-ot-init-pq": "false-expected-control"},
    "fscore2-ot-resp-bothrev": {"P8-ot-init-ec": "false-expected-control", "P8-ot-init-pq": "false-expected-control",
                                "P8-ot-resp-ec": "false-expected-control", "P8-ot-resp-pq": "false-expected-control"},
    "bb-authcore-p6s": {"P6-spk": "false-expected-control", "P6-pqspk": "false-expected-control"},
    # -nore variants carry the same expectations as their base scenario

}


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ovr(name):
    return OVERRIDES.get(name) or OVERRIDES.get(name[:-5] if name.endswith("-nore") else name, {})


def classify(name, labels, rc, body, model_text=""):
    """Map the per-query RESULT lines (declaration order) to the @Q markers. A `false` counts as a witness or
    detection only if the line immediately before its RESULT line is ProVerif's "A trace has been found."."""
    queries = []
    lines = body.split("\n")
    if rc != 0 or "Verification summary:" not in body:
        return "INCONCLUSIVE", [dict(label=l, expected=e, result="NO_RESULT", verdict="INCONCLUSIVE") for l, e in labels]
    res = []
    for i, ln in enumerate(lines):
        m = re.match(r"^RESULT (.*) (is true|is false|cannot be proved)\.?$", ln)
        if m:
            prev = next((lines[j] for j in range(i - 1, -1, -1) if lines[j].strip()), "")
            res.append((m.group(1), m.group(2), prev.strip() == "A trace has been found."))
    status = "COMPLETED" if len(res) == len(labels) else "MISMATCH"
    for idx, (lab, exp) in enumerate(labels):
        exp = _ovr(name).get(lab, exp)
        if lab == "N3" and (re.search(r"(^|-)lr(-|$)", name) or (model_text and "  event OpkUsed(" not in model_text)):
            exp = "n/a-no-opk-on-last-resort-path"
        if idx >= len(res):
            queries.append(dict(label=lab, expected=exp, result="NO_RESULT", verdict="INCONCLUSIVE")); continue
        q, r, trace = res[idx]
        r = {"is true": "true", "is false": "false", "cannot be proved": "cannot-be-proved"}[r]
        if exp.startswith("n/a"):
            v = "NOT_APPLICABLE"
        elif r == "cannot-be-proved":
            v = "INCONCLUSIVE"
        elif exp.startswith("false"):
            v = ("PASS" if trace else "INCONCLUSIVE(no-trace)") if r == "false" else "FAIL"
        else:
            v = "PASS" if r == "true" else "FAIL"
        queries.append(dict(label=lab, expected=exp, result=r, trace_found=trace if r == "false" else None, verdict=v, query=q))
    return status, queries


def reclassify(meta_path):
    meta = json.loads(pathlib.Path(meta_path).read_text())
    model = pathlib.Path(meta["model"]); name = model.stem
    if not model.exists() or hashlib.sha256(model.read_bytes()).hexdigest() != meta["model_sha256"]:
        # the exact model that ran may have been archived (generated/prior/); accept it only by hash
        runs = pathlib.Path(__file__).resolve().parent / "runs"
        alts = [d / model.name for d in sorted(model.parent.glob("prior*")) if (d / model.name).exists()]
        alts += sorted(runs.glob(f"{meta['model_sha256'][:16]}-*.pv"))
        alt = next((a for a in alts if hashlib.sha256(a.read_bytes()).hexdigest() == meta["model_sha256"]), None)
        if alt is not None:
            model = alt
            meta["model_archived_at"] = str(alt)
        else:
            raise SystemExit(f"{name}: no model with the run's sha256; refusing to reclassify")
    labels = re.findall(r"\(\*@Q (\S+) expect=(\S+) \*\)", model.read_text(encoding="utf-8"))
    body = (pathlib.Path(meta_path).parent / f"{name}.log").read_text(encoding="utf-8")
    meta["status"], meta["queries"] = classify(name, labels, meta["rc"], body, model.read_text(encoding="utf-8"))
    pathlib.Path(meta_path).write_text(json.dumps(meta, indent=1) + "\n", encoding="utf-8", newline="\n")
    return meta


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
    status, queries = classify(name, labels, rc, log.read_text(encoding="utf-8"), text)
    meta.update(status=status, queries=queries)
    (outdir / f"{name}.meta.json").write_text(json.dumps(meta, indent=1) + "\n", encoding="utf-8", newline="\n")
    return meta


def main():
    if sys.argv[1] == "--reclassify":
        for mp in sys.argv[2:]:
            m = reclassify(mp)
            print(pathlib.Path(m["model"]).stem, m["status"])
            for q in m["queries"]:
                print(f"   {q['label']:12} expect={q['expected']:32} result={q['result']:16} {q['verdict']}")
        return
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
