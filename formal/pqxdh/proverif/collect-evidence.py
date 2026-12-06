#!/usr/bin/env python3
"""Collect finished ProVerif runs into an evidence directory and archive the exact models that ran.

Usage: collect-evidence.py <evidence_dir> <run_dir> [<run_dir> ...]

For every <run_dir>/*.meta.json whose verifier process has finished (rc present):
  * re-derives the verdicts from the sealed log with run-pv.classify (never trusts the stored verdicts),
  * locates the exact model by sha256 (the recorded path, generated/prior*/, diagnostics/, or the run dir),
  * copies <name>.log, <name>.meta.json and the model as <name>.model.pv into <evidence_dir>/<run_dir name>/,
  * archives the model in formal/pqxdh/proverif/runs/<sha256[:16]>-<name>.pv (deduplicated).
Refuses (exit 2) if any model cannot be found by hash. Writes <evidence_dir>/pv-index.json.
"""
import hashlib
import importlib.util
import json
import pathlib
import re
import shutil
import sys

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("runpv", HERE / "run-pv.py")
runpv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runpv)

sha = lambda b: hashlib.sha256(b).hexdigest()


def find_model(meta, run_dir):
    want = meta["model_sha256"]
    p = pathlib.Path(meta["model"])
    cands = [p, *(sorted(p.parent.glob("prior*/" + p.name))), run_dir / p.name,
             HERE / "diagnostics" / p.name, HERE / "generated" / p.name,
             *sorted((HERE / "runs").glob(f"{want[:16]}-*.pv"))]
    for c in cands:
        if c.exists() and sha(c.read_bytes()) == want:
            return c
    return None


def main():
    ev = pathlib.Path(sys.argv[1]).resolve()
    archive = HERE / "runs"
    archive.mkdir(exist_ok=True)
    index, bad = [], 0
    for rd in map(pathlib.Path, sys.argv[2:]):
        for mp in sorted(rd.glob("*.meta.json")):
            meta = json.loads(mp.read_text(encoding="utf-8"))
            name = pathlib.Path(meta["model"]).stem
            model = find_model(meta, rd)
            if model is None:
                print(f"REFUSED {rd.name}/{name}: no model with sha256 {meta['model_sha256'][:16]}")
                bad += 1
                continue
            text = model.read_text(encoding="utf-8")
            labels = re.findall(r"\(\*@Q (\S+) expect=(\S+) \*\)", text)
            body = (rd / f"{name}.log").read_text(encoding="utf-8")
            meta["status"], meta["queries"] = runpv.classify(name, labels, meta["rc"], body, text)
            out = ev / rd.name
            out.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(rd / f"{name}.log", out / f"{name}.log")
            (out / f"{name}.meta.json").write_text(json.dumps(meta, indent=1) + "\n", encoding="utf-8", newline="\n")
            shutil.copyfile(model, out / f"{name}.model.pv")
            arc = archive / f"{meta['model_sha256'][:16]}-{name}.pv"
            if not arc.exists():
                shutil.copyfile(model, arc)
            index.append(dict(run=rd.name, model=name, model_sha256=meta["model_sha256"], archived=arc.name,
                              rc=meta["rc"], seconds=meta["seconds"], status=meta["status"],
                              queries=[{k: q.get(k) for k in ("label", "expected", "result", "trace_found", "verdict")}
                                       for q in meta["queries"]]))
    (ev / "pv-index.json").write_text(json.dumps(index, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(index)} runs collected, {bad} refused")
    sys.exit(2 if bad else 0)


if __name__ == "__main__":
    main()
