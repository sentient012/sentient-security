#!/usr/bin/env python3
"""Write and verify EVIDENCE-MANIFEST.txt for an evidence directory (sha256, bytes, path; LF).

Usage: seal-manifest.py <evidence_dir> "<scope line>"   — refuses if the manifest already exists.
       seal-manifest.py --verify <evidence_dir>
"""
import hashlib
import pathlib
import re
import sys


def verify(d):
    t = (d / "EVIDENCE-MANIFEST.txt").read_text(encoding="utf-8")
    rows = re.findall(r"^([0-9a-f]{64})\s+(\d+)\s+(\S.*)$", t, re.M)
    bad = 0
    for h, n, p in rows:
        b = (d / p).read_bytes()
        if hashlib.sha256(b).hexdigest() != h or len(b) != int(n):
            bad += 1
            print("MISMATCH", p)
    listed = {p for _, _, p in rows}
    extra = [p.relative_to(d).as_posix() for p in d.rglob("*") if p.is_file()
             and p.name != "EVIDENCE-MANIFEST.txt" and p.relative_to(d).as_posix() not in listed]
    for e in extra:
        print("UNLISTED", e)
    m = (d / "EVIDENCE-MANIFEST.txt").read_bytes()
    crlf = m.count(b"\r\n")
    print(f"verified {len(rows)} entries, mismatches {bad}, unlisted {len(extra)}, manifest sha256 "
          f"{hashlib.sha256(m).hexdigest()} bytes {len(m)} crlf {crlf}")
    return bad == 0 and not extra


def main():
    if sys.argv[1] == "--verify":
        sys.exit(0 if verify(pathlib.Path(sys.argv[2]).resolve()) else 1)
    d = pathlib.Path(sys.argv[1]).resolve()
    if (d / "EVIDENCE-MANIFEST.txt").exists():
        sys.exit("manifest exists: sealed evidence is never rewritten")
    rows = []
    for p in sorted(x for x in d.rglob("*") if x.is_file()):
        b = p.read_bytes()
        rows.append((hashlib.sha256(b).hexdigest(), len(b), p.relative_to(d).as_posix(), b.count(b"\r\n")))
    crlf = [r[2] for r in rows if r[3]]
    hdr = [f"EVIDENCE MANIFEST — {d.name}", f"scope: {sys.argv[2]}",
           "format: sha256  bytes  path   (paths relative to this directory)",
           f"entries: {len(rows)}   files containing CRLF: {len(crlf)}", ""]
    body = "\n".join(hdr + [f"{h}  {n:>9}  {p}" for h, n, p, _ in rows]) + "\n"
    (d / "EVIDENCE-MANIFEST.txt").write_text(body, encoding="utf-8", newline="\n")
    print(f"{len(rows)} entries; CRLF files: {crlf}")
    verify(d)


if __name__ == "__main__":
    main()
