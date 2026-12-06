#!/bin/bash
# ============================================================================
# FORMAL NEGATIVE CONTROLS — mutation suite entry point  (Category I3 §11)
#
# This file was REWRITTEN. The previous version applied eight `perl -pe`
# substitutions written against the superseded `Eq(...)` model text. The
# current models contain no `Eq(...)` premise, so every substitution matched
# ZERO times, perl copied the input unchanged, and the runner then proved the
# UNMUTATED model and reported "verified" — a false negative control.
#
# It now delegates to:
#   mutate.py  — proves each mutation applies exactly as declared (§11)
#   run.py     — parses the mutated model, runs the property it should
#                violate, and classifies the outcome (§11, §24)
#   selftest.py— proves the runner itself never scores a non-result as success
#                (§12)
#
# Nothing here is ever reported as "security verified". The only outputs are
# the verifier's own words, verbatim.
#
# usage: RUN.sh [outdir] [timeout_seconds]
#        RUN.sh --selftest
# ============================================================================
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
export PATH="$HOME/maude:$PATH"

if [ "${1:-}" = "--selftest" ]; then
  exec python3 "$HERE/selftest.py"
fi

OUT=${1:-/mnt/d/Sentient/audit-reports/evidence-0.13.0-category-i2-i3-recovery/mutations}
TMO=${2:-120}
mkdir -p "$OUT"
echo "MUTATION SUITE — $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "outdir: $OUT"
echo "timeout: ${TMO}s"
echo "tamarin: $("$HOME/tamarin-prover" --version 2>&1 | grep -o 'tamarin-prover [0-9.]*' | head -1)"
echo "maude:   $(maude --version 2>&1 | head -1)"
echo
exec python3 "$HERE/run.py" "$OUT" "$TMO"
