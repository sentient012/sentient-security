#!/bin/bash
# Category I6 continuation 2 - evidence for the corrected witness models.
#
# Runs all four configurations under Tamarin 1.12.0 (WSL) and records, per
# model: the exact command, model identity (SHA-256 and bytes), the complete
# verifier output including the wellformedness section, and the raw exit status.
# Verdict lines are extracted from Tamarin's own summary.
#
# Usage: run-witness-models.sh <evidence-dir>
set -u

DIR="/mnt/d/Sentient/sentient-security/formal/key-transparency"
WINDIR="/d/Sentient/sentient-security/formal/key-transparency"
E="${1:?evidence directory required}"

mkdir -p "$E"

run() {
  local file="$1" out="$2" idx="$3"
  local log="$E/$idx-$out.log"
  {
    echo "=== CATEGORY I6 CONTINUATION 2 - WITNESS MODEL EVIDENCE ==="
    echo "TIMESTAMP_START: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "VERIFIER: Tamarin 1.12.0 + Maude 3.5.1 (WSL)"
    echo "SOURCE_HEAD: $(git -C /d/Sentient/sentient-security rev-parse HEAD)"
    echo "MODEL_PATH: $WINDIR/$file"
    echo "MODEL_SHA256: $(sha256sum "$WINDIR/$file" | cut -d' ' -f1)"
    echo "MODEL_BYTES: $(stat -c%s "$WINDIR/$file")"
    echo "COMMAND: tamarin-prover --prove --derivcheck-timeout=30 $file"
    echo "--------- VERIFIER OUTPUT ---------"
  } > "$log"
  wsl -e bash -lc "export PATH=\$HOME/maude:\$PATH; cd $DIR && timeout 300 ~/tamarin-prover --prove --derivcheck-timeout=30 $file" >> "$log" 2>&1
  local rc=$?
  {
    echo "--------- END VERIFIER OUTPUT ---------"
    echo "RAW_EXIT: $rc"
    echo "VERDICT_LINES:"
    grep -aE "^  (no_split_view|executable_cosigned|executable_conflict|witness_exclusive) " "$log" | sed 's/^/  /' || true
    grep -a "All wellformedness checks were successful" "$log" | sed 's/^/  WELLFORMEDNESS: /' || true
    grep -a "WARNING:.*wellformedness" "$log" | sed 's/^/  WELLFORMEDNESS: /' || true
    echo "TIMESTAMP_END: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  } >> "$log"
  echo "$out: exit=$rc"
}

run kt-witness-quorum.spthy                   i6-quorum-3of4-base        "61"
run kt-witness-quorum-four-of-four.spthy      i6-quorum-4of4-control     "62"
run kt-witness-quorum-two-of-four.spthy       i6-quorum-2of4-control     "63"
run kt-witness-quorum-two-corrupt.spthy       i6-quorum-two-corrupt      "64"

echo "=== DONE $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
