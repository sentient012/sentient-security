#!/bin/bash
# Category I5 continuation 4 - evidence for the two outstanding VOPRF controls.
#
# One log per model: exact command, model identity (SHA-256 and bytes), the full
# verifier output and the raw exit status. Verdict lines are parsed out of the
# verifier's own output, never asserted here.
#
# Usage: run-token-controls.sh <evidence-dir>
set -u

PV="/d/Sentient/tools/proverif/proverif2.05/proverif.exe"
DIR="/d/Sentient/sentient-security/formal/anon-membership"
E="${1:?evidence directory required}"

mkdir -p "$E"

run() {
  local file="$1" out="$2" idx="$3"
  local log="$E/$idx-$out.log"
  {
    echo "=== CATEGORY I5 CONTINUATION 4 - VOPRF SENSITIVITY EVIDENCE ==="
    echo "TIMESTAMP_START: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "VERIFIER: ProVerif 2.05 ($PV)"
    echo "SOURCE_HEAD: $(git -C /d/Sentient/sentient-security rev-parse HEAD)"
    echo "MODEL_PATH: $DIR/$file"
    echo "MODEL_SHA256: $(sha256sum "$DIR/$file" | cut -d' ' -f1)"
    echo "MODEL_BYTES: $(stat -c%s "$DIR/$file")"
    echo "COMMAND: proverif.exe $file"
    echo "--------- VERIFIER OUTPUT ---------"
  } > "$log"
  ( cd "$DIR" && timeout 300 "$PV" "$file" ) >> "$log" 2>&1
  local rc=$?
  {
    echo "--------- END VERIFIER OUTPUT ---------"
    echo "RAW_EXIT: $rc"
    echo "VERDICT_LINES:"
    grep -a "^RESULT " "$log" | sed 's/^/  /' || true
    echo "TIMESTAMP_END: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  } >> "$log"
  echo "$out: exit=$rc"
}

run pv-i5-token-pin.pv                 i5-token-pin-base            "70"
run pv-i5-token-pin-mutant-nopin.pv    i5-token-pin-mutant-nopin    "71"
run pv-i5-token.pv                     i5-token-unforge-base        "72"
run pv-i5-token-mutant-keyleak.pv      i5-token-unforge-mutant-keyleak "73"

echo "=== DONE $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
