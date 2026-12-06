#!/bin/bash
# Category I5 - group-state transition verification runner (Tamarin 1.12.0 / Maude 3.5.1).
#
# One log per (model, lemma). Each log carries: the exact command, the model
# identity (SHA-256 and size), the verifier and Maude versions, the full output,
# the exit status and a CLASSIFICATION line derived from the EXACT verdict line
# (never from a loose grep - that mistake is recorded in I4 ledger 6.6 and is not
# repeated here).
#
#   run-group-state.sh <evidence-dir>
set -u

E="${1:?evidence directory required}"
REPO="/mnt/d/Sentient/sentient-security"
DIR="$REPO/formal/anon-membership"
OUT="/mnt/d/Sentient/audit-reports/$E"
mkdir -p "$OUT"

MODELS="pg-apply-change pg-apply-change-mutant-noadmin pg-apply-change-mutant-ghost pg-apply-change-mutant-stale"
LEMMAS="executable_legit authority_provenance dissolve_provenance chain_continuity no_action_after_removal no_action_after_leave"

idx=10
for m in $MODELS; do
  for l in $LEMMAS; do
    idx=$((idx+1))
    log="$OUT/${idx}-i5-grp-${m}--${l}.log"
    {
      echo "=== CATEGORY I5 GROUP-STATE EVIDENCE RECORD ==="
      echo "TIMESTAMP_START: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
      echo "VERIFIER: tamarin-prover 1.12.0 + maude 3.5.1 (WSL, local extraction)"
      echo "MODEL_PATH: $DIR/$m.spthy"
      echo "MODEL_SHA256: $(sha256sum "$DIR/$m.spthy" | cut -d' ' -f1)"
      echo "MODEL_BYTES: $(stat -c%s "$DIR/$m.spthy")"
      echo "COMMAND: tamarin-prover --prove=$l --derivcheck-timeout=30 $m.spthy"
      echo "--------- VERIFIER OUTPUT ---------"
    } > "$log"
    export PATH="$HOME/maude:$PATH"
    ( cd "$DIR" && timeout 900 "$HOME/tamarin-prover" --prove="$l" --derivcheck-timeout=30 "$m.spthy" ) >> "$log" 2>&1
    rc=$?
    verdict=$(grep -hE "^  $l \(all-traces\): (verified|falsified)|^  $l \(exists-trace\): (verified|falsified)" "$log" | head -1)
    {
      echo "--------- END VERIFIER OUTPUT ---------"
      echo "VERDICT_LINE: ${verdict:-<none>}"
      echo "RAW_EXIT: $rc"
      if [ "$rc" -eq 124 ]; then
        echo "CLASSIFICATION: TIMEOUT"
      elif [ -z "$verdict" ]; then
        echo "CLASSIFICATION: NO VERDICT (infrastructure failure, not a security result)"
      else
        echo "CLASSIFICATION: ${verdict#*: }"
      fi
      echo "TIMESTAMP_END: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    } >> "$log"
    echo "$m / $l: ${verdict:-<none>} (exit $rc)"
  done
done
echo "=== I5 GROUP-STATE RUN COMPLETE: $OUT ==="
