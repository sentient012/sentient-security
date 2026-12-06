#!/bin/bash
# Category I5 + I4-continuation-3 evidence runner.
#
# One log per model, containing: the exact command, the model identity (SHA-256 and
# size), the full verifier output, and the exit status. Nothing is summarised here -
# the verdict lines in these logs are what the reports quote.
#
# Usage: run-all.sh <evidence-dir>
set -u

PV="/d/Sentient/tools/proverif/proverif2.05/proverif.exe"
SEC="/d/Sentient/sentient-security"
I5_DIR="$SEC/formal/anon-membership"
I4_DIR="$SEC/formal/triple-ratchet/proverif"
E="${1:?evidence directory required}"

mkdir -p "$E"

run() {
  local dir="$1" file="$2" out="$3" idx="$4"
  local path="$dir/$file"
  local log="$E/$idx-$out.log"
  {
    echo "=== CATEGORY I5 / I4-CONTINUATION-3 EVIDENCE RECORD ==="
    echo "TIMESTAMP_START: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "VERIFIER: ProVerif 2.05 (D:\\Sentient\\tools\\proverif\\proverif2.05\\proverif.exe)"
    echo "MODEL_PATH: $path"
    echo "MODEL_SHA256: $(sha256sum "$path" | cut -d' ' -f1)"
    echo "MODEL_BYTES: $(stat -c%s "$path")"
    echo "COMMAND: proverif.exe $file"
    echo "--------- VERIFIER OUTPUT ---------"
  } > "$log"
  ( cd "$dir" && timeout 300 "$PV" "$file" ) >> "$log" 2>&1
  local rc=$?
  {
    echo "--------- END VERIFIER OUTPUT ---------"
    echo "RAW_EXIT: $rc"
    echo "TIMESTAMP_END: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  } >> "$log"
  echo "$out: exit=$rc"
}

# ---- I5: membership credentials ----
run "$I5_DIR" pv-i5-membership.pv         i5-membership          "20"
run "$I5_DIR" pv-i5-membership-control.pv i5-membership-control "21"
run "$I5_DIR" pv-i5-epoch.pv              i5-epoch               "22"
run "$I5_DIR" pv-i5-epoch-mutant.pv       i5-epoch-mutant        "23"
run "$I5_DIR" pv-i5-unlink.pv             i5-unlink              "24"
run "$I5_DIR" pv-i5-unlink-control.pv     i5-unlink-control      "25"
run "$I5_DIR" pv-i5-blind.pv              i5-blind               "26"
run "$I5_DIR" pv-i5-blind-control.pv      i5-blind-control       "27"
run "$I5_DIR" pv-i5-revoke.pv             i5-revoke              "28"
run "$I5_DIR" pv-i5-revoke-mutant.pv      i5-revoke-mutant       "29"

# ---- I4 continuation 3 ----
run "$I4_DIR" pv-i4-msiso.pv              i4-msiso               "40"
run "$I4_DIR" pv-i4-msiso-control.pv      i4-msiso-control       "41"
run "$I4_DIR" pv-i4-epochs-8.pv           i4-epochs-8            "42"
run "$I4_DIR" pv-i4-epochs-8-control.pv   i4-epochs-8-control    "43"

echo "=== DONE $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
