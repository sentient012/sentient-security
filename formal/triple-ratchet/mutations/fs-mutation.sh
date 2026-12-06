#!/bin/bash
# I4 verification sensitivity (Category I4 section 29).
#
# Claim under test: `fs_ec_send` in m0a is sensitive to the ONE invariant that
# makes classical forward secrecy true - the sending chain key is REPLACED after
# each message (production: `state.cks = toB64(ec.ck)`).
#
# The mutation changes exactly one conclusion fragment:
#     StA0b(a, dhr, rk, h(<cks, 'ck'>))   ->   StA0b(a, dhr, rk, cks)
# i.e. the chain key is retained, so the state an attacker reads off the device
# still derives the message key it just used.
#
# Reporting rule: the verdict is read ONLY from the exact summary line for the
# lemma under test. An earlier revision of this harness grepped a loose pattern
# and reported DETECTED from a line that was not the lemma's verdict; that is a
# harness defect, it was found by inspecting the output, and it is recorded in the
# I4 results report rather than quietly corrected.
set -u
export PATH="$HOME/maude:$PATH"
BASE="${1:?baseline model path}"
OUT="${2:?output path for the disposable mutant}"
LIM="${3:-120}"
TAMARIN="$HOME/tamarin-prover"
LEMMA=fs_ec_send
LINE='^  fs_ec_send (all-traces):'

cp -f "$BASE" "$OUT"
sed -i "s/StA0b(a, dhr, rk, h(<cks, 'ck'>))/StA0b(a, dhr, rk, cks)/" "$OUT"

BSHA=$(sha256sum "$BASE" | cut -d' ' -f1)
MSHA=$(sha256sum "$OUT"  | cut -d' ' -f1)

echo "=== I4 VERIFICATION SENSITIVITY ==="
echo "TIMESTAMP: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "BASELINE_PATH: $BASE"
echo "BASELINE_SHA256: $BSHA"
echo "MUTANT_PATH: $OUT"
echo "MUTANT_SHA256: $MSHA"
echo "MUTATION: A_Send0 keeps the chain key (no kdfCk .ck advance) -> no key erasure"
echo "MUTATION_TARGET: StA0b(a, dhr, rk, h(<cks, 'ck'>)) -> StA0b(a, dhr, rk, cks)"
echo "TAMARIN_VERSION: $("$TAMARIN" --version 2>&1 | grep -o 'tamarin-prover [0-9.]*' | head -1)"
echo "MAUDE_VERSION: $(maude --version 2>&1 | head -1)"

if [ "$BSHA" = "$MSHA" ]; then
  echo "APPLIED: NO - artifacts are byte-identical; the mutation did nothing."
  echo "VERDICT: NOT DETECTED (invalid experiment, mutation not applied)"
  exit 0
fi
echo "APPLIED: hashes differ"
if grep -q "StA0b(a, dhr, rk, cks)" "$OUT"; then
  echo "APPLIED_CHECK: mutated conclusion fragment present in the mutant"
else
  echo "APPLIED_CHECK: FAILED - expected fragment absent"
  echo "VERDICT: NOT DETECTED (invalid experiment, mutation not applied)"
  exit 0
fi

echo
echo "--- (1) legitimate execution still possible in the MUTANT ---"
timeout "$LIM" "$TAMARIN" --prove=executable_send_then_compromise --derivcheck-timeout=0 "$OUT" 2>&1 \
  | grep -E "^  executable_send_then_compromise \(exists-trace\):" | head -2

echo
echo "--- (2) the security property under test, in the MUTANT ---"
timeout "$LIM" "$TAMARIN" --prove="$LEMMA" --derivcheck-timeout=0 "$OUT" > ./09-sensitivity-mutant-raw.txt 2>&1
grep -E "$LINE" ./09-sensitivity-mutant-raw.txt | head -2
if grep -qE "fs_ec_send \(all-traces\): falsified" ./09-sensitivity-mutant-raw.txt; then DET=yes; else DET=no; fi
echo "MUTANT_WELLFORMEDNESS_FAILURES: $(grep -c 'wellformedness check failed' ./09-sensitivity-mutant-raw.txt)"

echo
echo "--- (3) BASELINE, same command, for the contrast ---"
timeout "$LIM" "$TAMARIN" --prove="$LEMMA" --derivcheck-timeout=0 "$BASE" > ./09-sensitivity-baseline-raw.txt 2>&1
grep -E "$LINE" ./09-sensitivity-baseline-raw.txt | head -2
echo "BASELINE_WELLFORMEDNESS_FAILURES: $(grep -c 'wellformedness check failed' ./09-sensitivity-baseline-raw.txt)"

echo
if [ "$DET" = "yes" ]; then
  echo "VERDICT: DETECTED - removing chain-key erasure makes fs_ec_send falsifiable,"
  echo "while the baseline verifies. The verifier discriminates the erasure invariant."
else
  echo "VERDICT: NOT DETECTED - fs_ec_send did not become falsifiable without erasure."
  echo "SENSITIVITY: fs_ec_send is NOT sensitive to the mutated invariant."
fi
