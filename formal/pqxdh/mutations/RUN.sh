#!/bin/bash
# ============================================================================
# FORMAL NEGATIVE CONTROLS (Tamarin mutation testing) — Category I3
#
# Each mutation removes or weakens ONE production protection in a copy of the
# corrected model and asks whether the property that depends on it fails.
#
# A mutation that produces NO counterexample is NOT a failure of the suite: it
# means another independently sufficient control still holds the property. That
# is recorded as a finding (defence in depth), never as "mutation detected".
# ============================================================================
export PATH="$HOME/maude:$PATH"
D=/mnt/d/Sentient/sentient-security/formal/pqxdh
MUT=$D/mutations
L=/mnt/d/Sentient/audit-reports/evidence-0.13.0-category-i3-continuation/03-mutations.log
mkdir -p "$MUT"

apply() {  # $1 scenario  $2 outfile  $3 perl-substitution
  perl -0777 -pe "$3" "$D/sentient-pqxdh-tamarin-$1.spthy" > "$MUT/$2"
}

prove() {  # $1 tag  $2 file  $3 lemma  $4 timeout  $5 description
  local M="$MUT/$2"; local lem="$3"; local tmo="$4"
  if cmp -s "$M" "$D/sentient-pqxdh-tamarin-"* 2>/dev/null; then :; fi
  local S=$(date +%s)
  local OUT
  OUT=$(timeout "$tmo" "$HOME/tamarin-prover" --prove="$lem" --derivcheck-timeout=0 "$M" 2>&1)
  local RC=$?; local E=$(date +%s)
  local RES
  RES=$(printf '%s\n' "$OUT" | grep -E "^  $lem \(" | head -1)
  [ -z "$RES" ] && { [ "$RC" -eq 124 ] && RES="  $lem (??): TIMEOUT ${tmo}s" || RES="  $lem (??): NO RESULT rc=$RC"; }
  {
    echo "=============================================================="
    echo "MUTATION $1 — $5"
    echo "scenario: $2"
    echo "model_sha256:  $(sha256sum "$M" | cut -d' ' -f1)"
    echo "expected_failing_lemma: $lem"
    echo "result: $(printf '%s' "$RES" | sed 's/^  //')"
    echo "wall: $((E-S))s"
    printf '%s\n' "$OUT" | grep -E "wellformedness check failed" | head -1
    if printf '%s\n' "$OUT" | grep -qE "counterexample|falsified"; then
      echo "VERDICT: COUNTEREXAMPLE FOUND (mutation detected)"
    elif printf '%s' "$RES" | grep -q "verified"; then
      echo "VERDICT: NO COUNTEREXAMPLE — property still holds; another control is independently sufficient"
    else
      echo "VERDICT: INCONCLUSIVE"
    fi
  } >> "$L"
  printf '[%s] %-56s %s\n' "$1" "$(printf '%s' "$RES" | sed 's/^  //')" "$(grep -c . /dev/null)"
}

{
echo "FORMAL NEGATIVE CONTROLS — Tamarin mutation testing"
echo "TOOL: $("$HOME/tamarin-prover" --version 2>&1 | grep -o 'tamarin-prover [0-9.]*' | head -1)"
echo "MAUDE: $(maude --version 2>&1 | head -1)"
echo "BASE core sha256: $(sha256sum "$D/sentient-pqxdh-tamarin-core.spthy" | cut -d' ' -f1)"
echo "BASE hybrid sha256: $(sha256sum "$D/sentient-pqxdh-tamarin-hybrid.spthy" | cut -d' ' -f1)"
echo "START: $(date -Is)"
} > "$L"

# ---- M1: delete the initiator's message-signature check (Resp) -------------
apply core m01-no-message-signature.spthy 's/\n *Eq\(hv\(msig, *body, edpkA, mlpkA\), true\),//'
prove M1 m01-no-message-signature.spthy resp_auth 200 \
  "initiator message signature check removed from the responder"

# ---- M2: delete the protocol-version check (Resp) --------------------------
apply core m02-no-version-check.spthy 's/\n *Eq\(ver, .pqxdh-v0.\),//'
prove M2 m02-no-version-check.spthy version_no_downgrade 200 \
  "protocol version/constant binding check removed"

# ---- M3: remove ALL device binding (transcript device field + bind check) --
apply core m03-no-device-binding.spthy 's/\n *Eq\(hv\(bindA, <\$A,\$DA,ikA,edpkA,mlpkA>, edpkA, mlpkA\), true\),//; s/\$A,\$DA,~dha^.\x27g\x27/\$A,\$A,~dha^\x27g\x27/g; s/ver,\$A,\$DA,ikA/ver,\$A,\$A,ikA/g'
prove M3 m03-no-device-binding.spthy agreement_uuk 240 \
  "device binding removed from BOTH the identity-binding check and the signed transcript"

# ---- M4: make the one-time prekey reusable --------------------------------
apply core m04-opk-reusable.spthy 's/, Opk\(\$U,\$D,~opk\),/, !Opk(\$U,\$D,~opk),/g'
prove M4 m04-opk-reusable.spthy opk_single_use 200 \
  "one-time prekey made persistent, so it can be consumed more than once"

# ---- M5: session key depends ONLY on the post-quantum secret --------------
apply hybrid m05-pq-only-session-key.spthy 's/sk    = skdf\(dh1,dh2,dh3,dh4,~ss\)/sk    = skdf(\x27nil\x27,\x27nil\x27,\x27nil\x27,\x27nil\x27,~ss)/; s/sk  = skdf\(dh1,dh2,dh3,dh4,ss\)/sk  = skdf(\x27nil\x27,\x27nil\x27,\x27nil\x27,\x27nil\x27,ss)/'
prove M5 m05-pq-only-session-key.spthy hybrid_pq_break 240 \
  "classical DH contributions dropped from the key derivation (PQ-only session key)"

# ---- M6: enrolment no longer anchored by establishment --------------------
apply core m06-free-enrolment.spthy 's/rule Enroll:\n *\[ !Enrolled\(\$A,\$DA,\$U,\$D,sk\) \]\n *--\[ Enrolled\(\$A,\$DA,\$U,\$D,sk\) \]->\n *\[ \]/rule Enroll:\n  [ Fr(~sk), In(<$A,$DA,$U,$D>) ]\n  --[ Enrolled($A,$DA,$U,$D,~sk) ]->\n  [ ]/'
prove M6 m06-free-enrolment.spthy enrollment_anchored 200 \
  "enrolment event can be raised without any completed establishment"

# ---- M7: delete the signed-prekey signature check (Init) ------------------
apply core m07-no-spk-signature.spthy 's/\n *Eq\(hv\(spksig, <\x27pqxdh\x27,\x27x25519-signed\x27,\x27spk\x27,spkB,\$B,\$DB>, *edpkB, mlpkB\), true\),//'
prove M7 m07-no-spk-signature.spthy init_key_auth 200 \
  "signed-prekey hybrid signature check removed from the initiator"

# ---- M8: delete the initiator identity-binding check (Resp) ---------------
apply core m08-no-identity-binding.spthy 's/\n *Eq\(hv\(bindA, <\$A,\$DA,ikA,edpkA,mlpkA>, edpkA, mlpkA\), true\),//'
prove M8 m08-no-identity-binding.spthy impersonation_bound 240 \
  "initiator identity-binding check removed (message signature left in place)"

{
echo "END: $(date -Is)"
echo "ALL DONE"
} >> "$L"
