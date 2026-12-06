#!/bin/bash
# One Tamarin run, for interactive probing. Evidence runs go through
# run-group-state.sh / run-all.sh, which record identities and classifications.
#   one.sh <model-dir-under-/mnt/d/Sentient/sentient-security> <model.spthy> <lemma> [timeout]
set -u
D="$1"; M="$2"; L="$3"; T="${4:-300}"
export PATH="$HOME/maude:$PATH"
cd "/mnt/d/Sentient/sentient-security/$D" || exit 1
timeout "$T" "$HOME/tamarin-prover" --prove="$L" --derivcheck-timeout=30 "$M" 2>&1
