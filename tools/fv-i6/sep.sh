#!/bin/bash
export PATH="$HOME/maude:$PATH"
cd "/mnt/d/Sentient/sentient-security/$1" || exit 1
timeout "${3:-300}" "$HOME/tamarin-prover" --prove --derivcheck-timeout=30 "$2" > /mnt/d/Sentient/tools/fv-i6/tmp/out.txt 2> /mnt/d/Sentient/tools/fv-i6/tmp/err.txt
echo "RAW_EXIT=$?"
