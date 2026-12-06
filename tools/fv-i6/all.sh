#!/bin/bash
export PATH="$HOME/maude:$PATH"
cd "/mnt/d/Sentient/sentient-security/$1" || exit 1
timeout "${3:-300}" "$HOME/tamarin-prover" --prove --derivcheck-timeout=30 "$2" 2>&1
