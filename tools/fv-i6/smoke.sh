#!/bin/bash
# Toolchain smoke: run Tamarin on the bundled smoke theory with an explicit
# Maude path, one model only. Prints the verdict lines and the exit status.
export PATH="$HOME/maude:$PATH"
cd /mnt/d/Sentient/tools/tamarin || exit 1
echo "TAMARIN: $(command -v "$HOME/tamarin-prover")"
echo "MAUDE: $(command -v maude)"
timeout 90 "$HOME/tamarin-prover" --prove smoke.spthy
echo "RAW_EXIT=$?"
