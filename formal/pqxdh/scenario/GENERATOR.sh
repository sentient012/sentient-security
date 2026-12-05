#!/bin/bash
# Regenerate the compositional Tamarin models from scenario/base.part.
# Each scenario model's protocol section is byte-identical to base.part; only the
# compromise rules and the lemma set differ. The check below proves that.
set -e
cd "$(dirname "$0")/.."
N=$(wc -l < scenario/base.part)
for s in core fs hybrid kci; do
  { cat scenario/base.part; cat "scenario/$s.part"; echo; echo end; } > "sentient-pqxdh-tamarin-$s.spthy"
done
echo "protocol section is scenario/base.part ($N lines); sha256 must be identical across scenarios:"
for s in core fs hybrid kci; do
  printf '  %-7s %s\n' "$s" "$(head -n "$N" "sentient-pqxdh-tamarin-$s.spthy" | sha256sum | cut -d' ' -f1)"
done
