# formal/pqxdh — Category I3 results index

Authoritative reports: `D:\Sentient\audit-reports\sentient-0.13.0-category-i3-claude-0{1..7}-*.md`.
Evidence: `D:\Sentient\audit-reports\evidence-0.13.0-category-i3-claude-completion\` (and `-amendment-*`).

## What is authoritative here

| Path | Tool | Status |
|---|---|---|
| `proverif/sentient-pqxdh.template.pv` → `gen.py` → `generated/*.pv` | ProVerif 2.05 | **authoritative whole-protocol models** |
| `proverif/runs/<sha256[:16]>-<name>.pv` | — | the exact model text of every run that produced evidence |
| `proverif/diagnostics/*.pv` | ProVerif | complete models with a subset of queries (`single-query.py`); protocol processes identical |
| `proverif/run-pv.py`, `collect-evidence.py` | — | runner / classifier; verdicts are re-derived from sealed logs, by model hash |
| `proverif/mutate-pv.py`, `pv-mutants.json` | — | sensitivity mutants (exact-once application, hash-checked) |
| `stateful/sentient-prekey-store.spthy`, `run-stateful.py`, `mutants.json` | Tamarin 1.12.0 | OPK consumption, last-resort replay cache, SPK prune |
| `../../test/pqxdh-proverif-correspondence.test.mjs` | node | executable binding of model terms to the shipped code |
| `*.spthy` at this level, `reach.spthy`, `scenario/`, `diagnostics/*.spthy`, `mutations/` | Tamarin | **historical**; whole-protocol Tamarin searches never terminated; no I3 result depends on them |

## Reproduce

```
cd formal/pqxdh/proverif && python gen.py
cd generated && python ../run-pv.py <outdir> <timeout_s> <jobs> base-lr-sec.pv
python ../diagnostics/single-query.py base-lr-authlight.pv P3-id ../diagnostics/lr-light-P3-id.pv
```

Invocation: `proverif.exe <model.pv>` (typed front end; no `-in` flag needed for these files).

## Results (summary — see Deliverable 2 for the full matrix)

PROVED, last-resort branch, with honest-execution witnesses in the same run: session-key secrecy P1/P2 (base,
classical-break, PQ-break), P3-id (base, classical-break), P5-pin, P7-id. Tamarin: OPK single use, no OT replay, no
LR replay (unbounded cache), no acceptance after prune.

PROVED, one-time-prekey branch: P1/P2 (`base-ot-sec`), P5-pin (`diagnostics/ot-light-P5-pin`), and — amendment-1,
evidence `audit-reports/evidence-0.13.0-category-i3-claude-completion-amendment-1/` — P3-id
(`diagnostics/ot-light-P3-id`, 6410 s) and P7-id (`diagnostics/ot-light-P7-id`, 6409 s), each with N1–N6 witnesses.

REFUTED: original P5 (over-stated; corrected), P8-lr (no initial FS on the last-resort path — design limitation),
both-break controls.

INCONCLUSIVE: one-time-prekey branch whole-group runs and injective forms (P4-id-inj: `ot-light-P4-id-inj` TIMEOUT
10800 s; P7-id-inj); P3 full, P3-t, P5 unconditional, P6, P8-ot.

## Tractability lessons (do not repeat)

1. Generator DH `exp(exp(g,x),y)` + names drawn after inputs + one query group → 5 GB, no saturation.
2. Use one-level DH `dh(pub(x),y)=dh(pub(y),x)`; draw fresh values before inputs, **except** where the value is the
   only secret in a hybrid-break scenario (`ss_after_input`).
3. One query group per run family; witnesses in every group.
4. Never put 10-argument events (derived-key terms) in a correspondence conclusion: use light companion events.
