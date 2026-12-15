# formal/pqxdh — symbolic verification results index

This directory contains ProVerif and Tamarin models for the PQXDH-style key
establishment, plus development result notes. The models are the inspectable
artefacts; original run logs from the development campaign are not shipped.
ProVerif 2.05 and Tamarin 1.12.0 were used.

**What these results are:** symbolic verification under explicit abstractions
and restrictions. **What they are not:** a computational proof, an unabstracted
proof of the deployed implementation, or an independent review. The properties
and assumptions of the models are part of the result.

## What is here

| Path | Tool | Status |
|---|---|---|
| `proverif/sentient-pqxdh.template.pv` → `gen.py` → `generated/*.pv` | ProVerif 2.05 | Whole-protocol models under the stated restrictions |
| `proverif/runs/` | — | Exact model text snapshots for evaluated models |
| `proverif/diagnostics/*.pv` | ProVerif | Complete models with a subset of queries (`single-query.py`); protocol processes identical |
| `proverif/run-pv.py`, `collect-evidence.py` | Python | Runner/classifier for ProVerif models |
| `proverif/mutate-pv.py`, `pv-mutants.json` | — | Sensitivity mutants (each edit applies exactly once to a committed base) |
| `proverif/focused/authcore.template.pv` → `focused/gen-authcore.py`, `focused/fscore2.template.pv`, `focused/fscore.template.pv` → `focused/gen-fscore.py` | ProVerif 2.05 | Focused authentication-core and forward-secrecy models (see restrictions below) |
| `stateful/sentient-prekey-store.spthy`, `run-stateful.py`, `mutants.json` | Tamarin 1.12.0 | One-time-prekey consumption, last-resort replay cache, signed-prekey prune |
| `../../test/pqxdh-proverif-correspondence.test.mjs` | Node | Executable binding of model terms to the shipped code |
| `*.spthy` at this level, `reach.spthy`, `scenario/`, `diagnostics/*.spthy`, `mutations/` | Tamarin | Historical models; whole-protocol searches never terminated, and no result here depends on them |

## Reproduce

```sh
cd formal/pqxdh/proverif
python gen.py
cd generated
python ../run-pv.py <outdir> <timeout_s> <jobs> base-lr-sec.pv
python ../diagnostics/single-query.py base-lr-authlight.pv P3-id ../diagnostics/lr-light-P3-id.pv
```

Invocation: `proverif.exe <model.pv>` (typed front end; no `-in` flag needed for
these files). Paths and Python invocations assume the external tools are
installed; they are not part of `npm test`.

## Results summary (symbolic, under the stated restrictions)

- **Proved — last-resort branch** (honest-execution witnesses in the same run):
  session-key secrecy P1/P2 (base, classical-break, PQ-break), P3-id (base,
  classical-break), P5-pin, P7-id. Tamarin: OPK single use, no OT replay, no
  last-resort replay (unbounded cache), no acceptance after prune.
- **Proved — one-time-prekey branch:** P1/P2 (`base-ot-sec`), P5-pin
  (`diagnostics/ot-light-P5-pin`), P3-id (`diagnostics/ot-light-P3-id`) and
  P7-id (`diagnostics/ot-light-P7-id`), with N1–N6 witnesses.
- **Refuted:** original P5 (over-stated; corrected), **P8-lr** (no initial
  forward secrecy on the last-resort-prekey path — a design limitation), and
  both-break controls.
- **Proved — focused models:** P4-id-inj (one-time-prekey injective
  authentication/replay resistance; the OPK-not-deleted mutant was detected);
  P6 per key (SPK, PQSPK, OPK, PQOPK) under classical-only and PQ-only
  signature break with both-break refuted as control (the pair form of P6-opk
  was refuted as over-stated); P3-t by composition of seven proved field
  agreements (the direct whole-transcript query is inconclusive). Initial
  forward secrecy on the one-time path, initiator and responder (P8-ot), was
  proved in composed focused models, including with ML-KEM secret public (DH4
  alone) and with OPK revealed (ML-KEM alone), with OPK+PQOPK revealed refuted
  as control.
- **Mixed one-time shapes** (OPK+PQSPK, PQOPK alone, any pairing): Tamarin
  `stateful/sentient-prekey-store-mixed.spthy` covers per-key single use and
  one-time acceptance uniqueness (three mutants detected); focused authcore
  and fscore models cover the corresponding field and initiator-FS properties.
- **Inconclusive:** P7-id-inj (follows from P4-id-inj and P7-id only by the
  stated composition), P3 full, P5 unconditional, direct whole-transcript
  P3-t, and whole-protocol forms of P4/P6/P8-ot.

## Sensitivity mutants

`proverif/pv-mutants.json` registers exact-once mutations of the committed
models. Evaluated development mutants detected: removing the responder
identity from the initiator-signed body (P3-t-Peer fails with an
adversary-registered identity trace); enrolling before authentication in the
focused and whole-protocol last-resort models (P7-id fails with a trace). The
unmodified paired models prove non-vacuously.

## Restrictions to keep in mind

- These are symbolic results with an ideal-cryptography model; they are **not a
  computational proof** and do not establish an unabstracted whole-protocol
  proof of the deployed code.
- The focused authentication-core models omit DH/KDF and use a signing oracle;
  the forward-secrecy cores compose mechanisms already proved and state their
  restrictions in the model files. Read the model headers before citing a
  property.
- The last-resort branch has **no initial forward secrecy** (P8-lr refuted).
  This is a protocol limitation, not a tool failure.
- Some queries are inconclusive or rely on composition; they are listed as such
  above rather than reported as proved.
- No independent external reviewer has validated these models or results.
