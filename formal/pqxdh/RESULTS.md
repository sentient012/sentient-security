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
| `proverif/focused/authcore.template.pv` → `gen-authcore.py` | ProVerif 2.05 | **amendment 2**: authentication core (no DH/KDF, signing oracle) — P4-id-inj, P4-id-o, P3-id, P3-t by fields, P6 |
| `proverif/focused/fscore2.template.pv`, `fscore.template.pv` → `gen-fscore.py` | ProVerif 2.05 | **amendment 2**: forward-secrecy cores — P8-ot (initiator and responder) |
| `proverif/focused/generated/prior*/`, `proverif/generated/prior-a2/` | — | exact copies of models that ran before a template edit (looked up by sha256) |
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

PROVED — amendment 2 (2026-12-06), focused models, evidence `audit-reports/evidence-0.13.0-category-i3-claude-completion-amendment-2/`
(89 runs; restrictions and soundness in Deliverable 1 §9):
* **P4-id-inj** (OT injective authentication / replay resistance): `authcore-p4inj2`, 5.7 s; pvM7c (OPK not deleted) detected.
* **P6** per key — SPK, PQSPK, OPK, PQOPK: `authcore-p6`, `authcore-p6b`, `*-authcore-p6s-nore`; holds under classical-only
  and PQ-only signature break; both-break refuted (control). The *pair* form of P6-opk was REFUTED (over-stated).
* **P3-t** (transcript agreement, initiator honest): composition of seven proved field agreements `authcore-tf-*`
  (base, classical-only, PQ-only break). The direct whole-transcript query remains INCONCLUSIVE.
* **P8-ot** initial forward secrecy on the one-time path, initiator and responder side: `fscore2-ot[-resp]` (composed
  with P6 / P3-t); also with ML-KEM secret public (DH4 alone) and with OPK revealed (ML-KEM alone); OPK+PQOPK revealed
  refuted (control). Cross-check `fscore-ot-nd` (real signatures, no dishonest identities): PROVED, 1446 s.

* Mixed one-time shapes (OPK+PQSPK, PQOPK alone, OT any pairing): Tamarin `stateful/sentient-prekey-store-mixed.spthy`
  (per-key single use, one-time acceptance uniqueness; 3 mutants detected); `mx-authcore-*` (P3-id, P3-t fields);
  `fscore2-mx1/-mx2` (initiator-side initial FS).

INCONCLUSIVE: P7-id-inj (not re-run; follows from P4-id-inj + P7-id by the stated composition only); P3 full; P5
unconditional; direct whole-transcript P3-t; whole-protocol forms of P4/P6/P8-ot.

## Tractability lessons (do not repeat)

1. Generator DH `exp(exp(g,x),y)` + names drawn after inputs + one query group → 5 GB, no saturation.
2. Use one-level DH `dh(pub(x),y)=dh(pub(y),x)`; draw fresh values before inputs, **except** where the value is the
   only secret in a hybrid-break scenario (`ss_after_input`).
3. One query group per run family; witnesses in every group.
4. Never put 10-argument events (derived-key terms) in a correspondence conclusion: use light companion events.
5. (amendment 2) Track only the events a query needs — ProVerif attaches every queried event to every later clause;
   one property family per run turned 30-min timeouts into seconds.
6. (amendment 2) An injective query plus witnesses over the SAME events can stall in witness-trace reconstruction:
   put the injective query first and witness with non-injective companion events.
7. (amendment 2) If saturation crawls at ~1 rule/s with a small queue, try `set redundancyElim = no.` (optimisation only).
8. (amendment 2) Compose: replace a mechanism already proved (prekey signatures → P6; message source → P3-t) by its
   guarantee in the next model, and say so.

## Consolidated remediation — I13-AUD-06 acceptance mutants (2026-12-06, Claude)

ProVerif 2.05. Mutants registered in `proverif/pv-mutants.json` (each edit applies exactly once to the committed base;
the registry reproduces the evaluated mutant byte-for-byte). Logs: `audit-reports/evidence-0.13.0-consolidated-remediation-continuation/raw/formal-i13-aud-06/`.

| Mutant | Base (sha256/16) | Target | Paired baseline | Mutant result |
|---|---|---|---|---|
| pvM11 UKS — responder identity removed from the initiator-signed body (and from the responder's verified body) | `focused/generated/authcore-tf-peer.pv` (`f98d1b05…`) | P3-t-Peer | TRUE, W-TF-Peer false (97 s) | **FALSE, trace** (96 s): initiator targets a peer with attacker-chosen keys (adversary-registered identity); an honest responder accepts the message |
| pvM12f enrolment before authentication (focused) | `focused/generated/authcore-enrol.pv` (= authcore-p3id + `EnrolledId` after acceptance) | P7-id | TRUE, W-E false (71 s) | **FALSE, trace** (71 s) |
| pvM12 enrolment before authentication (whole protocol, LR) | `diagnostics/lr-light-P7-id.pv` (`629c892b…`, the archived I3 run model) | P7-id | TRUE (I3 completion, archived) | **FALSE, trace** (652 s) |

I13-AUD-06's acceptance criteria (UKS counterexample with an adversary-registered identity; enrolment bypass falsified;
unmodified lemma proved non-vacuously) are met in these models. Symbolic results; the restrictions of the focused
models (no DH/KDF in authcore) are as stated in Deliverable 1 §13.
