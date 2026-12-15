# Running an independent Sentient key-transparency witness (PMA-06)

Sentient's key-transparency log is only as trustworthy as the parties who check it. Today one witness exists and it
is run by Sentient itself, so it detects bugs and partial compromise but **not** a malicious or fully compromised
operator that shows different users different logs (a split view). **Deployment status: no independent operator is
enrolled, the witness quorum is not active, and witnessed mode fails closed while independent operators are absent.**
Independent witnesses close that gap: clients
accept a log head only when a quorum of pinned witnesses cosigned it, and a witness never cosigns two different roots
for one size or a rollback.

## What an operator needs
* A machine and accounts Sentient does not control (different organization, cloud account and administrators).
* Node.js 20.19+ and the published, provenance-attested package: `npm install @sentient012/security@<version>`.
* The log's public key (`POST {"action":"key"}` to the kt-log URL), compared out of band with Sentient's published
  value, saved as `log-key.json`.

## Steps
1. `node node_modules/@sentient012/security/tools/kt-witness-node.mjs keygen ./state <your-witness-id>` — prints
   the public key JSON. The seed (`state/witness.seed`, mode 0600) never leaves the machine; back it up offline.
2. Send the public key JSON to Sentient through an authenticated channel. Sentient adds it to
   `KT_EXTERNAL_WITNESSES` (kt-log) and to `KT_WITNESSES` in the apps (`lib/e2ee-session/privacy-keys.ts`) and the
   Business Terminal, and raises the quorum only once at least that many independent witnesses are live.
3. `node .../kt-witness-node.mjs serve ./state --log https://<project>.supabase.co/functions/v1/kt-log --log-key
   log-key.json --apikey <public client key> --port 8787 --interval 60` (run under a supervisor; expose port 8787
   read-only over HTTPS for monitors: `/witness`, `/checkpoint`, `/cosignature`, `/evidence`, `POST /gossip`).
4. Optional monitoring by anyone: `node .../kt-witness-node.mjs monitor ./monitor-state --log ... --log-key ...
   --peer https://witness-a.example --peer https://witness-b.example` (exit code 3 and evidence on a split view).

## Guarantees and procedures
* **Crash safety**: the new checkpoint is written atomically before a cosignature is released.
* **Evidence**: a rollback or second root for one size produces signed evidence (`state/evidence.jsonl`), submitted
  to the log (stored publicly, `kt_equivocation_evidence_public`), and the witness halts (`state/HALTED`). Publish the
  evidence; do not delete `HALTED` until the cause is understood.
* **Key rotation**: create a new witness id, have it pinned alongside the old one, run both until a release with
  both pins is widely installed, then retire the old one. Never reuse a witness id with a new key.
* **Compromise**: if a witness seed may be exposed, tell Sentient to unpin that id at once; a compromised witness can
  cosign a split view, so the quorum must not depend on it.
* **Failure**: an unavailable witness lowers the number of fresh cosignatures; clients with quorum > available
  witnesses will refuse new heads (fail closed). Keep quorum <= live independent witnesses - 1 where possible.
* **Retention**: keep `heads.jsonl`, `checkpoint.json` and `evidence.jsonl` for the lifetime of the log.

## Independence rule
Several witnesses under one administrator count as ONE operator. Sentient must not describe the log as
independently witnessed until at least two witnesses run by different, unaffiliated operators are pinned.
