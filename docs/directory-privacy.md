# Directory (key-transparency index) privacy — what the operator learns, and the two-operator path

## Directory privacy notes (0.8.0–0.14.2)
* Index = VOPRF_k(account) (ristretto255, RFC 9497 suite), evaluated blindly by kt-log; the app verifies the DLEQ proof
  against the pinned public key. The account id never appears in the log or in lookups.
* Lookups are session-less (no account token) — 0.8.0.
* 0.9.0: every indexed lookup is a batch of exactly 8 anonymous queries (`kt_find_indexed_entries`): the real query at a
  random position, decoys from indices this device resolved before, random filler.
* 0.10.0+: `session/oblivious-directory` implements an OHTTP-style relay/gateway path (RFC 9458 framing over HPKE,
  padded request/response) and signed gateway configurations. **Sentient currently runs both the relay and the
  gateway**, so there is no operator separation. Where the pinned policy is `relay-required`, a failed relay refuses
  the lookup; `relay-preferred` may fall back to a direct request only with an explicit downgrade state. See
  `docs/directory-operators.md`.

## What the operator can still learn (stated exactly)
* It holds k and the account→index table (`private.kt_directory_index`, needed to append entries and to redact them on
  account deletion), so it can recognise an index as an account.
* Per request: up to 8 indices, of which the random filler is recognisable (no entry). It cannot tell which of the real
  ones was wanted, but it learns that the requester knows all real ones in the batch (they are earlier lookups).
* Network metadata: IP address and timing are visible to the gateway on a direct lookup. The opaque relay exists to
  hide them from the gateway, but the relay and gateway are currently both run by Sentient (no operator separation);
  see the relay-failure policy in `docs/directory-operators.md`.
* Sentient's mutual-contact architecture already gives the server the contact graph; directory privacy cannot hide what
  the contact tables reveal.

## Two non-colluding operators (protocol ready; needs an independent operator — external)
Index' = VOPRF_kB( VOPRF_kA(account) ), A = Sentient, B = an independent organisation.
1. Client blinds the account for A (existing `oprf` action), unblinds, obtains i_A, verifies A's DLEQ proof.
2. Client blinds i_A (as the input bytes of the same RFC 9497 suite) for B; B runs the identical evaluation service
   (the kt-log `oprf` action code with its own key, no other state); client unblinds, verifies B's proof → Index'.
3. Neither A nor B alone can map an account to Index'. The log writer must not learn the mapping either: entries are
   appended with an index the client computed, together with an authorization the server can check without the
   mapping (e.g. the account session + a one-time binding the client signs with its device key, verified by A before
   accepting, then forgotten). Account deletion: the client (or a recovery path) must supply Index' to redact.
4. Migration: re-index every account (both clients and log entries) under Index'; dual lookup for one release.
Software needed once B exists: B's deployment (same function, own secret), a pinned B public key in the apps, the
chained client computation (two calls to the existing blind/finalize functions), the append-authorization RPC and the
re-index migration. Until then this path is not enabled and nothing claims operator-private lookups.

**Production status:** the two-operator path (independent operator B, chained VOPRF, append authorization and
re-indexing) is not enabled and no independent operator is enrolled. No claim of operator-private lookups is made.

## Key rotation (added 2026-12-07, Task F1)

The lookup key is no longer a single static secret with no rotation path. It lives in a signed, versioned key set
(`sentient-kt-index-keys-v1`, `session/directory-index-keys`) authenticated by the same offline directory root that
signs the gateway configuration: key ids, index generations, activation, planned and emergency rotation, expiry,
revocation, retirement, freshness and rollback prevention. A rotation changes every index, so the directory
republishes entries under the new generation (append-only) and serves the new one only once the migration is complete;
the previous generation keeps answering during a bounded overlap. See `docs/directory-index-keys.md` for the
architecture, the operator procedure and the exact fail-closed list.

## Stronger alternatives evaluated
* PIR (e.g. SimplePIR/DoublePIR): hides the queried index from a single operator; costs MBs per query at this log size
  growth and needs new server infrastructure — not deployable without new paid resources.
* Mixnet/relay separation (Oblivious HTTP with an independent relay): hides IP from the operator; needs an independent
  relay operator (external) — the app's anonymous client is compatible with an OHTTP gateway in front of the functions.
