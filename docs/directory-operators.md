# Directory privacy operators (session/oblivious-directory) — onboarding and operation

Two roles split what one operator learns from a key-directory lookup:

| Role | Sees | Never sees | Run by |
|---|---|---|---|
| Relay | client address, ciphertext size (fixed) and timing | the query, the answer | an organization independent of Sentient (today: Sentient's own relay, i.e. NO separation) |
| Gateway | the query (VOPRF evaluation, padded 8-query index batch) | the client address (only the relay's) | Sentient (directory operator) |

Protocol: RFC 9458 framing over RFC 9180 HPKE base mode (X25519 / HKDF-SHA256 / ChaCha20-Poly1305), JSON payload padded
to 2048 bytes (request) / 16384 bytes (response). Gateway key configurations are signed by the directory root
(Ed25519 + ML-DSA-65), versioned (clients refuse rollback) and carry a policy (`relay-required` | `relay-preferred`).
Clients never weaken a pinned policy.

## Becoming a relay operator

1. Deploy `tools/oblivious-relay-worker.mjs` (any fetch runtime) with `GATEWAY_URL`. It stores and logs nothing; rate
   limits live in memory keyed by a salted hash of the address.
2. Send Sentient the relay URL and your organization name. Sentient publishes a new signed configuration
   (`tools/directory-operator.mjs sign`) naming your relay and, once a relay is independent, `relay-required`.
3. Keep TLS and the runtime updated; do not add logging of request metadata. Publish your own operating statement.

## Directory index (VOPRF lookup) key rotation

`tools/directory-index-operator.mjs` (see `docs/directory-index-keys.md`): `key` -> `init` (v1) -> `sign` with the offline
directory root -> deploy as `KT_DIRECTORY_INDEX_CONFIG` + `KT_DIRECTORY_INDEX_KEYS` (+ the public `KT_DIRECTORY_ROOT`).
A planned rotation adds the new key at the next index version, keeps the previous one as a bounded `overlap` (default 14
days, maximum 90) and lets the directory republish entries; an emergency rotation revokes the compromised key in the
same signed version with no legacy fallback. kt-log activates the new generation only after the directory reports every
account migrated, and retires the withdrawn one afterwards. The gateway configuration and the index key configuration
are independent documents signed by the same root.

## Gateway key rotation

`tools/directory-operator.mjs gateway-key <newId> <dir>` -> add the new secret to `OBLIVIOUS_GATEWAY_KEYS` next to the old
one -> sign config version+1 with the new keyId -> set `OBLIVIOUS_GATEWAY_CONFIG` -> after clients updated, remove the
old key. The root secret stays offline.

## Relay failure policy (added 2026-12-03)

The relay is the only party that sees a client's address. What a client must do when it is unavailable is a security
decision, not an availability one, and it is governed by the pinned `policy`:

| Situation | `relay-required` | `relay-preferred` |
|---|---|---|
| Relay reachable | use it; never expose the query to the identity-linked service | use it |
| Relay times out or errors | **refuse the lookup.** Do not fall back to a direct request | may fall back **only** with an explicit, visible downgrade state reported to the user and to telemetry |
| Relay returns a malformed or wrong-size response | refuse; fixed padding is part of what hides query size | refuse |
| Gateway key proof does not verify against the pinned directory key | refuse (`index_proof`); this is not a relay problem | refuse |
| Policy not pinned yet (first contact) | treat as `relay-preferred` and record it as a downgrade until a policy is pinned | same |

There is no configuration in which a client silently bypasses the relay and sends the query to the identity-linked
gateway, because that is the one thing the relay exists to prevent.

## Independent relay operation

An independent relay must not be deployed inside Sentient's Supabase project or under a Cloudflare account Sentient
controls; that makes it an internal component and the separation disappears. It needs a TLS endpoint, no storage, no
log of request metadata, and no credential reaching Sentient's infrastructure. Resource requirement is small: the relay
is a stateless forwarder with an in-memory rate limiter keyed by a salted hash of the address.

## What remains visible

The gateway still evaluates the OPRF and holds the account->index mapping; collusion between relay and gateway
operators removes the separation; timing across a client's two requests (OPRF, lookup) is visible at the relay; total
request volume is visible to both. Two services run by the same organization provide no operator separation.

## What remains for a real external relay operator

An organisation that is not Sentient, with its own endpoint and administrators, willing to publish an operating
statement and to refuse to log request metadata. Until that exists, the client policy above should be pinned to
`relay-preferred` and the deployment must not be described as having an independent relay; today Sentient's own relay
means there is **no** operator separation.
