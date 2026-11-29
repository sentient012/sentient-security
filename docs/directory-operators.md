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

## Gateway key rotation

`tools/directory-operator.mjs gateway-key <newId> <dir>` -> add the new secret to `OBLIVIOUS_GATEWAY_KEYS` next to the old
one -> sign config version+1 with the new keyId -> set `OBLIVIOUS_GATEWAY_CONFIG` -> after clients updated, remove the
old key. The root secret stays offline.

## What remains visible

The gateway still evaluates the OPRF and holds the account->index mapping; collusion between relay and gateway
operators removes the separation; timing across a client's two requests (OPRF, lookup) is visible at the relay; total
request volume is visible to both. Two services run by the same organization provide no operator separation.
