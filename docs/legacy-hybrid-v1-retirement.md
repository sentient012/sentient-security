# sentient-hybrid-v1 retirement policy

Status: **retired for sending, decrypt-only, still readable.** Dated 2026-12-02 (SMAX-011).
Supersedes nothing: earlier statements in `THREAT_MODEL.md` and in historical release reports remain the record of
what was true when they were written.

## 1. What the protocol is, and what it never provided

`sentient-hybrid-v1` is the ciphertext format Sentient's consumer client deployed before the session protocols. It is
hybrid (X25519 + ML-KEM-768, HKDF-SHA-256, XChaCha20-Poly1305) and it binds the ciphertext to the thread, the claimed
sender and receiver, the recipient device, credential and user ids, and the transcript.

Binding is not authentication. The protocol has never provided, and does not now provide:

| Property | Status |
|---|---|
| Cryptographic sender authentication | **Absent.** No sender signature. Anyone holding a recipient's public keys can produce an envelope naming any sender. The backend's insert policy is the only sender check. `test/negative.test.mjs` demonstrates this. |
| Forward secrecy | **Absent.** Recipient device keys are long-lived. |
| Post-compromise security | **Absent.** A party that obtains a device's private keys decrypts everything stored to that device. |
| Cryptographic replay protection | **Absent.** Message identity and ordering are server-assigned. |

These are properties of the deployed format. They are preserved deliberately for compatibility and are not
remediable by changing this library.

## 2. Current status: strictly decrypt-only

Verified by `test/legacy-ciphertext-retirement.test.mjs`, which fails if any of this regresses:

- **No producer in the public surface.** The `@sentient012/security/hybrid-v1` export list is frozen by a test against
  an explicit allowlist. It contains no `encryptEnvelope`, no `encryptPayload` and nothing else that builds a payload.
- **One producer exists, and it is test-only.** `encryptEnvelope` / `encryptPayload` live in
  `src/testing/hybrid-v1-fixtures.ts` and are reachable only as `legacyEncryptEnvelopeForTests` /
  `legacyEncryptPayloadForTests` from `@sentient012/security/testing`, alongside the `TEST_ONLY` marker. A build-output
  scan asserts that no other compiled file defines a producer.
- **`sealAttachment` / `openAttachment` are not a message producer.** They seal attachment *bytes* under a caller-supplied
  32-byte key and return `ciphertext || tag`. They build no envelope, name no recipient and are not a hybrid-v1 message
  path. Their shape is pinned by the same test so a future change cannot quietly turn them into one.
- **Selection cannot silently choose it.** `selectProtocol` never returns the legacy id for a pair pinned as upgraded:
  it returns the ratchet or `blocked`. `blocked` is a refusal, not a fallback: a peer whose bundle is withheld, stripped
  or corrupted blocks sending instead of downgrading. `classifyIncoming` refuses a legacy message from an upgraded pair
  with `reason: "downgrade"`; it is never shown as authenticated.
- **One documented compatibility verdict remains.** `selectProtocol` can still *return* `"sentient-hybrid-v1"` for a pair
  that has not been upgraded and does not offer the session suite, because that return value is part of the version
  negotiation contract with deployed clients. It is a verdict about the pair, not an encryption capability: nothing in
  this package can act on it by producing a message. The test asserts that gap explicitly (`typeof encryptPayload ===
  "undefined"`) rather than assuming it. An older application version therefore cannot force a current client into
  weaker *sending* behaviour: the client has nothing to send with, and the receiving verdict for an upgraded pair is a
  refusal.

## 3. Retention and user access

Existing ciphertext stays readable. The test suite decrypts ciphertext captured from the **deployed** client
(`test/vectors/legacy-vectors.json`, 6 messages x 3 recipient devices) and requires the deployed plaintexts back. A
retirement that made history unreadable would fail the suite.

Do not delete historical user data to satisfy a parity claim. Decryption of retained ciphertext requires the device
keys that were issued for it; where those keys are gone (device wiped, keys never transferred), the ciphertext is
unrecoverable and always was.

## 4. Inventory without reading messages

`sentient-hybrid-v1` exports two aggregate counters so a retirement decision can be made from evidence:

- `inventoryLegacyCiphertext(entries, now)` — classifies each stored column with the same strict classifier the reader
  uses, and returns counts only: by format (`sentient-hybrid-v1` / `unknown_version` / `malformed` / `absent`), by row
  age (`0-30d`, `31-90d`, `91-365d`, `366d+`, `unknown`), by whether the device still holds keys that can open it
  (`held` / `missing` / `unknown`), a coarse envelope-count histogram, and how many rows are structurally broken.
- `countClassifiedLegacyRows(rows, now)` — the same aggregate from rows an operator already classified in SQL, for the
  case where the raw column must never reach application code.

Neither returns, logs or retains plaintext, ciphertext, message ids, thread ids, user ids, device credential ids or key
material. A test asserts that a distinctive fixture identifier and plaintext cannot appear in the serialized result.

Use it as: run the count over a sample or a full table (authorized read), record the counts as evidence, and decide
retention from the aggregate. Never export the rows.

## 5. Retirement conditions (end of support)

Historical ciphertext may be dropped only when **all** of the following hold, and the decision and evidence date must
be recorded:

1. The inventory shows the affected rows are older than the retention period legal and product policy require.
2. The product has decided those conversations no longer need to be readable in-app.
3. Users have been told, in advance and in plain language, that messages older than a stated date will stop being
   readable, and how to export or keep anything they need.
4. The deletion is executed as a reviewed migration against the authoritative migration stream, with a rollback or
   backup path, and is tested on a disposable production-derived database first.

Until then the protocol stays decrypt-only and nothing is removed.

## 6. Historical-key risk

The device keys that decrypt legacy ciphertext are the same long-lived keys the format always used. Retaining the
ciphertext retains that exposure: anyone who obtains a device's legacy keys can read every message stored to that
device. This risk ends only when the ciphertext is deleted or the keys are destroyed, and destroying the keys makes the
history unreadable. That trade-off is a founder/product decision, not an engineering one, and it is not made here.

## 7. What this retirement does NOT do

- It does not give historical ciphertext forward secrecy. Re-encrypting an old message under a new protocol does
  **not** repair it: an attacker who already copied the old ciphertext keeps it, and the old protocol's weaknesses still
  describe it. Any re-encryption is a storage change, not a security upgrade, and must not be described as one.
- It does not make historical messages authenticated. Their sender was never cryptographically bound and a later
  migration cannot retroactively create that binding.
- It does not remove the need for the session protocols. `sentient-hybrid-v1` remains an example of what the modern
  path is measured against, not a supported mode.

## 8. Regression gates

| Gate | File |
|---|---|
| Frozen public surface, no producer, no silent selection, deployed ciphertext still readable, inventory counts only | `test/legacy-ciphertext-retirement.test.mjs` |
| Documented limitations (forged sender accepted) and negative ciphertext cases | `test/negative.test.mjs` |
| Byte-for-byte compatibility with the deployed format | `test/legacy-parity.test.mjs` |
