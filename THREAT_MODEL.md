# Threat model and known limitations

This document states what each protocol in this public package (`0.14.2`, the
version pinned by the Sentient 4.2.0 app source) is designed to guarantee, what
it assumes, and what it does **not** guarantee. App binaries currently
distributed through public stores are version 4.1.0 and use an earlier library
version; native modules and backend enforcement live outside this repository.
If you find a property claimed here that the code does not provide, that is a
vulnerability and we want the report (see [SECURITY.md](SECURITY.md)).

## Parties and trust

- **Endpoints**: the Sentient app (iOS, Android) and the Business Terminal
  (browser). Private keys exist only on endpoints.
- **Sentient's server** (Supabase Postgres, Realtime, Edge Functions) stores
  ciphertext, wrapped keys, public keys and routing metadata, and enforces
  authorization (who may message whom, group membership, business routing).
- **Network attacker**: sees and modifies traffic. TLS protects client-server
  traffic. That protection is not part of this package.

## Key directory trust

Endpoints obtain other parties' public keys from Sentient's server. In Sentient
4.2.0 they do not take those keys on trust alone:

- **Pinned identities** (`session/identity-verification`): the first identity
  seen for a contact's device is pinned; a different one later is a key change
  that is shown to the user and refused until accepted. Users can compare
  safety numbers or scan a QR code to verify a contact.
- **Signed device lists** (`session/device-list`): an account's devices are
  listed in a statement signed by one of its own devices; a device the list does
  not name receives nothing and is not accepted as a sender. A list no known
  device signed is an identity reset, shown to the user.
- **Signed organization rosters** (`session/business-roster`): the Terminal
  devices and organization keys that receive business conversation keys are
  approved and signed by the organization's own Terminals.
- **Call key bindings**: each device's session identity signs a statement naming
  its call signing key; both sides of a call (consumer and Business Terminal)
  verify the other side's key against the pinned identity, the signed device list
  or the organization roster.
- **Key transparency** (`session/transparency`): every published identity,
  device list, roster and call-key binding is appended to a public, append-only
  log. Clients require proof that a key is in the log before trusting it for the
  first time and check that the log only grows; each device watches its own
  account's entries.

Remaining limits: the **first** identity or roster seen is trusted on first use
(verification by safety number closes this). The transparency log does not yet
detect a server that keeps different, internally consistent logs for different
clients (that needs clients comparing tree heads or an independent log monitor),
and a device's monitoring of its own account relies on the server returning all
of that account's entries. The witness configuration and quorum code exists,
but Sentient currently runs the only witness: no independent witness operator
is enrolled, witnessed mode fails closed while that is true, and split-view
detection is not achieved. The directory lookup relay and gateway are also
currently run by Sentient, so there is no operator separation; the directory
operator holds the VOPRF key and account-to-index mapping. See
`docs/witness-operator-onboarding.md`, `docs/directory-privacy.md` and
`docs/directory-operators.md`.

## Session protocols (sentient-pqxdh-v0 and sentient-tr-v1)

See [docs/session-protocols.md](docs/session-protocols.md) for the full
specification and claimed properties. In brief:

- Authenticated hybrid key agreement (X25519 + ML-KEM-768), hybrid-signed
  prekeys, and a signed initial message (costs deniability).
- **Initial forward secrecy depends on the prekey path.** With a one-time
  prekey, initial forward secrecy holds symbolically (P8-ot in
  `formal/pqxdh/RESULTS.md`). On the **last-resort-prekey** path there is **no
  initial forward secrecy**: P8-lr was refuted and this is a design limitation.
  The responder accepts last-resort initial messages using the long-lived
  signed prekey.
- **D-04 key retention.** The current post-quantum receive epoch plus two
  earlier epochs are retained (`PQ_RECV_EPOCHS_RETAINED = 2`); older epochs
  fail `pq_epoch_expired`. Skipped message keys expire after 30 days of logical
  age, enforced at state load and by `sweepRatchetStates` for dormant rows
  (persisted schema 3). Expiry is logical: bytes leave a device at the next
  maintenance pass the operating system permits, not necessarily at exactly 30
  days. Older persisted rows are pruned during migration; a skipped message
  from before the upgrade that was not received must be re-sent.
- Forward secrecy and post-compromise security from the Double Ratchet;
  post-quantum forward secrecy and post-compromise security at epoch granularity
  from the sparse ML-KEM ratchet. It is inspired by Signal's SPQR / Triple Ratchet
  and is **not** compatible with or equivalent to it.
  - *Note added 2026-12-03.* The published position is now more specific, and the
    earlier statement should not be read as vague rather than accurate. Signal's
    Double Ratchet specification, **revision 4 (2025-11-04)**, contains the SPQR
    (section 5) and Triple Ratchet (section 6) construction in full, and the
    ML-KEM Braid SCKA has its own Signal specification whose section 4 places it
    **in the public domain**. `sentient-tr-v1` follows that construction in
    structure and in `KDF_HYBRID` / `KDF_SCKA_RK` / `KDF_SCKA_INIT`, but it does
    **not** implement the ML-KEM Braid and is not wire-compatible, so its
    post-compromise recovery takes more messages than Signal's. Full comparison:
    `docs/ratchet-specialist-review-brief.md`. Security properties and their
    status (tested / argued / unasserted — none proven): `docs/triple-ratchet-v1.md`
    sections 7-9. Nothing here is a parity claim.
- Sender metadata: the modern 1:1 path is delivered through a sealed mailbox, so the transport
  server does not need a sender identity to route a message. That is a real reduction, not
  anonymity: see the dated note below for what remains observable.
- Not provided: header encryption, protection against a device while it is compromised,
  guaranteed erasure of secrets from JavaScript memory.

> **2026-12-03 — correction to the metadata statement above.** This section previously said
> "Not provided: metadata protection". That was stale: modern 1:1 messaging has used an anonymous
> sealed mailbox and content-free push signals for some time, and the current delivery path stores
> no sender column. What the sealed path does *not* provide, and what this document must not imply
> it provides: protection from traffic analysis, from recipient-mailbox access patterns, from IP
> address, push-token, TURN or timing correlation, or from an operator who controls several of the
> corroborating services. The relay that fronts directory lookups still runs inside Sentient's own
> project, and no independent witness, relay or rollback-anchor operator is enrolled. Historical
> statements in this file are left as written and superseded by this note rather than rewritten.

> **2026-12-06 — deniability trade-off (I13-AUD-17, Category I9).** The PQXDH-style establishment
> has the *initiator* hybrid-sign (Ed25519 + ML-DSA-65) the initial message under the
> PQXDH-reserved signing context (`sentient-pqxdh-v0-experimental/…`, refused to every other caller by
> `assertGenericSigningContext`). That buys **post-quantum initiator authentication**: a responder
> knows the first message came from the holder of the initiator's identity keys even against an
> adversary who can later break X25519. It costs **offline deniability for the initiator**: the
> responder (or anyone the responder shares the transcript with, or anyone who compromises the
> responder's device) holds a transferable signature proving the initiator's identity key signed that
> initial message at least once. Message *contents* after the first message are authenticated with
> symmetric ratchet keys and are not signed, so the signature covers session establishment, not the
> conversation. Signal's X3DH/PQXDH does **not** sign the initial message and offers offline
> deniability of that kind; Sentient deliberately does not match that property today. If deniability
> becomes a product goal, the candidates are a designated-verifier or ring signature over the initial
> message, or KEM-based implicit initiator authentication (as in post-quantum deniable AKE proposals);
> none is implemented, and any of them needs an independent cryptographic review before adoption.
> The Signal comparison in the development audit records the same trade-off.

## sentient-hybrid-v1 (historical consumer direct messages)

**Status in 0.14.2: retired for sending and strictly decrypt-only.** Sentient
4.1.0 and older client builds sent this format; 0.14.2 (pinned by the Sentient
4.2.0 source) has no public message producer and retains it only to decrypt
historical ciphertext. The public `@sentient012/security/hybrid-v1` export has
no encrypt function; only a test-only fixture module can produce legacy
envelopes. Once two accounts have used the session protocol, they never fall
back. See `docs/legacy-hybrid-v1-retirement.md`.

Guaranteed, if the server returned genuine keys:
- Confidentiality of each message to the listed recipient devices, as long as
  either X25519 or ML-KEM-768 is secure. The KEM combiner is concatenate-then-HKDF,
  with the transcript as salt and AEAD associated data.
- Integrity and binding: the ciphertext is bound to thread id, sender and
  receiver user ids, and the recipient device, credential and user ids.

Not guaranteed:
- **Sender authentication.** There is no sender signature. Anyone who holds a
  recipient's public keys can produce a valid envelope naming any sender. The
  only sender check is the server's insert policy. `test/negative.test.mjs`
  demonstrates this.
- **Forward secrecy and post-compromise security.** Recipient device keys are
  long-lived. A party that obtains a device's private keys can decrypt every
  stored message addressed to that device.
- **Replay protection** at the cryptographic layer. Message identity and
  ordering are server-assigned.
- **Binding to the stored message, unless the application checks it.** The
  payload authenticates its own thread, sender and receiver and each
  envelope's account, but those fields protect nothing unless they are
  compared with the message they are displayed as. Before 2026-11-26 the
  Sentient apps did not compare them, so a contact could re-post a message
  you had sent them (your own-device envelope opens) and it was shown as
  theirs (audit finding P-1). `decryptEnvelope(..., expected)` and
  `bindingMismatch` now perform the check, and every caller must pass the
  stored context. The library provides the check; app callers in the Sentient
  4.2.0 source are expected to pass the stored context. A server-side trigger
  refusing mismatching rows is outside this package, and its production status
  is not verified here.
- **Plaintext rows.** Clients render a stored message that has no encrypted
  payload as "Not end-to-end encrypted:". Such rows can only be legacy
  messages, or rows written by a modified client or by the server itself.

### 2026-12-02 — retirement status (SMAX-011)

The statements above are the record of the protocol and are unchanged. Added now, as status rather than as
revision: `sentient-hybrid-v1` is **retired for sending and strictly decrypt-only**.

- The public `@sentient012/security/hybrid-v1` surface contains no message producer; the only producer is the
  test-only fixture module, and a build-output scan enforces that.
- `selectProtocol` never returns the legacy id for a pair pinned as upgraded (it returns the ratchet, or `blocked`,
  which is a refusal and not a fallback); `classifyIncoming` reports a legacy message from such a pair as a
  `downgrade` and never as authenticated. The legacy id can still be *returned* as a compatibility verdict for a pair
  that has not upgraded and does not offer the session suite; nothing in this package can act on that verdict by
  encrypting, and a test asserts that rather than assuming it.
- Retained ciphertext stays readable: the suite decrypts ciphertext captured from the deployed client.
- An aggregate inventory (`inventoryLegacyCiphertext`, `countClassifiedLegacyRows`) reports counts by format, row age
  and key availability and never content.

Not changed, and not fixable by retirement: this protocol never had cryptographic sender authentication, forward
secrecy, post-compromise security or cryptographic replay protection. Re-encrypting old ciphertext under a newer
protocol does **not** give it retroactive forward secrecy, and does not help a party who already holds the old
ciphertext. Retention, end-of-support conditions and historical-key risk are stated in
`docs/legacy-hybrid-v1-retirement.md`.

## Business protocol (sentient-business-*-v1)

Guaranteed:
- Messages and conversation-key wraps are signed with hybrid Ed25519 + ML-DSA-65,
  and both signatures must verify. A key commitment binds each conversation key.
- `expected` field pinning rejects replay into another conversation, epoch,
  message id or sender.
- With a signed organization roster, conversation keys are sealed only to the
  Terminal devices and organization keys the roster lists, and Terminal
  signatures verify only for keys a roster listed. Messages dated before the
  organization's first roster keep the trust they had before rosters existed.

Important properties to understand:
- **Organization access key (compliance access).** An organization can hold an
  access key that opens its conversations for audited compliance access by its
  own authorized staff. Business conversations are end-to-end encrypted to the
  business as an organization, not to one individual agent.
- **Attachment scanning and receipts.** From 0.14.2 a scanner verdict is
  accepted only with a signed receipt
  (`sentient-business-attachment-scan-receipt-v1`) bound to the attachment,
  upload operation, organization, ciphertext hash and a validity window; the
  received bytes are re-hashed and checked. A deployment with no scanner makes
  no scan claim. Scanner keys, trust-root provisioning and the external scanner
  service are operational configuration outside this package and are not
  verified here.
- An organization's first roster lists the Terminal devices registered at that
  moment (trust on first use). A roster expires after 30 days unless an admin
  Terminal renews it.

## Group protocols (sentient-group-sk-v0-experimental, sentient-group-*-v1)

- 0.14.2 groups use per-sender ratcheting chains, each message signed
  with the sender device's session identity and checked against its pinned
  identity and signed device list; chain keys travel over pairwise sessions.
  Groups with members on Sentient 4.1.0 use the epoch-based v1 protocol.
- Group names, photos, member lists, display names and membership changes are
  server-readable and not end-to-end encrypted.
- Anonymous group membership (`sentient-pgm-v2`) is staged and **disabled for
  users**, classical (Ristretto255/BLS12-381, not post-quantum), and not
  independently reviewed. It is not part of active group messaging; see
  `docs/anon-membership.md`.
- v1: signed messages, wraps and key links. Readers pin group, epoch, message id
  and sender against the server row. Removing a member moves the group to a new
  epoch that the removed member's devices cannot open; keys they already held
  remain theirs. Newcomers receive earlier epoch keys (full history by design).
- Membership is server-enforced.
- Notification previews do not verify the group sender's signature, because an
  ML-DSA-65 signature does not fit in a push payload. A preview proves only
  that some holder of the group key wrote the message.

## Calls (sentient-call-hybrid-v1)

- An extra frame-encryption layer on top of WebRTC DTLS-SRTP (peer to peer;
  TURN only relays). The handshake is ephemeral X25519 plus callee-ephemeral
  ML-KEM-768, signed with hybrid Ed25519 + ML-DSA-65 per message, bound to the
  DTLS fingerprints and confirmed with an HMAC.
- Fresh per-call keys give forward secrecy for call media keys, relative to
  long-term signing keys.
- **Peer keys:** in 0.14.2 (pinned by the Sentient 4.2.0 source) each side
  verifies the other side's call signing key against that device's pinned
  identity and signed device list (or, for a business, the organization's
  roster), in both call directions. A key that fails this check fails the
  handshake. A device on an older app that never presented a binding is shown
  as encrypted but not as a verified device; once a device has presented a
  binding, losing it is treated as a failure, not as an older app.
- **Media keys and isolation.** The library supports an isolated host for the
  call handshake and native-to-native installation of media/rekey keys
  (`call/hosted`, `session/secret-ops`, `session/key-vault`). The consuming
  app's native integration is outside this repository and is not device-tested
  here; without the native hand-off the call does not enable the enhanced media
  layer (it fails closed rather than silently downgrading).
- **Fallback:** if the peer has no registered signing key at all, the call
  proceeds with DTLS-SRTP only and the state is reported as `unsupported` or
  `standard_encrypted`. Clients show the negotiated state and never claim the
  enhanced layer when it is not active.
- `pq_signed_unattested_device` means the signatures verified, but the peer's
  key was registered without platform attestation.

## Recovery

- **Recovery v2** (`recovery/keys`, 0.14.2; pinned by the Sentient 4.2.0 source): two 20-digit recovery keys
  (about 133 bits together). The server stores only a hash of a token derived
  from both keys; the backup key is wrapped under a key derived from both and
  bound to the account. A new device still needs approval. Encrypted backups of
  message history can be opened by whoever holds both recovery keys; that is the
  trade-off for being able to restore history on a new phone.
- **Android formats (compatibility)**: the v2 recovery object combines a server
  share with a 160-bit client share Sentient never receives. The v1 keyring file
  (Android Auto Backup only) comes from the server share **alone**: someone
  holding both Sentient's server share and the user's Google backup could
  decrypt it. It remains for compatibility.

## Assurance, formal models and independent review

- **No independent cryptographic or security audit** of the custom protocols,
  the BBS/SAC integration, franking or the library as a whole is included or
  claimed. No certification exists.
- **Symbolic formal models are partial.** `formal/pqxdh/RESULTS.md` records
  ProVerif 2.05 and Tamarin 1.12.0 results under explicit restrictions and
  sensitivity mutants: several secrecy and authentication properties proved
  symbolically; **P8-lr refuted** (no initial forward secrecy on the
  last-resort-prekey path); some direct/whole-protocol queries inconclusive.
  `formal/triple-ratchet/` contains Tamarin and ProVerif models; development
  results for classical, post-quantum and hybrid composition were symbolic and
  conditional under abstractions. `formal/key-transparency/` and
  `formal/anon-membership/` contain witness-quorum and membership models whose
  development runs did not yield a positive production verdict. These results
  are symbolic, not computational proofs, and do not constitute an unabstracted
  whole-protocol proof.
- **Bounded state exploration.** `formal/i7-state/` explores a finite
  abstraction of security-state persistence exhaustively (with correspondence
  checks against compiled modules). It is bounded and is not a cryptographic
  proof of the deployed application.
- **Native and device behavior are unverified here.** The mobile apps, native
  key-vault and secret-host modules, Business Terminal client, backend and
  infrastructure are outside this repository; their device/browser tests and
  deployment state are not published evidence in this package.
- **Release trust.** The 0.14.2 npm publication has npm provenance; it has no
  hybrid-signed release manifest because the offline release root was not
  available. `docs/release-trust-config.json` keeps `lastSeen` at 0.12.0.

## Implementation-level caveats

- JavaScript cannot guarantee that secrets are erased from memory. `wipe()`
  is best effort.
- Constant-time behaviour relies on the underlying `@noble/*` libraries and is
  not guaranteed by JavaScript engines.
- `@noble/post-quantum` (ML-KEM-768, ML-DSA-65) is a pure JavaScript
  implementation; the post-quantum guarantees here depend on it.
- The `sentient-hybrid-v1` transcript is JSON with a fixed property order. It
  is not canonical JSON, and changing the order breaks decryption of all
  history. A test freezes it.

## Implemented outside this package

Sentient's server authorization rules and row-level security, pairing and
contact rules, rate limiting, device enrollment, attestation and revocation,
push notification delivery, TURN, the apps' platform secure storage, and the
operational security of Sentient's infrastructure are part of Sentient's
security but are implemented in the app, Terminal and backend codebases.
