# Protocol specifications

Byte-level descriptions of the protocols in this package (public release
`0.14.2`). The code is authoritative. Session protocols (key agreement,
ratchet, device lists, group sender keys, organization rosters, call key
bindings and key transparency) are specified in
[docs/session-protocols.md](docs/session-protocols.md); `sentient-tr-v1` is
specified in [docs/triple-ratchet-v1.md](docs/triple-ratchet-v1.md); anonymous
membership credentials are in [docs/anon-membership.md](docs/anon-membership.md)
(staged and disabled). This page covers shared encodings and the business,
group v1, call, recovery, anonymous-credential, backup and compatibility
formats.
Where this document and the code disagree, that is a bug: please report it.
Notation: `||` concatenation, `b64` standard base64 with padding,
`utf8(x)` UTF-8 bytes, `canon(x)` the canonical JSON defined below.

## Version applicability

| Format / protocol | Protocol id or module | First public version | Status in 0.14.2 |
|---|---|---|---|
| Shared encodings and hybrid signatures | `encoding`, `kem`, `sig` | 0.1–0.4 | Current |
| Legacy direct messages | `sentient-hybrid-v1` (`hybrid-v1`) | 0.4 | **Decrypt-only; no producer** (retired for sending; see `docs/legacy-hybrid-v1-retirement.md`) |
| Business messaging and wraps | `sentient-business-*-v1` (`business/*`) | 0.5–0.7 | Current; rosters from 0.3.0, scanner config/receipts in 0.14.2 |
| Group epoch protocol | `sentient-group-*-v1` (`group/*`) | 0.6 | Compatibility for older members |
| Calls | `sentient-call-hybrid-v1` (`call/*`) | 0.2–0.9 | Current; hosted handshake/media keys from 0.10–0.11 |
| Recovery v2 and Android compatibility | `recovery/keys`, `recovery/keyring`, `recovery/passkey` | 0.7–0.8 | Current; legacy formats read-only for older data |
| Holder-bound anonymous credentials | `sentient-sac-v1` (`session/anon-credential`, vendored BBS) | 0.8 | Private-group usage; not an anonymity proof by itself |
| Backup heads, private group state | `sentient-backup-head-v1`, `session/private-group` | 0.8 | Current |
| Session protocols and `sentient-tr-v1` | `session/*` (`docs/session-protocols.md`, `docs/triple-ratchet-v1.md`) | 0.2–0.9 | Current; 0.14.2 adds D-04 retention and state schema 3 |
| Anonymous group membership | `sentient-pgm-v1/v2` (`session/anon-membership*`) | 0.11–0.12 | **Staged, disabled, classical, not independently reviewed** |
| Scanner configuration and receipts | `sentient-business-attachment-scanner-config-v1`, `sentient-business-attachment-scan-receipt-v1` | 0.14.2 | Current; deployment/trust-root provisioning is operational |

`0.13.0`, `0.13.1` and `0.14.0` were development milestones included in the
`0.14.2` public release, not separately published versions.

## Encodings

**canon** (business, group, notification preview). `null` and `undefined`
encode as `null`. Numbers must be finite and use `JSON.stringify`. Strings and
booleans use `JSON.stringify`. Arrays are `[` + elements joined by `,` + `]`.
Objects are `{` + `"key":value` for every key whose value is not `undefined`,
keys sorted by JavaScript string order, joined by `,` + `}`. No whitespace.

**canonCallV1** (call handshake). Same as canon, except that keys with
`undefined` values are **kept** (encoded `null`) and numbers are not checked
for finiteness.

**Hybrid signature, business framing.** input = `utf8(context) || 0x00 ||
utf8(canon(fields))`. Signature = `{ ed25519: b64, mlDsa: b64 }`. Valid only if
**both** Ed25519 and ML-DSA-65 verify.

**Hybrid signature, call framing.** input = `utf8(canonCallV1(fields))`.
Signature = `{ ed25519Signature, mlDsaSignature }`. Both must verify.

## Hybrid seal (business, group)

```
eph        = random(32)
ss1        = X25519(eph, recipient.x25519PublicKey)
(ct, ss2)  = ML-KEM-768.Encaps(recipient.mlKemPublicKey, random(32))
header'    = header + { ephemeralX25519PublicKey: b64(X25519(eph, base)), mlKemCiphertext: b64(ct) }
aad        = utf8(canon(header'))
kek        = HKDF-SHA-256(ikm = ss1 || ss2, salt = SHA-256(aad), info = utf8(kdfInfo), 32)
nonce      = random(24)
box        = header' + { nonce: b64(nonce), sealed: b64(XChaCha20-Poly1305(kek, nonce, aad, plaintext)) }
```
kdfInfo: business wraps `sentient-business-wrap-v1:kek`; org key
`sentient-business-orgkey-v1:kek`; scanner `sentient-business-scan-v1:kek`;
group wraps `sentient-group-wrap-v1:kek`.

## sentient-hybrid-v1 (historical compatibility format)

From `0.13.x`/`0.14.2` this format is **retired for sending and decrypt-only**:
the public `@sentient012/security/hybrid-v1` export contains no message
producer (only a test-only fixture module can create legacy envelopes). Older
clients, including Sentient 4.1.0, used it for sending; `0.14.2` only decrypts
retained ciphertext. The format below describes the historical wire format.

Device keys: X25519 private key = 32 random bytes; ML-KEM-768 key pair from a
64-byte seed. Device key id = `<credentialId>:hybrid-v1`.

For each recipient device (deployed senders list the sender's own live devices
first, then the receiver's):
```
eph       = random(32);  ss1 = X25519(eph, device.x25519)
(ct, ss2) = ML-KEM-768.Encaps(device.mlkem, random(32))
T         = utf8(JSON.stringify({ version: "sentient-hybrid-v1",
              algorithm: "X25519+ML-KEM-768/XChaCha20-Poly1305", threadId,
              senderUserId, receiverUserId, deviceKeyId, userId, credentialId,
              ephemeralX25519PublicKey: b64(...), mlKemCiphertext: b64(ct) }))   // this exact order
key       = HKDF-SHA-256(ss1 || ss2, salt = SHA-256(T), info = "sentient-hybrid-v1:message-key", 32)
nonce     = random(24)
envelope  = { deviceKeyId, userId, credentialId, ephemeralX25519PublicKey, mlKemCiphertext,
              nonce: b64(nonce), ciphertext: b64(XChaCha20-Poly1305(key, nonce, aad = T, utf8(plaintext))) }
```
Payload = `{ version, algorithm, threadId, senderUserId, receiverUserId,
envelopes[] }`. Decryption rebuilds T from the payload and envelope. Plaintext
is decoded as UTF-8 with replacement (`new TextDecoder()`).

Attachments: the file is sealed with XChaCha20-Poly1305 under a random 32-byte
key and 24-byte nonce. The descriptor (key, nonce, SHA-256, name, type) is the
plaintext of a hybrid-v1 message.

## Business (sentient-business-*-v1)

- Conversation key (CK): 32 random bytes per (interaction, epoch).
  Commitment = `b64(HKDF-SHA-256(CK, salt = "sentient-business-key-v1:commitment",
  info = canon({interactionId, organizationId, epoch}), 32))`.
- Wrap = hybrid seal of CK with header `{ v, interactionId, organizationId,
  epoch, commitment, recipientKind, recipientKeyId, wrapperKind, wrapperKeyId,
  createdAt }`, signed (context `sentient-business-wrap-v1/wrap`) over the whole
  box. Open order: routing fields, signature, KEM/AEAD, commitment.
- Message: header `{ v: sentient-business-msg-v1, suite, interactionId,
  organizationId, epoch, messageId, senderType, senderKind, senderKeyId,
  senderId, createdAt }`, aad = canon(header), message key =
  `HKDF(CK, salt = SHA-256(aad), info = "sentient-business-msg-v1:message-key")`,
  content = canon(content) sealed with XChaCha20-Poly1305 and signed (context
  `sentient-business-msg-v1/message`) over header + nonce + ciphertext. The
  signature is verified **before** decryption.
- Org access key: X25519 seed (32) || ML-KEM seed (64), hybrid-sealed to
  granted terminal devices, signed by the distributor. Opening checks that the
  result matches the registered org public key.
- Attachments: AAD `sentient-business-file-v1`. The SHA-256 of the plaintext is
  checked after decryption.

## Group (sentient-group-*-v1)

Same building blocks with group labels: commitment
`sentient-group-key-v1:commitment` over canon({groupId, epoch}); wrap header
`{ v, groupId, epoch, commitment, recipientUserId, recipientKeyId,
wrapperUserId, wrapperKeyId, createdAt }`. A key link seals epoch n's key under
`HKDF(GK[n+1], SHA-256(aad), "sentient-group-keylink-v1:key")`. A message's
header is `{ v, suite, groupId, epoch, messageId, senderId, senderKeyId,
createdAt }`.

## Call (sentient-call-hybrid-v1)

Four signed messages: hello (caller ephemeral X25519, DTLS fingerprints,
nonce), accept (callee ephemeral X25519 and ephemeral ML-KEM-768 public key,
echo of the caller's values), confirm (ML-KEM ciphertext, caller key
confirmation MAC), confirmed (callee MAC). The key transcript is
`utf8(canonCallV1({ hello: helloFields, accept: acceptFields, mlKemCiphertext: b64(ct) }))`
(`fullTranscript` in `src/call/handshake.ts`).
`confirmKey` and `mediaBaseKey` are HKDF-SHA-256(ss_x25519 || ss_mlkem,
salt = SHA-256(transcript), info = `sentient-call-hybrid-v1:confirm-key` /
`:media-key`). Each MAC is HMAC-SHA-256(confirmKey, transcript || ":confirm:" ||
role). Messages whose createdAt differs from the local clock by more than 60 s
are rejected.

Frame encryption (browser, `call/frame-web`): AES-128-GCM key =
HKDF-SHA-256(mediaBaseKey, salt = "sentient-call-hybrid-v1:ratchet-salt",
info = 128 zero bytes). Audio keeps 1 header byte in the clear as AAD. Frame =
header || ciphertext || tag || IV(12) || [12, keyIndex].

## Recovery v2 (recovery/keys, 0.14.2; pinned by the Sentient 4.2.0 source)

- Two recovery keys, each 20 uniformly random decimal digits: 72 random bits, redrawn when
  at or above the largest multiple of 10^20 below 2^72, then reduced mod 10^20.
- `ikm = utf8("sentient-recovery-v2|" || key1 || "|" || key2)`, salt = `utf8("sentient-recovery-v2/salt")`.
- authToken = hex(HKDF-SHA-256(ikm, salt, "sentient-recovery-v2/auth", 32)); the server stores
  only SHA-256(authToken).
- wrapKey = HKDF-SHA-256(ikm, salt, "sentient-recovery-v2/backup-wrap", 32); it never leaves the device.
- Backup key (32 random bytes) wrapped with XChaCha20-Poly1305 under wrapKey, AAD
  `sentient-backup-key-v1|user:<id>`. Backup snapshots sealed under the backup key, AAD
  `sentient-backup-v1|user:<id>|version:<n>`.

## Recovery (Android, compatibility)

- v1 keyring file: key = HKDF-SHA-256(serverShare(32), salt(32),
  "sentient-android-e2ee-keyring-v1"); AAD `...|user:<id>`.
- v2 object: key = HKDF-SHA-256(serverShare(32) || clientShare(20), salt(32),
  "sentient-e2ee-recovery-v2"); AAD binds user, share id and generation.
- Recovery key: Crockford base32 of the 160-bit client share plus 20 checksum bits.
- Passkey wrapper: key = HKDF-SHA-256(PRF output, salt(32),
  "sentient-passkey-e2ee-wrap-v1|credential:<id>").


## Holder-bound anonymous credentials (sentient-sac-v1, 0.8.0)

Classical BLS12-381 cryptography (not post-quantum). BBS signatures use the
vendored `@digitalbazaar/bbs-signatures` 3.1.0 (BSD-3-Clause; see
`THIRD_PARTY_NOTICES.md`). Anonymous group membership (`sentient-pgm-v2`) is
staged and disabled; see `docs/anon-membership.md`.

Ciphersuite BLS12-381-SHA-256; API ids of the pseudonym draft ("..._H2G_HM2S_PSEUDONYM_").
* Issuer key for `kid` = `"<purpose>:<YYYY>q<N>"`: `SK = KeyGen(HMAC-SHA256(issuerMaster, "sentient-sac-v1/issuer/" || kid), key_info = kid)`.
* `signer_nym_entropy = OS2IP(HMAC(entropyMaster, ".../entropy/1/kid/account") || HMAC(".../entropy/2/...")[0..15]) mod r`.
* Messages (all disclosed): `["sentient-sac-v1", purpose, policyClass, context, decimal(expiryDay)]`; header
  `"sentient-sac-v1/" || kid`; committed: holder secret only (`prover_nym`, 48 random bytes mod r).
* Issuance: client `NymCommit(prover_nym)` -> `commitment_with_proof` (144 bytes, hex); issuer `BlindSignWithNym`;
  client `BlindVerifyWithNym` against the PINNED key for `kid` and the expected purpose.
* Presentation: `context_id = "sentient-sac-v1/nym/" || purpose || "/" || scope`; `ph = canonical({v, kid, aud,
  scope, request, nonce(16 bytes hex), ts(seconds), attributes})`; output `{v, kid, attributes, scope, nonce, ts,
  proof, pseudonym(48 bytes hex)}`. Verifier: key by `kid` from its own list, purpose, allowed classes, scope,
  expiry (UTC day), `|now - ts| <= 300 s` (7 days for guardian sponsorship), proof; spent id =
  `SHA-256("sentient-sac-v1/spent/" || proof)`.
* Scopes and quotas (server policy): attachments `day:<n>` (upload 400, download 2000 per holder per day); group
  creation `day:<n>`; admission and sponsorship `group:<id>`. Request digests: `SHA-256(canonical(fields))` with the
  fields named in sealed-attachment and private-group.
* Under-13 admission: guardian allowance (tag, 24 h, single use per side); both credentials carry context
  `groupId|untilDay|tag`, which must be equal at admission.

## Backup heads (sentient-backup-head-v1, 0.8.0)

`K_head = HKDF-SHA256(backupKey, salt "sentient-backup-head-v1", info "head", 32)`;
`index = hex(HMAC(K_head, "index|" || userId))`; `manifestHash = hex(SHA-256(canonical(manifest incl. mac)))`;
`prev = hex(SHA-256(canonical(previous head incl. mac)))` or `""`; `mac = b64(HMAC(K_head, canonical({v, index,
counter, epoch, manifestHash, prev})))`. Logged as KT entry kind `backup_head`, subject `index`, body
`{account: index, head}`. Restore: latest logged head (witness-verified inclusion) => counter < head: rollback;
equal counter and different manifest: substitution; greater: accepted and republished.

## Private group state (0.8.0 addition)

`rekeyDue: true` is part of the hashed state only when set (states without it hash as in 0.7.0). Set by a change
containing `leave`, `decline` or `revoke` that does not also rekey; cleared by `rekey`. While set, changes with
`record`, `attribute`, `invite` or `accept` ops and no `rekey` are refused (`rekey_due`).

## Scanner key configuration (sentient-business-attachment-scanner-config-v1, post-audit Category D)

The malware scanner's hybrid public key is distributed as a signed configuration, never as a bare row. Signing
input: `utf8("sentient-business-attachment-scanner-config-v1/config") || 0x00 || canonical(config)` with the hybrid
Ed25519 + ML-DSA-65 root key (`signHybrid`), both signatures required on verification.

```
config    = { v, version, policy, currentKeyId,
              keys: [{ keyId, purpose, x25519PublicKey, mlKemPublicKey, notBefore, notAfter, revokedAt? }],
              notBefore, notAfter, operators: { scanner } }
document  = { config, signature: { ed25519, mlDsa } }
```

* The root public key is compiled into the app and the Business Terminal; the root private key is offline. The
  database stores and serves the signed document and cannot mint one.
* `purpose` must be `business-attachment-scan`; a key bound to anything else is refused.
* Clients refuse: a malformed document, a signature that fails under either root algorithm, a configuration
  outside its validity window, a key that is revoked, expired, not yet valid or mis-scoped, a version older than
  the one last accepted (rollback), the accepted version with different content (equivocation), and a policy
  weakened from `required` to `optional`.
* The attachment key box (`sentient-business-scan-v1`) is unchanged: it carries only the one file's
  `fileKey || nonce`, the `uploadId`, the `scannerKeyId` and a 10-minute expiry, sealed to the scanner's hybrid
  KEM key. The scanner therefore never receives more than one file's key, and the backend can open none of them.

## Scan receipts (sentient-business-attachment-scan-receipt-v1, post-audit Category D final completion)

The scanner's verdict is authenticated by a receipt it signs. The `business-attachments` Edge Function accepts a
verdict only with a receipt that verifies, and its attachment-release boundary (`authorizeFetch`, used by both
`download` and `download_url`) releases a scan-claimed attachment only while that receipt still verifies.

Signing input: `utf8("sentient-business-attachment-scan-receipt-v1/receipt") || 0x00 || canonical(receipt)` with the
scanner's hybrid Ed25519 + ML-DSA-65 **receipt** key (`signHybrid`); both signatures are required on verification.

```
receipt   = { v, receiptId, receiptKeyId, attachmentId, organizationId,
              scanner: { operator, scanKeyId, configVersion },
              operation: { type: "attachment-upload-scan", uploadId },
              ciphertextSha256, verdict: "clean" | "infected",
              issuedAt, expiresAt }
document  = { receipt, signature: { ed25519, mlDsa } }
```

* Receipt keys are published in the scanner configuration's `receiptKeys`, with `purpose`
  `business-attachment-scan-receipt`, and are authenticated by the same pinned hybrid root as the configuration
  itself. The scanner's X25519 + ML-KEM-768 key (`business-attachment-scan`) is never accepted as a receipt key:
  encryption keys are not reused for signing.
* `attachmentId` is the attachment row the recipient downloads; `operation.uploadId` is the client upload the key
  box was sealed for. Both are required, so a receipt cannot be moved to another attachment or scan operation.
* `ciphertextSha256` is the lowercase hex SHA-256 of the exact bytes handed to the scanner. The through-function
  download path re-hashes the bytes it serves and refuses a mismatch.
* `organizationId` binds the receipt to the organization that owns the conversation.
* Freshness: the lifetime may not exceed 8 days, the receipt must be valid when it is checked, and it may not
  expire before the attachment's 7-day retention does.
* Refused: malformed receipt, either signature half failing, an unauthorised / revoked / expired / not-yet-valid /
  mis-scoped receipt key, an attachment, operation, organization, content or verdict mismatch, an expired or
  overlong window, a configuration that is not authentic, and an unprovisioned pinned root.
* A deployment with no scanner records no scan claim at all; such an attachment is delivered as unscanned and is
  never represented as scanned. Rows recorded before receipts existed are refused unless the operator sets the
  explicit `ATTACHMENT_SCAN_RECEIPTS=legacy_grace` migration window, which cannot cover rows written afterwards.
