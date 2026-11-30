# Isolated secret host (session/secret-ops) — design, coverage, limits, device test plan

Status: library 0.10.0 (`src/experimental/secret-ops.ts`, host bundle `dist/host/sentient-secret-host.js` built by
`tools/build-host-bundle.mjs`); app `modules/sentient-key-vault` (Swift JavaScriptCore host, Kotlin JavaScriptSandbox
host), `lib/e2ee-session/secret-host.ts`, engine integration in `lib/e2ee-session/engine.ts`. Native code is written
and integrated but NOT compiled or device-tested.

## Idea

The vault (docs/key-vault.md) keeps long-term private keys behind handles, but every DERIVED secret used to live in the
React Native JavaScript realm. The host runs the unchanged library code (same constructions, same vectors) in a
JavaScript realm that native code owns, and the React Native realm receives only sealed envelopes:

`{ v: "sentient-sealed-v1", k: kind, s: scope, g: generation, m: public metadata, n, c }` — XChaCha20-Poly1305 under a
32-byte per-installation key that exists only inside the host (stored as a Secure-Enclave-sealed Keychain item on iOS,
Keystore-wrapped on Android). Scope and generation are authenticated; native code keeps the highest committed generation
per scope outside app storage and refuses older envelopes (`sealed_rollback`). The engine commits after it persisted, so
a crash between the two never loses state. There is no operation that returns a sealed secret in the clear.

## Coverage (what is no longer in the React Native realm when the host is active)

| Secret class | Where now |
|---|---|
| Identity X25519 / Ed25519 / ML-DSA-65 | native vault (handles), reached by the host directly |
| Signed X25519 prekey, one-time X25519, signed/one-time ML-KEM-768 prekeys | prekey store envelope / vault handles |
| PQXDH DH and KEM outputs, derived shared secrets | host only (native -> host; never React Native) |
| Root key, classical chain keys, message keys, skipped-message keys | session envelopes |
| Rolling ML-KEM state (sentient-tr-v1 SCKA seeds, chunks, epochs) | session envelopes |
| Historical decrypt-only sentient-tr-v0 sessions and v0 sender chains | session / chain envelopes (decrypt in host) |
| Group sender chains (own and received) and hand-off chain keys | chain envelopes; hand-offs are built and accepted inside the host |
| Sealed-sender decapsulation | host |
| Franking ephemeral signing keys | franking envelope |
| SAC/BBS holder secret, prover blinds, credentials, presentations | holder / pending / credential envelopes; proofs computed in the host |
| Backup key (wrap, unwrap, epoch seal/open, manifests, heads) | backup-key envelope |
| Historical sentient-hybrid-v1 device KEM keys, their decapsulation and the message key it yields (0.12.0, decrypt-only) | historical-key envelope; only the plaintext leaves |
| Business conversation-key wraps opened with a historical device key (0.12.0) | same envelope; only the epoch conversation keys leave |

Not covered (stated exactly):
- Call media frame keys, call rekey chain keys and call handshake ephemerals: the WebRTC frame cryptor
  (`@livekit/react-native-webrtc`) takes key bytes through its JavaScript API, so the key would leave the host anyway.
  Closing this needs a native-to-native key hand-off inside that module (iOS + Android patch). Blocker recorded.
- Legacy hybrid-v1 device KEM keys are covered for DECRYPTION (`hybridV1Decrypt` / `hybridV1OpenWraps`): the sealed key
  set is opened, decapsulated and wiped inside the host. The plain keyring copies in SecureStore remain because the
  Android keyring BACKUP re-encrypts them into the split-knowledge recovery object (that format carries the keys
  themselves); moving that would need a host-side keyring backup format change. The realm fallback stays for builds
  without the host and reports itself through `secretHostStatus()`. There is no hybrid-v1 ENCRYPTION operation in the
  host at all: the retired protocol is decrypt-only.
- Plaintext: the app realm legitimately receives decrypted messages and can ask the host to decrypt ciphertext it holds.
- Builds without the native module, Android devices whose WebView lacks JavaScriptSandbox isolate/promise/console
  support: the engine runs the library in the React Native realm; `secretHostStatus()` says why.

## Platforms

| Platform | Realm | Isolation | Notes |
|---|---|---|---|
| iOS 16.4+ | JSContext on a private JSVirtualMachine | separate heap in the app process; no bridge to React Native | vault callbacks are synchronous Swift blocks |
| iOS 16.4-25 | same | same | split capability: X25519/Ed25519 in the native vault; ML-KEM-768/ML-DSA-65 as host-software keys (Noble) persisted as Secure-Enclave-sealed Keychain records |
| iOS 26+ | same | same | all four algorithms in CryptoKit |
| Android | androidx.javascriptengine isolate | separate sandboxed process (WebView provider) | vault reached by console-message RPC; entropy and counters injected per request |

No hardware-execution claim: algorithms run in software (CryptoKit / BouncyCastle / Noble); hardware protects keys at
rest only.

## Device test plan (founder)

1. Build both platforms; `secretHostStatus()` must be `{ active: true }` (iOS 16.4, iOS 26, Android 10+ with a current
   WebView; an old WebView must report `host_unsupported` and keep messaging).
2. Upgrade from a 0.9.0 build with existing chats: identity public keys unchanged; existing sessions migrate (first
   send/receive per contact), history readable, backups upload and restore.
3. Kill the app during send/receive (airplane mode toggles, force quit): no lost or duplicated messages.
4. Restore an older copy of the app database (simulated rollback): affected sessions refuse (`sealed_rollback`) and
   re-establish; nothing decrypts under rolled-back state.
5. Account wipe: Keychain/Keystore items gone (`host-seal-key`, `host-counters`, `h:sw:*`); a new account starts clean.
6. Measure message send/receive latency on a low-end Android and an iPhone without JIT for JSContext.
