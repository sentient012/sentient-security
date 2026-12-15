# Release trust transition — sentient-release-1 → sentient-release-2

Status date: **2026-12-03**. This page is a public statement of what was and was not established when Sentient changed
release-signing root. It is deliberately narrow.

## The facts

| Item | Value |
|---|---|
| Previous root | `sentient-release-1` (public key: `npm-release/release-key-sentient-release-1.public.json`) |
| Current root | `sentient-release-2` (public key: `npm-release/release-key-sentient-release-2.public.json`) |
| First release signed by the current root | 0.9.0 |
| Latest release signed by the current root | 0.12.0 (`SHA-256 4100cb3f85a6758acdf220ecb1411a3cc5eaa749ffdc91ac14cb05c737f6be0b`) |
| Latest public release | 0.14.2 (2026-12-15), published with npm provenance from tag `v0.14.2`; **no hybrid-signed manifest exists** and the tag is annotated, not root-signed |
| Signature scheme for a manifest | hybrid Ed25519 **and** ML-DSA-65 over the manifest body; both halves are required |
| Continuity from `sentient-release-1` | **Not established** |

**2026-12-15 status.** Release `0.14.2` is the first public release after `0.12.0`. It was built and published by the
version-driven release workflow with npm provenance, but **not** with a hybrid-signed release manifest: the
`sentient-release-2` private material was unavailable when the release was prepared. The tag `v0.14.2` is annotated
and not signed by the release root. `docs/release-trust-config.json` therefore keeps `lastSeen` at `0.12.0`; do not
verify or describe `0.14.2` as a manifest-signed release. The 0.12.0 statements below remain the historical record of
the last manifest-signed release and are unchanged.

## What happened

The private material for `sentient-release-1` was unavailable when the release had to be made. A signature by that root
cannot be produced and none exists. Releases from 0.9.0 onward are therefore signed under `sentient-release-2`, and no
document anywhere claims that `sentient-release-2` was authorised by `sentient-release-1`.

## What this means, precisely

- Releases signed by `sentient-release-2` are exactly what that root says they are. A manifest's hybrid signature
  proves that the holder of `sentient-release-2`'s private keys signed that manifest body.
- **Continuity is not a proof.** A statement signed only by `sentient-release-2` is `sentient-release-2` asserting
  something about itself. It cannot establish that the same organisation or the same custody arrangement stood behind
  `sentient-release-1`, and it cannot establish that the old repository, npm account or build infrastructure was not
  compromised at any point before the transition. Nothing here does, or can, repair that.
- **Therefore consumers must treat the following as unproven:** that releases before 0.9.0 and releases from 0.9.0
  onward come from the same principal; that any old key material is destroyed rather than merely unused; and that no
  unauthorised release exists under a former identity. Those are questions about historical operations, not about
  cryptography, and no signature settles them.
- What *is* verifiable: the 0.12.0 archive's SHA-256, npm's published integrity and shasum for the exact version, the
  hybrid signature under `sentient-release-2`, and the provenance record attached to the publication workflow. The
  audit verified the first three independently on 2026-12-02.

## Machine-checkable form

`docs/release-trust-config.json` pins both public roots and records `sentient-release-1` as historical — listed, not
silently disowned, and **not** marked withdrawn, because it was not revoked. The config deliberately does **not** list
`sentient-release-2` as the successor of `sentient-release-1`: no authorised transition exists, so a manifest claiming
one is refused with `transition_invalid` rather than honoured.

Verify a release:

```sh
node tools/release-manifest.mjs verify <manifest.json> <public-key.json> --trust docs/release-trust-config.json
```

Without `--trust` the tool answers only "is this a valid hybrid signature by this key". With `--trust` it also answers
"is this root pinned, active, inside its validity window, authorised to be where it is, and is this manifest newer than
what has already been seen" — see `tools/release-trust-policy.mjs`. Policy decisions are covered by
`test/release-trust-policy.test.mjs`, which uses synthetic keys only.

As of 2026-12-03 the pinned configuration accepts the real 0.12.0 manifest (`ok — signed by sentient-release-2, version
0.12.0`) and refuses the same manifest offered under `sentient-release-1`'s public key.

## What would make a future transition real

A transition is verifiable only if it is **authorised in advance** by material that already exists. Concretely, a future
rotation must be signed by the outgoing root (or by a threshold of roots nominated in prior TUF-style root metadata),
published **before** the old key is destroyed, and pinned by consumers while the old root is still trusted. The
procedure, including root rotation, revocation, compromise recovery and rollback protection, is
`docs/release-custody-policy.md`.

Had that policy been in force at the previous transition, this page would not need to exist.
