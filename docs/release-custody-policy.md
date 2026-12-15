# Release signing custody policy

Status date: **2026-12-03** (release status note added 2026-12-15). This is a policy and procedure document.
Implementing it requires the founder to hold the material offline; nothing in this repository can verify how a private
key is stored, so every claim here about custody is a **procedure**, not evidence.

The one historical fact this policy exists to prevent from recurring: the `sentient-release-1` root became unusable
because its private material was unavailable, and no authorised transition existed. See
`docs/release-trust-transition.md`.

## What must never be in this repository

Private release keys, encrypted private-key backups, passphrases, recovery shares, or any file that could reconstruct
them. `tools/scan-secrets.mjs` runs in CI and refuses private-key blocks and high-entropy secret assignments; that check
is a net, not a control.

## Custody model

Use **established** systems. Do not invent threshold cryptography.

| Concern | Established mechanism | Why this one |
|---|---|---|
| Root metadata, rotation and revocation semantics | **The Update Framework (TUF) specification**, root role with an offline key threshold | TUF already defines exactly the rotation/revocation/rollback rules this policy needs (`docs/release-trust-config.json` mirrors its root-role shape) |
| Signing with the root | `signHybrid` over the manifest body — Ed25519 **and** ML-DSA-65 | already implemented, both halves required, no classical-only acceptance path |
| Offline key storage | Hardware token (FIDO2/PIV) or an HSM (e.g. **YubiHSM 2**) for the classical half; air-gapped machine for the seeds | keys that cannot be copied off the device cannot leak from a laptop |
| Encrypted backups | **age** (X25519 recipient) or an HSM-wrapped envelope, one per independent location | audited, simple, no custom crypto |
| Splitting a recovery secret | **Shamir's Secret Sharing** with an audited implementation (`ssss`, or the HSM's own M-of-N) | a 2-of-3 split of a passphrase is a solved problem; a hand-rolled scheme is not |
| Release provenance | **SLSA**-style provenance from the publication workflow plus npm provenance | used for 0.12.0 and for 0.14.2 (0.14.2 has npm provenance but no hybrid-signed manifest) |
| Public transparency of signatures | **Sigstore Rekor** entry or a published, append-only release log | a signature nobody can compare is a signature nobody checks |
| Consumer verification | `tools/release-manifest.mjs verify … --trust docs/release-trust-config.json` | policy is executable, not prose |

## Requirements

1. **Offline custody.** The root private material is generated and used on a machine that is not connected to a network
   during key generation, signing and backup. Signing happens on that machine; only the manifest leaves it.
2. **Encrypted backups in independent locations.** At least two, in different physical locations, encrypted to different
   recipients, so the loss of one site is survivable. The passphrase for each is never stored beside its backup.
3. **Threshold authorisation.** The root role is split so that no single person and no single machine can sign a release.
   A 2-of-3 arrangement (TUF root role) is the minimum this policy accepts; the shares are held by separate
   custodians. This is a *governance* control: it changes who must collude, and it is only real if the custodians are
   genuinely distinct people.
4. **Root rotation is authorised in advance.** A successor root is signed by the outgoing root (or by the threshold the
   previous root metadata nominated) and published **while the old root is still trusted**. `tools/release-trust-policy.mjs`
   refuses a transition whose predecessor was never withdrawn and whose succession is not pinned, by design.
5. **Revocation.** `revokedAt` in the pinned configuration withdraws a root permanently. A configuration that sets it
   back to `null` is a rollback of trust metadata and must be treated as a compromise signal.
6. **Compromise recovery.** Declare the root revoked, publish the successor, re-sign the current release under it, and
   publish a new pinned configuration. Releases signed by the withdrawn root are refused from that point on; that is
   the whole point of pinning the revocation.
7. **Emergency release.** A documented, pre-agreed path that still requires the threshold. "Emergency" removes the
   review delay, never the authorisation.
8. **Public trust-anchor updates.** Every change to the pinned roots is published as a signed commit to
   `docs/release-trust-config.json` with a dated entry in `CHANGELOG.md`, and the old configuration stays in history so
   a consumer can diff what changed.
9. **Consumer verification.** A consumer verifies with both halves, the pinned configuration, and a `lastSeen` floor.
   Publishing a signature that no consumer is instructed to check is theatre.
10. **Rollback protection.** Consumers keep the highest version seen and refuse anything older (`REASONS.ROLLBACK`).
    The floor is tracked per root as well as globally, so a rotation cannot silently reset it.
11. **Tag signing.** Release tags are signed (`git tag -s`) by the release root, and the tag commit is recorded in the
    manifest.

## Rotation, revocation and recovery — procedures

**Routine rotation (no compromise).**
1. On the offline machine, generate the successor key material. 2. Produce the successor public record. 3. Sign the
successor with the outgoing root (threshold). 4. Publish the new pinned configuration with the successor active and the
predecessor still listed. 5. Sign and publish the next release under the successor. 6. Only after a release has shipped
under the successor, record `revokedAt` on the predecessor and publish that configuration. 7. Destroy the predecessor
material with a witnessed record.

**Compromise of a root.** 1. Record `revokedAt` on the compromised root immediately and publish. 2. Generate and
threshold-authorise a successor. 3. Re-sign the current release. 4. Publish an advisory describing the window during
which the compromised root was trusted. 5. Do **not** unpublish the affected npm versions — deprecate them, per
`RELEASING.md`.

**Compromise during a rotation.** Treat both roots as compromised: revoke both, authorise a third from the remaining
custodian shares, and publish the advisory. If the threshold cannot be met, the correct outcome is to stop releasing,
not to lower the threshold.

**Loss of a custodian share.** Re-split the secret from the surviving shares with a new custodian. The share-holder set
changing is itself a trust-metadata event and is published.

## What remains outstanding

- The founder must adopt this policy; it is not yet in force.
- A hardware token or HSM is not yet recorded as holding the `sentient-release-2` classical half.
- No independent custodian holds a share today; the threshold is therefore nominal until it is.
- No Rekor entry exists for the 0.12.0 signature or for any later release.
- The 0.12.0 signature and manifest are unchanged by this document and were not re-signed.
- **2026-12-15:** release 0.14.2 was published with npm provenance only. Its manifest was not hybrid-signed and its tag
  `v0.14.2` is annotated rather than root-signed, because the `sentient-release-2` private material was unavailable at
  build time. Tag signing (requirement 11) and offline threshold custody remain unmet for this release.
- No production ceremony or external custody arrangement was created or verified for 0.14.2.
