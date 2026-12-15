# Releasing

Releases are version-driven and fail closed. The `release` workflow is
triggered by a `v*` tag push on `main` or by manual dispatch for an existing
tag. It publishes from the tagged source commit; no long-lived npm token is
stored in the repository.

1. All CI checks green on `main`: typecheck, tests, pack verification,
   dependency audit and secret scan. Update `CHANGELOG.md` and `package.json`
   to the same SemVer version. Any wire-format change needs a new protocol id,
   never a silent change.
2. Commit on `main` and create tag `vX.Y.Z` at that commit
   (`git tag -a vX.Y.Z -m "..."`). The tag must be `v` + the exact
   `package.json` version, and the tagged commit must be on `origin/main`.
3. The `release` workflow (protected `npm-publish` environment) then:
   - checks out the tag with full history; validates tag format, that the tag
     points at the checked-out commit, that `package.json` version equals the
     tag without the `v`, and that the commit is an ancestor of `origin/main`;
   - refuses early if `@sentient012/security@X.Y.Z` already exists on npm;
   - installs from the lockfile with `npm ci --ignore-scripts`, runs
     `npm run typecheck`, `npm run test:all`, and `npm run verify:pack`;
   - builds the publish artifact from that build (`npm pack --ignore-scripts`),
     validates the tarball's name/version and member list, computes SHA-256
     and SHA-512 checksums, generates a CycloneDX SBOM, and uploads the
     tarball, checksums and SBOM as workflow artifacts;
   - publishes the checked tarball with npm trusted publishing (OIDC) and
     provenance: `npm publish <tarball> --provenance --access public
     --ignore-scripts`, with least privilege (`contents: read`,
     `id-token: write` in the publish job);
   - verifies the registry version, dist-tag and integrity, and fails closed
     if any gate or verification fails.
4. Verify independently after the workflow: `npm view @sentient012/security@X.Y.Z
   version dist.integrity dist-tags`, `npm audit signatures` in a consumer, and
   that the provenance attestation points at the tagged commit and
   `.github/workflows/release.yml`. Download the published tarball and compare
   its checksum with the workflow artifact. Consumers pin the exact version
   (`--save-exact`) and commit their lockfiles.

Rollback: publish a fixed patch release, or `npm deprecate` the bad version.
Never `npm unpublish` a used version.

## Hybrid-signed release manifests (separate from npm provenance)

`npm provenance` proves the artifact was built by this workflow from the tagged
repository; it is not the same as a Sentient hybrid-signed release manifest.
Manifest signing uses `tools/release-manifest.mjs` with the offline
`sentient-release-2` root (`Ed25519` + `ML-DSA-65` both required) and pins in
`docs/release-trust-config.json`. It is usable only when the private root
material is available under the custody policy in
[docs/release-custody-policy.md](docs/release-custody-policy.md); it is never
stored in this repository or CI.

- **0.14.2 (2026-12-15):** published with npm provenance from `v0.14.2` and
  **without a hybrid-signed manifest** and with an annotated (not
  root-signed) tag, because the `sentient-release-2` private material was not
  available at build time. `docs/release-trust-config.json` therefore keeps
  `lastSeen` at `0.12.0`. Do not mark 0.14.2 as manifest-signed; see
  [docs/release-trust-transition.md](docs/release-trust-transition.md).
- A future release may add a signed manifest only after the founder produces
  it offline, verifies it against the pinned roots, publishes it alongside the
  release, and updates the pinned `lastSeen` floor with the dated record
  required by the custody policy.

One-time setup (maintainer): enable 2FA for publishing and register this
repository, the protected `npm-publish` environment and
`.github/workflows/release.yml` as a trusted publisher for the package on
npmjs.com.
