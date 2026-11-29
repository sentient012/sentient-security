# Vendored: @digitalbazaar/bbs-signatures 3.1.0 (BSD-3-Clause)

Pure-JavaScript implementation of BBS signatures (draft-irtf-cfrg-bbs-signatures-06), Blind BBS
(draft-kalos-bbs-blind-signatures-03) and BBS pseudonyms (draft-kalos-bbs-per-verifier-linkability-00)
over `@noble/curves` BLS12-381 (the same 2.2.0 pin as this library). Copied from the npm tarball
(checksums of every upstream file and the tarball in `UPSTREAM-SHA256SUMS`) because the package's
`exports` map exposes only plain BBS, not the blind and pseudonym interfaces Sentient needs.

Changes from upstream: `lib/crypto.js` uses `@noble/hashes` randomBytes (platform CSPRNG) instead of
`node:crypto`; `lib/crypto-browser.js` (browser alias of the same) is removed. Nothing else is edited.
Use only through `src/experimental/anon-credential.ts`. Update by re-copying a reviewed upstream release.
