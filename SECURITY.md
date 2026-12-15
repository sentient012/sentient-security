# Security policy

## Reporting a vulnerability

Please report privately through GitHub's **private vulnerability reporting**:
<https://github.com/sentient012/sentient-security/security/advisories/new>.
Do not open a public issue for a suspected vulnerability.

Include the affected subpath and version, a description, and, where possible, a
reproducing test (a failing `node:test` case is ideal). For a formal-model or
documentation discrepancy, name the file and the claim that does not match the
code or model.

What to expect:
- An acknowledgement within 5 business days.
- An assessment and planned fix timeline within 30 days.
- Coordinated disclosure. We aim to publish a fix and advisory within 90 days
  of the report, sooner for actively exploited issues. We credit reporters who
  want credit.

There is **no bug bounty** at this time, and we cannot offer payment.

## Safe-harbour guidelines

Testing this package locally (unit tests, fuzzing, reading the code or formal
models) is welcome and needs no permission. Do **not** test against Sentient's
production service, other people's accounts or real users' data. Do not run
load or denial-of-service tests against our infrastructure. We will not pursue
action against good-faith research that follows these rules.

## Supported versions

| Version | Supported |
|---|---|
| 0.14.x | **Yes — current public release (0.14.2; pinned by the Sentient 4.2.0 app source)** |
| 0.12.x | No — end of support; upgrade to 0.14.x. Historical code and release notes remain available. |
| 0.1.x – 0.11.x | No — upgrade to 0.14.x. |

The Sentient app currently distributed through public app stores is version
4.1.0, which uses an earlier library version; the 4.2.0 app source pins
`0.14.2`. Fixes to this repository are released as a new 0.14.x patch (or a new
minor/major release when behaviour or wire identifiers change) and are not
backported to published versions that cannot be updated. Report issues in app
binaries, backends or infrastructure privately through the same channel even
though they are outside this repository's scope.

## Scope

In scope: the source in this repository, its build output and published
package, the protocol specifications (`PROTOCOLS.md`, `docs/session-protocols.md`,
`docs/triple-ratchet-v1.md`), `THREAT_MODEL.md`, the formal models under
`formal/`, the release-trust and operator tooling, and the correctness of
claims in the public documentation.

Out of scope: Sentient's server, mobile apps, native key-vault/secret-host
modules, Business Terminal client and operational infrastructure. You may
still report issues there privately through the same channel, but this
repository's code does not implement them and its tests do not verify device or
deployment behavior.
