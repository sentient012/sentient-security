// Builds the tarball and checks its exact contents: an allowlist of paths, no
// source maps of private paths, no test vectors/tools, no secrets-looking text.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";

execFileSync("npm", ["run", "build"], { stdio: "inherit", shell: process.platform === "win32" });
const out = execFileSync("npm", ["pack", "--dry-run", "--json", "--ignore-scripts"], { encoding: "utf8", shell: process.platform === "win32" });
const [info] = JSON.parse(out);
const files = info.files.map((f) => f.path).sort();
// src/ is shipped on purpose: reviewers can read the exact source next to the build output.
const allowed = [
  /^dist\/host\/sentient-secret-host\.js\.sha256$/,
  /^dist\/[a-z0-9_-]+(\/[a-z0-9_-]+)*\.(js|d\.ts)$/,
  /^src\/(?!testing\/.*vector)[a-z0-9_-]+(\/[a-z0-9_-]+)*\.(js|ts)$/,
  // Vendored BSD-3-Clause code: its license, provenance note and upstream checksums ship with it.
  /^src\/third_party\/bbs-signatures\/(LICENSE|README\.md|UPSTREAM-SHA256SUMS)$/,
  // Category E operator tooling: deployable operator packages, the on-boarding, alerting, backup and readiness
  // tooling, and the operator documentation that ships with them.
  /^docs\/operators\/[a-z0-9-]+\.(md|json)$/,
  /^tools\/(operator-onboarding|operator-alerting|operator-backup-restore|witness-deployment-set|witness-network-rehearsal|relay-gateway-package|relay-network-rehearsal|restoration-authority-service|category-e-gate|category-e-rehearsal|kt-witness-operator-package|kt-witness-package-verify|directory-index-operator)\.mjs$/,
  /^(LICENSE|NOTICE|README\.md|SECURITY\.md|THREAT_MODEL\.md|PROTOCOLS\.md|CHANGELOG\.md|THIRD_PARTY_NOTICES\.md|RESEARCHERS\.md|ROADMAP\.md|docs\/session-protocols\.md|docs\/witness-operators\.md|docs\/witness-operator-onboarding\.md|docs\/backup-anchor-operators\.md|docs\/ratchet-specialist-review-brief\.md|docs\/triple-ratchet-v1\.md|docs\/ratchet-state-versioning\.md|docs\/key-vault\.md|docs\/directory-privacy\.md|docs\/directory-index-keys\.md|docs\/legacy-hybrid-v1-retirement\.md|docs\/franking-operations\.md|tools\/kt-witness-node\.mjs|tools\/directory-operator\.mjs|tools\/oblivious-relay-worker\.mjs|docs\/directory-operators\.md|docs\/secret-host\.md|docs\/operations\/least-privilege-roles\.md|docs\/operations\/credential-inventory\.md|docs\/operations\/monitoring\.md|docs\/operations\/incident-response\.md|docs\/release-trust-transition\.md|docs\/release-custody-policy\.md|docs\/release-trust-config\.json|package\.json)$/,
];
const bad = files.filter((f) => !allowed.some((re) => re.test(f)));
const forbidden = files.filter((f) => /testing\/.*vector|\.env|\.pem|\.key$|\.tgz$/.test(f));
// High-entropy secret shapes are rejected in EVERY shipped file.
const secretRe = /(BEGIN [A-Z ]*PRIVATE KEY|sk_live_|eyJhbGciOi[A-Za-z0-9_-]{20,}\.|AKIA[0-9A-Z]{16}|webhook-secret|[a-z]{20}\.supabase\.co)/;
// The bare role NAME is a different thing from the role's key. Documentation has to be able to name the Postgres role
// it is describing, and a real service-role credential is a JWT, which `secretRe` above already catches in every file
// including docs. So this token is rejected in code and artifacts only, never in Markdown.
const roleNameRe = /service_role/;
const leaky = files.filter((f) => {
  const content = readFileSync(f, "utf8");
  if (secretRe.test(content)) return true;
  return !f.endsWith(".md") && roleNameRe.test(content);
});
console.log(`${info.name}@${info.version}: ${files.length} files, ${info.size} bytes packed, ${info.unpackedSize} unpacked`);
console.log(`integrity ${info.integrity}\nshasum ${info.shasum}`);
for (const f of files) console.log("  " + f);
if (bad.length || forbidden.length || leaky.length) {
  console.error({ notAllowlisted: bad, forbidden, secretLookingContent: leaky });
  process.exit(1);
}
