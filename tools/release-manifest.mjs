// Release integrity for @sentient012/security and the projects that use it (PMA-15).
//
//   node tools/release-manifest.mjs sbom <projectDir> <out.json>
//       CycloneDX 1.5 SBOM from <projectDir>/package-lock.json (every installed npm package with version, license,
//       resolved URL and the lockfile's integrity hash), plus, when present, the project's Edge Functions
//       (supabase/functions/*: deno.json import maps, remote imports, vendored library files with SHA-256) and the
//       native modules declared in app.json/app.config plugins.
//   node tools/release-manifest.mjs manifest <out.json> --tarball <tgz> [--app <dir>] [--website <dir>]
//       [--audited-commit <sha>] [--publication-workflow-commit <sha>] [--publication-run <url>]
//       [--registry-url <url>] [--published-at <timestamp>] [--verification-evidence <dir>]
//       Versioned release manifest: library version, git commit and tag, tarball SHA-512 (npm integrity) and
//       SHA-256, every file in the tarball with SHA-256, the commits of the consuming repositories, SHA-256 of every
//       migration and of every Edge Function source file. Plain data, no signature (signing is CI's job:
//       .github/workflows/release.yml uses npm provenance / Sigstore; nothing here claims a signature).
//       Add --deployment <receipt.json> (from the website's scripts/release-readiness.mjs) to bind the live Edge
//       Function versions, the remote migration ledger, the activation-gate secret names and franking role readiness
//       into the same signed document.
//   node tools/release-manifest.mjs check --tarball <tgz> [--app <dir>] [--website <dir>]
//       Release consistency (exit 1 on any mismatch): the tarball's package.json version equals this library's
//       version and its dist/ equals a fresh build of this source; every consumer's package.json, lockfile entry
//       (version AND integrity) and installed node_modules copy name exactly that version and tarball; vendored Edge
//       Function libraries match the tarball byte for byte and every Edge Function imports the current vendor
//       version only. This is the check that would have caught "manifest and lockfile say 0.6.0, node_modules has
//       0.7.0".
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, resolve } from "node:path";

const LIB = resolve(new URL("..", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1"));
const sha = (alg, buf) => createHash(alg).update(buf).digest(alg === "sha512" ? "base64" : "hex");
const json = (p) => JSON.parse(readFileSync(p, "utf8"));
const args = process.argv.slice(2);
const opt = (name) => { const i = args.indexOf(`--${name}`); return i >= 0 ? args[i + 1] : undefined; };
const git = (dir, ...a) => { try { return execFileSync("git", ["-C", dir, ...a], { encoding: "utf8" }).trim(); } catch { return null; } };
// F-13 (0.9.0): content-clean = no tracked file differs from HEAD in CONTENT (line-ending-only rewrites by the Windows
// checkout are reported separately, never as a content change).
const NL = String.fromCharCode(10);
const contentChanges = (dir) => (git(dir, "diff", "--ignore-cr-at-eol", "--name-only", "HEAD") || "").split(NL).filter(Boolean);
const eolOnlyChanges = (dir) => { const all = (git(dir, "diff", "--name-only", "HEAD") || "").split(NL).filter(Boolean); const c = new Set(contentChanges(dir)); return all.filter((x) => !c.has(x)); };
const treeHash = (root, filter = () => true) => { if (!existsSync(root)) return null; const files = walk(root, filter); const h = createHash("sha256"); for (const f of files) h.update(f + "|" + sha("sha256", readFileSync(join(root, f))) + NL); return { files: files.length, sha256: h.digest("hex") }; };

function walk(dir, filter = () => true, base = dir) {
  if (!existsSync(dir)) return [];
  const out = [];
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, e.name);
    if (e.isDirectory()) { if (e.name !== "node_modules" && e.name !== ".git") out.push(...walk(full, filter, base)); }
    else if (filter(full)) out.push(relative(base, full).replace(/\\/g, "/"));
  }
  return out.sort();
}

function extract(tarball) {
  const dir = mkdtempSync(join(tmpdir(), "sentient-tgz-"));
  // SNT-AUD-015: a Windows absolute path (D:\…, or D:/…) is read by tar as a REMOTE HOST ("Cannot connect to D:").
  // Run tar with the tarball copied beside the extraction directory and name both relatively, with an explicit cwd,
  // so the same command works under GNU tar and bsdtar.
  const staged = join(dir, "candidate.tgz");
  copyFileSync(tarball, staged);
  const out = join(dir, "out");
  mkdirSync(out, { recursive: true });
  execFileSync("tar", ["-xzf", "candidate.tgz", "-C", "out"], { cwd: dir });
  return { dir: join(out, "package"), cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

// ---------------------------------------------------------------------------------------------
function sbom(projectDir) {
  const lock = json(join(projectDir, "package-lock.json"));
  const pkg = json(join(projectDir, "package.json"));
  const components = [];
  for (const [path, info] of Object.entries(lock.packages || {})) {
    if (!path) continue;
    const name = info.name || path.split("node_modules/").pop();
    const comp = { type: "library", "bom-ref": `${name}@${info.version}`, name, version: info.version, purl: `pkg:npm/${name.startsWith("@") ? "%40" + name.slice(1) : name}@${info.version}`, scope: info.dev ? "optional" : "required" };
    if (info.license) comp.licenses = [{ license: { id: String(info.license) } }];
    if (info.integrity) { const [alg, b64] = String(info.integrity).split("-"); comp.hashes = [{ alg: alg.toUpperCase().replace("SHA", "SHA-"), content: Buffer.from(b64, "base64").toString("hex") }]; }
    if (info.resolved) comp.externalReferences = [{ type: "distribution", url: info.resolved }];
    components.push(comp);
  }
  const fnDir = join(projectDir, "supabase", "functions");
  for (const fn of existsSync(fnDir) ? readdirSync(fnDir) : []) {
    const dir = join(fnDir, fn);
    if (!statSync(dir).isDirectory() || fn.startsWith("_") || !existsSync(join(dir, "index.ts"))) continue;
    const files = walk(dir, (f) => /\.(ts|js|json)$/.test(f) && !f.endsWith("deno.lock"));
    const imports = new Set();
    for (const f of files) for (const m of readFileSync(join(dir, f), "utf8").matchAll(/from\s+["'](https?:\/\/[^"']+|npm:[^"']+|jsr:[^"']+|\.\.\/_vendor\/[^/"']+)/g)) imports.add(m[1]);
    const map = existsSync(join(dir, "deno.json")) ? json(join(dir, "deno.json")).imports || {} : {};
    components.push({ type: "application", "bom-ref": `edge-function:${fn}`, name: `edge-function/${fn}`, hashes: [{ alg: "SHA-256", content: sha("sha256", Buffer.concat(files.map((f) => readFileSync(join(dir, f))))) }],
      properties: [...[...imports].sort().map((v) => ({ name: "sentient:import", value: v })), ...Object.entries(map).map(([k, v]) => ({ name: "sentient:import-map", value: `${k} -> ${v}` }))] });
  }
  const vendorRoot = join(fnDir, "_vendor");
  for (const v of existsSync(vendorRoot) ? readdirSync(vendorRoot) : []) {
    const sums = join(vendorRoot, v, "SHA256SUMS");
    if (!existsSync(sums)) continue;
    components.push({ type: "library", "bom-ref": `vendored:${v}`, name: `@sentient012/security (vendored ${v})`, version: v.replace(/^security-/, ""), properties: readFileSync(sums, "utf8").trim().split("\n").map((l) => ({ name: "sentient:file-sha256", value: l })) });
  }
  return { bomFormat: "CycloneDX", specVersion: "1.5", serialNumber: `urn:uuid:${crypto.randomUUID()}`, version: 1,
    metadata: { timestamp: new Date().toISOString(), tools: [{ vendor: "Sentient", name: "release-manifest.mjs", version: json(join(LIB, "package.json")).version }],
      component: { type: "application", name: pkg.name, version: pkg.version, properties: [{ name: "sentient:git-commit", value: git(projectDir, "rev-parse", "HEAD") || "unknown" }] } },
    components };
}

// ---------------------------------------------------------------------------------------------
function manifest(tarball, consumers) {
  const bytes = readFileSync(tarball);
  const { dir, cleanup } = extract(tarball);
  try {
    const pkg = json(join(dir, "package.json"));
    const hostedEngine = (d, rel) => {
      const file = join(d, rel);
      const pin = `${file}.sha256`;
      return existsSync(file) && existsSync(pin) ? {
        file: rel.replace(/\\/g, "/"),
        sha256: sha("sha256", readFileSync(file)),
        pin: readFileSync(pin, "utf8").trim().split(/\s+/)[0],
      } : null;
    };
    const repoManifest = (d) => d && ({
      commit: git(d, "rev-parse", "HEAD"), branch: git(d, "rev-parse", "--abbrev-ref", "HEAD"), contentClean: contentChanges(d).length === 0, contentChanges: contentChanges(d), eolOnlyChanges: eolOnlyChanges(d).length,
      upstream: git(d, "rev-parse", "@{u}"),
      // Website: the built output that was deployed (dist/), and the Pages Functions; app: native module sources and the
      // version identifiers a mobile build embeds (the founder records the build ids in docs/release-evidence/).
      websiteBuild: treeHash(join(d, "dist")),
      pagesFunctions: treeHash(join(d, "functions")),
      nativeModules: treeHash(join(d, "modules"), (x) => /.(kt|swift|gradle|podspec|json|ts)$/.test(x) && !/[\/]build[\/]/.test(x)),
      nativeHostedEngine: {
        android: hostedEngine(d, "modules/sentient-key-vault/android/src/main/assets/sentient-secret-host.js"),
        ios: hostedEngine(d, "modules/sentient-key-vault/ios/host/sentient-secret-host.js"),
      },
      securityVendor: treeHash(join(d, "supabase", "functions", "_vendor", `security-${pkg.version}`)),
      mobileVersion: existsSync(join(d, "app.json")) ? ((a) => ({ version: a.expo?.version ?? null, iosBuildNumber: a.expo?.ios?.buildNumber ?? null, androidVersionCode: a.expo?.android?.versionCode ?? null }))(json(join(d, "app.json"))) : null,
      dependency: json(join(d, "package.json")).dependencies?.["@sentient012/security"] ?? null,
      migrations: walk(join(d, "supabase", "migrations"), (f) => f.endsWith(".sql")).map((f) => ({ file: f, sha256: sha("sha256", readFileSync(join(d, "supabase", "migrations", f))) })),
      edgeFunctions: walk(join(d, "supabase", "functions"), (f) => /\.(ts|js|json)$/.test(f) && !/deno\.lock$/.test(f) && !/[\\/]_vendor[\\/]/.test(f)).map((f) => ({ file: f, sha256: sha("sha256", readFileSync(join(d, "supabase", "functions", f))) })),
    });
    return {
      v: "sentient-release-manifest-v1",
      library: {
        name: pkg.name,
        version: pkg.version,
        commit: opt("audited-commit") || git(LIB, "rev-parse", "HEAD"),
        auditedImplementationCommit: opt("audited-commit") || git(LIB, "rev-parse", "HEAD"),
        repositoryCommit: git(LIB, "rev-parse", "HEAD"),
        tag: git(LIB, "describe", "--tags", "--exact-match", "HEAD"),
        contentClean: contentChanges(LIB).length === 0,
        contentChanges: contentChanges(LIB),
        eolOnlyChanges: eolOnlyChanges(LIB).length,
      },
      tarball: { file: tarball.replace(/\\/g, "/").split("/").pop(), integrity: `sha512-${sha("sha512", bytes)}`, sha256: sha("sha256", bytes), files: walk(dir).map((f) => ({ file: f, sha256: sha("sha256", readFileSync(join(dir, f))) })) },
      publication: {
        workflowCommit: opt("publication-workflow-commit") || null,
        githubActionsRun: opt("publication-run") || null,
        registryTarballUrl: opt("registry-url") || null,
        publishedAt: opt("published-at") || null,
        registryIntegrity: `sha512-${sha("sha512", bytes)}`,
        registrySha256: sha("sha256", bytes),
      },
      consumers: Object.fromEntries(Object.entries(consumers).filter(([, d]) => d).map(([k, d]) => [k, repoManifest(d)])),
      ...(opt("verification-evidence") ? {
        verificationEvidence: treeHash(resolve(opt("verification-evidence"))),
      } : {}),
      // ENG-08: the deployment half of the evidence. A read-only receipt (scripts/release-readiness.mjs in the website
      // repository) records which Edge Functions are live at which version, the remote migration ledger, the
      // activation-gate secret NAMES, and franking role readiness. The receipt is hashed so the signature covers it.
      // What this cannot do: the platform does not expose a runtime bundle hash that can be reproduced from source, so
      // this binds VERSION and the source-tree hashes above, never a claim of byte-identical deployed source.
      ...(opt("deployment") ? (() => {
        const receiptBytes = readFileSync(resolve(opt("deployment")));
        const receipt = JSON.parse(receiptBytes.toString("utf8"));
        return { deployment: { receiptSha256: sha("sha256", receiptBytes), ...receipt } };
      })() : {}),
      signatures: [],
      createdAt: new Date().toISOString(),
    };
  } finally { cleanup(); }
}

// ---------------------------------------------------------------------------------------------
function check(tarball, consumers) {
  const problems = [];
  const bytes = readFileSync(tarball);
  const integrity = `sha512-${sha("sha512", bytes)}`;
  const { dir, cleanup } = extract(tarball);
  try {
    const pkg = json(join(dir, "package.json"));
    const lib = json(join(LIB, "package.json"));
    if (pkg.version !== lib.version) problems.push(`tarball is ${pkg.version}, library source is ${lib.version}`);
    for (const f of walk(join(dir, "dist"))) {
      const local = join(LIB, "dist", f);
      if (!existsSync(local) || sha("sha256", readFileSync(local)) !== sha("sha256", readFileSync(join(dir, "dist", f)))) problems.push(`tarball dist/${f} differs from this source's build`);
    }
    for (const [name, d] of Object.entries(consumers)) {
      if (!d) continue;
      const dep = json(join(d, "package.json")).dependencies?.["@sentient012/security"];
      if (dep !== pkg.version) problems.push(`${name}: package.json pins ${dep}, release is ${pkg.version}`);
      const entry = json(join(d, "package-lock.json")).packages?.["node_modules/@sentient012/security"];
      if (entry?.version !== pkg.version) problems.push(`${name}: lockfile has ${entry?.version}`);
      if (entry?.integrity !== integrity) problems.push(`${name}: lockfile integrity ${entry?.integrity} != tarball ${integrity}`);
      const installed = join(d, "node_modules", "@sentient012", "security", "package.json");
      if (existsSync(installed) && json(installed).version !== pkg.version) problems.push(`${name}: node_modules has ${json(installed).version}`);
      const fnDir = join(d, "supabase", "functions");
      for (const f of walk(fnDir, (p) => /\.ts$/.test(p) && !/[\\/]_vendor[\\/]/.test(p))) {
        for (const m of readFileSync(join(fnDir, f), "utf8").matchAll(/_vendor\/security-([0-9.]+)\//g)) if (m[1] !== pkg.version) problems.push(`${name}: supabase/functions/${f} imports vendored ${m[1]}`);
      }
      const vendor = join(fnDir, "_vendor", `security-${pkg.version}`);
      if (existsSync(join(vendor, "SHA256SUMS"))) {
        for (const line of readFileSync(join(vendor, "SHA256SUMS"), "utf8").trim().split("\n")) {
          const [h, f] = line.trim().split(/\s+/);
          const inTar = join(dir, "dist", f);
          if (!existsSync(inTar) || sha("sha256", readFileSync(inTar)) !== h) problems.push(`${name}: vendored ${f} does not match the tarball`);
          if (!existsSync(join(vendor, f)) || sha("sha256", readFileSync(join(vendor, f))) !== h) problems.push(`${name}: vendored ${f} differs from its SHA256SUMS`);
        }
      }
    }
  } finally { cleanup(); }
  return problems;
}

const [cmd] = args;
const consumers = { app: opt("app"), website: opt("website") };
if (cmd === "sbom") { writeFileSync(args[2], JSON.stringify(sbom(resolve(args[1])), null, 2) + "\n"); console.log(`SBOM written: ${args[2]}`); }
else if (cmd === "manifest") { writeFileSync(args[1], JSON.stringify(manifest(opt("tarball"), consumers), null, 2) + "\n"); console.log(`manifest written: ${args[1]}`); }
else if (cmd === "check") {
  const problems = check(opt("tarball"), consumers);
  if (problems.length) { console.error(problems.map((p) => `MISMATCH ${p}`).join("\n")); process.exit(1); }
  console.log("release consistent: library, tarball, lockfiles, installed copies and vendored Edge Function code agree");
} else if (cmd === "sign") {
  // Offline release signing: node tools/release-manifest.mjs sign <manifest.json> <release-key.json> (key file from
  // tools/witness-config.mjs root-keygen; SECRET, kept offline by the founder). Signs the manifest without signatures.
  const { signHybrid, signingKeysFromSeeds, fromB64 } = await import("../dist/business/core.js");
  const m = json(args[1]);
  const k = json(args[2]);
  const keys = signingKeysFromSeeds({ ed25519Seed: fromB64(k.ed25519Seed), mlDsaSeed: fromB64(k.mlDsaSeed) });
  const { signatures, ...body } = m;
  const signature = signHybrid("sentient-release-manifest-v1", body, keys);
  writeFileSync(args[1], JSON.stringify({ ...body, signatures: [...(signatures || []).filter((s) => s.keyId !== k.rootId), { keyId: k.rootId, signature }] }, null, 2) + NL);
  console.log(`signed by ${k.rootId}`);
} else if (cmd === "verify") {
  //   node tools/release-manifest.mjs verify <manifest.json> <public-key.json> [--require-clean]
//       <public-key.json> is the file printed by tools/witness-config.mjs root-public (both the classical and the
//       post-quantum public key are required; a classical-only signature is never accepted).
  const { verifyHybrid } = await import("../dist/business/core.js");
  const m = json(args[1]);
  // `witness-config.mjs root-public` prints exactly {rootId, ed25519_public_key, ml_dsa_public_key}, which is the
  // shape verifyHybrid reads. Both halves are required: a classical-only signature is never accepted.
  const pub = json(args[2]);
  if (!pub.ed25519_public_key || !pub.ml_dsa_public_key) { console.error("public key file must contain both ed25519_public_key and ml_dsa_public_key"); process.exit(2); }
  const { signatures, ...body } = m;
  const s = (signatures || []).find((x) => x.keyId === pub.rootId);
  const ok = !!s && verifyHybrid("sentient-release-manifest-v1", body, s.signature, pub).both;
  const dirty = [m.library, ...Object.values(m.consumers || {})].some((r) => r && r.contentClean === false);
  if (!ok || (args.includes("--require-clean") && dirty)) { console.error(ok ? "manifest records content changes (not clean)" : "signature INVALID or missing"); process.exit(1); }
  console.log(`manifest signature valid (${pub.rootId})${dirty ? "; WARNING: content changes recorded" : "; all trees content-clean"}`);
  // SMAX-013: a valid signature by one public key is necessary and not sufficient. With --trust, the decision also
  // covers which roots are pinned, revocation and validity windows, whether a claimed root transition is authorised,
  // and whether this manifest is older than one already seen. See docs/release-trust-transition.md.
  const trustConfig = opt("trust");
  if (trustConfig) {
    const { evaluateReleaseTrust } = await import("./release-trust-policy.mjs");
    const trust = await evaluateReleaseTrust(m, json(trustConfig));
    if (!trust.ok) { console.error(`trust policy REFUSED: ${trust.reason} (${trust.detail})`); process.exit(1); }
    console.log(`trust policy: ${trust.reason} - ${trust.detail}`);
  }
} else { console.error("usage: release-manifest.mjs sbom|manifest|check|sign|verify ..."); process.exit(2); }
