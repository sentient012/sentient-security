// Copies the import closure of the given dist entry modules (byte for byte) into an Edge Function vendor
// directory, with SHA256SUMS, an import map and a README. Refuses to vendor embargoed modules (hybrid-v1).
//
// D3.3: each vendored `.js` is accompanied by its `.d.ts` when the build produced one. Without the declaration, Deno
// re-infers the types from the JavaScript and the discriminated unions collapse — `created.ok` stops narrowing and
// `AlertRule`/`SecurityEvent` are not nominal types at all, so the Edge Functions could not type-check against a
// surface the package does declare. The declarations are the build's own bytes, never edited here.
// Usage: node tools/vendor-edge.mjs <targetDir> <entry.js>...   (entries relative to dist/)
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, normalize, relative } from "node:path";

const [target, ...entries] = process.argv.slice(2);
if (!target || !entries.length) throw new Error("usage: vendor-edge.mjs <targetDir> <entry.js>...");
const dist = new URL("../dist/", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1");
const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
const seen = new Set();
const queue = entries.map((e) => normalize(e));
while (queue.length) {
  const rel = queue.pop();
  if (seen.has(rel)) continue;
  if (/hybrid-v1/.test(rel)) throw new Error(`refusing to vendor embargoed module ${rel}`);
  seen.add(rel);
  const src = readFileSync(join(dist, rel), "utf8");
  for (const m of src.matchAll(/(?:import|export)[^"']*?from\s*["'](\.[^"']+)["']|import\s*["'](\.[^"']+)["']/g)) {
    const spec = m[1] || m[2];
    queue.push(normalize(join(dirname(rel), spec)));
  }
}
rmSync(target, { recursive: true, force: true });
const sums = [];
for (const rel of [...seen].sort()) {
  const bytes = readFileSync(join(dist, rel));
  mkdirSync(dirname(join(target, rel)), { recursive: true });
  writeFileSync(join(target, rel), bytes);
  sums.push(`${createHash("sha256").update(bytes).digest("hex")}  ${rel.replace(/\\/g, "/")}`);
  // The declaration file is part of the same shipped member: vendor it so type checking sees the declared surface.
  const declaration = rel.replace(/\.js$/, ".d.ts");
  if (existsSync(join(dist, declaration))) {
    const types = readFileSync(join(dist, declaration));
    mkdirSync(dirname(join(target, declaration)), { recursive: true });
    writeFileSync(join(target, declaration), types);
    sums.push(`${createHash("sha256").update(types).digest("hex")}  ${declaration.replace(/\\/g, "/")}`);
  }
}
writeFileSync(join(target, "SHA256SUMS"), sums.join("\n") + "\n");
const deps = pkg.dependencies;
writeFileSync(join(target, "deno.json"), JSON.stringify({ imports: {
  "@noble/ciphers/": `npm:/@noble/ciphers@${deps["@noble/ciphers"]}/`,
  "@noble/curves/": `npm:/@noble/curves@${deps["@noble/curves"]}/`,
  "@noble/hashes/": `npm:/@noble/hashes@${deps["@noble/hashes"]}/`,
  "@noble/post-quantum/": `npm:/@noble/post-quantum@${deps["@noble/post-quantum"]}/`,
  "@scure/base": `npm:@scure/base@${deps["@scure/base"]}`,
} }, null, 2) + "\n");
writeFileSync(join(target, "README.md"), `# @sentient012/security ${pkg.version} — vendored BUILD OUTPUT (not a separate implementation)

These files are copied byte-for-byte from \`dist/\` of the authoritative library
(\`D:\\Sentient\\sentient-security\`, packed as \`sentient012-security-${pkg.version}.tgz\`; checksums in
SHA256SUMS) by \`tools/vendor-edge.mjs\`. They exist only because ${pkg.version} is not on npm yet and Edge
Functions resolve \`npm:\` imports from the registry. Only modules without embargoed content are included
(the tool refuses hybrid-v1).

After \`npm publish\`, replace every \`../_vendor/security-${pkg.version}/...\` import with
\`npm:@sentient012/security@${pkg.version}/...\` and delete this directory. Never edit these files.
`);
console.log(`vendored ${seen.size} modules into ${relative(process.cwd(), target)}`);
