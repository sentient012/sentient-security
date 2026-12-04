// Builds the isolated host bundle loaded by native code into its own JavaScript realm (secret-ops, 0.10.0):
//   dist/host/sentient-secret-host.js  (IIFE, ES2020, no imports, no Node/DOM APIs) + .sha256
// The same compiled library code the app uses (dist/), so the frozen constructions are byte-identical.
import { build } from "esbuild";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";

mkdirSync("dist/host", { recursive: true });
await build({
  entryPoints: ["dist/host/entry.js"],
  bundle: true,
  format: "iife",
  target: "es2020",
  platform: "neutral",
  mainFields: ["module", "main"],
  conditions: ["import", "default"],
  minify: false,
  /*
   * SMAX-007 (Category C2): the bundle must be byte-identical wherever the tree is copied, because the archive's
   * digest is the release identity. esbuild resolves module identity through symlinks by default, so when the
   * packaging harness gives its throwaway copy a junctioned `node_modules`, real paths escape the copy's working
   * directory, the per-module `// <path>` comments stop being relativised, and the emitted bundle - and the .sha256
   * that records it - differ from the checkout's. That was the unexplained packed-consumer digest discrepancy.
   * This is a no-op for the checkout itself (no symlinks under `node_modules`), which is why the release bundle is
   * unchanged, and it makes the bundle reproducible under any copy layout.
   */
  preserveSymlinks: true,
  legalComments: "eof",
  outfile: "dist/host/sentient-secret-host.js",
  banner: { js: "/* @sentient012/security isolated secret host (sentient-secret-ops-host-v1). Generated; do not edit. */" },
});
const code = readFileSync("dist/host/sentient-secret-host.js");
const hash = createHash("sha256").update(code).digest("hex");
writeFileSync("dist/host/sentient-secret-host.js.sha256", `${hash}  sentient-secret-host.js\n`);
console.log(`host bundle ${code.length} bytes sha256 ${hash}`);
