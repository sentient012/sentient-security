// Throwaway workflow check for ENG-08: sign a COPY of the release manifest with an ephemeral key, verify it, tamper
// with it and prove verification fails, then discard the key. Never touches the shipped manifest and never claims the
// ephemeral key is the founder's release key.
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const tmp = mkdtempSync(join(tmpdir(), "sentient-sign-"));
const run = (...args) => execFileSync(process.execPath, args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
const status = (fn) => {
  try {
    return { ok: true, out: fn() };
  } catch (error) {
    return { ok: false, out: String(error.stdout || "") + String(error.stderr || "") };
  }
};

try {
  run("tools/witness-config.mjs", "root-keygen", "sentient-workflow-test", join(tmp, "key.json"));
  // root-public PRINTS the public key; capture it rather than writing a file.
  writeFileSync(join(tmp, "key.public.json"), run("tools/witness-config.mjs", "root-public", join(tmp, "key.json")));
  copyFileSync("../npm-release/release-manifest-0.12.0.json", join(tmp, "manifest.json"));

  console.log("sign:", status(() => run("tools/release-manifest.mjs", "sign", join(tmp, "manifest.json"), join(tmp, "key.json"))).out.trim());
  const good = status(() => run("tools/release-manifest.mjs", "verify", join(tmp, "manifest.json"), join(tmp, "key.public.json")));
  console.log("verify signed:", good.ok ? "PASS" : "FAIL", "|", good.out.trim().split("\n").pop());

  const manifest = JSON.parse(readFileSync(join(tmp, "manifest.json"), "utf8"));
  manifest.tarball.sha256 = "0".repeat(64);
  writeFileSync(join(tmp, "tampered.json"), JSON.stringify(manifest, null, 2) + "\n");
  const bad = status(() => run("tools/release-manifest.mjs", "verify", join(tmp, "tampered.json"), join(tmp, "key.public.json")));
  console.log("verify tampered:", bad.ok ? "PASS (BAD: tamper accepted)" : "refused as expected", "|", bad.out.trim().split("\n").pop());

  const wrongKeyStatus = (() => {
    run("tools/witness-config.mjs", "root-keygen", "other-root", join(tmp, "other.json"));
    writeFileSync(join(tmp, "other.public.json"), run("tools/witness-config.mjs", "root-public", join(tmp, "other.json")));
    return status(() => run("tools/release-manifest.mjs", "verify", join(tmp, "manifest.json"), join(tmp, "other.public.json")));
  })();
  console.log("verify with an unrelated root:", wrongKeyStatus.ok ? "PASS (BAD)" : "refused as expected", "|", wrongKeyStatus.out.trim().split("\n").pop());
} finally {
  rmSync(tmp, { recursive: true, force: true });
  console.log("ephemeral keys discarded:", tmp);
}
