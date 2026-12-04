// B4 / SMAX-002 — independently deployable witness packages, executed.
//
// The requirement is not a deployment guide: it is a reproducible package per operator that actually runs. This test
// builds the package for three operators (separate directories, separate generated signing keys, separate ports) and
// executes each package against a local log with that package's own state, then checks the accepted checkpoint survives
// the package's process restarting. Organizational independence is NOT established here and is not claimed.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync, readFileSync, existsSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { signingKeysFromSeeds, newDeviceSeeds, toB64 } from "../dist/business/core.js";

const TOOL = join(process.cwd(), "tools", "kt-witness-operator-package.mjs");

function run(args, timeoutMs = 90_000) {
  const child = spawn(process.execPath, [TOOL, ...args], { stdio: ["ignore", "pipe", "pipe"] });
  let out = "";
  let err = "";
  child.stdout.on("data", (d) => { out += d; });
  child.stderr.on("data", (d) => { err += d; });
  const timer = setTimeout(() => child.kill(), timeoutMs);
  return new Promise((resolve) => child.on("exit", (code) => {
    clearTimeout(timer);
    resolve({ code, out, err });
  }));
}

test("operator packages: three independently deployable packages build and run", { timeout: 180_000 }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "sentient-operator-packages-"));
  try {
    const logKeys = signingKeysFromSeeds(newDeviceSeeds());
    const logKey = { logId: "log-1", ed25519_public_key: toB64(logKeys.ed25519PublicKey), ml_dsa_public_key: toB64(logKeys.mlDsaPublicKey) };
    const logKeyFile = join(dir, "log-key.json");
    writeFileSync(logKeyFile, JSON.stringify(logKey));

    const packages = [];
    const ids = ["operator-alpha", "operator-bravo", "operator-charlie"];
    for (const [i, witnessId] of ids.entries()) {
      const out = join(dir, witnessId);
      const built = await run([out, witnessId, "--log", "https://log.example.invalid", "--log-key", logKeyFile, "--port", String(9101 + i)]);
      assert.equal(built.code, 0, `build ${witnessId}: ${built.err}`);
      const summary = JSON.parse(built.out);

      for (const f of ["operator.json", "operator.schema.json", "witness.service", "docker-compose.yml", "healthcheck.mjs", "verify.mjs", "README.md", "state/witness.seed", "state/witness-id", "state/log-key.json"]) {
        assert.ok(existsSync(join(out, f)), `${witnessId} has ${f}`);
      }
      const operator = JSON.parse(readFileSync(join(out, "operator.json"), "utf8"));
      assert.equal(operator.witnessId, witnessId);
      assert.equal(operator.port, 9101 + i, "each operator has its own endpoint");
      assert.deepEqual(operator.secrets, ["state/witness.seed"]);
      // The seed is 128 hex characters, never printed, and the public half is what the summary returns.
      assert.equal(readFileSync(join(out, "state/witness.seed"), "utf8").trim().length, 128);
      assert.equal(summary.publicKey.witnessId, witnessId);
      // No production secret is written into a document that is meant to be shared.
      const readme = readFileSync(join(out, "README.md"), "utf8");
      assert.ok(!readme.includes(readFileSync(join(out, "state/witness.seed"), "utf8").trim()), "the README never contains the seed");
      assert.match(readme, /Organizational\s+independence is a governance property/, "the package does not claim independence");
      // The unit runs the witness tool from the installed package, unprivileged, with no write access outside its state.
      const unit = readFileSync(join(out, "witness.service"), "utf8");
      assert.match(unit, /NoNewPrivileges=yes/);
      assert.match(unit, /^ReadWritePaths=.*[\\/]state$/m, "write access is limited to the state directory");
      assert.match(unit, /User=sentient-witness/);
      packages.push({ out, witnessId, publicKey: summary.publicKey });
    }
    assert.equal(new Set(packages.map((p) => p.publicKey.ed25519_public_key)).size, 3, "each operator has its own key");

    // Execute each package against a local log with its own state directory, and restart its process.
    for (const p of packages) {
      const verified = await run(["verify", p.out]);
      assert.equal(verified.code, 0, `verify ${p.witnessId}: ${verified.out}${verified.err}`);
      const report = JSON.parse(verified.out);
      assert.equal(report.ok, true, JSON.stringify(report));
      assert.ok(report.checks.every((c) => c.ok), JSON.stringify(report.checks));
      assert.ok(report.checks.some((c) => c.name.includes("survived the restart")), "the checkpoint survived the restart");
      assert.ok(statSync(join(p.out, "state", "witness.seed")).size > 0);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
