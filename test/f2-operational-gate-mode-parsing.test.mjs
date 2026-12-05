/*
 * F2: the D3 operational gate's mode must not fall back to development.
 *
 * `arg()` read only `--mode value`, so `--mode=activation` was not seen at all: the run used the development default
 * and printed ACCEPTED. A weaker mode standing in for a stronger one is the exact failure a mode system exists to
 * prevent, so the flag is checked here in the form an operator would actually type.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";

const SECURITY = process.env.SENTIENT_SECURITY_REPO || "D:/Sentient/sentient-security";
const GATE = path.join(SECURITY, "tools/d3-operational-gate.mjs");
const skip = !existsSync(GATE);

function run(args) {
  try {
    const out = execFileSync(process.execPath, [GATE, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    return { code: 0, out };
  } catch (error) {
    return { code: error.status ?? -1, out: `${error.stdout ?? ""}${error.stderr ?? ""}` };
  }
}

test("F2 gate: --mode=activation is read as activation and refuses on pending items", { skip }, () => {
  const result = run(["--mode=activation"]);
  assert.match(result.out, /\(mode activation\)/, "the requested mode is the one that ran");
  assert.equal(result.code, 1, "activation with pending items is a refusal");
  assert.match(result.out, /REFUSED/);
});

test("F2 gate: development mode still reports pending items without failing", { skip }, () => {
  const result = run(["--mode=development"]);
  assert.match(result.out, /\(mode development\)/);
  assert.equal(result.code, 0);
});

test("F2 gate: an unknown mode authorizes nothing", { skip }, () => {
  const result = run(["--mode=everything"]);
  assert.notEqual(result.code, 0);
});
