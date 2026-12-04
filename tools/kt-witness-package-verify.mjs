// Controlled local execution of ONE operator package (B4 / SMAX-002).
//
// It starts a local log (signed with a key generated here), then runs the PACKAGE'S OWN witness process against it
// with the package's own state directory and key, exactly as the systemd unit would. It then checks health, restarts
// the process, and confirms the checkpoint the witness accepted survived the restart. It never contacts the
// operator's real log and never writes a real credential.
//
// What this proves: the package's files are consistent, the tool runs from them, the state directory is real durable
// state, and a restart does not lose or roll back the accepted checkpoint.
// What this does not prove: that a real operator has enrolled, that its infrastructure is separately governed, or
// anything about the operator's real log.
import { spawn } from "node:child_process";
import { createServer, get as httpGet } from "node:http";
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export default async function verify(packageDir) {
  const dir = resolve(packageDir);
  const operator = JSON.parse(readFileSync(join(dir, "operator.json"), "utf8"));
  const CORE = await import(pathToFileURL(operator.modules.core).href);
  const T = await import(pathToFileURL(operator.modules.transparency).href);

  const logKeys = CORE.signingKeysFromSeeds(CORE.newDeviceSeeds());
  const logKey = {
    logId: "log-local-1",
    ed25519_public_key: CORE.toB64(logKeys.ed25519PublicKey),
    ml_dsa_public_key: CORE.toB64(logKeys.mlDsaPublicKey),
  };
  const entries = ["e-0", "e-1", "e-2"];
  const tree = new T.MerkleTree(entries.map((e) => T.leafHash(e)));
  const head = T.signTreeHead({ logId: logKey.logId, size: tree.size, root: T.hashToHex(tree.root()), timestamp: new Date().toISOString() }, logKeys);
  const submitted = [];
  const server = createServer(async (req, res) => {
    let raw = "";
    for await (const chunk of req) raw += chunk;
    const body = JSON.parse(raw || "{}");
    const send = (v) => { res.writeHead(200, { "Content-Type": "application/json" }); res.end(JSON.stringify(v)); };
    if (body.action === "head") return send({ head });
    if (body.action === "consistency") return send({ proof: tree.consistencyProof(body.first, body.second).map(T.hashToHex) });
    if (body.action === "submit_cosignature") { submitted.push(body.cosignature); return send({ ok: true }); }
    if (body.action === "submit_evidence") { submitted.push(body.evidence); return send({ ok: true }); }
    res.writeHead(400); res.end("{}");
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const logUrl = `http://127.0.0.1:${server.address().port}`;

  const work = mkdtempSync(join(tmpdir(), "sentient-package-verify-"));
  const logKeyFile = join(work, "log-key.json");
  writeFileSync(logKeyFile, JSON.stringify(logKey));

  // A free port for the package's witness, from the OS.
  const probe = createServer();
  await new Promise((r) => probe.listen(0, "127.0.0.1", r));
  const port = probe.address().port;
  await new Promise((r) => probe.close(r));
  const base = `http://127.0.0.1:${port}`;

  const children = [];
  const start = () => {
    // stdio ignored: an unread pipe can block the child, and pipes make exiting racy on Windows.
    const child = spawn(process.execPath, [operator.tool, "serve", operator.stateDir, "--log", logUrl, "--log-key", logKeyFile, "--port", String(port), "--interval", "15"], { stdio: "ignore" });
    children.push(child);
    return child;
  };
  const exited = (child, ms) => new Promise((r) => {
    if (child.exitCode !== null) return r();
    const timer = setTimeout(() => { child.kill("SIGKILL"); r(); }, ms);
    child.once("exit", () => { clearTimeout(timer); r(); });
  });

  // One-shot requests with no keep-alive agent: a pooled socket would hold this process open.
  const get = (path) => new Promise((resolve_) => {
    const request = httpGet(base + path, { agent: false }, (response) => {
      let raw = "";
      response.on("data", (d) => { raw += d; });
      response.on("end", () => {
        if (response.statusCode !== 200) return resolve_(null);
        try { resolve_(JSON.parse(raw)); } catch { resolve_(null); }
      });
    });
    request.on("error", () => resolve_(null));
    request.setTimeout(5_000, () => { request.destroy(); resolve_(null); });
  });

  const waitFor = async (fn, what, timeoutMs = 20_000) => {
    const started = Date.now();
    for (;;) {
      const value = await fn();
      if (value) return value;
      if (Date.now() - started > timeoutMs) throw new Error(`timed out waiting for ${what}`);
      await sleep(150);
    }
  };

  const result = { package: dir, witnessId: operator.witnessId, checks: [], ok: false };
  const check = (name, ok) => { result.checks.push({ name, ok: !!ok }); return ok; };
  try {
    start();
    const first = await waitFor(() => get("/checkpoint").then((b) => b?.checkpoint), "the first accepted checkpoint");
    check("the package's witness accepted the log's head", first.size === entries.length && first.root === head.root);
    // The checkpoint is persisted BEFORE the cosignature is submitted (that ordering is the point), so wait for it.
    const cosignature = await waitFor(() => (submitted.length >= 1 ? submitted[0] : null), "the submitted cosignature");
    check("its cosignature reached the log", cosignature.witnessId === operator.witnessId);

    const health = spawn(process.execPath, [join(dir, "healthcheck.mjs"), base], { stdio: "ignore" });
    const healthCode = await new Promise((r) => health.on("exit", r));
    check("the package's healthcheck reports healthy", healthCode === 0);

    // Restart the package's process, releasing the port before the new one binds.
    for (const c of children) { c.kill(); await exited(c, 5_000); }
    start();
    const after = await waitFor(() => get("/checkpoint").then((b) => b?.checkpoint), "the checkpoint after a restart");
    check("the accepted checkpoint survived the restart", after.size === first.size && after.root === first.root);
    const evidence = await get("/evidence");
    check("no evidence was produced for a consistent log", Array.isArray(evidence?.evidence) && evidence.evidence.length === 0);
    result.ok = result.checks.every((c) => c.ok);
  } catch (error) {
    result.error = String(error?.message || error);
  }

  for (const c of children) { c.kill(); await exited(c, 5_000); }
  server.closeAllConnections?.();
  await new Promise((r) => { const t = setTimeout(r, 2_000); server.close(() => { clearTimeout(t); r(); }); });
  rmSync(work, { recursive: true, force: true });

  console.log(JSON.stringify(result, null, 2));
  return result.ok ? 0 : 1;
}
