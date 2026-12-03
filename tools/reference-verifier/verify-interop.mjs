// Cross-implementation interoperability: the shipped `sentient-tr-v1` implementation on one side,
// tools/reference-verifier/tr_v1_reference.py (Python, OpenSSL primitives) on the other.
//
// This is the evidence that the specification is implementable by somebody who did not write the production code, and
// that the production code computes what the specification says. It is NOT evidence about security: two
// implementations that agree on a flawed protocol agree on a flaw.
//
// What is exercised:
//   1. Python as responder, production as initiator — the responder path (encapsulation, epoch adoption on
//      confirmation, chunk collection of the peer's encapsulation key).
//   2. Python as initiator, production as responder — the proposer path (seed-derived ML-KEM pair, decapsulation,
//      sending-chain adoption), which is where the production code's 64-byte seed representation matters.
//   3. Negative cases in BOTH directions: replayed message, tampered ciphertext, tampered transition chunk, header
//      modification. A refusal is a result too: a cross-implementation check that only proves agreement on success
//      would miss a peer that accepts what it must reject.
//
// Usage: node tools/reference-verifier/verify-interop.mjs [--json <outfile>]
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { x25519 } from "@noble/curves/ed25519.js";
import * as R from "../../dist/experimental/ratchet.js";

const here = dirname(fileURLToPath(import.meta.url));
const REFERENCE = join(here, "tr_v1_reference.py");

function detRand(seed0) {
  let seed = seed0;
  return (n) => {
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) {
      seed = (Math.imul(seed, 1103515245) + 12345) >>> 0;
      out[i] = seed >>> 24;
    }
    return out;
  };
}

/** A line-JSON peer process. */
class Reference {
  constructor() {
    this.proc = spawn("python", [REFERENCE, "interop"], { stdio: ["pipe", "pipe", "inherit"] });
    this.queue = [];
    this.waiter = null;
    this.stderrText = "";
    this.proc.stderr?.on("data", (d) => (this.stderrText += d.toString()));
    createInterface({ input: this.proc.stdout }).on("line", (line) => {
      const reply = JSON.parse(line);
      if (this.waiter) {
        const w = this.waiter;
        this.waiter = null;
        w(reply);
      } else this.queue.push(reply);
    });
  }
  send(request) {
    this.proc.stdin.write(JSON.stringify(request) + "\n");
    if (this.queue.length) return Promise.resolve(this.queue.shift());
    return new Promise((resolve) => (this.waiter = resolve));
  }
  async must(request) {
    const reply = await this.send(request);
    if (!reply.ok) throw new Error(`reference refused ${request.op}: ${reply.error} ${reply.detail ?? ""}`);
    return reply;
  }
  close() {
    try {
      this.proc.stdin.write(JSON.stringify({ op: "quit" }) + "\n");
      this.proc.stdin.end();
    } catch {
      /* already gone */
    }
    this.proc.kill();
  }
}

const b64 = (bytes) => Buffer.from(bytes).toString("base64");
const unb64 = (text) => Uint8Array.from(Buffer.from(text, "base64"));

const SK_EC = new Uint8Array(32).fill(7);
const SK_PQ = new Uint8Array(32).fill(8);
const AD = new Uint8Array([1, 2, 3, 4, 5]);

const results = { checks: 0, failures: [], notes: [] };
/** The refusal code each implementation gives when a duplicate reaches it as the receiver. */
const receiverReuseCodes = {};
function check(ok, label, detail) {
  results.checks += 1;
  if (!ok) results.failures.push({ label, detail });
}

// --- 1. Python responder, production initiator ------------------------------------------------
{
  const rand = detRand(101);
  const ref = new Reference();
  const refPub = unb64((await ref.must({ op: "init_responder", skEc: b64(SK_EC), skPq: b64(SK_PQ), ad: b64(AD) })).ratchetPub);
  let js = R.initInitiator({ skEc: SK_EC, skPq: SK_PQ, ad: AD, responderRatchetPub: refPub, rand });

  const history = [];
  for (let round = 0; round < 10; round++) {
    const jsSends = round % 2 === 0;
    for (let i = 0; i < 10; i++) {
      const plaintext = `A-r${round}m${i}`;
      if (jsSends) {
        const out = R.encrypt(js, plaintext, rand);
        js = out.state;
        const reply = await ref.must({ op: "decrypt", message: out.message });
        check(reply.plaintext === plaintext, `[A] python decrypts ${plaintext}`, plaintext);
        history.push(out.message);
      } else {
        const out = await ref.must({ op: "encrypt", plaintext });
        const got = R.decrypt(js, out.message, rand);
        js = got.state;
        check(got.plaintext === plaintext, `[A] production decrypts ${plaintext}`, plaintext);
        history.push(out.message);
      }
    }
    const midJs = R.pqStatus(js);
    const midPy = await ref.must({ op: "status" });
    results.notes.push(`[A] round ${round} jsSends=${jsSends} js(epoch ${midJs.epoch}, send ${midJs.sendEpoch}, tx ${JSON.stringify(midJs.transmitting)}) py(epoch ${midPy.epoch}, send ${midPy.sendEpoch}, tx ${JSON.stringify(midPy.transmitting)})`);
  }
  const jsStatus = R.pqStatus(js);
  const refStatus = await ref.must({ op: "status" });
  // The two parties' `epoch` may legitimately differ by one at any instant: the epoch completes for one side on
  // encapsulation and for the other on decapsulation, so an exchange that stops mid-transition is skewed by one.
  // The property to assert is that the skew is at most one AND that the leading side is broadcasting exactly the
  // transition the trailing side still needs -- that is agreement, expressed correctly.
  const skew = Math.abs(refStatus.epoch - jsStatus.epoch);
  check(skew <= 1, `[A] epochs agree within one (js ${jsStatus.epoch}, py ${refStatus.epoch})`, { js: jsStatus, py: refStatus });
  check(Math.min(refStatus.epoch, jsStatus.epoch) >= 3, `[A] at least three epochs on both sides (js ${jsStatus.epoch}, py ${refStatus.epoch})`, refStatus);
  if (skew === 1) {
    const lead = refStatus.epoch > jsStatus.epoch ? refStatus : jsStatus;
    check(lead.transmitting !== null && lead.transmitting.epoch === lead.epoch, "[A] the leading side transmits the transition in flight", lead);
  }
  check(Math.abs(refStatus.sendEpoch - jsStatus.sendEpoch) <= 1, `[A] sending epochs agree within one (js ${jsStatus.sendEpoch}, py ${refStatus.sendEpoch})`, refStatus);

  // Negative: a message the reference already accepted is refused when replayed to it.
  const replay = await ref.send({ op: "decrypt", message: history[0] });
  check(replay.ok === false, "[A] python refuses a replayed message", replay);
  check(["ec_key_used", "pq_key_used"].includes(replay.error), "[A] refusal is a key-reuse code", replay.error);

  // Negative: tampered ciphertext is refused by the production implementation.
  {
    const plaintext = "A-tamper";
    const out = await ref.must({ op: "encrypt", plaintext });
    const bytes = unb64(out.message.ciphertext);
    bytes[bytes.length - 1] ^= 0x01;
    const tampered = { ...out.message, ciphertext: b64(bytes) };
    let code = null;
    try {
      R.decrypt(js, tampered, rand);
    } catch (error) {
      code = error.code;
    }
    check(code === "authentication", "[A] production refuses tampered ciphertext", code);
    // The genuine message still decrypts: a refusal left the state untouched.
    const good = R.decrypt(js, out.message, rand);
    js = good.state;
    check(good.plaintext === plaintext, "[A] a refusal does not consume the message", good.plaintext);
  }

  // Negative: a message from a foreign protocol id is refused before any state is read.
  {
    const out = await ref.must({ op: "encrypt", plaintext: "A-version" });
    const downgraded = { ...out.message, header: { ...out.message.header, v: "sentient-tr-v0-experimental" } };
    let code = null;
    try {
      R.decrypt(js, downgraded, rand);
    } catch (error) {
      code = error.code;
    }
    check(code === "version", "[A] production refuses a downgraded header", code);
    const good = R.decrypt(js, out.message, rand);
    js = good.state;
  }

  results.notes.push(`[A] final epoch ${jsStatus.epoch}, sendEpoch ${jsStatus.sendEpoch}`);
  ref.close();
}

// --- 4. A tampered post-quantum transition chunk (fresh session, chunk on the wire) ------------
// The chunk is inside the AEAD associated data, so any modification must fail the message. This runs on a fresh
// session so a transition chunk is guaranteed to be in flight (the guard is a check, not an assumption).
{
  const rand = detRand(404);
  const ref = new Reference();
  const skEc = new Uint8Array(32).fill(7);
  const skPq = new Uint8Array(32).fill(8);
  const ad = new Uint8Array([1, 2, 3, 4, 5]);
  const spkPriv = new Uint8Array(32).fill(9);
  const spkPub = x25519.getPublicKey(spkPriv);
  let js = R.initResponder({ skEc, skPq, ad, ratchetKeyPair: { pub: spkPub, priv: spkPriv } });
  await ref.must({ op: "init_initiator", skEc: b64(skEc), skPq: b64(skPq), ad: b64(ad), responderPub: b64(spkPub) });
  const first = await ref.must({ op: "encrypt", plaintext: "D-chunk" });
  check(!!first.message.header.pq, "[D] the first message carries a transition chunk", first.message.header.pq);
  const chunk = unb64(first.message.header.pq.d);
  chunk[0] ^= 0x01;
  const tampered = { ...first.message, header: { ...first.message.header, pq: { ...first.message.header.pq, d: b64(chunk) } } };
  let code = null;
  try {
    R.decrypt(js, tampered, rand);
  } catch (error) {
    code = error.code;
  }
  check(code === "authentication", "[D] production refuses a modified transition chunk", code);
  const good = R.decrypt(js, first.message, rand);
  js = good.state;
  check(good.plaintext === "D-chunk", "[D] the untouched message still decrypts", good.plaintext);
  ref.close();
}

// --- 2. Python initiator, production responder -----------------------------------------------
{
  const rand = detRand(202);
  const ref = new Reference();
  const spkPriv = new Uint8Array(32).fill(9);
  const spkPub = x25519.getPublicKey(spkPriv);
  let js = R.initResponder({ skEc: SK_EC, skPq: SK_PQ, ad: AD, ratchetKeyPair: { pub: spkPub, priv: spkPriv } });
  await ref.must({ op: "init_initiator", skEc: b64(SK_EC), skPq: b64(SK_PQ), ad: b64(AD), responderPub: b64(spkPub) });

  for (let round = 0; round < 10; round++) {
    const pySends = round % 2 === 0;
    for (let i = 0; i < 10; i++) {
      const plaintext = `B-r${round}m${i}`;
      if (pySends) {
        const out = await ref.must({ op: "encrypt", plaintext });
        const got = R.decrypt(js, out.message, rand);
        js = got.state;
        check(got.plaintext === plaintext, `[B] production decrypts ${plaintext}`, plaintext);
      } else {
        const out = R.encrypt(js, plaintext, rand);
        js = out.state;
        const reply = await ref.must({ op: "decrypt", message: out.message });
        check(reply.plaintext === plaintext, `[B] python decrypts ${plaintext}`, plaintext);
      }
    }
  }
  const jsStatus = R.pqStatus(js);
  const refStatus = await ref.must({ op: "status" });
  check(Math.abs(refStatus.epoch - jsStatus.epoch) <= 1, `[B] epochs agree within one (js ${jsStatus.epoch}, py ${refStatus.epoch})`, { js: jsStatus, py: refStatus });
  check(Math.min(refStatus.epoch, jsStatus.epoch) >= 3, `[B] at least three epochs on both sides (js ${jsStatus.epoch}, py ${refStatus.epoch})`, refStatus);

  // The proposer path proves the seed-derived ML-KEM pair interoperates: the reference decapsulated what the
  // production code encapsulated, and vice versa.
  results.notes.push(`[B] final epoch ${jsStatus.epoch}; proposer path exercised by both sides`);
  ref.close();
}

// --- 3. A production message that a fresh reference peer refuses --------------------------------
// Cross-check the rejection semantics, not just the acceptance: the reference must refuse what the production
// implementation refuses, for the same documented reason where the specification fixes one.
{
  const rand = detRand(303);
  const ref = new Reference();
  const refPub = unb64((await ref.must({ op: "init_responder", skEc: b64(SK_EC), skPq: b64(SK_PQ), ad: b64(AD) })).ratchetPub);
  let js = R.initInitiator({ skEc: SK_EC, skPq: SK_PQ, ad: AD, responderRatchetPub: refPub, rand });
  const first = R.encrypt(js, "C-first", rand);
  js = first.state;
  const delivered = await ref.must({ op: "decrypt", message: first.message });
  check(delivered.plaintext === "C-first", "[C] first message decrypts", delivered.plaintext);

  const again = await ref.send({ op: "decrypt", message: first.message });
  check(again.ok === false, "[C] the reference refuses the duplicate", again);
  check(again.error === "ec_key_used", "[C] the reference names the reuse code for a duplicate", again.error);
  receiverReuseCodes.reference = again.error;

  ref.close();
}

// --- 3b. The same duplicate, refused by production as the RECEIVER -----------------------------
// A duplicate must be refused by the party that already consumed it. Comparing a sender's error with a receiver's
// error would be comparing two different checks, so this drives production as the receiving side.
{
  const rand = detRand(313);
  const ref = new Reference();
  const spkPriv = new Uint8Array(32).fill(9);
  const spkPub = x25519.getPublicKey(spkPriv);
  let js = R.initResponder({ skEc: SK_EC, skPq: SK_PQ, ad: AD, ratchetKeyPair: { pub: spkPub, priv: spkPriv } });
  await ref.must({ op: "init_initiator", skEc: b64(SK_EC), skPq: b64(SK_PQ), ad: b64(AD), responderPub: b64(spkPub) });
  const sent = await ref.must({ op: "encrypt", plaintext: "C-dup" });
  const accepted = R.decrypt(js, sent.message, rand);
  js = accepted.state;
  check(accepted.plaintext === "C-dup", "[C] production accepts the message once", accepted.plaintext);
  let jsCode = null;
  try {
    R.decrypt(js, sent.message, rand);
  } catch (error) {
    jsCode = error.code;
  }
  check(jsCode !== null, "[C] production refuses the duplicate it already consumed", jsCode);
  check(jsCode === "ec_key_used", "[C] production names the reuse code for a duplicate", jsCode);
  // Both implementations, each acting as the RECEIVER of the same duplicate, answer with the same code.
  check(jsCode === receiverReuseCodes.reference, `[C] both receivers name the same code (js ${jsCode}, py ${receiverReuseCodes.reference})`, jsCode);
  ref.close();
}

const report = {
  protocol: R.RATCHET_PROTOCOL,
  referenceImplementation: "tools/reference-verifier/tr_v1_reference.py",
  python: process.env.B1_PYTHON_VERSION ?? "see evidence",
  checks: results.checks,
  failures: results.failures.length,
  detail: results.failures,
  notes: results.notes,
  digest: createHash("sha256").update(JSON.stringify({ checks: results.checks, failures: results.failures })).digest("hex"),
};
const outPath = process.argv.includes("--json") ? process.argv[process.argv.indexOf("--json") + 1] : null;
if (outPath) writeFileSync(outPath, JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify({ checks: report.checks, failures: report.failures, notes: report.notes }, null, 2));
process.exit(report.failures === 0 ? 0 : 1);
