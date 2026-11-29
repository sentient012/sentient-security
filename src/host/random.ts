/*
 * Host random generator (imported FIRST by entry.ts: libraries check crypto.getRandomValues while loading).
 * ChaCha20 keystream generator whose key is re-derived from native entropy on every request / call and moved forward
 * after every output. Refuses output until seeded with at least 32 bytes of native entropy.
 */
import { chacha20 } from "@noble/ciphers/chacha.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes } from "@noble/hashes/utils.js";

const g = globalThis as any;
// Bare engines (JavaScriptCore JSContext, JavaScriptSandbox isolates) have no Encoding API: strict UTF-8 polyfill.
if (typeof g.TextEncoder !== "function") {
  g.TextEncoder = class {
    readonly encoding = "utf-8";
    encode(input = ""): Uint8Array {
      const out: number[] = [];
      for (const ch of String(input)) {
        let c = ch.codePointAt(0)!;
        if (c >= 0xd800 && c <= 0xdfff) c = 0xfffd;
        if (c < 0x80) out.push(c);
        else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
        else if (c < 0x10000) out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
        else out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
      }
      return Uint8Array.from(out);
    }
  };
}
if (typeof g.TextDecoder !== "function") {
  g.TextDecoder = class {
    readonly fatal: boolean;
    constructor(_label = "utf-8", opts: { fatal?: boolean } = {}) {
      this.fatal = !!opts.fatal;
    }
    decode(input?: Uint8Array | ArrayBuffer): string {
      const b = input instanceof Uint8Array ? input : new Uint8Array(input ?? new ArrayBuffer(0));
      let out = "";
      for (let i = 0; i < b.length; ) {
        const x = b[i];
        const need = x < 0x80 ? 0 : x >= 0xf0 && x < 0xf5 ? 3 : x >= 0xe0 ? 2 : x >= 0xc2 ? 1 : -1;
        let cp = need === 0 ? x : need === 1 ? x & 31 : need === 2 ? x & 15 : x & 7;
        let ok = need >= 0 && i + need < b.length + (need === 0 ? 1 : 0);
        for (let k = 1; ok && k <= need; k++) {
          const y = b[i + k];
          if (y === undefined || (y & 0xc0) !== 0x80) ok = false;
          else cp = (cp << 6) | (y & 63);
        }
        const min = [0, 0x80, 0x800, 0x10000][Math.max(need, 0)];
        if (!ok || cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
          if (this.fatal) throw new TypeError("The encoded data was not valid.");
          out += "�";
          i += 1;
          continue;
        }
        out += String.fromCodePoint(cp);
        i += need + 1;
      }
      return out;
    }
  };
}
let drbgKey: Uint8Array = new Uint8Array(32);
let counter = 0;
let seeded = false;
const b64d = (s: string) => Uint8Array.from(atobSafe(s), (c) => c.charCodeAt(0));
function atobSafe(s: string): string {
  if (typeof g.atob === "function") return g.atob(s);
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  let out = "", buf = 0, bits = 0;
  for (const ch of s.replace(/[^A-Za-z0-9+/]/g, "")) {
    buf = (buf << 6) | A.indexOf(ch);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out += String.fromCharCode((buf >> bits) & 255);
    }
  }
  return out;
}
export function reseed(entropy: Uint8Array) {
  drbgKey = sha256(concatBytes(drbgKey, entropy));
  counter = 0;
  if (entropy.length >= 32 && entropy.some((x) => x !== 0)) seeded = true;
}
export const isSeeded = () => seeded;
export function nativeEntropy(n: number): Uint8Array | null {
  try {
    return typeof g.__native?.random === "function" ? b64d(String(g.__native.random(n))) : null;
  } catch {
    return null;
  }
}
const platformRandom = g.crypto?.getRandomValues ? g.crypto.getRandomValues.bind(g.crypto) : null;
g.crypto = { ...(g.crypto || {}), getRandomValues: (out: Uint8Array) => {
  const fresh = nativeEntropy(32);
  if (fresh) reseed(fresh);
  if (platformRandom) reseed(platformRandom(new Uint8Array(32)));
  if (!seeded) throw new Error("host_entropy_unavailable");
  const nonce = new Uint8Array(12);
  new DataView(nonce.buffer).setUint32(0, ++counter);
  const stream = chacha20(drbgKey, nonce, new Uint8Array(out.length + 32));
  out.set(stream.subarray(0, out.length));
  drbgKey = stream.slice(out.length);
  stream.fill(0);
  return out;
} };
