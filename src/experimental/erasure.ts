/*
 * Systematic erasure code over GF(2^8) (Reed-Solomon in evaluation form), used by sentient-tr-v1 to spread a
 * post-quantum ratchet payload (an ML-KEM-768 encapsulation key or ciphertext plus its authenticator) over many
 * messages in fixed-size chunks, as Signal's SPQR does with its own erasure code. Standard construction, no new
 * mathematics:
 *   - the payload is zero-padded to K * C bytes and split into K data chunks of C bytes;
 *   - for every byte position j the K data bytes are the values at x = 1..K of the unique polynomial p_j of degree
 *     < K over GF(2^8) (AES field, x^8 + x^4 + x^3 + x + 1);
 *   - chunk i (0 <= i < 255) is (p_j(i + 1))_j: chunks 0..K-1 are the data itself, later ones are parity;
 *   - ANY K distinct chunks determine every p_j (Lagrange interpolation), hence the payload.
 * So a receiver needs any K of the chunks it is sent, in any order, with any losses or duplicates.
 * Integrity is NOT provided here: the payload carries its own authenticator (sentient-tr-v1) and travels inside
 * AEAD-authenticated message headers.
 */
const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    x ^= x << 1; // multiply by generator 3
    if (x & 0x100) x ^= 0x11b;
  }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
})();
const mul = (a: number, b: number) => (a === 0 || b === 0 ? 0 : EXP[LOG[a] + LOG[b]]);
const div = (a: number, b: number) => {
  if (b === 0) throw new Error("gf256: division by zero");
  return a === 0 ? 0 : EXP[LOG[a] + 255 - LOG[b]];
};

export const MAX_CHUNKS = 255;

export class ErasureError extends Error {
  code: string;
  constructor(code: string) {
    super(code);
    this.name = "ErasureError";
    this.code = code;
  }
}

/** Number of data chunks for a payload of `length` bytes in chunks of `chunkSize` bytes. */
export function dataChunks(length: number, chunkSize: number): number {
  if (!Number.isSafeInteger(length) || length < 1 || !Number.isSafeInteger(chunkSize) || chunkSize < 1) throw new ErasureError("params");
  const k = Math.ceil(length / chunkSize);
  if (k > MAX_CHUNKS) throw new ErasureError("too_many_chunks");
  return k;
}

/** Lagrange basis coefficients L_m(x) for the points 1..K (m = 0..K-1) evaluated at x. */
function basisAt(points: number[], x: number): number[] {
  return points.map((xm, m) => {
    let num = 1;
    let den = 1;
    for (let j = 0; j < points.length; j++) {
      if (j === m) continue;
      num = mul(num, x ^ points[j]);
      den = mul(den, xm ^ points[j]);
    }
    return div(num, den);
  });
}

/** Chunk `index` of `payload` (C = chunkSize bytes). */
export function encodeChunk(payload: Uint8Array, chunkSize: number, index: number): Uint8Array {
  const k = dataChunks(payload.length, chunkSize);
  if (!Number.isSafeInteger(index) || index < 0 || index >= MAX_CHUNKS) throw new ErasureError("index");
  const data = (m: number, j: number) => payload[m * chunkSize + j] ?? 0;
  const out = new Uint8Array(chunkSize);
  if (index < k) {
    for (let j = 0; j < chunkSize; j++) out[j] = data(index, j);
    return out;
  }
  const points = Array.from({ length: k }, (_, m) => m + 1);
  const coeff = basisAt(points, index + 1);
  for (let j = 0; j < chunkSize; j++) {
    let acc = 0;
    for (let m = 0; m < k; m++) acc ^= mul(coeff[m], data(m, j));
    out[j] = acc;
  }
  return out;
}

/**
 * Recovers the payload (`length` bytes) from any K distinct chunks ({index -> bytes}). Returns null while fewer
 * than K distinct chunks are present.
 */
export function decodeChunks(chunks: ReadonlyMap<number, Uint8Array>, length: number, chunkSize: number): Uint8Array | null {
  const k = dataChunks(length, chunkSize);
  const have = [...chunks.entries()].filter(([i, c]) => Number.isSafeInteger(i) && i >= 0 && i < MAX_CHUNKS && c.length === chunkSize).sort((a, b) => a[0] - b[0]);
  if (have.length < k) return null;
  const use = have.slice(0, k);
  const points = use.map(([i]) => i + 1);
  const out = new Uint8Array(k * chunkSize);
  for (let m = 0; m < k; m++) {
    const direct = use.find(([i]) => i === m);
    if (direct) {
      out.set(direct[1], m * chunkSize);
      continue;
    }
    const coeff = basisAt(points, m + 1);
    for (let j = 0; j < chunkSize; j++) {
      let acc = 0;
      for (let t = 0; t < k; t++) acc ^= mul(coeff[t], use[t][1][j]);
      out[m * chunkSize + j] = acc;
    }
  }
  return out.slice(0, length);
}
