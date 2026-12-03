/**
 * Zero-dependency NIST FIPS 204 ML-DSA-65 signature verification for Proof of Geography.
 *
 * - Automatically uses Node's native `node:crypto` ML-DSA-65 fast-path when available (Node 24.7+/25+ / OpenSSL 3.5+).
 * - Falls back seamlessly to a pure-TypeScript FIPS 204 ML-DSA-65 verifier using built-in `shake128` / `shake256`
 *   so Node 20–23 runtimes verify real Rust `fips204` hybrid post-quantum signatures with ZERO third-party packages.
 */
import { createHash, createPublicKey, timingSafeEqual, verify as cryptoVerify } from "node:crypto";

export const POG_ML_DSA_65_CONTEXT = Buffer.from("POG-ML-DSA-65-V1", "utf8");
export const ML_DSA_65_PK_LEN = 1952;
export const ML_DSA_65_SIG_LEN = 3309;

// FIPS 204 ML-DSA-65 parameters (Table 1)
const Q = 8380417;
const N = 256;
const D = 13;
const TAU = 49;
const GAMMA1 = 1 << 19; // 524288
const GAMMA2 = (Q - 1) / 32; // 261888
const K = 6;
const L = 5;
const ETA = 4;
const BETA = TAU * ETA; // 196
const OMEGA = 55;
const CTILDE_LEN = 48; // lambda / 4 = 192 / 4
const INV_256_MOD_Q = 8347681; // 256 * 8347681 === 1 (mod 8380417)

// DER SubjectPublicKeyInfo prefix for NIST ML-DSA-65 (OID 2.16.840.1.101.3.4.3.18, 22 bytes)
const ML_DSA_65_SPKI_PREFIX = Buffer.from("308207b2300b0609608648016503040312038207a100", "hex");

function modQ(x: number): number {
  const r = x % Q;
  return r < 0 ? r + Q : r;
}

function mulModQ(a: number, b: number): number {
  // Exact in IEEE-754 float64 because max product (Q-1)^2 ~= 7.02e13 < Number.MAX_SAFE_INTEGER (9.007e15)!
  return (a * b) % Q;
}

function powModQ(base: number, exp: number): number {
  let result = 1;
  let b = modQ(base);
  let e = exp;
  while (e > 0) {
    if (e & 1) result = mulModQ(result, b);
    b = mulModQ(b, b);
    e >>>= 1;
  }
  return result;
}

function bitRev8(x: number): number {
  let r = 0;
  for (let i = 0; i < 8; i++) {
    r = (r << 1) | ((x >>> i) & 1);
  }
  return r;
}

const ZETAS = new Int32Array(N);
for (let i = 0; i < N; i++) {
  ZETAS[i] = powModQ(1753, bitRev8(i));
}

function ntt(poly: Int32Array): Int32Array {
  const w = Int32Array.from(poly);
  let m = 0;
  for (let len = 128; len >= 1; len >>= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      m += 1;
      const z = ZETAS[m];
      for (let j = start; j < start + len; j++) {
        const t = mulModQ(z, w[j + len]);
        w[j + len] = modQ(w[j] - t);
        w[j] = modQ(w[j] + t);
      }
    }
  }
  return w;
}

function invNtt(poly: Int32Array): Int32Array {
  const w = Int32Array.from(poly);
  let m = N;
  for (let len = 1; len < N; len <<= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      m -= 1;
      const z = modQ(-ZETAS[m]);
      for (let j = start; j < start + len; j++) {
        const t = w[j];
        w[j] = modQ(t + w[j + len]);
        w[j + len] = mulModQ(z, modQ(t - w[j + len]));
      }
    }
  }
  for (let j = 0; j < N; j++) {
    w[j] = mulModQ(w[j], INV_256_MOD_Q);
  }
  return w;
}

function shake(alg: "shake128" | "shake256", inputs: Buffer[], outputLength: number): Buffer {
  const h = createHash(alg, { outputLength });
  for (const inp of inputs) h.update(inp);
  return h.digest();
}

function unpackT1(buf: Buffer, offset: number): Int32Array {
  const poly = new Int32Array(N);
  // 10 bits per coefficient: 4 coeffs per 5 bytes (320 bytes total)
  for (let i = 0; i < 64; i++) {
    const b0 = buf[offset + 5 * i];
    const b1 = buf[offset + 5 * i + 1];
    const b2 = buf[offset + 5 * i + 2];
    const b3 = buf[offset + 5 * i + 3];
    const b4 = buf[offset + 5 * i + 4];
    poly[4 * i] = (b0 | (b1 << 8)) & 0x3ff;
    poly[4 * i + 1] = ((b1 >>> 2) | (b2 << 6)) & 0x3ff;
    poly[4 * i + 2] = ((b2 >>> 4) | (b3 << 4)) & 0x3ff;
    poly[4 * i + 3] = ((b3 >>> 6) | (b4 << 2)) & 0x3ff;
  }
  return poly;
}

function unpackZ(buf: Buffer, offset: number): { poly: Int32Array; maxAbs: number } {
  const poly = new Int32Array(N);
  let maxAbs = 0;
  // 20 bits per coefficient: 2 coeffs per 5 bytes (640 bytes total)
  for (let i = 0; i < 128; i++) {
    const b0 = buf[offset + 5 * i];
    const b1 = buf[offset + 5 * i + 1];
    const b2 = buf[offset + 5 * i + 2];
    const b3 = buf[offset + 5 * i + 3];
    const b4 = buf[offset + 5 * i + 4];
    const t0 = b0 | (b1 << 8) | ((b2 & 0x0f) << 16);
    const t1 = (b2 >>> 4) | (b3 << 4) | (b4 << 12);
    const c0 = GAMMA1 - t0;
    const c1 = GAMMA1 - t1;
    const a0 = Math.abs(c0);
    const a1 = Math.abs(c1);
    if (a0 > maxAbs) maxAbs = a0;
    if (a1 > maxAbs) maxAbs = a1;
    poly[2 * i] = modQ(c0);
    poly[2 * i + 1] = modQ(c1);
  }
  return { poly, maxAbs };
}

function unpackHints(buf: Buffer, offset: number): Uint8Array[] | null {
  const hints: Uint8Array[] = [];
  let index = 0;
  for (let i = 0; i < K; i++) {
    const poly = new Uint8Array(N);
    const limit = buf[offset + OMEGA + i];
    if (limit < index || limit > OMEGA) return null;
    const first = index;
    while (index < limit) {
      const pos = buf[offset + index];
      if (index > first && buf[offset + index - 1] >= pos) return null;
      poly[pos] = 1;
      index += 1;
    }
    hints.push(poly);
  }
  for (let i = index; i < OMEGA; i++) {
    if (buf[offset + i] !== 0) return null;
  }
  return hints;
}

function sampleInBall(cTilde: Buffer): Int32Array {
  // 8 sign bytes + ~64-256 rejection bytes; 512 bytes guarantees completion with overwhelming probability
  const stream = shake("shake256", [cTilde], 512);
  let signs = stream.readBigUInt64LE(0);
  const c = new Int32Array(N);
  let pos = 8;
  for (let i = N - TAU; i < N; i++) {
    let j = 255;
    do {
      if (pos >= stream.length) break;
      j = stream[pos++];
    } while (j > i);
    c[i] = c[j];
    c[j] = (signs & 1n) === 1n ? Q - 1 : 1;
    signs >>= 1n;
  }
  return c;
}

function rejNttPoly(rho: Buffer, s: number, r: number): Int32Array {
  // 256 coeffs * 3 bytes = 768 bytes minimum; q / 2^23 ~= 0.999 -> 840 bytes (5 blocks of 168) almost always suffices
  let outLen = 1008;
  while (true) {
    const stream = shake("shake128", [rho, Buffer.from([s, r])], outLen);
    const poly = new Int32Array(N);
    let j = 0;
    for (let off = 0; off + 2 < stream.length && j < N; off += 3) {
      const z = stream[off] | (stream[off + 1] << 8) | ((stream[off + 2] & 0x7f) << 16);
      if (z < Q) poly[j++] = z;
    }
    if (j === N) return poly;
    outLen += 504;
  }
}

function useHint(h: number, r: number): number {
  const rPlus = modQ(r);
  const twoGamma2 = 2 * GAMMA2; // 523776
  let r0 = rPlus % twoGamma2;
  if (r0 > GAMMA2) r0 -= twoGamma2;
  let r1: number;
  if (rPlus - r0 === Q - 1) {
    r1 = 0;
    r0 -= 1;
  } else {
    r1 = (rPlus - r0) / twoGamma2;
  }
  if (h === 1) {
    return r0 > 0 ? (r1 + 1) & 15 : (r1 - 1) & 15;
  }
  return r1 & 15;
}

function encodeW1(w1: Uint8Array[]): Buffer {
  const out = Buffer.alloc(K * 128);
  let off = 0;
  for (let i = 0; i < K; i++) {
    const p = w1[i];
    for (let j = 0; j < 128; j++) {
      out[off++] = (p[2 * j] & 0x0f) | ((p[2 * j + 1] & 0x0f) << 4);
    }
  }
  return out;
}

/**
 * Pure-TypeScript FIPS 204 ML-DSA-65 verification (Algorithm 3 + Algorithm 8), zero third-party deps.
 */
export function verifyMlDsa65Pure(
  publicKeyHex: string,
  message: Buffer | Uint8Array,
  signatureHex: string,
  context: Buffer | Uint8Array = POG_ML_DSA_65_CONTEXT
): boolean {
  const pkTrim = publicKeyHex.trim();
  const sigTrim = signatureHex.trim();
  if (pkTrim.length !== ML_DSA_65_PK_LEN * 2 || sigTrim.length !== ML_DSA_65_SIG_LEN * 2) return false;
  if (!/^[0-9a-fA-F]+$/.test(pkTrim) || !/^[0-9a-fA-F]+$/.test(sigTrim)) return false;
  if (context.length > 255) return false;

  const pk = Buffer.from(pkTrim, "hex");
  const sig = Buffer.from(sigTrim, "hex");
  const msg = Buffer.isBuffer(message) ? message : Buffer.from(message);
  const ctx = Buffer.isBuffer(context) ? context : Buffer.from(context);

  const rho = pk.subarray(0, 32);
  const t1: Int32Array[] = [];
  for (let i = 0; i < K; i++) {
    t1.push(unpackT1(pk, 32 + i * 320));
  }

  const cTilde = sig.subarray(0, CTILDE_LEN);
  const zNtt: Int32Array[] = [];
  for (let i = 0; i < L; i++) {
    const { poly, maxAbs } = unpackZ(sig, CTILDE_LEN + i * 640);
    if (maxAbs >= GAMMA1 - BETA) return false;
    zNtt.push(ntt(poly));
  }

  const hints = unpackHints(sig, CTILDE_LEN + L * 640);
  if (!hints) return false;

  const tr = shake("shake256", [pk], 64);
  const mPrime = Buffer.concat([Buffer.from([0x00, ctx.length]), ctx, msg]);
  const mu = shake("shake256", [tr, mPrime], 64);
  const cHat = ntt(sampleInBall(cTilde));

  const w1: Uint8Array[] = [];
  for (let r = 0; r < K; r++) {
    const acc = new Int32Array(N);
    for (let s = 0; s < L; s++) {
      const aHat = rejNttPoly(rho, s, r);
      const zs = zNtt[s];
      for (let j = 0; j < N; j++) {
        acc[j] = modQ(acc[j] + mulModQ(aHat[j], zs[j]));
      }
    }
    const t1Scaled = new Int32Array(N);
    for (let j = 0; j < N; j++) {
      t1Scaled[j] = modQ(t1[r][j] << D);
    }
    const t1Hat = ntt(t1Scaled);
    for (let j = 0; j < N; j++) {
      acc[j] = modQ(acc[j] - mulModQ(cHat[j], t1Hat[j]));
    }
    const wApprox = invNtt(acc);
    const w1Poly = new Uint8Array(N);
    const hr = hints[r];
    for (let j = 0; j < N; j++) {
      w1Poly[j] = useHint(hr[j], wApprox[j]);
    }
    w1.push(w1Poly);
  }

  const cTildePrime = shake("shake256", [mu, encodeW1(w1)], CTILDE_LEN);
  return timingSafeEqual(cTilde, cTildePrime);
}

let nativeMlDsa65Supported: boolean | null = null;

/**
 * Verify a NIST FIPS 204 ML-DSA-65 signature (default context `POG-ML-DSA-65-V1`).
 * Uses Node's native OpenSSL 3.5+ ML-DSA-65 fast-path when available, with automatic fallback to `verifyMlDsa65Pure`.
 */
export function verifyMlDsa65(
  publicKeyHex: string,
  message: Buffer | Uint8Array,
  signatureHex: string,
  context: Buffer | Uint8Array = POG_ML_DSA_65_CONTEXT
): boolean {
  const pkTrim = publicKeyHex.trim();
  const sigTrim = signatureHex.trim();
  if (pkTrim.length !== ML_DSA_65_PK_LEN * 2 || sigTrim.length !== ML_DSA_65_SIG_LEN * 2) return false;
  if (!/^[0-9a-fA-F]+$/.test(pkTrim) || !/^[0-9a-fA-F]+$/.test(sigTrim)) return false;

  if (nativeMlDsa65Supported !== false) {
    try {
      const pk = Buffer.from(pkTrim, "hex");
      const sig = Buffer.from(sigTrim, "hex");
      const msg = Buffer.isBuffer(message) ? message : Buffer.from(message);
      const ctx = Buffer.isBuffer(context) ? context : Buffer.from(context);
      const keyObj = createPublicKey({
        key: Buffer.concat([ML_DSA_65_SPKI_PREFIX, pk]),
        format: "der",
        type: "spki",
      });
      const ok = cryptoVerify(null, msg, { key: keyObj, context: ctx } as Parameters<typeof cryptoVerify>[2], sig);
      nativeMlDsa65Supported = true;
      return ok;
    } catch {
      nativeMlDsa65Supported = false;
    }
  }
  return verifyMlDsa65Pure(pkTrim, message, sigTrim, context);
}
