/**
 * Conversion between the two FN-DSA-512 / Falcon-512 byte encodings.
 *
 * - "fn-dsa" format: what Thomas Pornin's `fn-dsa` Rust crate (0.4.x) emits, and therefore what
 *   jwt-simple 0.15.3 uses for keys and signatures. Bit packing is LSB-first (little-endian):
 *   14-bit public-key values (and the public key h is stored in NTT form, not as coefficients), 6/6/8-bit f/g/F secret coefficients, and the Golomb-Rice
 *   compressed signature are all written least-significant-bit first. The secret key also carries
 *   a trailing 64-byte SHAKE256 hash of the public key (1281 + 64 = 1345 bytes).
 * - "falcon" format: the Falcon round-3 specification encoding, used by @noble/post-quantum.
 *   Same headers and sizes, but bits are packed MSB-first, and the secret key is 1281 bytes.
 */
import { shake256 } from '@noble/hashes/sha3.js';

export const LOGN = 9;
export const N = 512;
const Q = 12289;
export const PUBLIC_KEY_BYTES = 897;
export const FALCON_SECRET_KEY_BYTES = 1281;
export const SECRET_KEY_BYTES = 1345;
export const SIGNATURE_BYTES = 666;
const NONCE_BYTES = 40;
const COMP_BYTES = SIGNATURE_BYTES - 1 - NONCE_BYTES; // 625
const PK_HEADER = 0x00 + LOGN;
const SK_HEADER = 0x50 + LOGN;
const SIG_HEADER = 0x30 + LOGN;
const FG_BITS = 6;
const BIG_F_BITS = 8;
const B_INF_FALCON = 2047; // Falcon round-3 compressed-encoding limit
const B_INF_FNDSA = 840; // fn-dsa's stricter limit (fn_dsa_comm::codec::B_INF)

class BitWriter {
  private out: Uint8Array;
  private pos = 0; // bit position
  constructor(len: number, private msbFirst: boolean) { this.out = new Uint8Array(len); }
  bit(b: number): void {
    const byte = this.pos >> 3;
    if (byte >= this.out.length) throw new Error('encoding overflow');
    if (b) this.out[byte] |= this.msbFirst ? 0x80 >> (this.pos & 7) : 1 << (this.pos & 7);
    this.pos++;
  }
  /** Write `nbits` of value: MSB-first writer emits high bit first, LSB-first writer low bit first. */
  bits(v: number, nbits: number): void {
    if (this.msbFirst) for (let i = nbits - 1; i >= 0; i--) this.bit((v >>> i) & 1);
    else for (let i = 0; i < nbits; i++) this.bit((v >>> i) & 1);
  }
  get bitLength(): number { return this.pos; }
  bytes(): Uint8Array { return this.out; }
}

class BitReader {
  private pos = 0;
  constructor(private d: Uint8Array, private msbFirst: boolean) {}
  bit(): number {
    const byte = this.pos >> 3;
    if (byte >= this.d.length) throw new Error('truncated encoding');
    const b = this.msbFirst ? (this.d[byte] >> (7 - (this.pos & 7))) & 1 : (this.d[byte] >> (this.pos & 7)) & 1;
    this.pos++;
    return b;
  }
  bits(nbits: number): number {
    let v = 0;
    if (this.msbFirst) for (let i = 0; i < nbits; i++) v = (v << 1) | this.bit();
    else for (let i = 0; i < nbits; i++) v |= this.bit() << i;
    return v >>> 0;
  }
  get bitPosition(): number { return this.pos; }
}

function checkLen(b: Uint8Array, len: number, what: string): void {
  if (!(b instanceof Uint8Array)) throw new TypeError(`${what} must be a Uint8Array`);
  if (b.length !== len) throw new Error(`${what} must be ${len} bytes, got ${b.length}`);
}

// ---- public key: header || 512 x 14-bit h coefficients ----
function decodePk(pk: Uint8Array, msbFirst: boolean): Uint16Array {
  checkLen(pk, PUBLIC_KEY_BYTES, 'public key');
  if (pk[0] !== PK_HEADER) throw new Error('invalid FN-DSA-512 public key header');
  const r = new BitReader(pk.subarray(1), msbFirst);
  const h = new Uint16Array(N);
  for (let i = 0; i < N; i++) {
    const v = r.bits(14);
    if (v >= Q) throw new Error('invalid public key coefficient');
    h[i] = v;
  }
  return h;
}
function encodePk(h: Uint16Array, msbFirst: boolean): Uint8Array {
  const w = new BitWriter(PUBLIC_KEY_BYTES - 1, msbFirst);
  for (let i = 0; i < N; i++) w.bits(h[i], 14);
  const out = new Uint8Array(PUBLIC_KEY_BYTES);
  out[0] = PK_HEADER;
  out.set(w.bytes(), 1);
  return out;
}
// fn-dsa stores h = g/f in NTT representation (see fn_dsa_comm::mq::mqpoly_div_small_nttx), while
// Falcon round 3 stores plain coefficients. The NTT below reproduces fn-dsa's exactly: root 7
// (a primitive 2048-th root of unity mod q), twiddles in 10-bit bit-reversed order.
const modpow = (b: number, e: number): number => {
  let r = 1;
  b %= Q;
  while (e > 0) {
    if (e & 1) r = (r * b) % Q;
    b = (b * b) % Q;
    e >>= 1;
  }
  return r;
};
const rev10 = (x: number): number => {
  let r = 0;
  for (let i = 0; i < 10; i++) r |= ((x >> i) & 1) << (9 - i);
  return r;
};
const G = 7;
const IG = modpow(G, Q - 2);
const INV2 = (Q + 1) / 2;
const GM = Array.from({ length: N }, (_, i) => modpow(G, rev10(i)));
const IGM = Array.from({ length: N }, (_, i) => modpow(IG, rev10(i)));

export function nttForward(a: Uint16Array): Uint16Array {
  const r = Uint16Array.from(a);
  let t = N;
  for (let lm = 0; lm < LOGN; lm++) {
    const m = 1 << lm, ht = t >> 1;
    for (let i = 0, j0 = 0; i < m; i++, j0 += t) {
      const s = GM[i + m];
      for (let j = 0; j < ht; j++) {
        const j1 = j0 + j, j2 = j1 + ht;
        const x1 = r[j1], x2 = (r[j2] * s) % Q;
        r[j1] = (x1 + x2) % Q;
        r[j2] = (x1 - x2 + Q) % Q;
      }
    }
    t = ht;
  }
  return r;
}
export function nttInverse(a: Uint16Array): Uint16Array {
  const r = Uint16Array.from(a);
  let t = 1;
  for (let lm = 0; lm < LOGN; lm++) {
    const hm = 1 << (LOGN - 1 - lm), dt = t << 1;
    for (let i = 0, j0 = 0; i < hm; i++, j0 += dt) {
      const s = (IGM[i + hm] * INV2) % Q;
      for (let j = 0; j < t; j++) {
        const j1 = j0 + j, j2 = j1 + t;
        const x1 = r[j1], x2 = r[j2];
        r[j1] = ((x1 + x2) * INV2) % Q;
        r[j2] = (((x1 - x2 + Q) % Q) * s) % Q;
      }
    }
    t = dt;
  }
  return r;
}

/** fn-dsa public key (LSB-first, NTT domain) -> Falcon public key (MSB-first, coefficients). */
export const publicKeyFnDsaToFalcon = (pk: Uint8Array): Uint8Array => encodePk(nttInverse(decodePk(pk, false)), true);
/** Falcon public key (MSB-first, coefficients) -> fn-dsa public key (LSB-first, NTT domain). */
export const publicKeyFalconToFnDsa = (pk: Uint8Array): Uint8Array => encodePk(nttForward(decodePk(pk, true)), false);

// ---- secret key: header || f (6b) || g (6b) || F (8b) [ || SHAKE256-64(pk) for fn-dsa ] ----
function decodeSmall(r: BitReader, nbits: number, out: Int8Array): void {
  const min = -(1 << (nbits - 1));
  for (let i = 0; i < out.length; i++) {
    let v = r.bits(nbits);
    if (v & (1 << (nbits - 1))) v -= 1 << nbits;
    if (v === min) throw new Error('invalid secret key coefficient');
    out[i] = v;
  }
}
function decodeSkBody(body: Uint8Array, msbFirst: boolean) {
  const r = new BitReader(body, msbFirst);
  const f = new Int8Array(N), g = new Int8Array(N), F = new Int8Array(N);
  decodeSmall(r, FG_BITS, f);
  decodeSmall(r, FG_BITS, g);
  decodeSmall(r, BIG_F_BITS, F);
  return { f, g, F };
}
function encodeSkBody(k: { f: Int8Array; g: Int8Array; F: Int8Array }, msbFirst: boolean): Uint8Array {
  const w = new BitWriter(FALCON_SECRET_KEY_BYTES - 1, msbFirst);
  for (const x of k.f) w.bits(x & 0x3f, FG_BITS);
  for (const x of k.g) w.bits(x & 0x3f, FG_BITS);
  for (const x of k.F) w.bits(x & 0xff, BIG_F_BITS);
  return w.bytes();
}

/** SHAKE256-64 of the (fn-dsa encoded) public key; fn-dsa appends it to secret keys and uses it in mu. */
export const hashPublicKey = (fnDsaPk: Uint8Array): Uint8Array => shake256(fnDsaPk, { dkLen: 64 });

export function secretKeyFnDsaToFalcon(sk: Uint8Array): Uint8Array {
  checkLen(sk, SECRET_KEY_BYTES, 'secret key');
  if (sk[0] !== SK_HEADER) throw new Error('invalid FN-DSA-512 secret key header');
  const body = encodeSkBody(decodeSkBody(sk.subarray(1, FALCON_SECRET_KEY_BYTES), false), true);
  const out = new Uint8Array(FALCON_SECRET_KEY_BYTES);
  out[0] = SK_HEADER;
  out.set(body, 1);
  return out;
}
export function secretKeyFalconToFnDsa(sk: Uint8Array, fnDsaPk: Uint8Array): Uint8Array {
  checkLen(sk, FALCON_SECRET_KEY_BYTES, 'falcon secret key');
  if (sk[0] !== SK_HEADER) throw new Error('invalid Falcon-512 secret key header');
  const body = encodeSkBody(decodeSkBody(sk.subarray(1), true), false);
  const out = new Uint8Array(SECRET_KEY_BYTES);
  out[0] = SK_HEADER;
  out.set(body, 1);
  out.set(hashPublicKey(fnDsaPk), FALCON_SECRET_KEY_BYTES);
  return out;
}

// ---- signature: header || nonce(40) || compressed s2, zero-padded to 625 bytes ----
function decodeComp(d: Uint8Array, msbFirst: boolean): Int16Array {
  const r = new BitReader(d, msbFirst);
  const s = new Int16Array(N);
  for (let i = 0; i < N; i++) {
    const sign = r.bit();
    const low = r.bits(7); // MSB-first in Falcon, LSB-first in fn-dsa (reader handles order)
    let hi = 0;
    while (r.bit() === 0) {
      hi++;
      if (hi > 15) throw new Error('invalid signature encoding');
    }
    const w = (hi << 7) | low;
    if (w > (msbFirst ? B_INF_FALCON : B_INF_FNDSA)) throw new Error('invalid signature encoding');
    if (sign && w === 0) throw new Error('non-canonical signature encoding (-0)');
    s[i] = sign ? -w : w;
  }
  // Remaining bits (partial byte + padding) must be zero.
  const used = r.bitPosition;
  const byteEnd = (used + 7) >> 3;
  for (let p = used; p < byteEnd * 8; p++) {
    const byte = p >> 3, off = p & 7;
    const b = msbFirst ? (d[byte] >> (7 - off)) & 1 : (d[byte] >> off) & 1;
    if (b) throw new Error('non-zero signature padding');
  }
  for (let j = byteEnd; j < d.length; j++) if (d[j] !== 0) throw new Error('non-zero signature padding');
  return s;
}
function encodeComp(s: Int16Array, msbFirst: boolean): Uint8Array {
  const w = new BitWriter(COMP_BYTES, msbFirst);
  for (let i = 0; i < N; i++) {
    const x = s[i];
    const a = Math.abs(x);
    if (a > (msbFirst ? B_INF_FALCON : B_INF_FNDSA)) throw new Error('signature coefficient out of range');
    w.bit(x < 0 ? 1 : 0);
    w.bits(a & 0x7f, 7);
    for (let k = 0; k < a >> 7; k++) w.bit(0);
    w.bit(1);
  }
  return w.bytes();
}
function convertSig(sig: Uint8Array, fromMsb: boolean): Uint8Array {
  checkLen(sig, SIGNATURE_BYTES, 'signature');
  if (sig[0] !== SIG_HEADER) throw new Error('invalid FN-DSA-512 signature header');
  const out = new Uint8Array(SIGNATURE_BYTES);
  out[0] = SIG_HEADER;
  out.set(sig.subarray(1, 1 + NONCE_BYTES), 1);
  out.set(encodeComp(decodeComp(sig.subarray(1 + NONCE_BYTES), fromMsb), !fromMsb), 1 + NONCE_BYTES);
  return out;
}
export const signatureFnDsaToFalcon = (sig: Uint8Array): Uint8Array => convertSig(sig, false);
export const signatureFalconToFnDsa = (sig: Uint8Array): Uint8Array => convertSig(sig, true);

/**
 * fn-dsa message representative for raw (non-prehashed) messages with an empty context:
 * mu = SHAKE256-64( SHAKE256-64(pk) || 0x00 || 0x00 || msg ). Falcon then signs mu.
 */
export function computeMu(fnDsaPk: Uint8Array, msg: Uint8Array): Uint8Array {
  const h = shake256.create({ dkLen: 64 });
  h.update(hashPublicKey(fnDsaPk));
  h.update(new Uint8Array([0x00, 0x00]));
  h.update(msg);
  return h.digest();
}
