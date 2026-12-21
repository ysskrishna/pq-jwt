import { falcon512paddedFnDsa as falcon } from './vendor/falcon-fndsa.js';
import { sha256 } from '@noble/hashes/sha2.js';
import {
  computeMu, publicKeyFalconToFnDsa, publicKeyFnDsaToFalcon, secretKeyFalconToFnDsa, secretKeyFnDsaToFalcon,
  signatureFalconToFnDsa, signatureFnDsaToFalcon, PUBLIC_KEY_BYTES, SECRET_KEY_BYTES, SIGNATURE_BYTES, hashPublicKey,
  FALCON_SECRET_KEY_BYTES,
} from './codec.js';

export * as codec from './codec.js';
export { PUBLIC_KEY_BYTES, SECRET_KEY_BYTES, SIGNATURE_BYTES };

/** JWS `alg` value used by jwt-simple 0.15.3 for FN-DSA (Falcon-512). */
export const ALG = 'FN-DSA-512';

export interface KeyPair {
  /** 1345 bytes, jwt-simple / fn-dsa crate format (`FNDSA512KeyPair::to_bytes()`). */
  secretKey: Uint8Array;
  /** 897 bytes, jwt-simple / fn-dsa crate format (`FNDSA512PublicKey::to_bytes()`). */
  publicKey: Uint8Array;
}

export interface JWTHeader { alg: string; kid?: string; typ?: string; [k: string]: unknown }
export interface JWTClaims { iat?: number; exp?: number; nbf?: number; [k: string]: unknown }

export interface SignOptions {
  kid?: string;
  /** Seconds (number) or a string like "15m", "2h", "7d". Sets `exp = iat + expiresIn`. */
  expiresIn?: number | string;
  /** Override "now" (seconds since epoch); mostly for tests. */
  now?: number;
}

export interface VerifyOptions {
  /** Seconds of leeway for exp / nbf / iat. Default 0. (jwt-simple's own default is 900.) */
  clockTolerance?: number;
  /** Require the header `kid` to equal this value. */
  kid?: string;
  /** Override "now" (seconds since epoch); mostly for tests. */
  now?: number;
  /** Max token length in characters. Default 1_000_000 (jwt-simple default). */
  maxTokenLength?: number;
}

export class JWTError extends Error {
  constructor(public code: string, message: string) { super(message); this.name = 'JWTError'; }
}

const te = new TextEncoder();
const td = new TextDecoder('utf-8', { fatal: true });
// base64url without Buffer, so the package also runs in browsers, Deno, Bun and edge runtimes.
function b64u(b: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < b.length; i += 0x8000) bin += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function unb64u(s: string, what: string): Uint8Array {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1)
    throw new JWTError('ERR_JWT_MALFORMED', `invalid base64url in ${what}`);
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
const nowSecs = () => Math.floor(Date.now() / 1000);

function parseDuration(v: number | string): number {
  if (typeof v === 'number') {
    if (!Number.isFinite(v) || v < 0) throw new TypeError('expiresIn must be a non-negative number of seconds');
    return Math.floor(v);
  }
  const m = /^(\d+)\s*(s|m|h|d|w)?$/.exec(v.trim());
  if (!m) throw new TypeError(`invalid expiresIn: ${v}`);
  const mult = { s: 1, m: 60, h: 3600, d: 86400, w: 604800 }[(m[2] ?? 's') as 's'];
  return Number(m[1]) * mult;
}

function checkKey(k: Uint8Array, len: number, what: string): void {
  if (!(k instanceof Uint8Array) || k.length !== len) throw new JWTError('ERR_INVALID_KEY', `${what} must be a ${len}-byte Uint8Array`);
}

/** Generate a fresh FN-DSA-512 key pair in jwt-simple's byte format. */
export function generateKeyPair(seed?: Uint8Array): KeyPair {
  const kp = falcon.keygen(seed);
  const publicKey = publicKeyFalconToFnDsa(kp.publicKey);
  const secretKey = secretKeyFalconToFnDsa(kp.secretKey, publicKey);
  return { secretKey, publicKey };
}

/** Derive the 897-byte public key from a 1345-byte secret key (and check the embedded pk hash). */
export function getPublicKey(secretKey: Uint8Array): Uint8Array {
  checkKey(secretKey, SECRET_KEY_BYTES, 'secret key');
  const publicKey = publicKeyFalconToFnDsa(falcon.getPublicKey(secretKeyFnDsaToFalcon(secretKey)));
  const h = hashPublicKey(publicKey);
  const stored = secretKey.subarray(FALCON_SECRET_KEY_BYTES);
  if (!h.every((b, i) => b === stored[i])) throw new JWTError('ERR_INVALID_KEY', 'secret key public-key hash mismatch');
  return publicKey;
}

/** Sign raw bytes exactly like fn-dsa's `SigningKey::sign(DOMAIN_NONE, HASH_ID_RAW, msg)`. 666-byte signature. */
export function signBytes(msg: Uint8Array, secretKey: Uint8Array): Uint8Array {
  const publicKey = getPublicKey(secretKey);
  const mu = computeMu(publicKey, msg);
  const fsk = secretKeyFnDsaToFalcon(secretKey);
  // fn-dsa rejects any |s2| coefficient > 840 (Falcon allows 2047). That happens with probability
  // ~1e-4 per signature, so just draw a fresh (randomized) signature in that case.
  for (let attempt = 0; attempt < 16; attempt++) {
    try {
      return signatureFalconToFnDsa(falcon.sign(mu, fsk));
    } catch (e) {
      if (!(e instanceof Error) || !/out of range/.test(e.message)) throw e;
    }
  }
  throw new JWTError('ERR_SIGN', 'FN-DSA signing failed repeatedly');
}

/** Verify raw bytes exactly like fn-dsa's `VerifyingKey::verify(sig, DOMAIN_NONE, HASH_ID_RAW, msg)`. */
export function verifyBytes(sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array): boolean {
  checkKey(publicKey, PUBLIC_KEY_BYTES, 'public key');
  if (!(sig instanceof Uint8Array) || sig.length !== SIGNATURE_BYTES) return false;
  let fsig: Uint8Array, fpk: Uint8Array;
  try {
    fsig = signatureFnDsaToFalcon(sig);
    fpk = publicKeyFnDsaToFalcon(publicKey);
  } catch {
    return false;
  }
  try {
    return falcon.verify(fsig, computeMu(publicKey, msg), fpk);
  } catch {
    return false;
  }
}

/** Create a compact JWS: header `{"alg":"FN-DSA-512","kid"?,"typ":"JWT"}`, claims with iat/nbf (+exp). */
export function sign(claims: Record<string, unknown>, secretKey: Uint8Array, opts: SignOptions = {}): string {
  checkKey(secretKey, SECRET_KEY_BYTES, 'secret key');
  const header: JWTHeader = { alg: ALG };
  if (opts.kid !== undefined) header.kid = opts.kid;
  header.typ = 'JWT';
  const iat = opts.now ?? nowSecs();
  const body: JWTClaims = { iat, nbf: iat, ...claims };
  if (opts.expiresIn !== undefined) body.exp = iat + parseDuration(opts.expiresIn);
  const input = `${b64u(te.encode(JSON.stringify(header)))}.${b64u(te.encode(JSON.stringify(body)))}`;
  return `${input}.${b64u(signBytes(te.encode(input), secretKey))}`;
}

/** Decode header + claims WITHOUT verifying. Never trust the result. */
export function decode(token: string): { header: JWTHeader; payload: JWTClaims } {
  const parts = token.split('.');
  if (parts.length !== 3) throw new JWTError('ERR_JWT_MALFORMED', 'token must have 3 parts');
  try {
    return { header: JSON.parse(td.decode(unb64u(parts[0], 'header'))), payload: JSON.parse(td.decode(unb64u(parts[1], 'payload'))) };
  } catch (e) {
    if (e instanceof JWTError) throw e;
    throw new JWTError('ERR_JWT_MALFORMED', 'header/payload is not valid JSON');
  }
}

/** Verify signature and time claims; returns { header, payload }. Throws JWTError otherwise. */
export function verify(token: string, publicKey: Uint8Array, opts: VerifyOptions = {}): { header: JWTHeader; payload: JWTClaims } {
  checkKey(publicKey, PUBLIC_KEY_BYTES, 'public key');
  if (typeof token !== 'string') throw new JWTError('ERR_JWT_MALFORMED', 'token must be a string');
  if (token.length > (opts.maxTokenLength ?? 1_000_000)) throw new JWTError('ERR_JWT_TOO_LONG', 'token too long');
  const { header, payload } = decode(token);
  if (typeof header !== 'object' || header === null || header.alg !== ALG) throw new JWTError('ERR_JWT_ALG', `alg must be ${ALG}`);
  if (Array.isArray(header.crit) && header.crit.length > 0) throw new JWTError('ERR_JWT_CRIT', 'unsupported critical header');
  if (header.typ !== undefined) {
    const t = String(header.typ).toUpperCase();
    if (t !== 'JWT' && !t.endsWith('+JWT')) throw new JWTError('ERR_JWT_TYP', 'typ is not JWT');
  }
  if (opts.kid !== undefined && header.kid !== opts.kid) throw new JWTError('ERR_JWT_KID', 'kid mismatch');
  const [h, p, s] = token.split('.');
  if (!verifyBytes(unb64u(s, 'signature'), te.encode(`${h}.${p}`), publicKey)) throw new JWTError('ERR_JWS_SIGNATURE', 'invalid signature');
  if (typeof payload !== 'object' || payload === null || Array.isArray(payload)) throw new JWTError('ERR_JWT_MALFORMED', 'payload must be a JSON object');
  const now = opts.now ?? nowSecs();
  const tol = opts.clockTolerance ?? 0;
  const num = (k: 'iat' | 'exp' | 'nbf') => {
    const v = payload[k];
    if (v === undefined) return undefined;
    if (typeof v !== 'number' || !Number.isFinite(v)) throw new JWTError('ERR_JWT_CLAIM', `${k} must be a number`);
    return v;
  };
  const iat = num('iat'), nbf = num('nbf'), exp = num('exp');
  if (iat !== undefined && iat > now + tol) throw new JWTError('ERR_JWT_IAT', 'token issued in the future');
  if (nbf !== undefined && nbf > now + tol) throw new JWTError('ERR_JWT_NBF', 'token not valid yet');
  if (exp !== undefined && exp < now - tol) throw new JWTError('ERR_JWT_EXPIRED', 'token has expired');
  return { header, payload };
}

/** Key id identical to jwt-simple's `create_key_id()`: base64url(SHA-256(publicKey bytes)). */
export function createKeyId(publicKey: Uint8Array): string {
  checkKey(publicKey, PUBLIC_KEY_BYTES, 'public key');
  return b64u(sha256(publicKey));
}

/** RFC 7638-style thumbprint jwt-simple computes: SHA-256 of {"alg":"FN-DSA-512","kty":"AKP","pub":...}. */
export function jwkThumbprint(publicKey: Uint8Array): string {
  checkKey(publicKey, PUBLIC_KEY_BYTES, 'public key');
  return b64u(sha256(te.encode(`{"alg":"${ALG}","kty":"AKP","pub":"${b64u(publicKey)}"}`)));
}

export interface AkpJwk { kty: 'AKP'; pub: string; priv?: string; alg: string; use?: string; kid?: string }

/** Export as an AKP JWK, byte-identical to jwt-simple's `to_jwk()` (member order kty,pub,priv,alg,use,kid). */
export function exportJwk(key: { publicKey: Uint8Array; secretKey?: Uint8Array }, kid?: string): string {
  const jwk: AkpJwk = { kty: 'AKP', pub: b64u(key.publicKey) } as AkpJwk;
  if (key.secretKey) {
    checkKey(key.secretKey, SECRET_KEY_BYTES, 'secret key');
    jwk.priv = b64u(key.secretKey);
  }
  jwk.alg = ALG;
  jwk.use = 'sig';
  if (kid !== undefined) jwk.kid = kid;
  return JSON.stringify(jwk);
}

/** Import an AKP JWK (`alg: FN-DSA-512`). If `priv` is present, checks it matches `pub`. */
export function importJwk(jwk: string | AkpJwk): { publicKey: Uint8Array; secretKey?: Uint8Array; kid?: string } {
  const j = typeof jwk === 'string' ? (JSON.parse(jwk) as AkpJwk) : jwk;
  if (j.kty !== 'AKP' || j.alg !== ALG) throw new JWTError('ERR_INVALID_KEY', `JWK must have kty AKP and alg ${ALG}`);
  if (j.use !== undefined && j.use !== 'sig') throw new JWTError('ERR_INVALID_KEY', 'JWK use must be sig');
  const publicKey = unb64u(j.pub, 'pub');
  checkKey(publicKey, PUBLIC_KEY_BYTES, 'public key');
  publicKeyFnDsaToFalcon(publicKey); // validates encoding
  let secretKey: Uint8Array | undefined;
  if (j.priv !== undefined) {
    secretKey = unb64u(j.priv, 'priv');
    const derived = getPublicKey(secretKey);
    if (!derived.every((b, i) => b === publicKey[i])) throw new JWTError('ERR_INVALID_KEY', 'priv does not match pub');
  }
  return { publicKey, secretKey, kid: j.kid };
}
