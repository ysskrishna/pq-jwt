import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  generateKeyPair, sign, verify, decode, getPublicKey, signBytes, verifyBytes, exportJwk, importJwk,
  jwkThumbprint, createKeyId, codec, ALG, JWTError, PUBLIC_KEY_BYTES, SECRET_KEY_BYTES, SIGNATURE_BYTES,
} from '../lib/index.js';

const vector = JSON.parse(readFileSync(new URL('./jwt-simple-fndsa512-vector.json', import.meta.url)));
const kp = generateKeyPair();
const other = generateKeyPair();
const NOW = 1_800_000_000;
const flip = (s, i) => s.slice(0, i) + (s[i] === 'A' ? 'B' : 'A') + s.slice(i + 1);
const code = (c) => (e) => e instanceof JWTError && e.code === c;

test('key and signature sizes match jwt-simple / fn-dsa', () => {
  assert.equal(kp.publicKey.length, PUBLIC_KEY_BYTES);
  assert.equal(kp.secretKey.length, SECRET_KEY_BYTES);
  assert.equal(PUBLIC_KEY_BYTES, 897);
  assert.equal(SECRET_KEY_BYTES, 1345);
  assert.equal(kp.publicKey[0], 0x09);
  assert.equal(kp.secretKey[0], 0x59);
  const sig = signBytes(new Uint8Array([1, 2, 3]), kp.secretKey);
  assert.equal(sig.length, SIGNATURE_BYTES);
  assert.equal(sig[0], 0x39);
});

test('getPublicKey derives the public key from the secret key', () => {
  assert.deepEqual(getPublicKey(kp.secretKey), kp.publicKey);
});

test('sign/verify round trip with header fields jwt-simple emits', () => {
  const t = sign({ sub: 'alice', role: 'admin' }, kp.secretKey, { kid: 'k1', expiresIn: '1h', now: NOW });
  const { header, payload } = verify(t, kp.publicKey, { now: NOW + 10 });
  assert.deepEqual(header, { alg: ALG, kid: 'k1', typ: 'JWT' });
  assert.equal(payload.sub, 'alice');
  assert.equal(payload.iat, NOW);
  assert.equal(payload.nbf, NOW);
  assert.equal(payload.exp, NOW + 3600);
  assert.equal(JSON.stringify(decode(t).header), '{"alg":"FN-DSA-512","kid":"k1","typ":"JWT"}');
});

test('rejects a tampered payload', () => {
  const t = sign({ sub: 'alice' }, kp.secretKey, { now: NOW });
  const [h, p, s] = t.split('.');
  const evil = Buffer.from(JSON.stringify({ ...decode(t).payload, sub: 'mallory' })).toString('base64url');
  assert.throws(() => verify(`${h}.${evil}.${s}`, kp.publicKey, { now: NOW }), code('ERR_JWS_SIGNATURE'));
});

test('rejects a tampered header (kid swap)', () => {
  const t = sign({ sub: 'a' }, kp.secretKey, { kid: 'a', now: NOW });
  const [, p, s] = t.split('.');
  const h2 = Buffer.from('{"alg":"FN-DSA-512","kid":"b","typ":"JWT"}').toString('base64url');
  assert.throws(() => verify(`${h2}.${p}.${s}`, kp.publicKey, { now: NOW }), code('ERR_JWS_SIGNATURE'));
});

test('rejects tampered signature bytes (several positions)', () => {
  const t = sign({ sub: 'a' }, kp.secretKey, { now: NOW });
  const sigStart = t.lastIndexOf('.') + 1;
  for (const off of [1, 10, 60, 200, 700]) {
    assert.throws(() => verify(flip(t, sigStart + off), kp.publicKey, { now: NOW }), code('ERR_JWS_SIGNATURE'));
  }
});

test('rejects truncated / extended signatures', () => {
  const t = sign({ sub: 'a' }, kp.secretKey, { now: NOW });
  assert.throws(() => verify(t.slice(0, -4), kp.publicKey, { now: NOW }), code('ERR_JWS_SIGNATURE'));
  assert.throws(() => verify(t + 'AAAA', kp.publicKey, { now: NOW }), code('ERR_JWS_SIGNATURE'));
});

test('rejects the wrong public key', () => {
  const t = sign({ sub: 'a' }, kp.secretKey, { now: NOW });
  assert.throws(() => verify(t, other.publicKey, { now: NOW }), code('ERR_JWS_SIGNATURE'));
});

test('exp: expired tokens are rejected, clockTolerance allows leeway', () => {
  const t = sign({}, kp.secretKey, { expiresIn: 60, now: NOW });
  assert.ok(verify(t, kp.publicKey, { now: NOW + 60 }));
  assert.throws(() => verify(t, kp.publicKey, { now: NOW + 61 }), code('ERR_JWT_EXPIRED'));
  assert.ok(verify(t, kp.publicKey, { now: NOW + 61, clockTolerance: 5 }));
  assert.throws(() => verify(t, kp.publicKey, { now: NOW + 70, clockTolerance: 5 }), code('ERR_JWT_EXPIRED'));
});

test('nbf / iat in the future are rejected', () => {
  const t = sign({}, kp.secretKey, { expiresIn: 600, now: NOW + 100 });
  assert.throws(() => verify(t, kp.publicKey, { now: NOW }), code('ERR_JWT_IAT'));
  assert.ok(verify(t, kp.publicKey, { now: NOW, clockTolerance: 100 }));
  const t2 = sign({ nbf: NOW + 50, iat: NOW }, kp.secretKey, { now: NOW });
  assert.throws(() => verify(t2, kp.publicKey, { now: NOW }), code('ERR_JWT_NBF'));
  assert.ok(verify(t2, kp.publicKey, { now: NOW + 50 }));
});

test('rejects other algs, alg:none, crit, non-JWT typ, bad kid, malformed', () => {
  const t = sign({}, kp.secretKey, { now: NOW, kid: 'x' });
  const [, p, s] = t.split('.');
  const hdr = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  assert.throws(() => verify(`${hdr({ alg: 'none' })}.${p}.`, kp.publicKey, { now: NOW }), code('ERR_JWT_ALG'));
  assert.throws(() => verify(`${hdr({ alg: 'ML-DSA-44' })}.${p}.${s}`, kp.publicKey, { now: NOW }), code('ERR_JWT_ALG'));
  assert.throws(() => verify(`${hdr({ alg: ALG, crit: ['exp'] })}.${p}.${s}`, kp.publicKey, { now: NOW }), code('ERR_JWT_CRIT'));
  assert.throws(() => verify(`${hdr({ alg: ALG, typ: 'dpop' })}.${p}.${s}`, kp.publicKey, { now: NOW }), code('ERR_JWT_TYP'));
  assert.throws(() => verify(t, kp.publicKey, { now: NOW, kid: 'y' }), code('ERR_JWT_KID'));
  assert.throws(() => verify('a.b', kp.publicKey), code('ERR_JWT_MALFORMED'));
  assert.throws(() => verify('a.b.c.d', kp.publicKey), code('ERR_JWT_MALFORMED'));
  assert.throws(() => verify(t, kp.publicKey.subarray(1)), code('ERR_INVALID_KEY'));
});

test('raw signBytes/verifyBytes', () => {
  const m = new TextEncoder().encode('hello');
  const sig = signBytes(m, kp.secretKey);
  assert.equal(verifyBytes(sig, m, kp.publicKey), true);
  assert.equal(verifyBytes(sig, new TextEncoder().encode('hellO'), kp.publicKey), false);
  assert.equal(verifyBytes(sig, m, other.publicKey), false);
});

test('secret key with corrupted embedded public-key hash is rejected', () => {
  const bad = Uint8Array.from(kp.secretKey);
  bad[bad.length - 1] ^= 1;
  assert.throws(() => sign({}, bad), code('ERR_INVALID_KEY'));
});

test('codec: fn-dsa <-> Falcon conversions round-trip', () => {
  assert.deepEqual(codec.publicKeyFalconToFnDsa(codec.publicKeyFnDsaToFalcon(kp.publicKey)), kp.publicKey);
  assert.deepEqual(codec.secretKeyFalconToFnDsa(codec.secretKeyFnDsaToFalcon(kp.secretKey), kp.publicKey), kp.secretKey);
  const sig = signBytes(new Uint8Array(5), kp.secretKey);
  assert.deepEqual(codec.signatureFalconToFnDsa(codec.signatureFnDsaToFalcon(sig)), sig);
  const a = Uint16Array.from({ length: 512 }, (_, i) => (i * 7919) % 12289);
  assert.deepEqual(codec.nttInverse(codec.nttForward(a)), a);
});

test('JWK export/import round trip, thumbprint, key id', () => {
  const jwk = exportJwk(kp, 'kid-1');
  const back = importJwk(jwk);
  assert.deepEqual(back.publicKey, kp.publicKey);
  assert.deepEqual(back.secretKey, kp.secretKey);
  assert.equal(back.kid, 'kid-1');
  assert.equal(JSON.parse(exportJwk({ publicKey: kp.publicKey })).priv, undefined);
  assert.match(jwkThumbprint(kp.publicKey), /^[A-Za-z0-9_-]{43}$/);
  assert.match(createKeyId(kp.publicKey), /^[A-Za-z0-9_-]{43}$/);
  const mismatched = JSON.parse(jwk);
  mismatched.pub = Buffer.from(other.publicKey).toString('base64url');
  assert.throws(() => importJwk(mismatched), code('ERR_INVALID_KEY'));
});

test('pinned jwt-simple 0.15.3 vector (FNDSA512_JOSE): import JWK, thumbprint = kid, verify its JWS', () => {
  const { publicKey, secretKey, kid } = importJwk(vector.jwk);
  assert.equal(kid, vector.jwk.kid);
  assert.equal(jwkThumbprint(publicKey), vector.jwk.kid);
  const { payload } = decode(vector.jws);
  const res = verify(vector.jws, publicKey, { now: payload.iat ?? NOW });
  assert.equal(res.header.alg, 'FN-DSA-512');
  // Re-export is byte-identical to the jwt-simple JWK modulo member order (jwt-simple order: kty,pub,priv,alg,use,kid).
  assert.deepEqual(JSON.parse(exportJwk({ publicKey, secretKey }, kid)), vector.jwk);
  // Tampering with the vector's JWS breaks it.
  assert.throws(() => verify(flip(vector.jws, vector.jws.length - 100), publicKey, { now: payload.iat }), code('ERR_JWS_SIGNATURE'));
});

test('many sign/verify iterations (sampler + codec stress, 50 tokens)', () => {
  for (let i = 0; i < 50; i++) {
    const t = sign({ i }, kp.secretKey, { now: NOW });
    assert.equal(verify(t, kp.publicKey, { now: NOW }).payload.i, i);
  }
});
