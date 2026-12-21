// Rust jwt-simple 0.15.3 <-> @ysskrishna/pq-jwt interop. Not shipped.
import { execFileSync } from 'node:child_process';
const PKG = '/workspace/bots/opportunity-scout/2026-12-17/drafts/pq-jwt-fndsa/lib/index.js';
const pq = await import(PKG);
const B = new URL('./jwtharness/target/release/jwtharness', import.meta.url).pathname;
const rs = (...a) => execFileSync(B, a).toString().trim();
const hex = (b) => Buffer.from(b).toString('hex');
const unhex = (s) => Uint8Array.from(Buffer.from(s, 'hex'));
const ITER = Number(process.env.ITER ?? 25);
const tally = {};
const check = (group, cond, msg) => {
  tally[group] ??= { pass: 0, fail: 0 };
  if (cond) tally[group].pass++; else { tally[group].fail++; console.error('FAIL', group, msg); }
};
const nodeVerifies = (t, pk, opts) => { try { return pq.verify(t, pk, opts); } catch (e) { return null; } };
const flipSig = (t) => { const i = t.lastIndexOf('.') + 5; return t.slice(0, i) + (t[i] === 'A' ? 'B' : 'A') + t.slice(i + 1); };

for (let i = 0; i < ITER; i++) {
  // (a) Rust-generated key, Rust signs -> Node verifies
  const rk = JSON.parse(rs('gen'));
  const rpk = unhex(rk.pk), rsk = unhex(rk.sk);
  const tok = rs('sign', rk.sk, `rk${i}`, '300', JSON.stringify({ i, who: 'rust' }));
  const r = nodeVerifies(tok, rpk);
  check('A rust-sign -> node-verify', r && r.payload.i === i && r.header.kid === `rk${i}` && r.payload.sub === 'interop', tok.slice(0, 40));
  check('A node getPublicKey(rust sk) == rust pk', hex(pq.getPublicKey(rsk)) === rk.pk, i);
  check('A node rejects tampered rust token', nodeVerifies(flipSig(tok), rpk) === null, i);
  // Node signs with the Rust-generated key -> Rust verifies (key passed Rust -> Node)
  const t2 = pq.sign({ i, who: 'node-with-rust-key' }, rsk, { kid: 'x', expiresIn: 300 });
  check('B node-sign(rust key) -> rust-verify', rs('verify', rk.pk, t2) === `OK {"i":${i},"who":"node-with-rust-key"}`, t2.slice(0, 40));

  // (b) Node-generated key, Node signs -> Rust verifies
  const nk = pq.generateKeyPair();
  const t3 = pq.sign({ i, who: 'node' }, nk.secretKey, { kid: `nk${i}`, expiresIn: '5m' });
  check('B node-sign -> rust-verify', rs('verify', hex(nk.publicKey), t3) === `OK {"i":${i},"who":"node"}`, t3.slice(0, 40));
  check('B rust pubof(node sk) == node pk', rs('pubof', hex(nk.secretKey)) === hex(nk.publicKey), i);
  check('B rust rejects tampered node token', rs('verify', hex(nk.publicKey), flipSig(t3)).startsWith('ERR'), i);
  check('B rust rejects node token under wrong key', rs('verify', rk.pk, t3).startsWith('ERR'), i);
  // Rust signs with the Node-generated key -> Node verifies (key passed Node -> Rust)
  const t4 = rs('sign', hex(nk.secretKey), '-', '300', JSON.stringify({ i }));
  const r4 = nodeVerifies(t4, nk.publicKey);
  check('A rust-sign(node key) -> node-verify', r4 && r4.payload.i === i, i);
  check('A node rejects rust token under wrong key', nodeVerifies(t4, rpk) === null, i);
}

// expiry both ways
{
  const nk = pq.generateKeyPair();
  const now = Math.floor(Date.now() / 1000);
  const old = pq.sign({}, nk.secretKey, { now: now - 4000, expiresIn: 60 });
  check('C rust rejects expired node token', /ERR.*xpired/i.test(rs('verify', hex(nk.publicKey), old)), rs('verify', hex(nk.publicKey), old));
  const rt = rs('sign', hex(nk.secretKey), '-', '1', '{}');
  check('C node rejects expired rust token', nodeVerifies(rt, nk.publicKey, { now: now + 30 }) === null, '');
}

// JWK interop
for (let i = 0; i < 5; i++) {
  const rk = JSON.parse(rs('gen'));
  const j = JSON.parse(rs('jwk', rk.sk, `kid${i}`));
  const imp = pq.importJwk(j.priv);
  check('D node imports rust private JWK', hex(imp.secretKey) === rk.sk && hex(imp.publicKey) === rk.pk && imp.kid === `kid${i}`, i);
  check('D node exportJwk byte-identical to rust to_jwk (priv)', pq.exportJwk({ publicKey: imp.publicKey, secretKey: imp.secretKey }, `kid${i}`) === j.priv, i);
  check('D node exportJwk byte-identical to rust to_jwk (pub)', pq.exportJwk({ publicKey: imp.publicKey }, `kid${i}`) === j.pub, i);
  check('D thumbprint matches', pq.jwkThumbprint(imp.publicKey) === j.thumb, i);
  check('D create_key_id matches', pq.createKeyId(imp.publicKey) === j.keyid, i);
  const nk = pq.generateKeyPair();
  const out = rs('jwkimport', pq.exportJwk(nk, 'n'), pq.exportJwk({ publicKey: nk.publicKey }, 'n'));
  check('D rust imports node JWKs and signs/verifies', out.startsWith('OK '), out.slice(0, 60));
  if (out.startsWith('OK ')) check('D node verifies token from rust-imported node JWK', !!nodeVerifies(out.slice(3), nk.publicKey), i);
}

let tp = 0, tf = 0;
for (const [g, { pass, fail }] of Object.entries(tally)) { console.log(`${fail ? 'FAIL' : 'ok  '} ${pass}/${pass + fail}  ${g}`); tp += pass; tf += fail; }
console.log(`TOTAL pass=${tp} fail=${tf}`);
process.exit(tf ? 1 : 0);
