// Control: stock noble falcon512padded (big-endian HashToPoint) + only byte-format conversion => must FAIL against jwt-simple.
import { falcon512padded } from '@noble/post-quantum/falcon.js';
import { codec } from '../lib/index.js';
import { execFileSync } from 'node:child_process';
const B = '/workspace/bots/opportunity-scout/2026-12-17/work/jwtharness/target/release/jwtharness';
const k = JSON.parse(execFileSync(B, ['gen']).toString());
const pk = Uint8Array.from(Buffer.from(k.pk, 'hex')), sk = Uint8Array.from(Buffer.from(k.sk, 'hex'));
const t = execFileSync(B, ['sign', k.sk, '-', '60', '{}']).toString().trim();
const [h, p, s] = t.split('.');
const msg = new TextEncoder().encode(h + '.' + p);
const mu = codec.computeMu(pk, msg);
const ok1 = falcon512padded.verify(codec.signatureFnDsaToFalcon(Uint8Array.from(Buffer.from(s, 'base64url'))), mu, codec.publicKeyFnDsaToFalcon(pk));
const nsig = codec.signatureFalconToFnDsa(falcon512padded.sign(mu, codec.secretKeyFnDsaToFalcon(sk)));
const out = execFileSync(B, ['verify', k.pk, `${h}.${p}.${Buffer.from(nsig).toString('base64url')}`]).toString().trim();
console.log('stock noble verifies jwt-simple token:', ok1, '| jwt-simple verifies stock-noble token:', out);
