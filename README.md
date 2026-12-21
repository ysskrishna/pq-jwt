# @ysskrishna/pq-jwt

Post-quantum JWTs for JavaScript and TypeScript, using **FN-DSA-512 (Falcon-512)**. Tokens, keys and JWKs are
**byte-compatible with Rust [`jwt-simple`](https://crates.io/crates/jwt-simple) 0.15.3**. A Node service can verify
tokens a Rust service issued, and the other way round.

```
npm install @ysskrishna/pq-jwt
```

ESM, with TypeScript types. It runs in Node ≥ 20, browsers, Deno, Bun and edge runtimes. It has no dependencies
outside the audited `@noble/*` family.

## Why

Frank Denis, *[Post-quantum JWT and HTTP headers](https://00f.net/2026/12/09/post-quantum-jwt/)* (9 Dec 2026):
ML-DSA signatures are too big for tokens that travel in HTTP headers and cookies. Falcon (FN-DSA, the future
FIPS 206) is much smaller. `jwt-simple` 0.15.3 shipped FN-DSA and UOV JWTs the same day.

The catch is that **FN-DSA's byte encoding is not settled yet**. Implementations disagree, and a "Falcon" library
picked at random will not interoperate. This package does what `jwt-simple` does, down to the byte:

| | Falcon round-3 spec / `@noble/post-quantum` | `fn-dsa` crate 0.4 → `jwt-simple` 0.15.3 → **this package** |
|---|---|---|
| Bit packing of keys and signatures | MSB-first | **LSB-first** |
| Public key `h` | plain coefficients | **NTT domain** |
| Secret key | 1281 bytes (f, g, F) | **1345 bytes** (f, g, F, then SHAKE256-64(pk)) |
| HashToPoint 16-bit samples | big-endian | **little-endian** |
| What actually gets signed | the message | **μ = SHAKE256-64(SHAKE256-64(pk) ‖ 0x00 ‖ 0x00 ‖ msg)** |
| Max \|s2\| coefficient | 2047 | **840** |

Plain `@noble/post-quantum` with only the byte conversions still fails against `jwt-simple` in both directions,
because of the HashToPoint endianness (shown by interop/control.mjs). This package therefore ships a vendored copy of
noble's Falcon with a one-line, opt-in patch that switches HashToPoint to little-endian
(`scripts/vendor-falcon.mjs` regenerates it). Everything else goes through noble unchanged.

## Sizes (NIST level 1)

| Algorithm | Public key | Signature | Signature in a JWT (base64url) |
|---|---|---|---|
| ECDSA P-256 (ES256), for reference | 64 B | 64 B | 86 chars |
| **FN-DSA-512 (this package)** | **897 B** | **666 B** | **888 chars** |
| ML-DSA-44 | 1312 B | 2420 B | 3227 chars |
| UOV-Is (phase 2) | 412,160 B | 96 B | 128 chars |

A typical FN-DSA token with `sub/iat/nbf/exp` is about 1,020 characters. That fits in a 4 KB cookie with plenty
of room left. ML-DSA-44 uses ~3.2 KB on the signature alone.

## Usage

```ts
import { generateKeyPair, sign, verify, exportJwk, importJwk, createKeyId } from '@ysskrishna/pq-jwt';

const { secretKey, publicKey } = generateKeyPair();     // 1345 B / 897 B, jwt-simple format

const token = sign({ sub: 'user_123', role: 'admin' }, secretKey, { kid: 'k1', expiresIn: '15m' });
// header: {"alg":"FN-DSA-512","kid":"k1","typ":"JWT"}  claims: {iat, nbf, ...yours, exp}

const { header, payload } = verify(token, publicKey, { clockTolerance: 30 });
// throws JWTError with .code: ERR_JWS_SIGNATURE, ERR_JWT_EXPIRED, ERR_JWT_NBF, ERR_JWT_IAT, ERR_JWT_ALG, ...
```

### Sharing keys with Rust `jwt-simple`

```ts
// Raw bytes: the same as FNDSA512KeyPair::to_bytes() / FNDSA512PublicKey::to_bytes()
const kp = { secretKey: fs.readFileSync('fndsa.sk'), publicKey: fs.readFileSync('fndsa.pk') };

// AKP JWKs: exportJwk output is byte-identical to jwt-simple's to_jwk()
const jwk = exportJwk({ publicKey }, 'k1');  // {"kty":"AKP","pub":"...","alg":"FN-DSA-512","use":"sig","kid":"k1"}
const { publicKey: pk2 } = importJwk(jwk);
createKeyId(publicKey);                      // = jwt-simple create_key_id()
```

```rust
// Rust side (jwt-simple 0.15.3, features = ["fn-dsa"])
let key_pair = FNDSA512KeyPair::from_bytes(&sk_bytes)?;
let claims = public_key.verify_token::<NoCustomClaims>(&token_from_node, None)?;
```

### API

- `generateKeyPair(seed48?)` → `{ secretKey, publicKey }`
- `getPublicKey(secretKey)`
- `sign(claims, secretKey, { kid?, expiresIn?, now? })` → compact JWS
- `verify(token, publicKey, { clockTolerance?, kid?, now?, maxTokenLength? })` → `{ header, payload }`
- `decode(token)`: **unverified** header and payload
- `signBytes` / `verifyBytes`: raw FN-DSA-512 with jwt-simple / fn-dsa semantics
- `exportJwk`, `importJwk`, `jwkThumbprint`, `createKeyId`
- `codec.*`: converters between the fn-dsa and Falcon round-3 encodings (keys, signatures), NTT helpers, `computeMu`

`verify` rejects any `alg` other than `FN-DSA-512` (so no `none` and no alg confusion). It also rejects non-empty
`crit` and a `typ` that isn't `JWT`/`*+JWT`, like jwt-simple does. `clockTolerance` defaults to **0 s**.
jwt-simple's own default is 900 s.

## Performance (Node 24, x86-64, one core)

keygen ~170 ms, sign ~3.7 ms, verify ~0.6 ms.

## Caveats

- FIPS 206 isn't final. The `fn-dsa` crate's encoding may still change, and this package will follow jwt-simple.
- Falcon signing uses floating point. noble's implementation is pure JS and does not claim to be side-channel
  free. Sign on a server you trust and verify anywhere.
- Note on the alg name: the blog post calls the algorithms "FN-DSA" and "UOV". The strings jwt-simple 0.15.3
  actually puts in tokens are **`FN-DSA-512`** and **`UOV-Is`**.

## Roadmap: phase 2, UOV-Is

jwt-simple 0.15.3 also supports `UOV-Is` (classic OV(16,160,64)). It has its own in-crate implementation, built on
the `aes` and `shake` crates. The secret key is a 32-byte seed, the public key is 412,160 bytes, and the signature
is 96 bytes (salt included), or 128 base64url characters. No audited JS UOV implementation exists today, so a port
plus interop tests against jwt-simple's pinned `UOVIS_JOSE` vector is the next milestone.

## License

MIT © ysskrishna. Contains a generated copy of `@noble/post-quantum`'s Falcon code (MIT © Paul Miller).
