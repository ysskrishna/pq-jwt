# PQ JWT

[![CI](https://github.com/ysskrishna/pq-jwt/actions/workflows/ci.yml/badge.svg)](https://github.com/ysskrishna/pq-jwt/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/@ysskrishna/pq-jwt.svg?style=flat-square)](https://www.npmjs.com/package/@ysskrishna/pq-jwt)
[![npm downloads](https://img.shields.io/npm/dm/@ysskrishna/pq-jwt.svg?style=flat-square)](https://www.npmjs.com/package/@ysskrishna/pq-jwt)
[![Context7](https://img.shields.io/badge/Context7-docs-18181B)](https://context7.com/ysskrishna/pq-jwt)
[![Ask DeepWiki](https://img.shields.io/badge/DeepWiki-ask-18181B)](https://deepwiki.com/ysskrishna/pq-jwt)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/ysskrishna/pq-jwt/blob/main/LICENSE)
[![Author site](https://img.shields.io/badge/author-ysskrishna.space-informational)](https://ysskrishna.space)

Post-quantum JWTs for JavaScript and TypeScript, using **FN-DSA-512 (Falcon-512)**. Tokens, keys and JWKs are **byte-compatible with Rust [`jwt-simple`](https://crates.io/crates/jwt-simple) 0.15.3**. A Node service can verify tokens a Rust service issued, and the other way round.

ESM, with TypeScript types. It runs in Node 20.19 or newer, browsers, Deno, Bun and edge runtimes. It has no dependencies outside the `@noble/*` family.

## Features

- Compact JWS with `alg` `FN-DSA-512`, optional `kid`, and `typ` `JWT`.
- Key pairs in the jwt-simple byte format: 1345-byte secret keys and 897-byte public keys.
- AKP JWKs, key ids and thumbprints that match jwt-simple.
- Claim checks for `iat`, `nbf` and `exp`, with `clockTolerance` defaulting to 0 seconds.
- Rejection of any `alg` other than `FN-DSA-512`, non-empty `crit`, and a `typ` that is not `JWT` or `*+JWT`.

## Installation

```sh
npm i @ysskrishna/pq-jwt
```

The package entry is `lib/index.js` with types in `lib/index.d.ts`.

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

- `generateKeyPair(seed48?)` returns `{ secretKey, publicKey }`
- `getPublicKey(secretKey)`
- `sign(claims, secretKey, { kid?, expiresIn?, now? })` returns a compact JWS
- `verify(token, publicKey, { clockTolerance?, kid?, now?, maxTokenLength? })` returns `{ header, payload }`
- `decode(token)` returns the **unverified** header and payload
- `signBytes` / `verifyBytes` are raw FN-DSA-512 with jwt-simple / fn-dsa semantics
- `exportJwk`, `importJwk`, `jwkThumbprint`, `createKeyId`
- `codec.*` converts between the fn-dsa and Falcon round-3 encodings (keys, signatures), plus NTT helpers and `computeMu`

`verify` rejects any `alg` other than `FN-DSA-512` (so no `none` and no alg confusion). It also rejects non-empty `crit` and a `typ` that isn't `JWT` or `*+JWT`, like jwt-simple does. `clockTolerance` defaults to **0 s**. jwt-simple's own default is 900 s.

## Why the encoding differs

Frank Denis, *[Post-quantum JWT and HTTP headers](https://00f.net/2026/12/09/post-quantum-jwt/)* (9 Dec 2026): ML-DSA signatures are too big for tokens that travel in HTTP headers and cookies. Falcon (FN-DSA, the future FIPS 206) is much smaller. `jwt-simple` 0.15.3 shipped FN-DSA and UOV JWTs the same day.

**FN-DSA's byte encoding is not settled yet.** Implementations disagree, and a Falcon library picked at random will not interoperate. This package does what `jwt-simple` does, down to the byte:

| | Falcon round-3 spec / `@noble/post-quantum` | `fn-dsa` crate 0.4, `jwt-simple` 0.15.3, this package |
|---|---|---|
| Bit packing of keys and signatures | MSB-first | **LSB-first** |
| Public key `h` | plain coefficients | **NTT domain** |
| Secret key | 1281 bytes (f, g, F) | **1345 bytes** (f, g, F, then SHAKE256-64(pk)) |
| HashToPoint 16-bit samples | big-endian | **little-endian** |
| What actually gets signed | the message | **mu = SHAKE256-64(SHAKE256-64(pk) || 0x00 || 0x00 || msg)** |
| Max |s2| coefficient | 2047 | **840** |

Plain `@noble/post-quantum` with only the byte conversions still fails against `jwt-simple` in both directions, because of the HashToPoint endianness (`interop/control.mjs` shows that). This package therefore ships a vendored copy of noble's Falcon with a one-line, opt-in patch that switches HashToPoint to little-endian (`scripts/vendor-falcon.mjs` regenerates it). Everything else goes through noble unchanged.

## Sizes (NIST level 1)

| Algorithm | Public key | Signature | Signature in a JWT (base64url) |
|---|---|---|---|
| ECDSA P-256 (ES256), for reference | 64 B | 64 B | 86 chars |
| **FN-DSA-512 (this package)** | **897 B** | **666 B** | **888 chars** |
| ML-DSA-44 | 1312 B | 2420 B | 3227 chars |
| UOV-Is (phase 2) | 412,160 B | 96 B | 128 chars |

A typical FN-DSA token with `sub`, `iat`, `nbf` and `exp` is about 1,020 characters. That fits in a 4 KB cookie with room left. ML-DSA-44 uses about 3.2 KB on the signature alone.

## Performance

On Node 24, x86-64, one core: keygen about 170 ms, sign about 3.7 ms, verify about 0.6 ms.

## Caveats

- FIPS 206 is not final. The `fn-dsa` crate's encoding may still change, and this package follows jwt-simple.
- Falcon signing uses floating point. noble's implementation is pure JS and does not claim to be side-channel free. Sign on a server you trust and verify anywhere.
- The blog post calls the algorithms "FN-DSA" and "UOV". The strings jwt-simple 0.15.3 puts in tokens are **`FN-DSA-512`** and **`UOV-Is`**. This package implements `FN-DSA-512` only.

## Development

Requires Node 20.19 or newer.

From source:

```sh
git clone https://github.com/ysskrishna/pq-jwt.git
cd pq-jwt
npm ci
npm test
```

`npm test` builds with `tsc`, copies the vendored Falcon files into `lib/vendor`, and runs `node --test test/*.test.mjs`.

Regenerate the vendored Falcon file after a noble upgrade:

```sh
npm run vendor
```

`interop/` is not part of the published package. `interop/jwtharness` is a Rust binary pinned to jwt-simple 0.15.3. Build it, then run the Node script:

```sh
cargo build --release --manifest-path interop/jwtharness/Cargo.toml
node interop/interop.mjs
```

`interop/control.mjs` shows that byte conversion alone does not match jwt-simple.

## Project links

- [Source code](https://github.com/ysskrishna/pq-jwt)
- [npm package](https://www.npmjs.com/package/@ysskrishna/pq-jwt)
- [Issue tracker](https://github.com/ysskrishna/pq-jwt/issues)
- [Changelog](CHANGELOG.md)

## Built and maintained by

PQ JWT is built and maintained by:

| | Name | GitHub | Role |
|---|------|--------|------|
| <img src="https://github.com/ysskrishna.png?size=120" width="60" height="60" alt="Y. Siva Sai Krishna"> | **Y. Siva Sai Krishna** | [@ysskrishna](https://github.com/ysskrishna) | Creator |

## Changelog

See [CHANGELOG](CHANGELOG.md) for release history.

## Support

If you find this tool helpful:

- ⭐ Star the repository
- 🐛 [Report issues](https://github.com/ysskrishna/pq-jwt/issues)
- 🔀 Submit pull requests
- 💝 [Sponsor on GitHub](https://github.com/sponsors/ysskrishna)

## License

MIT © [Y. Siva Sai Krishna](https://github.com/ysskrishna) - see [LICENSE](LICENSE) for details.

The vendored Falcon file is generated from `@noble/post-quantum` (MIT, Copyright (c) 2024 Paul Miller). The full notice is in [THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES) and ships as `lib/vendor/LICENSE.noble-post-quantum`. `test/jwt-simple-fndsa512-vector.json` is the FNDSA512_JOSE test vector from jwt-simple 0.15.3 (ISC, Copyright (c) Frank Denis).

---

<p align="left">
  <a href="https://github.com/ysskrishna">Author's GitHub</a> •
  <a href="https://linkedin.com/in/ysskrishna">Author's LinkedIn</a> •
  <a href="https://ysskrishna.space">Author's site</a> •
  <a href="https://github.com/ysskrishna/pq-jwt/issues">Report Issues</a>
</p>
