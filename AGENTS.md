# Working in PQ JWT

## Scope

PQ JWT issues and verifies compact JWTs signed with FN-DSA-512 (Falcon-512).
Keys, signatures and AKP JWKs must stay byte-compatible with Rust jwt-simple
0.15.3. UOV-Is is not implemented. Do not change the wire format unless
jwt-simple changes it.

The published surface is `src/index.ts` and `src/codec.ts`. `interop/` is a
local Rust harness and is not part of the npm package (`files` is `lib`,
`README.md`, `LICENSE` and `THIRD_PARTY_LICENSES`).

## Architecture

- `src/index.ts` builds compact JWS, checks claims, and exports JWK helpers.
  `alg` is `FN-DSA-512`. `verify` rejects every other alg, a non-empty `crit`,
  and a `typ` that is not `JWT` or `*+JWT`. `clockTolerance` defaults to 0.
- `src/codec.ts` converts between Falcon round-3 bytes and the fn-dsa layout:
  LSB-first packing, public key `h` in the NTT domain, a 1345-byte secret key
  (f, g, F, then SHAKE256-64 of the public key), and `computeMu`.
- `src/vendor/falcon-fndsa.js` is generated. Do not edit it by hand. Regenerate
  it with `npm run vendor` (`scripts/vendor-falcon.mjs`), which patches
  HashToPoint 16-bit samples to little-endian. Signing retries when an `|s2|`
  coefficient exceeds 840.
- `test/pq-jwt.test.mjs` runs against the build in `lib/`. `test/jwt-simple-fndsa512-vector.json`
  is the pinned FNDSA512_JOSE vector. `interop/jwtharness` is a Rust binary on
  jwt-simple 0.15.3; `interop/interop.mjs` exchanges keys and tokens both ways.

## Checks

- Node 20.19 or newer. `npm test` builds with `tsc`, copies the vendored Falcon
  files and the noble MIT notice into `lib/vendor`, then runs
  `node --test test/*.test.mjs`.
- `npm run build` is the same compile without the tests. `lib/` is gitignored.
- CI (`.github/workflows/ci.yml`) runs `npm ci`, `npm test` and `npm pack --dry-run`
  on Node 20.19, 22 and 24.
- The Rust interop harness is optional and is not part of `npm test`. Build it
  with `cargo build --release --manifest-path interop/jwtharness/Cargo.toml`,
  then run `node interop/interop.mjs`.

## Releases

- The manifest version is the planned release. Do not tag from this document.
- `.github/workflows/publish.yml` publishes to npm with provenance when a tag
  `vX.Y.Z` is pushed, the tag matches `package.json`, and the commit is on
  `main`. It uses npm trusted publishing (OIDC). No registry token is stored
  in the repo.
- Keep `CHANGELOG.md` in Keep a Changelog form. User-visible changes go under
  `[Unreleased]` until a version heading is cut.
