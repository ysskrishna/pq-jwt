# VERIFY: what was run and what came out

Run by Grok Bot on Siva's Linux box, 17 Dec 2026 (IST). Node v24.22.3, npm 11.21.1, rustc/cargo 1.100.1
(installed through rustup into ~/.cargo, because the system cargo 1.85 is too old for jwt-simple 0.15.3, which
needs Rust 1.89). Nothing was published, pushed or posted.

## 1. Read the jwt-simple 0.15.3 source

Scratch project: `/workspace/bots/opportunity-scout/2026-12-17/work/jwtharness`, with
`jwt-simple = { version = "=0.15.3", default-features = false, features = ["fn-dsa","pure-rust","uov"] }`.

Findings:
- `src/algorithms/fndsa.rs` → `superboring 0.1.19` `fndsa` module → **`fn-dsa` 0.4.0** (Thomas Pornin;
  fn-dsa-comm/kgen/sign/vrfy 0.4.0).
- JWS `alg` = **`FN-DSA-512`** (not "FN-DSA"). Header = `{"alg":"FN-DSA-512","kid"?:..,"typ":"JWT"}` in that
  order. Claims are `iat`, `exp`, `nbf` (= iat) in seconds, then custom claims.
- Signing is `sign(DOMAIN_NONE, HASH_ID_RAW, msg)`, which works out to μ = SHAKE256-64(SHAKE256-64(pk) ‖ 0x00 ‖ 0x00
  ‖ msg), followed by Falcon on μ with HashToPoint(nonce ‖ μ) using **little-endian** 16-bit samples
  (`fn_dsa_comm::hash_to_point`).
- Public key: 897 B, header 0x09, 14-bit values packed **LSB-first**, and h is stored **in the NTT domain**
  (`mqpoly_div_small_nttx`: root 7, 10-bit bit-reversed twiddles).
- Secret key: 1345 B = header 0x59 ‖ f (6 bits) ‖ g (6 bits) ‖ F (8 bits), packed LSB-first, ‖ SHAKE256-64(pk).
  jwt-simple re-derives pk on import, checks the hash, and does a trial sign/verify.
- Signature: 666 B fixed (padded) = 0x39 ‖ 40-byte nonce ‖ Golomb-Rice s2, LSB-first, zero-padded.
  |s2| ≤ 840 is enforced (Falcon allows 2047).
- JWK: kty `AKP`, member order kty,pub,priv,alg,use,kid. Thumbprint = SHA-256 of
  `{"alg":"FN-DSA-512","kty":"AKP","pub":...}`. `create_key_id` = b64url(SHA-256(pk bytes)). Default verification
  time tolerance is 900 s.
- UOV: alg **`UOV-Is`**, `src/algorithms/uov/` has its own implementation (deps `aes` 0.9 and `shake` 0.1), params
  OV(16,160,64) classic. Measured: sk 32 B (seed), pk 412,160 B, signature 96 B (128 b64url chars).

## 2. Node unit tests (`npm test` = build + `node --test test/*.test.mjs`)

Result: **17 tests, 17 pass, 0 fail.** They cover sizes and headers, round trip, tampered payload, header and
signature bytes, truncated and extended signatures, wrong key, exp/nbf/iat with and without clockTolerance,
alg none and other algs, crit, typ, kid mismatch, malformed tokens, a corrupted secret-key hash, codec round trips
(including the NTT), JWK round trip, **jwt-simple's own pinned FNDSA512_JOSE vector** (imports the JWK, checks
thumbprint == kid, verifies its JWS), and 50 sign/verify iterations.

## 3. Rust ⇄ Node interop (`interop/interop.mjs` against `interop/jwtharness`, built `cargo build --release`)

`ITER=25 node interop/interop.mjs` gave **287/287 pass**. `ITER=200` gave **2037/2037 pass, 0 fail**.
Per iteration:
- A, Rust → Node: a Rust-generated key signs and Node verifies (claims and kid checked). Node `getPublicKey(rust sk)`
  equals the Rust pk. Node rejects a tampered Rust token. Rust signs with a Node-generated key and Node verifies.
  Node rejects under the wrong key.
- B, Node → Rust: a Node-generated key signs and Rust verifies. Rust `from_bytes(node sk)` derives the same pk.
  Rust rejects a tampered Node token and the wrong key. Node signs with a Rust-generated key and Rust verifies.
- C: Rust rejects an expired Node token. Node rejects an expired Rust token.
- D (×5): Node imports the Rust private JWK. Node `exportJwk` is **byte-identical** to Rust `to_jwk()` for both
  priv and pub. Thumbprint and `create_key_id` match. Rust `from_jwk` accepts Node JWKs and its token verifies in Node.

Control (`interop/control.mjs`): stock `@noble/post-quantum` 0.8.0 `falcon512padded`, with only the byte-format
conversions applied, gives `false` / `ERR Signature tag didn't verify` in both directions. This shows the
HashToPoint endianness patch is required.

## 4. Other

- `npm view @ysskrishna/pq-jwt` returns 404, so the name is free (checked 17 Dec 2026).
- `npm pack --dry-run`: 8 files, 50.0 kB packed / 169.8 kB unpacked.
- Bench (`node`, 100 iterations): keygen 168 ms, sign 3.65 ms, verify 0.61 ms, token 1019 chars.

## Steps only Siva can do (~5 min)

1. Optional: create the GitHub repo `ysskrishna/pq-jwt` (package.json already points there), then
   `git remote add origin git@github.com:ysskrishna/pq-jwt.git && git push -u origin main`.
   The commit author is the bot. Run `git commit --amend --reset-author` first if you want it under your name.
2. `npm install && npm test` (expect 17/17).
3. `npm login` (as ysskrishna), then `npm publish --access public`. `prepublishOnly` runs the tests.
4. Optional: rerun the Rust interop: `cd interop/jwtharness && cargo build --release` (Rust ≥ 1.89), then fix the
   two absolute paths at the top of `interop/interop.mjs` and run `node interop/interop.mjs`.

## 5. Added after the run (17 Dec, Opportunity Scout)
- Added `.github/workflows/ci.yml` (Node 20, 22, 24: `npm ci`, `npm test`, `npm pack --dry-run`) and `.github/workflows/publish.yml` (npm trusted publishing via OIDC, `npm` environment, tag-on-main guard, tag must match package.json). Added `LAUNCH.md` with copy-paste drafts. Nothing was run on GitHub's runners.
- Amended into the single commit, now 869557d. `npm test` re-run after the change: 17/17 pass.
- Tarball including `.git`: `drafts/pq-jwt.tar.gz`.

## Publishing with trusted publishing (instead of `npm publish` from your machine)
1. Create the repo `ysskrishna/pq-jwt`, optionally run `git commit --amend --reset-author`, push `main`.
2. On npm, add a trusted publisher for `@ysskrishna/pq-jwt`: repository `ysskrishna/pq-jwt`, workflow `publish.yml`, environment `npm`. A brand-new package may need one manual publish first, because npm trusted publishers are configured on an existing package.
3. Create the GitHub environment `npm`, then tag and push `v0.1.0`.
