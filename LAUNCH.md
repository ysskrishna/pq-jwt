# Launch drafts (not posted)

## Show HN
Title: Show HN: pq-jwt – FN-DSA-512 post-quantum JWTs for JavaScript, byte-compatible with Rust jwt-simple
Body: Frank Denis argued on 9 Dec that ML-DSA signatures barely fit in HTTP headers, and that FN-DSA (Falcon) or UOV are the practical choices for post-quantum JWTs today (https://00f.net/2026/12/09/post-quantum-jwt/). Rust jwt-simple 0.15.3 shipped FN-DSA-512 and UOV-Is the same day. The npm post-quantum JWT packages I found (pqjwt, @pq-jwt/core, @awth/pq-jwt) only do ML-DSA or SLH-DSA.

pq-jwt signs and verifies FN-DSA-512 JWTs in Node. The hard part is the encoding: jwt-simple reads Falcon's hash-to-point samples little-endian, packs keys LSB-first, and stores the public key in NTT form. Plain @noble/post-quantum fails to interoperate because of that. pq-jwt handles it: 2037/2037 checks against Rust jwt-simple passed in both directions, covering tokens, keys and JWKs, including jwt-simple's own pinned test vector.

Caveats: FIPS 206 is not final and jwt-simple warns the key format may change. Pure-JS Falcon signing is not hardened against side channels. UOV-Is is not supported yet.
https://github.com/ysskrishna/pq-jwt

## X (@sivasaissk)
Post-quantum JWTs: ML-DSA signatures barely fit in HTTP headers, so FN-DSA (Falcon) is the practical option (Frank Denis, 9 Dec). Rust jwt-simple already supports it.

I built @ysskrishna/pq-jwt so JavaScript can read and write the same tokens. 2037/2037 interop checks against jwt-simple passed.
npm i @ysskrishna/pq-jwt
https://github.com/ysskrishna/pq-jwt

## Reddit r/javascript or r/node (show-and-tell post)
Title: pq-jwt: FN-DSA-512 post-quantum JWTs in Node, interoperable with Rust jwt-simple
Body: Existing npm post-quantum JWT libraries cover ML-DSA/SLH-DSA, whose signatures are large for cookies and headers. FN-DSA-512 signatures are 666 bytes. jwt-simple's FN-DSA encoding differs from the stock Falcon JS implementation (hash-to-point endianness, LSB-first key packing, NTT-form public key), so pq-jwt converts between them. It passed jwt-simple's pinned vector and 2037 cross-checks with the Rust crate. Feedback on the API and on UOV-Is support is welcome. https://github.com/ysskrishna/pq-jwt

## Portfolio bridge
Add a card on ysskrishna.space next to minisign2 (same post-quantum niche), linking the repo and npm page.
