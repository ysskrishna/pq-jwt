# Security policy

## Supported versions

Security fixes target the latest published stable release and `main`. Older
releases and unmerged branches are not maintained separately.

## Report a vulnerability

Use [GitHub's private vulnerability reporting](https://github.com/ysskrishna/pq-jwt/security/advisories/new).
Include the affected version or commit, what you observed, and the likely impact.
Do not post keys, tokens or exploit details in public issues.

The maintainer will review the report and coordinate a fix and disclosure. There
is no guaranteed response time or bug bounty program.

## Signing

Falcon signing in the vendored noble implementation uses floating point and is
pure JavaScript. It does not claim to be side-channel free. Sign on a server you
trust. Verification does not need the secret key.
