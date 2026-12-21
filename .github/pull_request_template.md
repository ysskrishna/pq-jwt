## Why

<!-- What was wrong or missing, and who it affects. Link the issue: "Fixes #123". -->

## What changed

<!-- The changes a reviewer needs to know, in a few bullets. -->

## Screenshots

<!-- Visible changes only. Delete this section when the PR changes nothing a user can see. -->

## How I verified

<!--
- `npm test` result.
- What you checked by hand, including interop/interop.mjs if keys or signatures changed.
-->

## Merge Danger

**Door:** <!-- two-way: a revert fully undoes it (docs, messages, claim checks that do not change bytes).
one-way: a revert can't fully undo it (key or signature bytes, JWK shape, alg string, published package contents). -->

**Blast Radius:** <!-- small: one helper or a rare path. medium: a common path (claim checks, JWK import).
large: every token (signing, verification, the vendored Falcon encoding). Say why. -->

## Checklist

- [ ] `npm test` passes
- [ ] CHANGELOG describes the current project version, for user-visible changes
- [ ] Screenshots for visual changes, or this PR changes nothing a user can see
- [ ] No AI tool, model or agent credited as an author or co-author
