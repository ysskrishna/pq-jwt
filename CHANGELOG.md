# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- Removed CLAUDE.md, which only pointed at AGENTS.md, so Claude Code loads the repository rules.

## [1.0.1] - 2026-12-22

### Added

- Add Context7 and DeepWiki documentation badges to the README.
- Link to the published npm package and download stats from the README.

## [1.0.0] - 2026-12-21

### Added

- FN-DSA-512 (Falcon-512) compact JWTs for JavaScript and TypeScript, byte-compatible with Rust jwt-simple 0.15.3.
- Key generation, raw sign and verify, AKP JWK import and export, key ids and thumbprints.
- Claim checks for `iat`, `nbf` and `exp`, with alg, typ and crit rejection.
- A vendored Falcon implementation whose HashToPoint samples are little-endian, matching fn-dsa.
- Tests against a pinned jwt-simple JOSE vector, plus an optional Rust interop harness.
