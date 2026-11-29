# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-11-29

### Added

- `createShield()` with weighted scoring, configurable threshold and per-reason weight overrides.
- Honeypot field check.
- HMAC-SHA256 signed timestamp tokens (Web Crypto) with `minFillMs`, `maxAgeMs` and clock skew.
- JS proof field set by the browser helper after real interaction.
- Content heuristics: link count, BBCode / HTML link markup, spam phrases, gibberish and random-name detection, Latin/Cyrillic/Greek homoglyph words, Cyrillic and CJK share rules. Bengali script is never penalised.
- Email checks: syntax, disposable domain list with subdomain matching, optional MX lookup through an injectable resolver, `nodeMxResolver` for `node:dns/promises`.
- Per-IP rate limit hook and `memoryRateLimiter`.
- Adapters: Express, Next.js route handlers, Hono, and generic Fetch API helpers.
- Browser helper `protectForm()` as ESM/CJS and a minified IIFE build.

[0.1.0]: https://github.com/saizul/form-spam-shield/releases/tag/v0.1.0
