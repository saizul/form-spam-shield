# Contributing to form-spam-shield

Thanks for helping. Every false-positive report, test case and pull request makes contact forms a little less annoying for everyone.

## Development setup

Requirements: Node.js 20 or newer, npm.

```bash
git clone https://github.com/saizul/form-spam-shield.git
cd form-spam-shield
npm ci
npm run check   # typecheck + lint + tests + build
```

Individual steps:

| Command | What it does |
| --- | --- |
| `npm run typecheck` | `tsc --noEmit` in strict mode |
| `npm run lint` | ESLint with typescript-eslint |
| `npm test` | Vitest (Node and happy-dom environments) |
| `npm run build` | tsup: ESM, CJS, `.d.ts` and the minified browser script |
| `npm run example:express` | Builds, then runs `examples/express/server.mjs` (needs `FORM_SHIELD_SECRET`) |

## Project layout

```text
src/
  shield.ts        createShield(): scoring and options
  token.ts         HMAC timestamp tokens (Web Crypto)
  proof.ts         JS proof and default field names
  content.ts       links, keywords, gibberish, script rules
  email.ts         syntax, disposable list, MX
  rate-limit.ts    in-memory limiter
  browser.ts       protectForm() browser helper
  adapters/        express, next, hono, web (Fetch API)
test/              one test file per module, plus adapters and browser
examples/          runnable / copy-paste examples
```

## Tests

- Tests must not touch the network. Inject resolvers, rate limiters and `fetch`. The Express adapter test only listens on `127.0.0.1`.
- Use the `now` parameter instead of real time; see `test/helpers.ts`.
- Do not commit real secrets or tokens. Build fixtures from pieces, as `test/helpers.ts` does.
- New heuristics need tests for both sides: spam that should be caught and real text (including Bangla and other non-Latin text) that must pass.

## Pull requests

1. Open an issue first for larger changes, so we can agree on the approach.
2. Keep runtime dependencies at zero.
3. Run `npm run check` before pushing.
4. Update `README.md` and `CHANGELOG.md` when options or behaviour change.

## Good first issues

1. **Fastify adapter**: `src/adapters/fastify.ts` modelled on the Express adapter, with tests using `fastify.inject`.
2. **Koa adapter**: same idea for Koa.
3. **More spam phrases**: add 10 phrases you see in real spam to `DEFAULT_SPAM_KEYWORDS`, with tests that real messages using similar words still pass.
4. **Opt-in Bangla spam phrases**: export `BANGLA_SPAM_KEYWORDS` that users can pass via `keywords.extra`.
5. **`explain(result)` helper**: format reasons into one log line, e.g. `score=8 token-too-fast(+6) spam-keyword(+2)`.
6. **SvelteKit example**: form action plus a `+server.ts` token endpoint in `examples/sveltekit`.
7. **Astro example**: API route and a form component in `examples/astro`.
8. **Disposable list loader docs**: a recipe for loading a large JSON blocklist once at startup.
9. **Gibberish edge cases**: collect real words in other Latin-script languages (German, Polish, Vietnamese without diacritics) that are wrongly flagged and tune the rules.
10. **Benchmark script**: `bench/check.ts` measuring `check()` on 1 KB and 50 KB messages.

Comment on an issue to claim it, and ask questions there any time.

## Code of Conduct

By taking part you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
