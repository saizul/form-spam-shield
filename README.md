# form-spam-shield

[![CI](https://github.com/saizul/form-spam-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/saizul/form-spam-shield/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/saizul/form-spam-shield)](https://github.com/saizul/form-spam-shield/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Stars](https://img.shields.io/github/stars/saizul/form-spam-shield?style=social)](https://github.com/saizul/form-spam-shield/stargazers)

**Stop contact-form spam without a CAPTCHA.** A zero-dependency TypeScript library that scores each submission using a honeypot, a signed timing token, a JS proof, content and email checks, and tells you *why* it scored the way it did.

```text
score 13 / threshold 5  ->  spam
  token-too-fast   +6  Form was submitted too fast (640 ms)
  bbcode-link      +5  BBCode or HTML link markup found
  spam-keyword     +2  Spam phrases: backlinks
```

Your visitors see a normal form. No puzzles, no third-party scripts, no tracking cookies.

## Features

- **Honeypot field**: a hidden input real people never fill in; added for you by the browser helper.
- **Signed timestamp token**: HMAC-SHA256 via Web Crypto. Flags forged tokens, submissions faster than a human can type (`minFillMs`, default 3 s) and stale pages (`maxAgeMs`, default 2 h).
- **JS proof**: a value derived from the token, set only after a real interaction (key, pointer, touch, focus). Filters bots that post raw HTML.
- **Content heuristics**:
  - link count, BBCode `[url]` and HTML `<a href>` markup
  - spam phrases (built-in list, replaceable and extendable, Unicode aware)
  - gibberish / random-string detection (`xkqzvbtr`, `aSdFgHjK`, `x7k2p9q4w1`) for messages and names
  - Latin words with Cyrillic or Greek look-alike letters (`pаypal`)
  - Cyrillic and CJK share rules, each tunable or switchable off
- **Bangla aware**: Bengali script is never treated as gibberish or foreign-script spam, and Banglish (Bangla in Latin letters) passes the gibberish check. Tested with real Bangla sentences and names.
- **Email checks**: practical syntax check, disposable domain list (subdomains included, extendable), optional MX lookup through an **injectable resolver** with a timeout. MX failures fail open.
- **Per-IP rate limit hook**: plug in Redis, KV or your database, or use the bundled in-memory limiter.
- **Scoring with reasons**: every signal has a weight you can override; you get `{ ok, spam, score, threshold, reasons[] }`.
- **Adapters**: Express (tested with 5; uses only APIs Express 4 also has), Next.js route handlers (Node and Edge), Hono, and any Fetch API runtime (Cloudflare Workers, Deno, Bun).
- **Tiny browser helper** (~2.5 KB minified, also as a `<script>` build).
- ESM and CommonJS, strict TypeScript types, zero runtime dependencies, Node.js 20+.

## Install

The package is distributed through GitHub Releases (it is not on the npm registry yet). Install the release tarball:

```bash
npm install https://github.com/saizul/form-spam-shield/releases/download/v0.1.0/form-spam-shield-0.1.0.tgz
```

Each release also has `form-spam-shield.browser.min.js` attached for a plain `<script>` tag.

## Quick start

### 1. Create a shield (server)

```ts
import { createShield } from "form-spam-shield";

export const shield = createShield({
  secret: process.env.FORM_SHIELD_SECRET!, // 16+ chars; generate with: openssl rand -hex 32
});
```

### 2. Give the form a token and the hidden fields (browser)

```ts
import { protectForm } from "form-spam-shield/browser";

protectForm(document.querySelector("form")!, { tokenUrl: "/api/form-token" });
```

Or render the token on the server and pass `{ token }` instead of `tokenUrl`.

### 3. Check submissions (server)

```ts
const result = await shield.check(fields, { ip });
if (result.spam) {
  console.log("blocked", result.reasons.map((r) => r.code)); // log codes, never secrets
  return reject();
}
```

## Framework adapters

### Express

```ts
import express from "express";
import { shieldMiddleware, tokenHandler } from "form-spam-shield/express";

app.get("/api/form-token", tokenHandler(shield));
app.post("/contact", express.urlencoded({ extended: false }), shieldMiddleware(shield), (req, res) => {
  // only clean submissions reach this point; req.spamCheck holds the result
  res.send("Thanks!");
});
```

The IP comes from `req.ip`, so set Express' `trust proxy` correctly when you run behind a proxy.

### Next.js (App Router)

```ts
// app/api/form-token/route.ts
import { tokenResponse } from "form-spam-shield/next";
export const dynamic = "force-dynamic";
export const GET = () => tokenResponse(shield);

// app/api/contact/route.ts
import { withShield } from "form-spam-shield/next";
export const POST = withShield(shield, async (request, context, { fields, result }) => {
  await sendMail(fields);
  return Response.json({ ok: true });
});
```

The request body is cloned before it is read, so your handler can still call `request.formData()` or `request.json()`.

### Hono / Cloudflare Workers / Deno / Bun

```ts
import { shieldMiddleware, tokenResponse } from "form-spam-shield/hono";

app.get("/form-token", () => tokenResponse(shield));
app.post("/contact", shieldMiddleware(shield), (c) => {
  const { fields, result } = c.get("spamCheck");
  return c.json({ ok: true });
});
```

For other Fetch API runtimes use `checkRequest(shield, request)` from `form-spam-shield/web`.

### Plain `<script>` tag

```html
<script src="/js/form-spam-shield.browser.min.js"></script>
<script>FormSpamShield.protectForm(document.querySelector("form"), { tokenUrl: "/form-token" });</script>
```

More in [`examples/`](examples): Express server, Next.js route handlers and a React form, Hono on Workers, plain HTML.

## API reference

### `createShield(options): Shield`

| Option | Default | Description |
| --- | --- | --- |
| `secret` | required | HMAC secret, at least 16 characters. Throws `TypeError` otherwise. |
| `threshold` | `5` | Score at or above which a submission is spam. |
| `fieldNames` | `fss_website`, `fss_token`, `fss_js` | Hidden field names (`honeypot`, `token`, `proof`). Rename them per site if you like. |
| `token` | `{ minFillMs: 3000, maxAgeMs: 7200000, clockSkewMs: 30000 }` | Timing rules, or `false` to disable token and proof checks. |
| `jsProof` | `true` | Require the JS proof field. |
| `weights` | see below | Override points per reason code. |
| `links` | `{ max: 2, cap: 6 }` | Links allowed before scoring; cap on link points. |
| `keywords` | built-in list, `cap: 6` | `{ list?, extra?, cap? }`: replace or extend the phrase list. |
| `scripts` | `{ cyrillic: 0.3, cjk: 0.3 }` | Minimum share of letters before the rule fires, or `false` to turn it off. |
| `gibberish` | `true` | Random-string detection for messages and names. |
| `nameFields` | `name`, `first_name`, `last_name`, `firstName`, `lastName`, `full_name`, `fullName` | Fields checked as names. |
| `contentFields` | every string field except email and hidden fields | Fields used for content checks. |
| `email` | `{ field: "email", required: true, disposable: true }` | Also `disposableDomains`, `extraDisposableDomains`, `allowDomains`, `mxResolver`, `mxTimeoutMs` (3000). `false` skips email checks. |
| `rateLimit` | none | `(ip) => boolean \| { allowed } \| Promise<...>`. Called when `ctx.ip` is set. |

### `Shield`

- `issueToken(now?) => Promise<string>`: a fresh token for one form render.
- `issue(now?) => Promise<{ token, fieldNames }>`: the same, ready to JSON-encode for `tokenUrl`.
- `check(fields, { ip?, now? }) => Promise<CheckResult>`: never throws on bad input. Hook errors become reasons with weight 0.

### `CheckResult`

```ts
{ ok: boolean; spam: boolean; score: number; threshold: number; reasons: { code; weight; message; field? }[] }
```

### Reason codes and default weights

| Code | Weight | | Code | Weight |
| --- | --- | --- | --- | --- |
| `honeypot-filled` | 10 | | `gibberish` | 3 |
| `token-missing` | 10 | | `random-name` | 3 |
| `token-malformed` | 10 | | `mixed-script-word` | 3 |
| `token-invalid-signature` | 10 | | `script-cyrillic` | 3 |
| `token-from-future` | 10 | | `script-cjk` | 3 |
| `token-too-fast` | 6 | | `email-missing` | 2 |
| `token-expired` | 4 | | `email-invalid` | 4 |
| `js-proof-missing` | 3 | | `email-disposable` | 4 |
| `js-proof-invalid` | 5 | | `email-no-mx` | 4 |
| `too-many-links` | 2 per extra link | | `email-mx-error` | 0 |
| `bbcode-link` | 5 | | `rate-limited` | 10 |
| `spam-keyword` | 2 per phrase | | `rate-limit-error` | 0 |

An expired token alone (4) does not block, so someone who left the tab open for a few hours can still send; combined with any other signal it does.

### Lower-level helpers

From `form-spam-shield`: `createToken`, `verifyToken`, `computeJsProof`, `countLinks`, `hasLinkMarkup`, `findKeywords`, `isGibberishWord`, `looksLikeGibberish`, `gibberishStats`, `scriptRatios`, `findMixedScriptWords`, `isValidEmailSyntax`, `isDisposableDomain`, `checkMx`, `nodeMxResolver`, `memoryRateLimiter`, plus the default lists and weights.

From `form-spam-shield/web` (also re-exported by `/next` and `/hono`): `checkRequest`, `readRequestFields`, `ipFromHeaders`, `tokenResponse`, `spamResponse`.

From `form-spam-shield/browser`: `protectForm(form, { token?, tokenUrl?, fieldNames?, fetch? }) => Promise<{ refresh(token?), destroy() }>`.

## Configuration recipes

**MX checks in Node.js**

```ts
import dns from "node:dns/promises";
import { createShield, nodeMxResolver } from "form-spam-shield";

createShield({ secret, email: { mxResolver: nodeMxResolver(dns), mxTimeoutMs: 2000 } });
```

`nodeMxResolver` turns `ENOTFOUND` / `ENODATA` into "no MX" and other DNS errors into a weight-0 `email-mx-error`. On edge runtimes, write a resolver on top of a DNS-over-HTTPS service you trust. MX is only looked up when the submission is not already spam.

**Rate limiting across instances**

```ts
createShield({
  secret,
  rateLimit: async (ip) => {
    const n = await redis.incr(`form:${ip}`);
    if (n === 1) await redis.expire(`form:${ip}`, 600);
    return n <= 5;
  },
});
```

**A site with Russian-speaking customers**

```ts
createShield({ secret, scripts: { cyrillic: false } });
```

**Bigger disposable list**

```ts
import domains from "./disposable_email_blocklist.json" with { type: "json" };
createShield({ secret, email: { extraDisposableDomains: domains } });
```

The built-in list is deliberately short (about 45 well-known services). Community-maintained lists such as `disposable-email-domains` cover thousands.

## Security notes

- Keep `secret` server-side, load it from an environment variable, and rotate it if it leaks. The library never logs it.
- Reason messages are for your logs. The adapters return a generic `{ "error": "submission_rejected" }` so bots do not learn which check fired.
- `ipFromHeaders` trusts `cf-connecting-ip`, `x-real-ip` and `x-forwarded-for`. Those can be forged unless your platform overwrites them. Pass your own `getIp` if needed.
- The JS proof is not a secret (anyone can read this code). It is one signal among several. Headless browsers will pass it; the timing token, content and rate-limit checks still apply.
- Tokens are not single-use in 0.1.0. A bot can reuse one valid token within `maxAgeMs`; combine with rate limiting. Replay protection is on the roadmap.

## FAQ

**Does this replace CAPTCHA completely?** For most small-business and portfolio contact forms, yes: those mostly get dumb bots and copy-paste spam. A targeted attacker with a headless browser can get through any invisible check, so keep the rate limit on and watch your logs.

**Will it block real Bangla, Hindi or Arabic messages?** The gibberish and script rules only look at Latin, Cyrillic and CJK. Bengali, Devanagari, Arabic and other scripts are never penalised. If you see a false positive, please open an issue with the anonymised text.

**Can I see why something was blocked?** Yes: `result.reasons` lists every signal with its weight and message.

**Does it work without JavaScript in the browser?** Yes, if you render the token server-side into `<input type="hidden" name="fss_token">`. Without JS the proof is missing, which adds 3 points: below the default threshold on its own. Or set `jsProof: false`.

**Does it need a database?** No. Tokens are stateless HMACs; the rate limiter is in memory unless you plug in your own.

## Roadmap

Good first issues are marked with (GFI).

- Single-use tokens via an optional nonce store hook (replay protection)
- Optional IP or user-agent binding inside the token
- DNS-over-HTTPS MX resolver helper for edge runtimes
- Fastify and Koa adapters (GFI)
- SvelteKit and Astro examples (GFI)
- More built-in spam phrases with tests for false positives (GFI)
- Bangla spam phrase list, opt-in (GFI)
- `explain(result)` helper that formats reasons for logs (GFI)
- A CLI that scores a JSON file of past submissions, to tune weights (GFI)
- Benchmarks for `check()` on long messages (GFI)

## Contributing

Bug reports, false-positive samples and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for setup and a list of beginner-friendly tasks, and please follow the [Code of Conduct](CODE_OF_CONDUCT.md). Security issues: see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © Saizul Amin
