/**
 * Signed timestamp tokens.
 *
 * Format: `v1.<issuedAt base36>.<nonce base64url>.<signature base64url>`
 * where signature = HMAC-SHA256(secret, "v1.<issuedAt>.<nonce>").
 *
 * Uses the Web Crypto API (`globalThis.crypto.subtle`), so the same code runs on
 * Node.js 20+, Deno, Bun, Cloudflare Workers, Vercel Edge and browsers.
 */

const VERSION = "v1";
const encoder = new TextEncoder();
const keyCache = new Map<string, Promise<CryptoKey>>();

/** Minimum secret length in characters. Short secrets make HMAC tokens forgeable. */
export const MIN_SECRET_LENGTH = 16;

export interface TokenTiming {
  /** Submissions faster than this after the token was issued are flagged. Default 3000 ms. */
  minFillMs?: number;
  /** Tokens older than this are flagged as expired. Default 2 hours. */
  maxAgeMs?: number;
  /** Allowed clock skew for tokens that appear to come from the future. Default 30 s. */
  clockSkewMs?: number;
}

export type TokenVerdict =
  | { ok: true; issuedAt: number; ageMs: number; nonce: string }
  | {
      ok: false;
      reason: "missing" | "malformed" | "invalid-signature" | "from-future" | "too-fast" | "expired";
      ageMs?: number;
    };

function getCrypto(): Crypto {
  const c = (globalThis as { crypto?: Crypto }).crypto;
  if (!c || !c.subtle) {
    throw new Error("form-spam-shield: Web Crypto (globalThis.crypto.subtle) is not available in this runtime.");
  }
  return c;
}

export function assertSecret(secret: unknown): asserts secret is string {
  if (typeof secret !== "string" || secret.length < MIN_SECRET_LENGTH) {
    throw new TypeError(
      `form-spam-shield: secret must be a string of at least ${MIN_SECRET_LENGTH} characters. ` +
        "Load it from an environment variable, for example process.env.FORM_SHIELD_SECRET.",
    );
  }
}

function importKey(secret: string): Promise<CryptoKey> {
  let key = keyCache.get(secret);
  if (!key) {
    key = getCrypto().subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, [
      "sign",
    ]);
    // Keep the cache bounded; in practice an app uses one or two secrets.
    if (keyCache.size > 16) keyCache.clear();
    keyCache.set(secret, key);
  }
  return key;
}

export function toBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromBase64Url(text: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) return null;
  const pad = text.length % 4 === 0 ? "" : "=".repeat(4 - (text.length % 4));
  try {
    const bin = atob(text.replace(/-/g, "+").replace(/_/g, "/") + pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

/** Constant-time comparison of two byte arrays. */
export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  let diff = a.length ^ b.length;
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i++) diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  return diff === 0;
}

async function sign(secret: string, payload: string): Promise<Uint8Array> {
  const key = await importKey(secret);
  const sig = await getCrypto().subtle.sign("HMAC", key, encoder.encode(payload));
  return new Uint8Array(sig);
}

/** Create a new signed token. `now` is ms since epoch (defaults to `Date.now()`). */
export async function createToken(secret: string, now: number = Date.now()): Promise<string> {
  assertSecret(secret);
  const nonceBytes = new Uint8Array(16);
  getCrypto().getRandomValues(nonceBytes);
  const payload = `${VERSION}.${Math.floor(now).toString(36)}.${toBase64Url(nonceBytes)}`;
  const sig = await sign(secret, payload);
  return `${payload}.${toBase64Url(sig)}`;
}

/** Verify signature and timing of a token. Never throws for bad input; returns a verdict. */
export async function verifyToken(
  token: unknown,
  secret: string,
  timing: TokenTiming = {},
  now: number = Date.now(),
): Promise<TokenVerdict> {
  assertSecret(secret);
  const minFillMs = timing.minFillMs ?? 3000;
  const maxAgeMs = timing.maxAgeMs ?? 2 * 60 * 60 * 1000;
  const clockSkewMs = timing.clockSkewMs ?? 30_000;

  if (typeof token !== "string" || token.trim() === "") return { ok: false, reason: "missing" };
  if (token.length > 256) return { ok: false, reason: "malformed" };
  const parts = token.trim().split(".");
  if (parts.length !== 4) return { ok: false, reason: "malformed" };
  const [version, tsPart, noncePart, sigPart] = parts as [string, string, string, string];
  if (version !== VERSION || !/^[0-9a-z]{1,12}$/.test(tsPart) || noncePart.length < 16) {
    return { ok: false, reason: "malformed" };
  }
  const given = fromBase64Url(sigPart);
  if (!given || given.length !== 32) return { ok: false, reason: "malformed" };

  const expected = await sign(secret, `${version}.${tsPart}.${noncePart}`);
  if (!timingSafeEqual(given, expected)) return { ok: false, reason: "invalid-signature" };

  const issuedAt = parseInt(tsPart, 36);
  const ageMs = now - issuedAt;
  if (ageMs < -clockSkewMs) return { ok: false, reason: "from-future", ageMs };
  if (ageMs < minFillMs) return { ok: false, reason: "too-fast", ageMs };
  if (ageMs > maxAgeMs) return { ok: false, reason: "expired", ageMs };
  return { ok: true, issuedAt, ageMs, nonce: noncePart };
}
