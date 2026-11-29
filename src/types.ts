/** Machine-readable codes for every signal the shield can raise. */
export type ReasonCode =
  | "honeypot-filled"
  | "token-missing"
  | "token-malformed"
  | "token-invalid-signature"
  | "token-from-future"
  | "token-too-fast"
  | "token-expired"
  | "js-proof-missing"
  | "js-proof-invalid"
  | "too-many-links"
  | "bbcode-link"
  | "spam-keyword"
  | "gibberish"
  | "random-name"
  | "mixed-script-word"
  | "script-cyrillic"
  | "script-cjk"
  | "email-missing"
  | "email-invalid"
  | "email-disposable"
  | "email-no-mx"
  | "email-mx-error"
  | "rate-limited"
  | "rate-limit-error";

/** One reason that contributed to the score. */
export interface Reason {
  code: ReasonCode;
  /** Points this reason added to the total score. Can be 0 for informational reasons. */
  weight: number;
  /** Human-readable explanation, safe to log (never contains secrets). */
  message: string;
  /** Form field the reason refers to, when relevant. */
  field?: string;
}

/** Result of checking one submission. */
export interface CheckResult {
  /** `true` when the score is below the threshold. */
  ok: boolean;
  /** `true` when the score is at or above the threshold. Same as `!ok`. */
  spam: boolean;
  score: number;
  threshold: number;
  reasons: Reason[];
}

/** Submitted form values. Non-string values are ignored by the content checks. */
export type FormFields = Record<string, unknown>;

/** Per-request context passed to `check`. */
export interface CheckContext {
  /** Client IP, used by the rate-limit hook. */
  ip?: string;
  /** Override the clock (ms since epoch). Mostly for tests. */
  now?: number;
}

/** Result returned by a rate limiter. */
export interface RateLimitDecision {
  allowed: boolean;
  /** Optional: milliseconds until the client may retry. */
  retryAfterMs?: number;
}

/** Any function that decides whether an IP may submit right now. */
export type RateLimiter = (ip: string) => RateLimitDecision | boolean | Promise<RateLimitDecision | boolean>;

/**
 * Returns MX hostnames for a domain. Throw or reject on lookup failure.
 * In Node.js: `async (d) => (await dns.promises.resolveMx(d)).map((r) => r.exchange)`.
 */
export type MxResolver = (domain: string) => Promise<string[]>;
