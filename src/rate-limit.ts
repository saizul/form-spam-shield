import type { RateLimitDecision, RateLimiter } from "./types.js";

export interface MemoryRateLimiterOptions {
  /** Submissions allowed per IP per window. Default 5. */
  limit?: number;
  /** Window length in ms. Default 10 minutes. */
  windowMs?: number;
  /** Maximum number of tracked IPs before the oldest are evicted. Default 10 000. */
  maxKeys?: number;
  /** Clock override for tests. */
  now?: () => number;
}

/**
 * Fixed-window, in-process rate limiter. Good for a single server or for local
 * development. For several instances or serverless, implement {@link RateLimiter}
 * on top of Redis, Upstash, Cloudflare KV / Durable Objects or your database.
 */
export function memoryRateLimiter(options: MemoryRateLimiterOptions = {}): RateLimiter & { reset(): void } {
  const limit = options.limit ?? 5;
  const windowMs = options.windowMs ?? 10 * 60 * 1000;
  const maxKeys = options.maxKeys ?? 10_000;
  const now = options.now ?? Date.now;
  if (!Number.isInteger(limit) || limit < 1) throw new RangeError("memoryRateLimiter: limit must be a positive integer");
  if (!(windowMs > 0)) throw new RangeError("memoryRateLimiter: windowMs must be > 0");

  const hits = new Map<string, { start: number; count: number }>();

  const fn = (ip: string): RateLimitDecision => {
    const t = now();
    let entry = hits.get(ip);
    if (!entry || t - entry.start >= windowMs) {
      entry = { start: t, count: 0 };
      hits.delete(ip);
      hits.set(ip, entry);
      if (hits.size > maxKeys) {
        const oldest = hits.keys().next().value;
        if (oldest !== undefined) hits.delete(oldest);
      }
    }
    entry.count++;
    if (entry.count > limit) return { allowed: false, retryAfterMs: entry.start + windowMs - t };
    return { allowed: true };
  };
  return Object.assign(fn, { reset: () => hits.clear() });
}
