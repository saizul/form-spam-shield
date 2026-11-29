/**
 * Hono middleware. Runs anywhere Hono runs (Cloudflare Workers, Deno, Bun,
 * Node.js, Vercel Edge) because it only uses Web Crypto and the Fetch API.
 */
import type { Shield } from "../shield.js";
import { checkRequest, spamResponse, type WebCheck, type WebCheckOptions } from "./web.js";

export { checkRequest, ipFromHeaders, readRequestFields, spamResponse, tokenResponse } from "./web.js";
export type { WebCheck, WebCheckOptions } from "./web.js";

/** The subset of Hono's `Context` this middleware uses. */
export interface HonoLikeContext {
  req: { raw: Request };
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  set: (key: any, value: any) => void;
}

export interface HonoShieldOptions extends WebCheckOptions {
  /** `"reject"` (default) or `"flag"` (always call `next()`). */
  mode?: "reject" | "flag";
  /** Context variable name for the result. Default `spamCheck`. */
  variable?: string;
  /** Build the response for blocked submissions. Default: 422 JSON. */
  onSpam?: (check: WebCheck, c: HonoLikeContext) => Response | Promise<Response>;
}

/**
 * ```ts
 * app.post("/contact", shieldMiddleware(shield), (c) => {
 *   const { result, fields } = c.get("spamCheck");
 *   return c.json({ ok: true });
 * });
 * ```
 */
export function shieldMiddleware(shield: Shield, options: HonoShieldOptions = {}) {
  const variable = options.variable ?? "spamCheck";
  return async (c: HonoLikeContext, next: () => Promise<void>): Promise<Response | void> => {
    const check = await checkRequest(shield, c.req.raw, options);
    c.set(variable, check);
    if (check.result.spam && options.mode !== "flag") {
      return options.onSpam ? options.onSpam(check, c) : spamResponse();
    }
    await next();
  };
}
