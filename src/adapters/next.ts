/**
 * Next.js App Router route handlers (`app/api/contact/route.ts`).
 * Works on both the Node.js and Edge runtimes.
 */
import type { Shield } from "../shield.js";
import { checkRequest, spamResponse, type WebCheck, type WebCheckOptions } from "./web.js";

export { checkRequest, ipFromHeaders, readRequestFields, spamResponse, tokenResponse } from "./web.js";
export type { WebCheck, WebCheckOptions } from "./web.js";

export interface WithShieldOptions extends WebCheckOptions {
  /**
   * `"reject"` (default): spam gets `onSpam`'s response and the handler is not called.
   * `"flag"`: the handler is always called and decides using `check.result`.
   */
  mode?: "reject" | "flag";
  /** Build the response for blocked submissions. Default: 422 `{ "error": "submission_rejected" }`. */
  onSpam?: (check: WebCheck, request: Request) => Response | Promise<Response>;
}

/**
 * Wrap a route handler. The handler receives the parsed fields and the result as
 * a third argument; the original request body is still readable.
 *
 * ```ts
 * export const POST = withShield(shield, async (req, _ctx, { fields }) => {
 *   await sendMail(fields);
 *   return Response.json({ ok: true });
 * });
 * ```
 */
export function withShield<Ctx = unknown>(
  shield: Shield,
  handler: (request: Request, context: Ctx, check: WebCheck) => Response | Promise<Response>,
  options: WithShieldOptions = {},
): (request: Request, context: Ctx) => Promise<Response> {
  return async (request, context) => {
    const check = await checkRequest(shield, request, options);
    if (check.result.spam && options.mode !== "flag") {
      return options.onSpam ? options.onSpam(check, request) : spamResponse();
    }
    return handler(request, context, check);
  };
}
