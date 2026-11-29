/**
 * Express (4 and 5) middleware. Mount a body parser first:
 * `app.use(express.urlencoded({ extended: false }))` and/or `app.use(express.json())`.
 */
import type { Shield } from "../shield.js";
import type { CheckResult, FormFields } from "../types.js";

/** The subset of Express' request this middleware uses. */
export interface ExpressLikeRequest {
  body?: unknown;
  ip?: string;
  socket?: { remoteAddress?: string };
  spamCheck?: CheckResult;
}

/** The subset of Express' response this middleware uses. */
export interface ExpressLikeResponse {
  status(code: number): ExpressLikeResponse;
  json(body: unknown): unknown;
  set?(field: string, value: string): unknown;
}

export type NextFn = (err?: unknown) => void;

export interface ExpressShieldOptions {
  /** `"reject"` (default) answers spam with `onSpam`; `"flag"` always calls `next()`. */
  mode?: "reject" | "flag";
  /** Client IP. Default `req.ip` (respects Express' `trust proxy` setting), then the socket address. */
  getIp?: (req: ExpressLikeRequest) => string | undefined;
  /** Custom spam response. Default: 422 `{ "error": "submission_rejected" }`. */
  onSpam?: (req: ExpressLikeRequest, res: ExpressLikeResponse, result: CheckResult) => void;
}

/**
 * Express middleware that scores `req.body` and stores the result on `req.spamCheck`.
 *
 * ```ts
 * app.post("/contact", express.urlencoded({ extended: false }), shieldMiddleware(shield), handler);
 * ```
 */
export function shieldMiddleware(shield: Shield, options: ExpressShieldOptions = {}) {
  return (req: ExpressLikeRequest, res: ExpressLikeResponse, next: NextFn): void => {
    const body = req.body && typeof req.body === "object" ? (req.body as FormFields) : {};
    const ip = options.getIp ? options.getIp(req) : (req.ip ?? req.socket?.remoteAddress);
    shield
      .check(body, ip ? { ip } : {})
      .then((result) => {
        req.spamCheck = result;
        if (result.spam && options.mode !== "flag") {
          if (options.onSpam) options.onSpam(req, res, result);
          else res.status(422).json({ error: "submission_rejected" });
          return;
        }
        next();
      })
      .catch(next);
  };
}

/** GET handler returning `{ token, fieldNames }` with `Cache-Control: no-store`. */
export function tokenHandler(shield: Shield) {
  return (_req: unknown, res: ExpressLikeResponse, next: NextFn): void => {
    shield
      .issue()
      .then((body) => {
        res.set?.("Cache-Control", "no-store");
        res.status(200).json(body);
      })
      .catch(next);
  };
}
