/**
 * Helpers for any runtime with the standard Fetch API `Request` / `Response`:
 * Next.js route handlers, Hono, Cloudflare Workers, Deno, Bun.
 */
import type { Shield } from "../shield.js";
import type { CheckResult, FormFields } from "../types.js";

export interface WebCheckOptions {
  /** Return the client IP. Default: {@link ipFromHeaders}. */
  getIp?: (request: Request) => string | undefined;
  /** Clone the request before reading the body so the handler can read it again. Default true. */
  clone?: boolean;
  /** Maximum body size in bytes. Larger bodies are not parsed and score as empty. Default 100 KB. */
  maxBodyBytes?: number;
}

export interface WebCheck {
  result: CheckResult;
  fields: FormFields;
}

/**
 * Read the client IP from common proxy headers: `cf-connecting-ip`, `x-real-ip`,
 * then the first entry of `x-forwarded-for`. These headers can be forged by the
 * client unless your platform (Vercel, Cloudflare, a reverse proxy) overwrites
 * them. If yours does not, pass your own `getIp`.
 */
export function ipFromHeaders(headers: Headers): string | undefined {
  const cf = headers.get("cf-connecting-ip")?.trim();
  if (cf) return cf;
  const real = headers.get("x-real-ip")?.trim();
  if (real) return real;
  const fwd = headers.get("x-forwarded-for");
  const first = fwd?.split(",")[0]?.trim();
  return first || undefined;
}

/**
 * Parse a request body into plain fields. Supports JSON, URL-encoded and
 * multipart form data (file parts are skipped). Unknown or broken bodies give `{}`.
 */
export async function readRequestFields(request: Request, options: WebCheckOptions = {}): Promise<FormFields> {
  const req = options.clone === false ? request : request.clone();
  const max = options.maxBodyBytes ?? 100_000;
  const declared = Number(req.headers.get("content-length") ?? "0");
  if (declared > max) return {};
  const type = (req.headers.get("content-type") ?? "").toLowerCase();
  try {
    if (type.includes("application/json")) {
      const text = await req.text();
      if (text.length > max) return {};
      const parsed: unknown = JSON.parse(text);
      return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as FormFields) : {};
    }
    if (type.includes("application/x-www-form-urlencoded")) {
      const text = await req.text();
      if (text.length > max) return {};
      return Object.fromEntries(new URLSearchParams(text));
    }
    if (type.includes("multipart/form-data")) {
      const form = await req.formData();
      const out: FormFields = {};
      form.forEach((value, key) => {
        if (typeof value === "string" && !(key in out)) out[key] = value;
      });
      return out;
    }
  } catch {
    return {};
  }
  return {};
}

/** Read the body and run the shield. */
export async function checkRequest(shield: Shield, request: Request, options: WebCheckOptions = {}): Promise<WebCheck> {
  const fields = await readRequestFields(request, options);
  const ip = (options.getIp ?? ((r: Request) => ipFromHeaders(r.headers)))(request);
  const result = await shield.check(fields, ip ? { ip } : {});
  return { result, fields };
}

/** A JSON `Response` with a fresh token and the field names, for the browser helper's `tokenUrl`. */
export async function tokenResponse(shield: Shield): Promise<Response> {
  const body = await shield.issue();
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
}

/** The default response sent to blocked submissions. Reasons are not exposed to the client. */
export function spamResponse(status = 422): Response {
  return new Response(JSON.stringify({ error: "submission_rejected" }), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}
