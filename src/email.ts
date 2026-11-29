import type { MxResolver } from "./types.js";

/**
 * A small built-in list of well-known disposable / throwaway mailbox domains.
 * It is deliberately short. For broad coverage pass a larger list via
 * `email.disposableDomains`, for example from the community-maintained
 * `disposable-email-domains` project.
 */
export const DEFAULT_DISPOSABLE_DOMAINS: readonly string[] = [
  "10minutemail.com",
  "10minutemail.net",
  "20minutemail.com",
  "33mail.com",
  "anonbox.net",
  "burnermail.io",
  "discard.email",
  "dispostable.com",
  "emailondeck.com",
  "fakeinbox.com",
  "getairmail.com",
  "getnada.com",
  "guerrillamail.biz",
  "guerrillamail.com",
  "guerrillamail.de",
  "guerrillamail.net",
  "guerrillamail.org",
  "guerrillamailblock.com",
  "harakirimail.com",
  "inboxkitten.com",
  "mail-temp.com",
  "maildrop.cc",
  "mailinator.com",
  "mailinator.net",
  "mailnesia.com",
  "mintemail.com",
  "mohmal.com",
  "mytemp.email",
  "nada.email",
  "sharklasers.com",
  "spam4.me",
  "spambox.us",
  "spamgourmet.com",
  "temp-mail.io",
  "temp-mail.org",
  "tempail.com",
  "tempmail.dev",
  "tempmailo.com",
  "tempr.email",
  "throwawaymail.com",
  "trashmail.com",
  "trashmail.de",
  "trashmail.net",
  "yopmail.com",
  "yopmail.fr",
  "yopmail.net",
];

const LOCAL_RE = /^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$/;
const ASCII_LABEL_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
const UNICODE_LABEL_RE = /^[\p{L}\p{M}\p{N}](?:[\p{L}\p{M}\p{N}-]*[\p{L}\p{M}\p{N}])?$/u;
const TLD_RE = /^(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{1,59}|[\p{L}\p{M}]{2,63})$/u;

/** Split an address into local part and lower-cased domain, or null. */
export function splitEmail(email: string): { local: string; domain: string } | null {
  const at = email.lastIndexOf("@");
  if (at <= 0 || at === email.length - 1) return null;
  return { local: email.slice(0, at), domain: email.slice(at + 1).toLowerCase() };
}

/**
 * Practical syntax check for addresses people type into contact forms.
 * Rejects quoted local parts, IP-literal domains and single-label domains, which
 * are valid per RFC 5321 but almost never seen from real visitors.
 */
export function isValidEmailSyntax(email: unknown): email is string {
  if (typeof email !== "string") return false;
  if (email.length > 254 || /\s/.test(email)) return false;
  const parts = splitEmail(email);
  if (!parts) return false;
  const { local, domain } = parts;
  if (local.length > 64 || !LOCAL_RE.test(local)) return false;
  const labels = domain.split(".");
  if (labels.length < 2) return false;
  for (const label of labels) {
    if (label.length === 0 || label.length > 63) return false;
    if (!ASCII_LABEL_RE.test(label) && !UNICODE_LABEL_RE.test(label)) return false;
  }
  return TLD_RE.test(labels[labels.length - 1] ?? "");
}

/** True when `domain` or any parent domain is in the list. `a.b.mailinator.com` matches `mailinator.com`. */
export function isDisposableDomain(domain: string, list: Iterable<string> = DEFAULT_DISPOSABLE_DOMAINS): boolean {
  const set = list instanceof Set ? (list as Set<string>) : new Set([...list].map((d) => d.toLowerCase()));
  const labels = domain.toLowerCase().replace(/\.$/, "").split(".");
  for (let i = 0; i < labels.length - 1; i++) {
    if (set.has(labels.slice(i).join("."))) return true;
  }
  return false;
}

export type MxVerdict = { status: "ok"; hosts: string[] } | { status: "none" } | { status: "error"; error: string };

/** Look up MX records with a timeout. Never throws. */
export async function checkMx(domain: string, resolver: MxResolver, timeoutMs = 3000): Promise<MxVerdict> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error(`MX lookup timed out after ${timeoutMs} ms`)), timeoutMs);
    });
    const hosts = await Promise.race([resolver(domain), timeout]);
    const clean = (hosts ?? []).filter((h) => typeof h === "string" && h !== "" && h !== ".");
    return clean.length > 0 ? { status: "ok", hosts: clean } : { status: "none" };
  } catch (err) {
    return { status: "error", error: err instanceof Error ? err.message : String(err) };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/** Minimal shape of Node's `dns.promises` (or `node:dns/promises`) used by {@link nodeMxResolver}. */
export interface DnsPromisesLike {
  resolveMx(hostname: string): Promise<Array<{ exchange: string; priority: number }>>;
}

/**
 * Wrap Node's `dns.promises` as an {@link MxResolver}. "No such domain" and
 * "no MX records" become an empty list; other DNS errors are re-thrown so they
 * are reported as lookup errors, not as missing MX.
 *
 * ```ts
 * import dns from "node:dns/promises";
 * const resolver = nodeMxResolver(dns);
 * ```
 */
export function nodeMxResolver(dns: DnsPromisesLike): MxResolver {
  return async (domain) => {
    try {
      const records = await dns.resolveMx(domain);
      return records.sort((a, b) => a.priority - b.priority).map((r) => r.exchange);
    } catch (err) {
      const code = (err as { code?: string } | null)?.code;
      if (code === "ENOTFOUND" || code === "ENODATA") return [];
      throw err;
    }
  };
}
