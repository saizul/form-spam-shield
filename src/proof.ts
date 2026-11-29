/**
 * JS proof: a value only a browser that actually ran the helper script (and saw a
 * real interaction) will submit. It is derived from the token, so it cannot be
 * copied from one page load to another.
 *
 * This is a cheap filter against bots that post raw HTML forms without running
 * JavaScript. It is not a secret: a bot author who reads this code can compute it.
 * That is why it is one signal among several, not a gate on its own.
 */

/** Default hidden field names. Change them per site to dodge bots that learn defaults. */
export const DEFAULT_FIELD_NAMES = {
  honeypot: "fss_website",
  token: "fss_token",
  proof: "fss_js",
} as const;

export interface FieldNames {
  honeypot: string;
  token: string;
  proof: string;
}

/** FNV-1a 32-bit hash as 8 hex chars. */
export function fnv1a32(input: string): string {
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(16).padStart(8, "0");
}

/** Compute the JS proof for a token. Used by both the browser helper and the server. */
export function computeJsProof(token: string): string {
  const reversed = token.split("").reverse().join("");
  return `p1-${fnv1a32(`fss:${reversed}`)}`;
}
