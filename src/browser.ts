/**
 * Tiny browser helper: adds the honeypot, token and JS-proof fields to a form.
 * No dependencies, about 2.5 KB minified.
 *
 * ```ts
 * import { protectForm } from "form-spam-shield/browser";
 * protectForm(document.querySelector("form")!, { tokenUrl: "/api/form-token" });
 * ```
 */
import { DEFAULT_FIELD_NAMES, computeJsProof, type FieldNames } from "./proof.js";

export { computeJsProof, DEFAULT_FIELD_NAMES } from "./proof.js";
export type { FieldNames } from "./proof.js";

export interface ProtectFormOptions {
  /** A token rendered by the server. Use this or `tokenUrl`. */
  token?: string;
  /** URL that returns `{ token, fieldNames? }` as JSON (see `tokenResponse` / `tokenHandler`). */
  tokenUrl?: string;
  /** Hidden field names; must match the server. Overridden by `fieldNames` from `tokenUrl`. */
  fieldNames?: Partial<FieldNames>;
  /** Custom fetch (tests, or to add headers). Default `globalThis.fetch`. */
  fetch?: typeof fetch;
}

export interface ProtectedForm {
  /** Fetch or set a new token, for example after a failed submit. */
  refresh(token?: string): Promise<void>;
  /** Remove the added fields and listeners. */
  destroy(): void;
}

const INTERACTION_EVENTS = ["pointerdown", "keydown", "touchstart", "focusin", "submit"] as const;

function hiddenInput(doc: Document, name: string): HTMLInputElement {
  const input = doc.createElement("input");
  input.type = "hidden";
  input.name = name;
  return input;
}

/** Add the hidden fields to `form`. Resolves once a token is in place. */
export async function protectForm(form: HTMLFormElement, options: ProtectFormOptions = {}): Promise<ProtectedForm> {
  if (!form || typeof form.appendChild !== "function") throw new TypeError("protectForm: a form element is required");
  if (!options.token && !options.tokenUrl) throw new TypeError("protectForm: pass `token` or `tokenUrl`");

  const doc = form.ownerDocument;
  let names: FieldNames = { ...DEFAULT_FIELD_NAMES, ...options.fieldNames };
  const doFetch = options.fetch ?? globalThis.fetch?.bind(globalThis);

  // Honeypot: visually hidden, skipped by keyboard and screen readers, ignored by autofill.
  const trap = doc.createElement("div");
  trap.setAttribute("aria-hidden", "true");
  trap.style.cssText = "position:absolute!important;left:-10000px!important;top:auto;width:1px;height:1px;overflow:hidden";
  const label = doc.createElement("label");
  label.textContent = "Leave this field empty";
  const honeypot = doc.createElement("input");
  honeypot.type = "text";
  honeypot.tabIndex = -1;
  honeypot.autocomplete = "off";
  label.appendChild(honeypot);
  trap.appendChild(label);

  const tokenInput = hiddenInput(doc, names.token);
  const proofInput = hiddenInput(doc, names.proof);
  form.append(trap, tokenInput, proofInput);

  let interacted = false;
  const applyNames = () => {
    honeypot.name = names.honeypot;
    tokenInput.name = names.token;
    proofInput.name = names.proof;
  };
  const applyProof = () => {
    proofInput.value = interacted && tokenInput.value ? computeJsProof(tokenInput.value) : "";
  };
  const onInteract = () => {
    interacted = true;
    applyProof();
  };
  for (const ev of INTERACTION_EVENTS) form.addEventListener(ev, onInteract, true);

  const refresh = async (token?: string) => {
    let next = token;
    if (!next && options.tokenUrl) {
      if (!doFetch) throw new Error("protectForm: fetch is not available; pass `token` instead");
      const res = await doFetch(options.tokenUrl, { credentials: "same-origin", cache: "no-store" });
      if (!res.ok) throw new Error(`protectForm: token request failed with HTTP ${res.status}`);
      const body = (await res.json()) as { token?: unknown; fieldNames?: Partial<FieldNames> };
      if (typeof body.token !== "string") throw new Error("protectForm: token response has no `token` string");
      next = body.token;
      if (body.fieldNames) names = { ...names, ...body.fieldNames };
    }
    if (!next) throw new Error("protectForm: no token available");
    applyNames();
    tokenInput.value = next;
    applyProof();
  };

  applyNames();
  await refresh(options.token);

  return {
    refresh,
    destroy() {
      for (const ev of INTERACTION_EVENTS) form.removeEventListener(ev, onInteract, true);
      trap.remove();
      tokenInput.remove();
      proofInput.remove();
    },
  };
}
