import {
  DEFAULT_SPAM_KEYWORDS,
  countLinks,
  findKeywords,
  findMixedScriptWords,
  gibberishStats,
  hasLinkMarkup,
  scriptRatios,
} from "./content.js";
import { DEFAULT_DISPOSABLE_DOMAINS, checkMx, isDisposableDomain, isValidEmailSyntax, splitEmail } from "./email.js";
import { DEFAULT_FIELD_NAMES, computeJsProof, type FieldNames } from "./proof.js";
import { assertSecret, createToken, verifyToken, type TokenTiming } from "./token.js";
import type {
  CheckContext,
  CheckResult,
  FormFields,
  MxResolver,
  RateLimiter,
  Reason,
  ReasonCode,
} from "./types.js";

/** Default points per reason. Override any of them with `weights`. */
export const DEFAULT_WEIGHTS: Readonly<Record<ReasonCode, number>> = {
  "honeypot-filled": 10,
  "token-missing": 10,
  "token-malformed": 10,
  "token-invalid-signature": 10,
  "token-from-future": 10,
  "token-too-fast": 6,
  "token-expired": 4,
  "js-proof-missing": 3,
  "js-proof-invalid": 5,
  "too-many-links": 2,
  "bbcode-link": 5,
  "spam-keyword": 2,
  gibberish: 3,
  "random-name": 3,
  "mixed-script-word": 3,
  "script-cyrillic": 3,
  "script-cjk": 3,
  "email-missing": 2,
  "email-invalid": 4,
  "email-disposable": 4,
  "email-no-mx": 4,
  "email-mx-error": 0,
  "rate-limited": 10,
  "rate-limit-error": 0,
};

export interface ShieldOptions {
  /** HMAC secret for timestamp tokens, at least 16 characters. Read it from an env var. */
  secret: string;
  /** Score at or above which a submission is spam. Default 5. */
  threshold?: number;
  /** Hidden field names. Defaults: `fss_website`, `fss_token`, `fss_js`. */
  fieldNames?: Partial<FieldNames>;
  /** Token timing. Set `token: false` to disable token checks entirely. */
  token?: TokenTiming | false;
  /** Require the JS proof field. Default true. */
  jsProof?: boolean;
  /** Override default weights per reason. */
  weights?: Partial<Record<ReasonCode, number>>;
  /** Link rules. */
  links?: { /** Links allowed before scoring starts. Default 2. */ max?: number; /** Cap on link points. Default 6. */ cap?: number };
  /** Keyword rules. */
  keywords?: {
    /** Replace the built-in list. */
    list?: readonly string[];
    /** Add to the list (built-in or replaced). */
    extra?: readonly string[];
    /** Cap on keyword points. Default 6. */
    cap?: number;
  };
  /**
   * Script-mix rules. Each value is the minimum share of letters (0..1) in that
   * script before the rule fires, or `false` to turn it off. Defaults: 0.3 each.
   * Bengali and other scripts are never flagged.
   */
  scripts?: { cyrillic?: number | false; cjk?: number | false };
  /** Turn gibberish / random-string detection off. Default true. */
  gibberish?: boolean;
  /** Fields whose values are names (checked for random strings). Default `["name", "first_name", "last_name", "firstName", "lastName"]`. */
  nameFields?: readonly string[];
  /** Fields to analyse for content. Default: every string field except email and hidden fields. */
  contentFields?: readonly string[];
  /** Email rules, or `false` to skip email checks. */
  email?:
    | false
    | {
        /** Field name. Default `email`. */
        field?: string;
        /** Score a missing email. Default true. */
        required?: boolean;
        /** Check against the disposable list. Default true. */
        disposable?: boolean;
        /** Replace the built-in disposable list. */
        disposableDomains?: Iterable<string>;
        /** Add to the disposable list. */
        extraDisposableDomains?: Iterable<string>;
        /** Domains that always pass the disposable and MX checks. */
        allowDomains?: Iterable<string>;
        /** Inject an MX resolver to enable MX checks. Off when omitted. */
        mxResolver?: MxResolver;
        /** MX lookup timeout. Default 3000 ms. */
        mxTimeoutMs?: number;
      };
  /** Per-IP rate limit hook. Called once per check when `ctx.ip` is set. */
  rateLimit?: RateLimiter;
}

export interface IssuedToken {
  token: string;
  fieldNames: FieldNames;
}

export interface Shield {
  readonly fieldNames: FieldNames;
  readonly threshold: number;
  /** Create a fresh signed token for a form render. */
  issueToken(now?: number): Promise<string>;
  /** Same as `issueToken`, plus field names, ready to JSON-encode for the browser helper. */
  issue(now?: number): Promise<IssuedToken>;
  /** Score a submission. Never throws on bad input; hook errors are reported as reasons. */
  check(fields: FormFields, ctx?: CheckContext): Promise<CheckResult>;
}

const DEFAULT_NAME_FIELDS = ["name", "first_name", "last_name", "firstName", "lastName", "full_name", "fullName"];

function str(v: unknown): string | undefined {
  if (typeof v === "string") return v;
  if (Array.isArray(v) && typeof v[0] === "string") return v[0];
  return undefined;
}

function lowerSet(list: Iterable<string> | undefined): Set<string> {
  return new Set([...(list ?? [])].map((d) => d.trim().toLowerCase()).filter(Boolean));
}

/** Create a configured shield. Throws a `TypeError` for an unusable configuration. */
export function createShield(options: ShieldOptions): Shield {
  if (!options || typeof options !== "object") throw new TypeError("form-spam-shield: options object is required");
  assertSecret(options.secret);
  const secret = options.secret;
  const threshold = options.threshold ?? 5;
  if (!(threshold > 0)) throw new RangeError("form-spam-shield: threshold must be > 0");

  const fieldNames: FieldNames = { ...DEFAULT_FIELD_NAMES, ...options.fieldNames };
  const weights: Record<ReasonCode, number> = { ...DEFAULT_WEIGHTS, ...options.weights };
  const tokenTiming = options.token === false ? false : (options.token ?? {});
  const requireProof = options.jsProof !== false && tokenTiming !== false;
  const maxLinks = options.links?.max ?? 2;
  const linkCap = options.links?.cap ?? 6;
  const keywordList = [...(options.keywords?.list ?? DEFAULT_SPAM_KEYWORDS), ...(options.keywords?.extra ?? [])];
  const keywordCap = options.keywords?.cap ?? 6;
  const cyrillicRatio = options.scripts?.cyrillic === undefined ? 0.3 : options.scripts.cyrillic;
  const cjkRatio = options.scripts?.cjk === undefined ? 0.3 : options.scripts.cjk;
  const gibberishOn = options.gibberish !== false;
  const nameFields = options.nameFields ?? DEFAULT_NAME_FIELDS;

  const emailOpts = options.email === false ? false : (options.email ?? {});
  const emailField = emailOpts === false ? undefined : (emailOpts.field ?? "email");
  const disposableSet =
    emailOpts === false
      ? new Set<string>()
      : lowerSet([
          ...(emailOpts.disposableDomains ?? DEFAULT_DISPOSABLE_DOMAINS),
          ...(emailOpts.extraDisposableDomains ?? []),
        ]);
  const allowSet = emailOpts === false ? new Set<string>() : lowerSet(emailOpts.allowDomains);

  const hidden = new Set([fieldNames.honeypot, fieldNames.token, fieldNames.proof]);

  async function check(fields: FormFields, ctx: CheckContext = {}): Promise<CheckResult> {
    const now = ctx.now ?? Date.now();
    const reasons: Reason[] = [];
    const add = (code: ReasonCode, message: string, field?: string, weight = weights[code]) => {
      reasons.push(field === undefined ? { code, weight, message } : { code, weight, message, field });
    };
    const data: FormFields = fields && typeof fields === "object" ? fields : {};

    // 1. Honeypot
    const hp = str(data[fieldNames.honeypot]);
    if (hp !== undefined && hp.trim() !== "") add("honeypot-filled", "Hidden honeypot field was filled in", fieldNames.honeypot);

    // 2. Timestamp token + JS proof
    if (tokenTiming !== false) {
      const token = str(data[fieldNames.token]);
      const verdict = await verifyToken(token, secret, tokenTiming, now);
      if (!verdict.ok) {
        const map = {
          missing: ["token-missing", "Form token is missing"],
          malformed: ["token-malformed", "Form token is malformed"],
          "invalid-signature": ["token-invalid-signature", "Form token signature does not match"],
          "from-future": ["token-from-future", "Form token timestamp is in the future"],
          "too-fast": ["token-too-fast", `Form was submitted too fast (${verdict.ageMs ?? 0} ms)`],
          expired: ["token-expired", "Form token has expired"],
        } as const;
        const [code, msg] = map[verdict.reason];
        add(code, msg, fieldNames.token);
      }
      if (requireProof && token) {
        const proof = str(data[fieldNames.proof]);
        if (!proof) add("js-proof-missing", "JavaScript proof is missing", fieldNames.proof);
        else if (proof !== computeJsProof(token)) add("js-proof-invalid", "JavaScript proof does not match", fieldNames.proof);
      }
    }

    // 3. Content
    const contentKeys =
      options.contentFields ??
      Object.keys(data).filter((k) => !hidden.has(k) && k !== emailField && str(data[k]) !== undefined);
    const texts = contentKeys.map((k) => str(data[k]) ?? "").filter((t) => t !== "");
    const allText = texts.join("\n");

    if (allText) {
      const links = countLinks(allText);
      if (links > maxLinks) {
        add("too-many-links", `${links} links found (max ${maxLinks})`, undefined, Math.min(linkCap, (links - maxLinks) * weights["too-many-links"]));
      }
      if (hasLinkMarkup(allText)) add("bbcode-link", "BBCode or HTML link markup found");

      const kws = findKeywords(allText, keywordList);
      if (kws.length > 0) {
        add("spam-keyword", `Spam phrases: ${kws.join(", ")}`, undefined, Math.min(keywordCap, kws.length * weights["spam-keyword"]));
      }

      const mixed = findMixedScriptWords(allText);
      if (mixed.length > 0) add("mixed-script-word", `Words mixing Latin with Cyrillic/Greek letters: ${mixed.slice(0, 5).join(", ")}`);

      const ratios = scriptRatios(allText);
      if (cyrillicRatio !== false && ratios.letters > 0 && ratios.cyrillic >= cyrillicRatio && ratios.cyrillic > 0) {
        add("script-cyrillic", `${Math.round(ratios.cyrillic * 100)}% of letters are Cyrillic`);
      }
      if (cjkRatio !== false && ratios.letters > 0 && ratios.cjk >= cjkRatio && ratios.cjk > 0) {
        add("script-cjk", `${Math.round(ratios.cjk * 100)}% of letters are CJK`);
      }

      if (gibberishOn) {
        const nonName = contentKeys.filter((k) => !nameFields.includes(k)).map((k) => str(data[k]) ?? "");
        const stats = gibberishStats(nonName.join("\n"));
        const g = stats.gibberishWords.length;
        if (g > 0 && (g >= 2 || g / stats.latinWords >= 0.5)) {
          add("gibberish", `Random-looking text: ${stats.gibberishWords.slice(0, 5).join(", ")}`);
        }
      }
    }

    if (gibberishOn) {
      for (const nf of nameFields) {
        const v = str(data[nf]);
        if (!v) continue;
        const { gibberishWords } = gibberishStats(v);
        if (gibberishWords.length > 0) {
          add("random-name", `Name looks like a random string: ${gibberishWords[0]}`, nf);
          break;
        }
      }
    }

    // 4. Email (syntax, disposable)
    let mxDomain: string | undefined;
    if (emailOpts !== false && emailField) {
      const raw = str(data[emailField])?.trim();
      if (!raw) {
        if (emailOpts.required !== false) add("email-missing", "Email address is missing", emailField);
      } else if (!isValidEmailSyntax(raw)) {
        add("email-invalid", "Email address is not valid", emailField);
      } else {
        const domain = splitEmail(raw)?.domain ?? "";
        const allowed = allowSet.has(domain);
        if (!allowed && emailOpts.disposable !== false && isDisposableDomain(domain, disposableSet)) {
          add("email-disposable", `Disposable email domain: ${domain}`, emailField);
        } else if (!allowed && emailOpts.mxResolver) {
          mxDomain = domain;
        }
      }
    }

    // 5. Rate limit (always counted when an IP is known)
    if (options.rateLimit && ctx.ip) {
      try {
        const d = await options.rateLimit(ctx.ip);
        const allowed = typeof d === "boolean" ? d : d.allowed;
        if (!allowed) add("rate-limited", "Too many submissions from this IP");
      } catch (err) {
        add("rate-limit-error", `Rate limiter failed: ${err instanceof Error ? err.message : String(err)}`);
      }
    }

    // 6. MX last, and only if the submission is not already spam (saves a DNS round trip).
    const scoreSoFar = reasons.reduce((s, r) => s + r.weight, 0);
    if (mxDomain && emailOpts !== false && emailOpts.mxResolver && scoreSoFar < threshold) {
      const mx = await checkMx(mxDomain, emailOpts.mxResolver, emailOpts.mxTimeoutMs ?? 3000);
      if (mx.status === "none") add("email-no-mx", `Domain ${mxDomain} has no MX records`, emailField);
      else if (mx.status === "error") add("email-mx-error", `MX lookup failed: ${mx.error}`, emailField);
    }

    const score = reasons.reduce((s, r) => s + r.weight, 0);
    const spam = score >= threshold;
    return { ok: !spam, spam, score, threshold, reasons };
  }

  return {
    fieldNames,
    threshold,
    issueToken: (now?: number) => createToken(secret, now),
    issue: async (now?: number) => ({ token: await createToken(secret, now), fieldNames }),
    check,
  };
}
