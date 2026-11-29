export { createShield, DEFAULT_WEIGHTS } from "./shield.js";
export type { IssuedToken, Shield, ShieldOptions } from "./shield.js";

export { createToken, verifyToken, MIN_SECRET_LENGTH } from "./token.js";
export type { TokenTiming, TokenVerdict } from "./token.js";

export { computeJsProof, DEFAULT_FIELD_NAMES } from "./proof.js";
export type { FieldNames } from "./proof.js";

export {
  DEFAULT_SPAM_KEYWORDS,
  countLinks,
  findKeywords,
  findMixedScriptWords,
  gibberishStats,
  hasLinkMarkup,
  isGibberishWord,
  looksLikeGibberish,
  scriptRatios,
} from "./content.js";

export {
  DEFAULT_DISPOSABLE_DOMAINS,
  checkMx,
  isDisposableDomain,
  isValidEmailSyntax,
  nodeMxResolver,
} from "./email.js";
export type { DnsPromisesLike, MxVerdict } from "./email.js";

export { memoryRateLimiter } from "./rate-limit.js";
export type { MemoryRateLimiterOptions } from "./rate-limit.js";

export type {
  CheckContext,
  CheckResult,
  FormFields,
  MxResolver,
  RateLimitDecision,
  RateLimiter,
  Reason,
  ReasonCode,
} from "./types.js";
