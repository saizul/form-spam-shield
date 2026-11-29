/**
 * Content heuristics: link counting, spam keywords, gibberish detection and
 * script-mix rules. All functions are pure and synchronous.
 *
 * Bangla (Bengali script) text is never scored by the gibberish, random-name or
 * script rules: only Latin-script words are checked for "randomness", and the
 * script rules only look at Cyrillic and CJK.
 */

/** Built-in spam phrases. Matched case-insensitively on word boundaries. */
export const DEFAULT_SPAM_KEYWORDS: readonly string[] = [
  "seo services",
  "seo service",
  "backlinks",
  "first page of google",
  "rank your website",
  "increase your traffic",
  "website traffic",
  "guest post",
  "lead generation",
  "casino",
  "viagra",
  "cialis",
  "crypto investment",
  "bitcoin investment",
  "forex signals",
  "binary options",
  "escort",
  "porn",
  "adult dating",
  "payday loan",
  "make money online",
  "earn money from home",
  "click here",
  "100% guaranteed",
  "risk-free",
  "limited time offer",
  "act now",
  "unsubscribe",
];

const URL_RE = /\bhttps?:\/\/[^\s<>"']+|\bwww\.[^\s<>"']+/gi;
const HTML_LINK_RE = /<a\s[^>]*href\s*=/gi;
const BBCODE_RE = /\[(?:url|link)(?:=[^\]]*)?\]/gi;
const EMAIL_RE = /[^\s@<>()]+@[^\s@<>()]+\.[^\s@<>()]+/g;

const LATIN_WORD_RE = /^[\p{Script=Latin}\p{N}]+$/u;
const TOKEN_RE = /[\p{L}\p{M}\p{N}]+/gu;
const LETTER_RE = /\p{L}/gu;
const CYRILLIC_RE = /\p{Script=Cyrillic}/gu;
const CJK_RE = /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}]/gu;
const LATIN_LETTER_RE = /\p{Script=Latin}/u;
const CONFUSABLE_SCRIPT_RE = /[\p{Script=Cyrillic}\p{Script=Greek}]/u;

/** Count links: http(s) URLs, `www.` hosts and HTML anchors. */
export function countLinks(text: string): number {
  const urls = text.match(URL_RE)?.length ?? 0;
  const anchors = text.match(HTML_LINK_RE)?.length ?? 0;
  // An <a href="https://..."> is counted once, not twice.
  return Math.max(urls, anchors);
}

/** True when the text contains BBCode `[url]` / `[link]` tags or HTML `<a href>` markup. */
export function hasLinkMarkup(text: string): boolean {
  BBCODE_RE.lastIndex = 0;
  HTML_LINK_RE.lastIndex = 0;
  return BBCODE_RE.test(text) || HTML_LINK_RE.test(text);
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Return the distinct keywords (from `keywords`) found in `text`. */
export function findKeywords(text: string, keywords: readonly string[]): string[] {
  const found: string[] = [];
  const lower = text.toLowerCase();
  for (const raw of keywords) {
    const kw = raw.trim().toLowerCase();
    if (!kw) continue;
    const re = new RegExp(`(?<![\\p{L}\\p{M}\\p{N}])${escapeRegExp(kw)}(?![\\p{L}\\p{M}\\p{N}])`, "u");
    if (re.test(lower) && !found.includes(kw)) found.push(kw);
  }
  return found;
}

/** Remove URLs and email addresses so they do not count as words. */
export function stripUrlsAndEmails(text: string): string {
  return text.replace(URL_RE, " ").replace(EMAIL_RE, " ");
}

/** Split text into word tokens (letters, combining marks and digits). */
export function tokenize(text: string): string[] {
  return text.match(TOKEN_RE) ?? [];
}

const VOWELS = new Set("aeiouyàáâãäåæèéêëìíîïòóôõöøùúûüýÿœ".split(""));

function isVowel(ch: string): boolean {
  return VOWELS.has(ch.toLowerCase());
}

/**
 * Heuristic check for a random-looking Latin token such as `xkqzvbtr`, `aSdFgHjK`
 * or `x7k2p9q4w1`. Non-Latin tokens (Bangla, Arabic, Cyrillic, CJK, ...) always
 * return false.
 */
export function isGibberishWord(word: string): boolean {
  if (!LATIN_WORD_RE.test(word)) return false;
  const letters = word.replace(/\p{N}/gu, "");
  const digits = word.length - letters.length;

  // Mixed letters and digits, alternating a lot: "x7k2p9q4w1", "a1b2c3d4".
  if (word.length >= 8 && digits >= 2 && letters.length >= 2) {
    let switches = 0;
    for (let i = 1; i < word.length; i++) {
      const prevDigit = /\p{N}/u.test(word[i - 1] ?? "");
      const curDigit = /\p{N}/u.test(word[i] ?? "");
      if (prevDigit !== curDigit) switches++;
    }
    if (switches >= 4) return true;
  }

  if (letters.length < 6) return false;

  // Random capitalisation: "aSdFgHjK". CamelCase words like "JavaScript" have 1 switch.
  let caseSwitches = 0;
  for (let i = 1; i < letters.length; i++) {
    const prev = letters[i - 1] ?? "";
    const cur = letters[i] ?? "";
    if (prev === prev.toLowerCase() && cur !== cur.toLowerCase()) caseSwitches++;
  }
  if (caseSwitches >= 3) return true;

  let vowels = 0;
  let run = 0;
  let maxRun = 0;
  for (const ch of letters) {
    if (isVowel(ch)) {
      vowels++;
      run = 0;
    } else {
      run++;
      if (run > maxRun) maxRun = run;
    }
  }
  // No vowels at all, or almost none in a long word. Real words like "rhythms" or
  // "strengths" sit around 0.11-0.15, so the bar is deliberately low.
  if (vowels === 0) return true;
  if (letters.length >= 10 && vowels / letters.length < 0.1) return true;
  if (maxRun >= 7) return true;
  return false;
}

/** Gibberish summary for a block of text. */
export function gibberishStats(text: string): { latinWords: number; gibberishWords: string[] } {
  const tokens = tokenize(stripUrlsAndEmails(text));
  let latinWords = 0;
  const gibberishWords: string[] = [];
  for (const t of tokens) {
    if (!LATIN_WORD_RE.test(t) || !LATIN_LETTER_RE.test(t)) continue;
    latinWords++;
    if (isGibberishWord(t)) gibberishWords.push(t);
  }
  return { latinWords, gibberishWords };
}

/** True when the text looks like random keyboard mashing rather than language. */
export function looksLikeGibberish(text: string): boolean {
  const { latinWords, gibberishWords } = gibberishStats(text);
  if (gibberishWords.length === 0) return false;
  return gibberishWords.length >= 2 || gibberishWords.length / latinWords >= 0.5;
}

/** Share of letters in `text` that belong to Cyrillic and to CJK scripts. */
export function scriptRatios(text: string): { letters: number; cyrillic: number; cjk: number } {
  const letters = text.match(LETTER_RE)?.length ?? 0;
  if (letters === 0) return { letters: 0, cyrillic: 0, cjk: 0 };
  const cyr = text.match(CYRILLIC_RE)?.length ?? 0;
  const cjk = text.match(CJK_RE)?.length ?? 0;
  return { letters, cyrillic: cyr / letters, cjk: cjk / letters };
}

/**
 * Words that mix Latin letters with Cyrillic or Greek look-alikes, for example
 * "pаypal" with a Cyrillic "а". This is a classic filter-evasion trick.
 */
export function findMixedScriptWords(text: string): string[] {
  const out: string[] = [];
  for (const t of tokenize(text)) {
    if (LATIN_LETTER_RE.test(t) && CONFUSABLE_SCRIPT_RE.test(t)) out.push(t);
  }
  return out;
}
