import { describe, expect, it } from "vitest";
import {
  DEFAULT_SPAM_KEYWORDS,
  countLinks,
  findKeywords,
  findMixedScriptWords,
  hasLinkMarkup,
  isGibberishWord,
  looksLikeGibberish,
  scriptRatios,
} from "../src/content.js";

describe("countLinks", () => {
  it("counts http, https and www links", () => {
    expect(countLinks("see https://a.com and http://b.org/x and www.c.net")).toBe(3);
  });
  it("counts an HTML anchor once", () => {
    expect(countLinks('<a href="https://a.com">a</a>')).toBe(1);
  });
  it("returns 0 for plain text", () => {
    expect(countLinks("no links here, just a.b")).toBe(0);
  });
});

describe("hasLinkMarkup", () => {
  it("detects BBCode", () => {
    expect(hasLinkMarkup("[url=https://x.com]cheap[/url]")).toBe(true);
    expect(hasLinkMarkup("[link]x[/link]")).toBe(true);
  });
  it("detects HTML anchors", () => {
    expect(hasLinkMarkup("<a href='x'>y</a>")).toBe(true);
  });
  it("ignores normal brackets", () => {
    expect(hasLinkMarkup("[note] see attached")).toBe(false);
  });
  it("is stable across repeated calls (no lastIndex leak)", () => {
    expect(hasLinkMarkup("[url]a[/url]")).toBe(true);
    expect(hasLinkMarkup("[url]a[/url]")).toBe(true);
  });
});

describe("findKeywords", () => {
  it("finds phrases case-insensitively", () => {
    expect(findKeywords("We offer SEO Services and BACKLINKS", DEFAULT_SPAM_KEYWORDS)).toEqual(["seo services", "backlinks"]);
  });
  it("respects word boundaries", () => {
    expect(findKeywords("I live in Escortia", ["escort"])).toEqual([]);
  });
  it("matches Bangla keywords on boundaries", () => {
    expect(findKeywords("এটা জুয়া খেলা", ["জুয়া"])).toEqual(["জুয়া"]);
  });
  it("deduplicates", () => {
    expect(findKeywords("casino casino", ["casino", "Casino"])).toEqual(["casino"]);
  });
});

describe("isGibberishWord", () => {
  it.each(["xkqzvbtr", "bcdfghjklm", "aSdFgHjK", "x7k2p9q4w1", "qwrtzpsdfg"])("flags %s", (w) => {
    expect(isGibberishWord(w)).toBe(true);
  });
  it.each(["hello", "website", "JavaScript", "McDonald", "iPhone", "rhythms", "strengths", "Dhaka", "Chittagong", "2026", "covid19", "B2B"])(
    "accepts %s",
    (w) => {
      expect(isGibberishWord(w)).toBe(false);
    },
  );
  it("never flags Bangla words", () => {
    for (const w of ["আমি", "বাংলাদেশ", "প্রতিষ্ঠান", "ক্ষ্ম্য"]) expect(isGibberishWord(w)).toBe(false);
  });
});

describe("looksLikeGibberish", () => {
  it("flags keyboard mashing", () => {
    expect(looksLikeGibberish("xkqzvbtr bcdfghjklm")).toBe(true);
  });
  it("flags a single random token message", () => {
    expect(looksLikeGibberish("aSdFgHjKlQ")).toBe(true);
  });
  it("accepts normal English with one odd word", () => {
    expect(looksLikeGibberish("Please call me about the project, my id is xkqzvbtr thanks a lot")).toBe(false);
  });
  it("ignores URLs and emails", () => {
    expect(looksLikeGibberish("Write to xkqzvbtr@qwrtzps.com or see https://bcdfgh.com/xkqzvbtr ok")).toBe(false);
  });
  it("accepts Bangla and Banglish text", () => {
    expect(looksLikeGibberish("আমি আপনার সার্ভিস সম্পর্কে জানতে চাই। ধন্যবাদ")).toBe(false);
    expect(looksLikeGibberish("ami apnar service niye jante chai, kalke call diben")).toBe(false);
  });
});

describe("scriptRatios / findMixedScriptWords", () => {
  it("measures Cyrillic share", () => {
    expect(scriptRatios("Привет мир").cyrillic).toBe(1);
  });
  it("measures CJK share", () => {
    expect(scriptRatios("你好世界 hi").cjk).toBeCloseTo(4 / 6);
  });
  it("Bangla counts as neither", () => {
    const r = scriptRatios("আমি বাংলায় লিখছি");
    expect(r.cyrillic).toBe(0);
    expect(r.cjk).toBe(0);
    expect(r.letters).toBeGreaterThan(0);
  });
  it("handles empty text", () => {
    expect(scriptRatios("123 !!")).toEqual({ letters: 0, cyrillic: 0, cjk: 0 });
  });
  it("finds Latin words with Cyrillic look-alikes", () => {
    expect(findMixedScriptWords("log in to pаypal now")).toEqual(["pаypal"]);
  });
  it("does not flag pure words or Bangla mixed sentences", () => {
    expect(findMixedScriptWords("Привет hello আমি ok")).toEqual([]);
  });
});
