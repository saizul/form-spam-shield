import { describe, expect, it, vi } from "vitest";
import { computeJsProof } from "../src/proof.js";
import { createShield } from "../src/shield.js";
import { LATER, SECRET, T0, legit, makeShield } from "./helpers.js";

const codes = (r: { reasons: { code: string }[] }) => r.reasons.map((x) => x.code);

describe("createShield", () => {
  it("rejects missing or short secrets", () => {
    expect(() => createShield({ secret: "short" })).toThrow(TypeError);
    // @ts-expect-error testing runtime validation
    expect(() => createShield(undefined)).toThrow(TypeError);
  });
  it("rejects a non-positive threshold", () => {
    expect(() => createShield({ secret: SECRET, threshold: 0 })).toThrow(RangeError);
  });
  it("exposes field names and issue()", async () => {
    const s = makeShield({ fieldNames: { honeypot: "company_site" } });
    const issued = await s.issue(T0);
    expect(issued.fieldNames).toEqual({ honeypot: "company_site", token: "fss_token", proof: "fss_js" });
    expect(issued.token).toMatch(/^v1\./);
  });
});

describe("check: legitimate submissions", () => {
  it("passes a normal English message", async () => {
    const s = makeShield();
    const r = await s.check(await legit(s), { now: LATER });
    expect(r).toMatchObject({ ok: true, spam: false, score: 0, threshold: 5, reasons: [] });
  });

  it("passes a Bangla message with a Bangla name", async () => {
    const s = makeShield();
    const fields = await legit(s, {
      name: "মোঃ রহিম উদ্দিন",
      message: "আসসালামু আলাইকুম, আমি আপনার ওয়েবসাইট ডিজাইন সার্ভিস সম্পর্কে জানতে চাই। দয়া করে যোগাযোগ করবেন।",
    });
    const r = await s.check(fields, { now: LATER });
    expect(r.score).toBe(0);
    expect(r.ok).toBe(true);
  });

  it("passes mixed Bangla + English with one link", async () => {
    const s = makeShield();
    const fields = await legit(s, { message: "ভাই, আমার site টা দেখেন https://example.com.bd , price কত হবে?" });
    expect((await s.check(fields, { now: LATER })).ok).toBe(true);
  });
});

describe("check: bot signals", () => {
  it("blocks a filled honeypot", async () => {
    const s = makeShield();
    const r = await s.check(await legit(s, { fss_website: "http://spam.example" }), { now: LATER });
    expect(r.spam).toBe(true);
    expect(codes(r)).toContain("honeypot-filled");
    expect(r.reasons[0]).toMatchObject({ field: "fss_website", weight: 10 });
  });

  it("ignores a whitespace-only honeypot", async () => {
    const s = makeShield();
    expect((await s.check(await legit(s, { fss_website: "  " }), { now: LATER })).ok).toBe(true);
  });

  it("blocks a missing token", async () => {
    const s = makeShield();
    const r = await s.check({ name: "A", email: "a@example.com", message: "hi" }, { now: LATER });
    expect(codes(r)).toEqual(["token-missing"]);
    expect(r.spam).toBe(true);
  });

  it("blocks a forged token", async () => {
    const s = makeShield();
    const other = createShield({ secret: SECRET + "x" });
    const token = await other.issueToken(T0);
    const r = await s.check(await legit(s, { fss_token: token, fss_js: computeJsProof(token) }), { now: LATER });
    expect(codes(r)).toContain("token-invalid-signature");
  });

  it("blocks a too-fast submission", async () => {
    const s = makeShield();
    const r = await s.check(await legit(s), { now: T0 + 800 });
    expect(codes(r)).toEqual(["token-too-fast"]);
    expect(r.reasons[0]?.message).toContain("800 ms");
    expect(r.spam).toBe(true);
  });

  it("scores an expired token below the threshold on its own", async () => {
    const s = makeShield({ token: { maxAgeMs: 60_000 } });
    const r = await s.check(await legit(s), { now: T0 + 120_000 });
    expect(codes(r)).toEqual(["token-expired"]);
    expect(r.ok).toBe(true);
  });

  it("flags missing and wrong JS proof", async () => {
    const s = makeShield();
    const missing = await s.check(await legit(s, { fss_js: "" }), { now: LATER });
    expect(codes(missing)).toEqual(["js-proof-missing"]);
    expect(missing.ok).toBe(true);
    const wrong = await s.check(await legit(s, { fss_js: "p1-00000000" }), { now: LATER });
    expect(codes(wrong)).toEqual(["js-proof-invalid"]);
    expect(wrong.spam).toBe(true);
  });

  it("can disable token and proof checks", async () => {
    const s = makeShield({ token: false });
    expect((await s.check({ email: "a@example.com", message: "Hello there" })).score).toBe(0);
  });

  it("can disable only the JS proof", async () => {
    const s = makeShield({ jsProof: false });
    expect((await s.check(await legit(s, { fss_js: undefined }), { now: LATER })).score).toBe(0);
  });

  it("supports custom field names", async () => {
    const s = makeShield({ fieldNames: { honeypot: "hp", token: "t", proof: "p" } });
    const token = await s.issueToken(T0);
    const r = await s.check({ email: "a@example.com", message: "Hello", hp: "", t: token, p: computeJsProof(token) }, { now: LATER });
    expect(r.score).toBe(0);
  });
});

describe("check: content", () => {
  it("scores links above the limit", async () => {
    const s = makeShield();
    const msg = "a https://1.com b https://2.com c https://3.com d https://4.com";
    const r = await s.check(await legit(s, { message: msg }), { now: LATER });
    expect(r.reasons.find((x) => x.code === "too-many-links")).toMatchObject({ weight: 4 });
  });

  it("caps link points", async () => {
    const s = makeShield();
    const msg = Array.from({ length: 20 }, (_, i) => `https://s${i}.com`).join(" ");
    const r = await s.check(await legit(s, { message: msg }), { now: LATER });
    expect(r.reasons.find((x) => x.code === "too-many-links")?.weight).toBe(6);
  });

  it("blocks BBCode link spam", async () => {
    const s = makeShield();
    const r = await s.check(await legit(s, { message: "nice [url=https://x.com]cheap pills[/url]" }), { now: LATER });
    expect(codes(r)).toContain("bbcode-link");
    expect(r.spam).toBe(true);
  });

  it("scores spam keywords with a cap", async () => {
    const s = makeShield();
    const r = await s.check(
      await legit(s, { message: "We sell SEO services, backlinks, guest post and website traffic. Click here." }),
      { now: LATER },
    );
    const kw = r.reasons.find((x) => x.code === "spam-keyword");
    expect(kw?.weight).toBe(6);
    expect(r.spam).toBe(true);
  });

  it("supports replacing and extending keywords", async () => {
    const s = makeShield({ keywords: { list: ["alpha"], extra: ["beta"] } });
    const r = await s.check(await legit(s, { message: "alpha beta casino" }), { now: LATER });
    expect(r.reasons.find((x) => x.code === "spam-keyword")?.message).toBe("Spam phrases: alpha, beta");
  });

  it("flags gibberish messages and random names", async () => {
    const s = makeShield();
    const r = await s.check(await legit(s, { name: "aSdFgHjKlQ", message: "xkqzvbtr bcdfghjklm qwrtzpsdfg" }), {
      now: LATER,
    });
    expect(codes(r)).toEqual(expect.arrayContaining(["gibberish", "random-name"]));
    expect(r.spam).toBe(true);
  });

  it("does not flag a Bangla name", async () => {
    const s = makeShield();
    const r = await s.check(await legit(s, { name: "সাইজুল আমিন" }), { now: LATER });
    expect(codes(r)).not.toContain("random-name");
  });

  it("can turn gibberish detection off", async () => {
    const s = makeShield({ gibberish: false });
    const r = await s.check(await legit(s, { name: "aSdFgHjKlQ", message: "xkqzvbtr bcdfghjklm" }), { now: LATER });
    expect(r.score).toBe(0);
  });

  it("flags Cyrillic and CJK by default", async () => {
    const s = makeShield();
    const cyr = await s.check(await legit(s, { message: "Здравствуйте, предлагаем услуги продвижения сайта" }), { now: LATER });
    expect(codes(cyr)).toContain("script-cyrillic");
    const cjk = await s.check(await legit(s, { message: "我们提供网站推广服务，价格便宜" }), { now: LATER });
    expect(codes(cjk)).toContain("script-cjk");
  });

  it("lets Cyrillic and CJK rules be disabled or tuned", async () => {
    const s = makeShield({ scripts: { cyrillic: false, cjk: 0.9 } });
    const r = await s.check(await legit(s, { message: "Привет! 你好 hello friend, how are you" }), { now: LATER });
    expect(codes(r)).not.toContain("script-cyrillic");
    expect(codes(r)).not.toContain("script-cjk");
  });

  it("flags homoglyph words", async () => {
    const s = makeShield();
    const r = await s.check(await legit(s, { message: "Verify your pаypal account" }), { now: LATER });
    expect(codes(r)).toContain("mixed-script-word");
  });

  it("only analyses contentFields when given", async () => {
    const s = makeShield({ contentFields: ["message"] });
    const r = await s.check(await legit(s, { subject: "casino casino viagra backlinks" }), { now: LATER });
    expect(r.score).toBe(0);
  });

  it("applies weight overrides", async () => {
    const s = makeShield({ weights: { "bbcode-link": 1 } });
    const r = await s.check(await legit(s, { message: "[url]x[/url]" }), { now: LATER });
    expect(r).toMatchObject({ score: 1, ok: true });
  });

  it("accepts array values from body parsers", async () => {
    const s = makeShield();
    const fields = await legit(s);
    const r = await s.check({ ...fields, message: ["[url]x[/url]", "y"] }, { now: LATER });
    expect(codes(r)).toContain("bbcode-link");
  });

  it("does not throw on garbage input", async () => {
    const s = makeShield();
    // @ts-expect-error runtime robustness
    const r = await s.check(null, { now: LATER });
    expect(r.spam).toBe(true);
  });
});

describe("check: email", () => {
  it("flags missing, invalid and disposable emails", async () => {
    const s = makeShield();
    expect(codes(await s.check(await legit(s, { email: "" }), { now: LATER }))).toEqual(["email-missing"]);
    expect(codes(await s.check(await legit(s, { email: "nope@" }), { now: LATER }))).toEqual(["email-invalid"]);
    expect(codes(await s.check(await legit(s, { email: "x@mailinator.com" }), { now: LATER }))).toEqual([
      "email-disposable",
    ]);
  });

  it("supports optional email, custom field and extra disposable domains", async () => {
    const s = makeShield({ email: { field: "mail", required: false, extraDisposableDomains: ["junk.example"] } });
    expect((await s.check(await legit(s, { email: undefined }), { now: LATER })).score).toBe(0);
    const r = await s.check(await legit(s, { mail: "a@junk.example" }), { now: LATER });
    expect(codes(r)).toContain("email-disposable");
  });

  it("can skip email checks entirely", async () => {
    const s = makeShield({ email: false });
    expect((await s.check(await legit(s, { email: "garbage" }), { now: LATER })).score).toBe(0);
  });

  it("runs MX lookup via the injected resolver", async () => {
    const resolver = vi.fn(async (d: string) => (d === "example.com" ? ["mx.example.com"] : []));
    const s = makeShield({ email: { mxResolver: resolver } });
    expect((await s.check(await legit(s), { now: LATER })).score).toBe(0);
    const r = await s.check(await legit(s, { email: "a@no-mx.example" }), { now: LATER });
    expect(codes(r)).toEqual(["email-no-mx"]);
    expect(resolver).toHaveBeenCalledTimes(2);
  });

  it("fails open on MX errors", async () => {
    const s = makeShield({
      email: {
        mxResolver: async () => {
          throw new Error("SERVFAIL");
        },
      },
    });
    const r = await s.check(await legit(s), { now: LATER });
    expect(r).toMatchObject({ ok: true, score: 0 });
    expect(codes(r)).toEqual(["email-mx-error"]);
  });

  it("skips MX when already spam, disposable, or allow-listed", async () => {
    const resolver = vi.fn(async () => []);
    const s = makeShield({ email: { mxResolver: resolver, allowDomains: ["intranet.example"] } });
    await s.check(await legit(s, { fss_website: "x" }), { now: LATER });
    await s.check(await legit(s, { email: "a@yopmail.com" }), { now: LATER });
    const r = await s.check(await legit(s, { email: "a@intranet.example" }), { now: LATER });
    expect(r.score).toBe(0);
    expect(resolver).not.toHaveBeenCalled();
  });
});

describe("check: rate limit", () => {
  it("blocks when the hook denies", async () => {
    const s = makeShield({ rateLimit: () => false });
    const r = await s.check(await legit(s), { now: LATER, ip: "203.0.113.9" });
    expect(codes(r)).toEqual(["rate-limited"]);
  });

  it("accepts decision objects and async hooks", async () => {
    const s = makeShield({ rateLimit: async () => ({ allowed: true }) });
    expect((await s.check(await legit(s), { now: LATER, ip: "203.0.113.9" })).score).toBe(0);
  });

  it("is skipped without an IP", async () => {
    const hook = vi.fn(() => false);
    const s = makeShield({ rateLimit: hook });
    await s.check(await legit(s), { now: LATER });
    expect(hook).not.toHaveBeenCalled();
  });

  it("reports hook errors without blocking", async () => {
    const s = makeShield({
      rateLimit: () => {
        throw new Error("redis down");
      },
    });
    const r = await s.check(await legit(s), { now: LATER, ip: "1.2.3.4" });
    expect(r.ok).toBe(true);
    expect(r.reasons[0]).toMatchObject({ code: "rate-limit-error", weight: 0 });
  });
});
