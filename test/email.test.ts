import { describe, expect, it, vi } from "vitest";
import { checkMx, isDisposableDomain, isValidEmailSyntax, nodeMxResolver, splitEmail } from "../src/email.js";

describe("isValidEmailSyntax", () => {
  it.each(["a@example.com", "first.last+tag@sub.example.co.uk", "user_1@example.io", "x@xn--p1ai.xn--p1ai", "info@বাংলা.বাংলা"])(
    "accepts %s",
    (e) => expect(isValidEmailSyntax(e)).toBe(true),
  );
  it.each([
    "",
    "plain",
    "@example.com",
    "a@",
    "a@localhost",
    "a..b@example.com",
    ".a@example.com",
    "a@-example.com",
    "a@example.c",
    "a b@example.com",
    "a@exa_mple.com",
    `${"a".repeat(65)}@example.com`,
    `a@${"b".repeat(250)}.com`,
  ])("rejects %j", (e) => expect(isValidEmailSyntax(e)).toBe(false));
  it("rejects non-strings", () => {
    expect(isValidEmailSyntax(undefined)).toBe(false);
    expect(isValidEmailSyntax(123)).toBe(false);
  });
});

describe("splitEmail", () => {
  it("lower-cases the domain only", () => {
    expect(splitEmail("Rahim@Example.COM")).toEqual({ local: "Rahim", domain: "example.com" });
  });
});

describe("isDisposableDomain", () => {
  it("matches listed domains and subdomains", () => {
    expect(isDisposableDomain("mailinator.com")).toBe(true);
    expect(isDisposableDomain("abc.mailinator.com")).toBe(true);
    expect(isDisposableDomain("YOPMAIL.COM")).toBe(true);
  });
  it("does not match lookalike or real providers", () => {
    expect(isDisposableDomain("notmailinator.com")).toBe(false);
    expect(isDisposableDomain("gmail.com")).toBe(false);
  });
  it("uses a custom list", () => {
    expect(isDisposableDomain("junk.test", ["junk.test"])).toBe(true);
  });
});

describe("checkMx", () => {
  it("returns ok with hosts", async () => {
    expect(await checkMx("example.com", async () => ["mx1.example.com"])).toEqual({ status: "ok", hosts: ["mx1.example.com"] });
  });
  it("treats empty and null MX as none", async () => {
    expect(await checkMx("example.com", async () => [])).toEqual({ status: "none" });
    expect(await checkMx("example.com", async () => ["."])).toEqual({ status: "none" });
  });
  it("reports resolver errors", async () => {
    const r = await checkMx("example.com", async () => {
      throw new Error("SERVFAIL");
    });
    expect(r).toEqual({ status: "error", error: "SERVFAIL" });
  });
  it("times out", async () => {
    vi.useFakeTimers();
    const p = checkMx("example.com", () => new Promise(() => {}), 50);
    await vi.advanceTimersByTimeAsync(60);
    expect(await p).toMatchObject({ status: "error", error: expect.stringMatching(/timed out/) });
    vi.useRealTimers();
  });
});

describe("nodeMxResolver", () => {
  it("sorts by priority", async () => {
    const dns = {
      resolveMx: async () => [
        { exchange: "b.mx", priority: 20 },
        { exchange: "a.mx", priority: 10 },
      ],
    };
    expect(await nodeMxResolver(dns)("x.com")).toEqual(["a.mx", "b.mx"]);
  });
  it.each(["ENOTFOUND", "ENODATA"])("maps %s to []", async (code) => {
    const dns = { resolveMx: async () => Promise.reject(Object.assign(new Error(code), { code })) };
    expect(await nodeMxResolver(dns)("x.com")).toEqual([]);
  });
  it("rethrows other errors", async () => {
    const dns = { resolveMx: async () => Promise.reject(Object.assign(new Error("t"), { code: "ETIMEOUT" })) };
    await expect(nodeMxResolver(dns)("x.com")).rejects.toThrow("t");
  });
});
