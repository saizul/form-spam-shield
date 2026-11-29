import { describe, expect, it } from "vitest";
import { createToken, fromBase64Url, timingSafeEqual, toBase64Url, verifyToken } from "../src/token.js";
import { SECRET, T0 } from "./helpers.js";

describe("createToken / verifyToken", () => {
  it("creates a v1 token with four parts", async () => {
    const t = await createToken(SECRET, T0);
    expect(t.split(".")).toHaveLength(4);
    expect(t.startsWith("v1.")).toBe(true);
  });

  it("creates unique tokens for the same timestamp", async () => {
    expect(await createToken(SECRET, T0)).not.toBe(await createToken(SECRET, T0));
  });

  it("accepts a token within the window", async () => {
    const t = await createToken(SECRET, T0);
    const v = await verifyToken(t, SECRET, {}, T0 + 5000);
    expect(v.ok).toBe(true);
    if (v.ok) {
      expect(v.ageMs).toBe(5000);
      expect(v.issuedAt).toBe(T0);
    }
  });

  it("rejects submissions faster than minFillMs", async () => {
    const t = await createToken(SECRET, T0);
    expect(await verifyToken(t, SECRET, { minFillMs: 3000 }, T0 + 1000)).toMatchObject({ ok: false, reason: "too-fast" });
  });

  it("respects a custom minFillMs", async () => {
    const t = await createToken(SECRET, T0);
    expect((await verifyToken(t, SECRET, { minFillMs: 500 }, T0 + 1000)).ok).toBe(true);
  });

  it("rejects expired tokens", async () => {
    const t = await createToken(SECRET, T0);
    expect(await verifyToken(t, SECRET, { maxAgeMs: 60_000 }, T0 + 61_000)).toMatchObject({ ok: false, reason: "expired" });
  });

  it("rejects tokens from the future beyond clock skew", async () => {
    const t = await createToken(SECRET, T0 + 120_000);
    expect(await verifyToken(t, SECRET, {}, T0)).toMatchObject({ ok: false, reason: "from-future" });
  });

  it("rejects a token signed with another secret", async () => {
    const t = await createToken(SECRET + "-other", T0);
    expect(await verifyToken(t, SECRET, {}, T0 + 5000)).toMatchObject({ ok: false, reason: "invalid-signature" });
  });

  it("rejects a tampered timestamp", async () => {
    const t = await createToken(SECRET, T0);
    const parts = t.split(".");
    parts[1] = (T0 - 100_000).toString(36);
    expect(await verifyToken(parts.join("."), SECRET, {}, T0 + 5000)).toMatchObject({ reason: "invalid-signature" });
  });

  it.each([
    [undefined, "missing"],
    ["", "missing"],
    [42, "missing"],
    ["v1.abc", "malformed"],
    ["v2.abc.ABCDEFGHIJKLMNOPQRSTUV.xx", "malformed"],
    ["v1.abc.short.sig", "malformed"],
    ["v1.abc.ABCDEFGHIJKLMNOPQRSTUV.!!!", "malformed"],
    ["x".repeat(300), "malformed"],
  ])("classifies %j as %s", async (input, reason) => {
    expect(await verifyToken(input, SECRET, {}, T0)).toMatchObject({ ok: false, reason });
  });

  it("throws on a short secret", async () => {
    await expect(createToken("short", T0)).rejects.toThrow(/at least 16/);
  });
});

describe("base64url + timingSafeEqual", () => {
  it("round-trips bytes", () => {
    const bytes = new Uint8Array([0, 1, 250, 251, 252, 253, 254, 255]);
    expect(fromBase64Url(toBase64Url(bytes))).toEqual(bytes);
  });

  it("rejects non-base64url input", () => {
    expect(fromBase64Url("a+b/")).toBeNull();
  });

  it("compares equal and unequal arrays", () => {
    expect(timingSafeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2]))).toBe(true);
    expect(timingSafeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 3]))).toBe(false);
    expect(timingSafeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2, 0]))).toBe(false);
  });
});
