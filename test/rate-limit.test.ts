import { describe, expect, it } from "vitest";
import { memoryRateLimiter } from "../src/rate-limit.js";

describe("memoryRateLimiter", () => {
  it("allows up to the limit then blocks", () => {
    let t = 0;
    const rl = memoryRateLimiter({ limit: 2, windowMs: 1000, now: () => t });
    expect(rl("1.1.1.1")).toEqual({ allowed: true });
    expect(rl("1.1.1.1")).toEqual({ allowed: true });
    expect(rl("1.1.1.1")).toEqual({ allowed: false, retryAfterMs: 1000 });
    t = 400;
    expect(rl("1.1.1.1")).toEqual({ allowed: false, retryAfterMs: 600 });
  });
  it("resets after the window", () => {
    let t = 0;
    const rl = memoryRateLimiter({ limit: 1, windowMs: 1000, now: () => t });
    rl("ip");
    expect(rl("ip")).toMatchObject({ allowed: false });
    t = 1000;
    expect(rl("ip")).toEqual({ allowed: true });
  });
  it("tracks IPs separately", () => {
    const rl = memoryRateLimiter({ limit: 1 });
    expect(rl("a")).toMatchObject({ allowed: true });
    expect(rl("b")).toMatchObject({ allowed: true });
    expect(rl("a")).toMatchObject({ allowed: false });
  });
  it("evicts the oldest key past maxKeys", () => {
    const rl = memoryRateLimiter({ limit: 1, maxKeys: 2 });
    rl("a");
    rl("b");
    rl("c"); // evicts "a"
    expect(rl("a")).toMatchObject({ allowed: true });
  });
  it("reset() clears state", () => {
    const rl = memoryRateLimiter({ limit: 1 });
    rl("a");
    rl.reset();
    expect(rl("a")).toMatchObject({ allowed: true });
  });
  it("validates options", () => {
    expect(() => memoryRateLimiter({ limit: 0 })).toThrow(RangeError);
    expect(() => memoryRateLimiter({ windowMs: 0 })).toThrow(RangeError);
  });
});
