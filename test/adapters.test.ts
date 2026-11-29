import type { AddressInfo } from "node:net";
import express from "express";
import { Hono } from "hono";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { shieldMiddleware as expressShield, tokenHandler } from "../src/adapters/express.js";
import { shieldMiddleware as honoShield } from "../src/adapters/hono.js";
import { withShield } from "../src/adapters/next.js";
import { checkRequest, ipFromHeaders, readRequestFields, spamResponse, tokenResponse, type WebCheck } from "../src/adapters/web.js";
import { computeJsProof } from "../src/proof.js";
import type { CheckResult } from "../src/types.js";
import { makeShield } from "./helpers.js";

// Tokens issued "now" are too fresh; give these tests a zero fill time.
const shield = makeShield({ token: { minFillMs: 0 } });

async function goodFields(): Promise<Record<string, string>> {
  const token = await shield.issueToken();
  return {
    name: "Karim",
    email: "karim@example.com",
    message: "Need help with my shop website please",
    fss_token: token,
    fss_js: computeJsProof(token),
  };
}

function formRequest(fields: Record<string, string>, headers: Record<string, string> = {}): Request {
  return new Request("http://localhost/api/contact", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", ...headers },
    body: new URLSearchParams(fields).toString(),
  });
}

describe("web helpers", () => {
  it("reads IPs from proxy headers in priority order", () => {
    expect(ipFromHeaders(new Headers({ "x-forwarded-for": "1.1.1.1, 10.0.0.1" }))).toBe("1.1.1.1");
    expect(ipFromHeaders(new Headers({ "x-real-ip": "2.2.2.2", "x-forwarded-for": "1.1.1.1" }))).toBe("2.2.2.2");
    expect(ipFromHeaders(new Headers({ "cf-connecting-ip": "3.3.3.3", "x-real-ip": "2.2.2.2" }))).toBe("3.3.3.3");
    expect(ipFromHeaders(new Headers())).toBeUndefined();
  });

  it("parses JSON, urlencoded and multipart bodies", async () => {
    const json = new Request("http://x", { method: "POST", headers: { "content-type": "application/json" }, body: '{"a":"1"}' });
    expect(await readRequestFields(json)).toEqual({ a: "1" });
    expect(await readRequestFields(formRequest({ b: "2" }))).toEqual({ b: "2" });
    const fd = new FormData();
    fd.append("c", "3");
    fd.append("file", new Blob(["x"]), "x.txt");
    expect(await readRequestFields(new Request("http://x", { method: "POST", body: fd }))).toEqual({ c: "3" });
  });

  it("returns {} for broken, oversized or unknown bodies", async () => {
    const broken = new Request("http://x", { method: "POST", headers: { "content-type": "application/json" }, body: "{" });
    expect(await readRequestFields(broken)).toEqual({});
    expect(await readRequestFields(formRequest({ a: "x".repeat(200) }), { maxBodyBytes: 50 })).toEqual({});
    const text = new Request("http://x", { method: "POST", headers: { "content-type": "text/plain" }, body: "a=1" });
    expect(await readRequestFields(text)).toEqual({});
  });

  it("leaves the body readable after checkRequest", async () => {
    const req = formRequest(await goodFields());
    const { result } = await checkRequest(shield, req);
    expect(result.ok).toBe(true);
    expect((await req.formData()).get("name")).toBe("Karim");
  });

  it("tokenResponse returns no-store JSON", async () => {
    const res = await tokenResponse(shield);
    expect(res.headers.get("cache-control")).toBe("no-store");
    const body = (await res.json()) as { token: string; fieldNames: { token: string } };
    expect(body.token).toMatch(/^v1\./);
    expect(body.fieldNames.token).toBe("fss_token");
  });

  it("spamResponse hides reasons", async () => {
    const res = spamResponse();
    expect(res.status).toBe(422);
    expect(await res.json()).toEqual({ error: "submission_rejected" });
  });
});

describe("Next.js withShield", () => {
  const POST = withShield(shield, async (_req, _ctx, check) => Response.json({ ok: true, name: check.fields.name }));

  it("calls the handler for clean submissions", async () => {
    const res = await POST(formRequest(await goodFields()), {});
    expect(await res.json()).toEqual({ ok: true, name: "Karim" });
  });

  it("rejects spam with 422", async () => {
    const res = await POST(formRequest({ ...(await goodFields()), fss_website: "x" }), {});
    expect(res.status).toBe(422);
  });

  it("supports onSpam and flag mode", async () => {
    const custom = withShield(shield, async () => new Response("handler"), {
      onSpam: (c) => new Response(`blocked ${c.result.score}`, { status: 200 }),
    });
    expect(await (await custom(formRequest({}), {})).text()).toBe("blocked 12");
    const flag = withShield(shield, async (_r, _c, c) => new Response(String(c.result.spam)), { mode: "flag" });
    expect(await (await flag(formRequest({}), {})).text()).toBe("true");
  });

  it("feeds the IP to the rate limiter", async () => {
    const seen: string[] = [];
    const s = makeShield({ token: { minFillMs: 0 }, rateLimit: (ip) => (seen.push(ip), true) });
    const handler = withShield(s, async () => new Response("ok"));
    await handler(formRequest(await goodFields(), { "x-forwarded-for": "198.51.100.7" }), {});
    expect(seen).toEqual(["198.51.100.7"]);
  });
});

describe("Hono shieldMiddleware", () => {
  const app = new Hono<{ Variables: { spamCheck: WebCheck } }>();
  app.post("/api/contact", honoShield(shield), async (c) => {
    const body = await c.req.parseBody();
    return c.json({ score: c.get("spamCheck").result.score, name: body.name });
  });
  app.post("/flag", honoShield(shield, { mode: "flag" }), (c) => c.json({ spam: c.get("spamCheck").result.spam }));

  it("passes clean submissions and keeps the body readable", async () => {
    const res = await app.request(formRequest(await goodFields()));
    expect(await res.json()).toEqual({ score: 0, name: "Karim" });
  });

  it("rejects spam", async () => {
    const res = await app.request(formRequest({ message: "hi" }));
    expect(res.status).toBe(422);
  });

  it("flag mode calls next", async () => {
    const res = await app.request(new Request("http://localhost/flag", { method: "POST" }));
    expect(await res.json()).toEqual({ spam: true });
  });
});

describe("Express shieldMiddleware", () => {
  let base = "";
  let server: ReturnType<ReturnType<typeof express>["listen"]>;

  beforeAll(async () => {
    const app = express();
    app.get("/token", tokenHandler(shield));
    app.post("/contact", express.urlencoded({ extended: false }), expressShield(shield), (req, res) => {
      res.json({ score: (req as { spamCheck?: CheckResult }).spamCheck?.score });
    });
    app.post("/flag", express.json(), expressShield(shield, { mode: "flag" }), (req, res) => {
      res.json({ spam: (req as { spamCheck?: CheckResult }).spamCheck?.spam });
    });
    app.post(
      "/custom",
      express.json(),
      expressShield(shield, { onSpam: (_req, res) => void res.status(400).json({ nope: true }) }),
      (_req, res) => res.json({}),
    );
    await new Promise<void>((resolve) => {
      server = app.listen(0, "127.0.0.1", () => resolve());
    });
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  afterAll(() => new Promise<void>((resolve) => server.close(() => resolve())));

  it("serves tokens with no-store", async () => {
    const res = await fetch(`${base}/token`);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(((await res.json()) as { token: string }).token).toMatch(/^v1\./);
  });

  it("passes clean urlencoded submissions", async () => {
    const res = await fetch(`${base}/contact`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams(await goodFields()).toString(),
    });
    expect(await res.json()).toEqual({ score: 0 });
  });

  it("rejects spam with 422", async () => {
    const res = await fetch(`${base}/contact`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "message=hi",
    });
    expect(res.status).toBe(422);
    expect(await res.json()).toEqual({ error: "submission_rejected" });
  });

  it("flag mode and custom onSpam", async () => {
    const opts = { method: "POST", headers: { "content-type": "application/json" }, body: "{}" };
    expect(await (await fetch(`${base}/flag`, opts)).json()).toEqual({ spam: true });
    const res = await fetch(`${base}/custom`, opts);
    expect(res.status).toBe(400);
  });

  it("passes errors to next()", async () => {
    const broken = { ...shield, check: () => Promise.reject(new Error("boom")) };
    let got: unknown;
    expressShield(broken)({ body: {} }, { status: () => ({}) as never, json: () => undefined }, (e) => (got = e));
    await new Promise((r) => setTimeout(r, 0));
    expect(got).toBeInstanceOf(Error);
  });
});
