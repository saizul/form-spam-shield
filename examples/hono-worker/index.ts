// Cloudflare Workers + Hono. Set the secret with: wrangler secret put FORM_SHIELD_SECRET
import { Hono } from "hono";
import { createShield, type Shield } from "form-spam-shield";
import { shieldMiddleware, tokenResponse, type WebCheck } from "form-spam-shield/hono";

type Env = { Bindings: { FORM_SHIELD_SECRET: string }; Variables: { spamCheck: WebCheck } };

let shield: Shield | undefined;
const getShield = (secret: string) => (shield ??= createShield({ secret }));

const app = new Hono<Env>();

app.get("/form-token", (c) => tokenResponse(getShield(c.env.FORM_SHIELD_SECRET)));

app.post("/contact", (c, next) => shieldMiddleware(getShield(c.env.FORM_SHIELD_SECRET))(c, next), async (c) => {
  const { fields } = c.get("spamCheck");
  return c.json({ ok: true, from: fields.email });
});

export default app;
