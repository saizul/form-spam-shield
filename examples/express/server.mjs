// Run: npm run example:express  then open http://localhost:3000 (or set PORT)
// Set FORM_SHIELD_SECRET to a long random string (openssl rand -hex 32).
import dns from "node:dns/promises";
import express from "express";
import { createShield, memoryRateLimiter, nodeMxResolver } from "../../dist/index.js";
import { shieldMiddleware, tokenHandler } from "../../dist/express.js";

const secret = process.env.FORM_SHIELD_SECRET;
if (!secret) {
  console.error("Set FORM_SHIELD_SECRET first, for example: export FORM_SHIELD_SECRET=$(openssl rand -hex 32)");
  process.exit(1);
}

const shield = createShield({
  secret,
  email: { mxResolver: nodeMxResolver(dns) },
  rateLimit: memoryRateLimiter({ limit: 5, windowMs: 10 * 60 * 1000 }),
});

const app = express();
app.set("trust proxy", "loopback");
app.use("/static", express.static(new URL("../../dist", import.meta.url).pathname));

app.get("/", (_req, res) => {
  res.type("html").send(`<!doctype html>
<form method="post" action="/contact">
  <input name="name" placeholder="Name" required>
  <input name="email" type="email" placeholder="Email" required>
  <textarea name="message" placeholder="Message" required></textarea>
  <button>Send</button>
</form>
<script src="/static/form-spam-shield.browser.min.js"></script>
<script>FormSpamShield.protectForm(document.querySelector("form"), { tokenUrl: "/form-token" });</script>`);
});

app.get("/form-token", tokenHandler(shield));

app.post("/contact", express.urlencoded({ extended: false }), shieldMiddleware(shield, { mode: "flag" }), (req, res) => {
  const { spam, score, reasons } = req.spamCheck;
  // Log reason codes only, never the token or secret.
  console.log("contact", { spam, score, codes: reasons.map((r) => r.code) });
  if (spam) return res.status(422).send("Sorry, your message looks like spam. Please try again.");
  res.send("Thanks! We will get back to you.");
});

const port = Number(process.env.PORT ?? 3000);
app.listen(port, () => console.log(`http://localhost:${port}`));
