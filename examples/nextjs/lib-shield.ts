// lib/shield.ts
import { createShield } from "form-spam-shield";

export const shield = createShield({
  secret: process.env.FORM_SHIELD_SECRET!, // server-only env var
});
