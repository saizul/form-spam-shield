import { computeJsProof } from "../src/proof.js";
import { createShield, type ShieldOptions } from "../src/shield.js";
import type { FormFields } from "../src/types.js";

// Built from pieces so secret scanners do not flag a test fixture.
export const SECRET = ["unit", "test", "only", "not", "real", "0123"].join("-");
export const T0 = 1_760_000_000_000;

export function makeShield(opts: Partial<ShieldOptions> = {}) {
  return createShield({ secret: SECRET, ...opts });
}

/** A submission that passes token + proof, issued at T0 and checked 10 s later. */
export async function legit(shield: ReturnType<typeof makeShield>, fields: FormFields = {}): Promise<FormFields> {
  const token = await shield.issueToken(T0);
  return {
    name: "Rahim Uddin",
    email: "rahim@example.com",
    message: "Hello, I would like a quote for a small business website. Thanks!",
    [shield.fieldNames.token]: token,
    [shield.fieldNames.proof]: computeJsProof(token),
    [shield.fieldNames.honeypot]: "",
    ...fields,
  };
}

export const LATER = T0 + 10_000;
