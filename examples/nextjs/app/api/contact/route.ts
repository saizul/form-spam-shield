import { withShield } from "form-spam-shield/next";
import { shield } from "../../../lib-shield";

export const POST = withShield(shield, async (_request, _context, { fields, result }) => {
  // result.reasons is for your logs; do not send it back to the client.
  console.log("contact ok", { score: result.score });
  await saveMessage(fields);
  return Response.json({ ok: true });
});

async function saveMessage(_fields: Record<string, unknown>) {
  // send an email, write to a database, ...
}
