import { tokenResponse } from "form-spam-shield/next";
import { shield } from "../../../lib-shield";

export const dynamic = "force-dynamic";

export function GET() {
  return tokenResponse(shield);
}
