/**
 * GET /status/{state} — Check token status without consuming.
 *
 * Returns: { "status": "ready" | "pending" | "consumed" | "not_found" }
 */

import type { VercelRequest, VercelResponse } from "@vercel/node";
import { checkTokenStatus } from "../../lib/kv.js";

export default async function handler(
  req: VercelRequest,
  res: VercelResponse,
): Promise<void> {
  if (req.method !== "GET") {
    res.status(405).json({ error: "Method not allowed" });
    return;
  }

  const rawState = req.query.state;
  if (Array.isArray(rawState)) {
    res.status(400).json({ error: "Invalid state parameter" });
    return;
  }
  if (typeof rawState !== "string" || !rawState) {
    res.status(400).json({ error: "Missing state parameter" });
    return;
  }
  const state = rawState;

  try {
    const status = await checkTokenStatus(state);
    res.status(200).json({ status });
  } catch (err) {
    console.error(`KV status check error for state ${state}:`, err);
    res.status(503).json({
      error: "relay_storage_unavailable",
      message:
        "Relay storage (KV) is currently unavailable. Retry with --no-relay or --manual.",
    });
  }
}
