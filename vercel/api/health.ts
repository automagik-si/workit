/**
 * GET /health — Health check endpoint.
 *
 * Verifies KV connectivity and OAuth credential configuration.
 * Returns:
 *   200 — { "status": "ok", "kv": "ok", "credentials": "ok", "timestamp": "..." }
 *   503 — { "status": "degraded", "kv": "ok"|"error", "credentials": "ok"|"missing", "error": "...", "timestamp": "..." }
 */

import type { VercelRequest, VercelResponse } from "@vercel/node";
import { checkKvHealth } from "../lib/kv.js";

export default async function handler(
  req: VercelRequest,
  res: VercelResponse,
): Promise<void> {
  if (req.method !== "GET") {
    res.status(405).json({ error: "Method not allowed" });
    return;
  }

  const kvHealth = await checkKvHealth();
  const credsConfigured = Boolean(
    process.env.WK_CLIENT_ID && process.env.WK_CLIENT_SECRET,
  );
  const timestamp = new Date().toISOString();

  if (kvHealth.ok && credsConfigured) {
    res.status(200).json({
      status: "ok",
      kv: "ok",
      credentials: "ok",
      timestamp,
    });
    return;
  }

  const reasons: string[] = [];
  if (!kvHealth.ok) {
    reasons.push(kvHealth.error ? `KV error: ${kvHealth.error}` : "KV unavailable");
  }
  if (!credsConfigured) {
    reasons.push("OAuth credentials not configured");
  }

  res.status(503).json({
    status: "degraded",
    kv: kvHealth.ok ? "ok" : "error",
    credentials: credsConfigured ? "ok" : "missing",
    error: reasons.join("; "),
    timestamp,
  });
}
