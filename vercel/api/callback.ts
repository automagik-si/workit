/**
 * GET /callback — OAuth callback handler.
 *
 * Google redirects here with ?code=...&state=...
 * Stage 1: Exchange the code for tokens at Google's token endpoint.
 * Stage 2: Store tokens in Vercel KV keyed by state.
 */

import type { VercelRequest, VercelResponse } from "@vercel/node";
import { storeToken, type TokenEntry } from "../lib/kv.js";
import { successPage, errorPage } from "../lib/html.js";

/** Google OAuth token endpoint. */
const GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";

interface GoogleTokenResponse {
  access_token?: string;
  refresh_token?: string;
  token_type?: string;
  expires_in?: number;
  error?: string;
  error_description?: string;
}

function formatGoogleExchangeDiagnostic(status: number, bodyText: string): string {
  try {
    const parsed = JSON.parse(bodyText) as {
      error?: string;
      error_description?: string;
    };
    if (parsed.error) {
      return `Google token exchange failed (HTTP ${status}: ${parsed.error})`;
    }
  } catch {
    // Non-JSON body from upstream; ignore raw body to avoid leaking sensitive content.
  }
  return `Google token exchange failed (HTTP ${status})`;
}

function readSingleQueryParam(
  raw: string | string[] | undefined,
): { ok: true; value: string | undefined } | { ok: false } {
  if (raw === undefined) {
    return { ok: true, value: undefined };
  }
  if (typeof raw !== "string") {
    return { ok: false };
  }
  return { ok: true, value: raw };
}

function sendHtmlError(
  res: VercelResponse,
  status: number,
  message: string,
): void {
  res
    .status(status)
    .setHeader("Content-Type", "text/html; charset=utf-8")
    .send(errorPage(message));
}

export default async function handler(
  req: VercelRequest,
  res: VercelResponse,
): Promise<void> {
  if (req.method !== "GET") {
    res.status(405).send("Method not allowed");
    return;
  }

  const codeParam = readSingleQueryParam(req.query.code);
  if (!codeParam.ok) {
    sendHtmlError(res, 400, "Invalid authorization code parameter");
    return;
  }

  const stateParam = readSingleQueryParam(req.query.state);
  if (!stateParam.ok) {
    sendHtmlError(res, 400, "Invalid state parameter");
    return;
  }

  const oauthErrorParam = readSingleQueryParam(req.query.error);
  if (!oauthErrorParam.ok) {
    sendHtmlError(res, 400, "Invalid error parameter");
    return;
  }

  const errorDescParam = readSingleQueryParam(req.query.error_description);
  if (!errorDescParam.ok) {
    sendHtmlError(res, 400, "Invalid error_description parameter");
    return;
  }

  const code = codeParam.value;
  const state = stateParam.value;
  const oauthError = oauthErrorParam.value;

  // Check for OAuth error response from Google
  if (oauthError) {
    const desc = errorDescParam.value || "";
    sendHtmlError(res, 400, `OAuth error: ${oauthError} — ${desc}`);
    return;
  }

  if (!code) {
    sendHtmlError(res, 400, "Missing authorization code");
    return;
  }

  if (!state) {
    sendHtmlError(res, 400, "Missing state parameter");
    return;
  }

  // Read OAuth credentials from environment
  const clientId = process.env.WK_CLIENT_ID;
  const clientSecret = process.env.WK_CLIENT_SECRET;
  const redirectUri =
    process.env.WK_REDIRECT_URL || "https://auth.automagik.dev/callback";

  if (!clientId || !clientSecret) {
    console.error("Missing WK_CLIENT_ID or WK_CLIENT_SECRET");
    res
      .status(500)
      .setHeader("Content-Type", "text/html; charset=utf-8")
      .send(errorPage("Server misconfigured — missing OAuth credentials"));
    return;
  }

  // Stage 1: Exchange authorization code for tokens with Google
  let entry: TokenEntry;
  try {
    const tokenResponse = await fetch(GOOGLE_TOKEN_URL, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        code,
        client_id: clientId,
        client_secret: clientSecret,
        redirect_uri: redirectUri,
        grant_type: "authorization_code",
      }),
    });

    if (!tokenResponse.ok) {
      const errBody = await tokenResponse.text();
      console.error(
        `Google token exchange failed (${tokenResponse.status}) for state ${state}: ${errBody}`,
      );
      res
        .status(502)
        .setHeader("Content-Type", "text/html; charset=utf-8")
        .send(
          errorPage(formatGoogleExchangeDiagnostic(tokenResponse.status, errBody)),
        );
      return;
    }

    const tokens = (await tokenResponse.json()) as GoogleTokenResponse;
    if (!tokens.access_token) {
      console.error(`Google token response missing access_token for state ${state}`);
      res
        .status(502)
        .setHeader("Content-Type", "text/html; charset=utf-8")
        .send(errorPage("Google token exchange failed (missing access_token)"));
      return;
    }

    const expiresInSeconds = typeof tokens.expires_in === "number" ? tokens.expires_in : 3600;
    const expiry = new Date(Date.now() + expiresInSeconds * 1000).toISOString();

    entry = {
      access_token: tokens.access_token,
      refresh_token: tokens.refresh_token || "",
      token_type: tokens.token_type || "Bearer",
      expiry,
      consumed: false,
      created_at: new Date().toISOString(),
    };
  } catch (err) {
    console.error(`Google token exchange error for state ${state}:`, err);
    res
      .status(502)
      .setHeader("Content-Type", "text/html; charset=utf-8")
      .send(errorPage("Google token exchange failed (upstream request error)"));
    return;
  }

  // Stage 2: Store exchanged token in Vercel KV
  try {
    await storeToken(state, entry);
    console.log(`Token stored for state: ${state}`);
  } catch (err) {
    console.error(`KV storage error for state ${state}:`, err);
    res
      .status(503)
      .setHeader("Content-Type", "text/html; charset=utf-8")
      .send(
        errorPage(
          "Relay storage unavailable (KV error) — token was exchanged by Google but could not be staged for CLI polling. Re-run with 'wk auth add <email> --no-relay' or '--manual'.",
        ),
      );
    return;
  }

  res
    .status(200)
    .setHeader("Content-Type", "text/html; charset=utf-8")
    .send(successPage(state));
}
