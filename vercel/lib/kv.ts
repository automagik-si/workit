/**
 * Vercel KV helpers for OAuth token storage.
 *
 * Token lifecycle:
 *   1. Google redirects to /callback with code + state
 *   2. /callback exchanges code → tokens, stores in KV keyed by state (TTL 5min)
 *   3. CLI polls /token/{state} — returns token and marks consumed
 *
 * KV key schema:
 *   token:{state}   → JSON TokenEntry   (EX 300)
 */

import { kv } from "@vercel/kv";

/** TTL for stored tokens in seconds (5 minutes). */
export const TOKEN_TTL_SECONDS = 300;

/** Timeout for bounded KV health probe in milliseconds. */
export const KV_HEALTH_TIMEOUT_MS = 2500;

/** Matches the Go TokenEntry structure. */
export interface TokenEntry {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expiry: string;
  consumed: boolean;
  created_at: string;
}

export type TokenStatus = "ready" | "pending" | "consumed" | "not_found";

/** Structured error thrown when Vercel KV operations fail. */
export class RelayStorageError extends Error {
  readonly cause?: unknown;

  constructor(message: string, cause?: unknown) {
    super(message);
    this.name = "RelayStorageError";
    this.cause = cause;
  }
}

function tokenKey(state: string): string {
  return `token:${state}`;
}

function safeErrorMessage(err: unknown): string {
  if (err instanceof Error && err.message) {
    return err.message;
  }
  return "KV storage error";
}

/**
 * Check KV connectivity with a bounded 2500ms timeout.
 * Never throws; returns `{ ok: false, error }` on failure or timeout.
 */
export async function checkKvHealth(
  timeoutMs: number = KV_HEALTH_TIMEOUT_MS,
): Promise<{ ok: boolean; error?: string }> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;

  try {
    const timeoutPromise = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        controller.abort();
        reject(new Error(`KV health check timed out after ${timeoutMs}ms`));
      }, timeoutMs);
    });

    await Promise.race([kv.get("__health_probe__"), timeoutPromise]);
    return { ok: true };
  } catch (err) {
    return {
      ok: false,
      error: safeErrorMessage(err),
    };
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

/** Store a token entry in KV with TTL. */
export async function storeToken(
  state: string,
  entry: TokenEntry,
): Promise<void> {
  try {
    await kv.set(tokenKey(state), JSON.stringify(entry), {
      ex: TOKEN_TTL_SECONDS,
    });
  } catch (err) {
    throw new RelayStorageError(
      `Failed to store token in KV: ${safeErrorMessage(err)}`,
      err,
    );
  }
}

/** Get a token entry without consuming it. */
export async function getTokenEntry(
  state: string,
): Promise<TokenEntry | null> {
  let raw: string | TokenEntry | null;
  try {
    raw = await kv.get<string>(tokenKey(state));
  } catch (err) {
    throw new RelayStorageError(
      `Failed to read token from KV: ${safeErrorMessage(err)}`,
      err,
    );
  }

  if (!raw) return null;
  // kv.get with a type may already parse JSON; handle both cases
  if (typeof raw === "string") {
    return JSON.parse(raw) as TokenEntry;
  }
  return raw as unknown as TokenEntry;
}

/** Get and consume a token (one-time retrieval). */
export async function consumeToken(
  state: string,
): Promise<{ entry: TokenEntry | null; status: TokenStatus }> {
  const entry = await getTokenEntry(state);

  if (!entry) {
    return { entry: null, status: "not_found" };
  }

  if (entry.consumed) {
    return { entry: null, status: "consumed" };
  }

  if (!entry.access_token) {
    return { entry: null, status: "pending" };
  }

  // Mark consumed and update in KV (preserve remaining TTL)
  entry.consumed = true;
  try {
    const ttl = await kv.ttl(tokenKey(state));
    if (ttl > 0) {
      await kv.set(tokenKey(state), JSON.stringify(entry), { ex: ttl });
    }
  } catch (err) {
    throw new RelayStorageError(
      `Failed to update consumed token in KV: ${safeErrorMessage(err)}`,
      err,
    );
  }

  return { entry, status: "ready" };
}

/** Check token status without consuming. */
export async function checkTokenStatus(state: string): Promise<TokenStatus> {
  const entry = await getTokenEntry(state);

  if (!entry) return "not_found";
  if (entry.consumed) return "consumed";
  if (!entry.access_token) return "pending";
  return "ready";
}
