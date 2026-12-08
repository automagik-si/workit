import test from "node:test";
import assert from "node:assert/strict";
import type { VercelRequest, VercelResponse } from "@vercel/node";

// Install mock @vercel/kv in CommonJS require cache before importing handlers.
interface MockKvImpl {
  get: (key: string) => Promise<unknown>;
  set: (key: string, value: string, opts?: { ex?: number }) => Promise<unknown>;
  ttl: (key: string) => Promise<number>;
}

const kvStore = new Map<string, { value: string; ttl: number }>();

const defaultKvImpl: MockKvImpl = {
  async get(key: string): Promise<unknown> {
    return kvStore.get(key)?.value ?? null;
  },
  async set(key: string, value: string, opts?: { ex?: number }): Promise<unknown> {
    kvStore.set(key, { value, ttl: opts?.ex ?? 300 });
    return "OK";
  },
  async ttl(key: string): Promise<number> {
    return kvStore.get(key)?.ttl ?? -2;
  },
};

let activeKvImpl: MockKvImpl = { ...defaultKvImpl };

// eslint-disable-next-line @typescript-eslint/no-require-imports
const kvModulePath = require.resolve("@vercel/kv");
require(kvModulePath);
require.cache[kvModulePath]!.exports = {
  kv: {
    get: (key: string) => activeKvImpl.get(key),
    set: (key: string, value: string, opts?: { ex?: number }) =>
      activeKvImpl.set(key, value, opts),
    ttl: (key: string) => activeKvImpl.ttl(key),
  },
};

import {
  checkKvHealth,
  RelayStorageError,
  storeToken,
  type TokenEntry,
} from "../lib/kv.js";
import healthHandler from "../api/health.js";
import callbackHandler from "../api/callback.js";
import statusHandler from "../api/status/[state].js";
import tokenHandler from "../api/token/[state].js";
import privacyHandler from "../api/privacy.js";
import termsHandler from "../api/terms.js";

interface MockResponseState {
  statusCode: number;
  headers: Record<string, string>;
  body: unknown;
  jsonBody: Record<string, unknown> | null;
}

function createMockReq(
  overrides: Partial<VercelRequest> = {},
): VercelRequest {
  return {
    method: "GET",
    query: {},
    headers: {},
    ...overrides,
  } as VercelRequest;
}

function createMockRes(): { res: VercelResponse; state: MockResponseState } {
  const state: MockResponseState = {
    statusCode: 200,
    headers: {},
    body: undefined,
    jsonBody: null,
  };

  const res = {
    status(code: number) {
      state.statusCode = code;
      return res;
    },
    setHeader(name: string, value: string) {
      state.headers[name.toLowerCase()] = value;
      return res;
    },
    json(payload: unknown) {
      state.body = payload;
      state.jsonBody = payload as Record<string, unknown>;
      return res;
    },
    send(payload: unknown) {
      state.body = payload;
      return res;
    },
  } as unknown as VercelResponse;

  return { res, state };
}

function resetMocks(): void {
  kvStore.clear();
  activeKvImpl = { ...defaultKvImpl };
  process.env.WK_CLIENT_ID = "test-client-id";
  process.env.WK_CLIENT_SECRET = "test-client-secret-value";
  process.env.WK_REDIRECT_URL = "https://auth.automagik.dev/callback";
}

test("/health returns 200 ok when KV and credentials are configured", async () => {
  resetMocks();
  const { res, state } = createMockRes();

  await healthHandler(createMockReq(), res);

  assert.equal(state.statusCode, 200);
  assert.equal(state.jsonBody?.status, "ok");
  assert.equal(state.jsonBody?.kv, "ok");
  assert.equal(state.jsonBody?.credentials, "ok");
  assert.equal(typeof state.jsonBody?.timestamp, "string");
});

test("/health returns 503 degraded when KV throws", async () => {
  resetMocks();
  activeKvImpl.get = async () => {
    throw new Error("ECONNREFUSED upstash");
  };
  const { res, state } = createMockRes();

  await healthHandler(createMockReq(), res);

  assert.equal(state.statusCode, 503);
  assert.equal(state.jsonBody?.status, "degraded");
  assert.equal(state.jsonBody?.kv, "error");
  assert.equal(state.jsonBody?.credentials, "ok");
  assert.match(String(state.jsonBody?.error), /ECONNREFUSED/);
  assert.doesNotMatch(JSON.stringify(state.jsonBody), /test-client-secret-value/);
});

test("/health returns 503 degraded when OAuth credentials are missing", async () => {
  resetMocks();
  delete process.env.WK_CLIENT_SECRET;
  const { res, state } = createMockRes();

  await healthHandler(createMockReq(), res);

  assert.equal(state.statusCode, 503);
  assert.equal(state.jsonBody?.status, "degraded");
  assert.equal(state.jsonBody?.kv, "ok");
  assert.equal(state.jsonBody?.credentials, "missing");
});

test("checkKvHealth enforces bounded timeout when KV hangs", async () => {
  resetMocks();
  activeKvImpl.get = () => new Promise(() => {});

  const result = await checkKvHealth(25);
  assert.equal(result.ok, false);
  assert.match(String(result.error), /timed out/i);
});

test("storeToken wraps KV failures in RelayStorageError", async () => {
  resetMocks();
  activeKvImpl.set = async () => {
    throw new Error("WRONGTYPE or read-only");
  };

  const entry: TokenEntry = {
    access_token: "at",
    refresh_token: "rt",
    token_type: "Bearer",
    expiry: new Date().toISOString(),
    consumed: false,
    created_at: new Date().toISOString(),
  };

  await assert.rejects(
    () => storeToken("state-1", entry),
    (err: unknown) => err instanceof RelayStorageError,
  );
});

test("/callback returns 502 with Google OAuth error code on 400 invalid_client", async () => {
  resetMocks();
  const origFetch = globalThis.fetch;
  globalThis.fetch = async () =>
    new Response(
      JSON.stringify({
        error: "invalid_client",
        error_description: "Unauthorized",
      }),
      { status: 400, headers: { "Content-Type": "application/json" } },
    );

  try {
    const { res, state } = createMockRes();
    await callbackHandler(
      createMockReq({ query: { code: "auth-code", state: "state-123" } }),
      res,
    );

    assert.equal(state.statusCode, 502);
    const html = String(state.body);
    assert.match(html, /Google token exchange failed \(HTTP 400: invalid_client\)/);
    assert.doesNotMatch(html, /Failed to exchange authorization code for token/);
    assert.doesNotMatch(html, /test-client-secret-value/);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("/callback returns 503 identifying KV storage failure when storeToken throws", async () => {
  resetMocks();
  const origFetch = globalThis.fetch;
  globalThis.fetch = async () =>
    new Response(
      JSON.stringify({
        access_token: "access-tok",
        refresh_token: "refresh-tok",
        token_type: "Bearer",
        expires_in: 3600,
      }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  activeKvImpl.set = async () => {
    throw new Error("KV write failed");
  };

  try {
    const { res, state } = createMockRes();
    await callbackHandler(
      createMockReq({ query: { code: "auth-code", state: "state-456" } }),
      res,
    );

    assert.equal(state.statusCode, 503);
    const html = String(state.body);
    assert.match(html, /Relay storage unavailable \(KV error\)/);
    assert.match(html, /--no-relay/);
    assert.match(html, /--manual/);
    assert.doesNotMatch(html, /Failed to exchange authorization code for token/);
    assert.doesNotMatch(html, /refresh-tok/);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("/callback returns 502 on upstream fetch failure or missing access_token", async () => {
  resetMocks();
  const origFetch = globalThis.fetch;

  globalThis.fetch = async () => {
    throw new Error("ECONNRESET oauth2.googleapis.com");
  };
  try {
    const { res, state } = createMockRes();
    await callbackHandler(
      createMockReq({ query: { code: "auth-code", state: "state-net" } }),
      res,
    );
    assert.equal(state.statusCode, 502);
    assert.match(String(state.body), /Google token exchange failed/);
  } finally {
    globalThis.fetch = origFetch;
  }

  globalThis.fetch = async () =>
    new Response(JSON.stringify({ token_type: "Bearer" }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  try {
    const { res, state } = createMockRes();
    await callbackHandler(
      createMockReq({ query: { code: "auth-code", state: "state-no-at" } }),
      res,
    );
    assert.equal(state.statusCode, 502);
    assert.match(String(state.body), /missing access_token/);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("/callback returns 200 and stages token in KV on success", async () => {
  resetMocks();
  const origFetch = globalThis.fetch;
  globalThis.fetch = async () =>
    new Response(
      JSON.stringify({
        access_token: "access-ok",
        refresh_token: "refresh-ok",
        token_type: "Bearer",
        expires_in: 3600,
      }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );

  try {
    const { res, state } = createMockRes();
    await callbackHandler(
      createMockReq({ query: { code: "auth-code", state: "state-ok" } }),
      res,
    );

    assert.equal(state.statusCode, 200);
    assert.match(String(state.body), /Authorization Successful/);
    assert.ok(kvStore.has("token:state-ok"));
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("/token/[state] handles 200 ready, 410 consumed, 202 pending, 404 not_found, and 503 KV error", async () => {
  resetMocks();

  // 404 not_found
  {
    const { res, state } = createMockRes();
    await tokenHandler(createMockReq({ query: { state: "missing" } }), res);
    assert.equal(state.statusCode, 404);
    assert.equal(state.jsonBody?.error, "not_found");
  }

  // 202 pending
  kvStore.set("token:pending", {
    value: JSON.stringify({
      access_token: "",
      refresh_token: "",
      token_type: "Bearer",
      expiry: new Date().toISOString(),
      consumed: false,
      created_at: new Date().toISOString(),
    }),
    ttl: 300,
  });
  {
    const { res, state } = createMockRes();
    await tokenHandler(createMockReq({ query: { state: "pending" } }), res);
    assert.equal(state.statusCode, 202);
    assert.equal(state.jsonBody?.status, "pending");
  }

  // 200 ready -> then 410 consumed on second call
  kvStore.set("token:ready", {
    value: JSON.stringify({
      access_token: "at-1",
      refresh_token: "rt-1",
      token_type: "Bearer",
      expiry: "2026-12-09T00:00:00.000Z",
      consumed: false,
      created_at: "2026-12-08T00:00:00.000Z",
    }),
    ttl: 300,
  });
  {
    const { res, state } = createMockRes();
    await tokenHandler(createMockReq({ query: { state: "ready" } }), res);
    assert.equal(state.statusCode, 200);
    assert.equal(state.jsonBody?.access_token, "at-1");
    assert.equal(state.jsonBody?.refresh_token, "rt-1");
  }
  {
    const { res, state } = createMockRes();
    await tokenHandler(createMockReq({ query: { state: "ready" } }), res);
    assert.equal(state.statusCode, 410);
    assert.equal(state.jsonBody?.error, "consumed");
  }

  // 503 on KV failure
  activeKvImpl.get = async () => {
    throw new Error("redis unreachable");
  };
  {
    const { res, state } = createMockRes();
    await tokenHandler(createMockReq({ query: { state: "ready" } }), res);
    assert.equal(state.statusCode, 503);
    assert.equal(state.jsonBody?.error, "relay_storage_unavailable");
    assert.match(String(state.jsonBody?.message), /--no-relay/);
  }
});

test("/status/[state] handles 200 statuses and 503 KV error", async () => {
  resetMocks();

  {
    const { res, state } = createMockRes();
    await statusHandler(createMockReq({ query: { state: "unknown" } }), res);
    assert.equal(state.statusCode, 200);
    assert.equal(state.jsonBody?.status, "not_found");
  }

  kvStore.set("token:ready-status", {
    value: JSON.stringify({
      access_token: "at-1",
      refresh_token: "rt-1",
      token_type: "Bearer",
      expiry: "2026-12-09T00:00:00.000Z",
      consumed: false,
      created_at: "2026-12-08T00:00:00.000Z",
    }),
    ttl: 300,
  });
  {
    const { res, state } = createMockRes();
    await statusHandler(
      createMockReq({ query: { state: "ready-status" } }),
      res,
    );
    assert.equal(state.statusCode, 200);
    assert.equal(state.jsonBody?.status, "ready");
  }

  activeKvImpl.get = async () => {
    throw new Error("redis down");
  };
  {
    const { res, state } = createMockRes();
    await statusHandler(
      createMockReq({ query: { state: "ready-status" } }),
      res,
    );
    assert.equal(state.statusCode, 503);
    assert.equal(state.jsonBody?.error, "relay_storage_unavailable");
  }
});

test("/callback rejects duplicate array query params with 400 without calling fetch or KV", async () => {
  resetMocks();
  const origFetch = globalThis.fetch;
  let fetchCalled = false;
  globalThis.fetch = async () => {
    fetchCalled = true;
    throw new Error("should not call fetch");
  };

  try {
    const cases: Array<{ query: Record<string, string | string[]>; expected: RegExp }> = [
      {
        query: { code: "c1", state: ["s1", "s2"] },
        expected: /Invalid state parameter/,
      },
      {
        query: { code: ["c1", "c2"], state: "s1" },
        expected: /Invalid authorization code parameter/,
      },
      {
        query: { error: ["access_denied", "server_error"] },
        expected: /Invalid error parameter/,
      },
      {
        query: { error: "access_denied", error_description: ["a", "b"] },
        expected: /Invalid error_description parameter/,
      },
    ];

    for (const tc of cases) {
      const { res, state } = createMockRes();
      await callbackHandler(createMockReq({ query: tc.query }), res);
      assert.equal(state.statusCode, 400);
      assert.match(String(state.body), tc.expected);
      assert.equal(fetchCalled, false);
      assert.equal(kvStore.size, 0);
    }
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("/status/[state] and /token/[state] reject duplicate array state with 400 JSON", async () => {
  resetMocks();

  {
    const { res, state } = createMockRes();
    await statusHandler(createMockReq({ query: { state: ["s1", "s2"] } }), res);
    assert.equal(state.statusCode, 400);
    assert.equal(state.jsonBody?.error, "Invalid state parameter");
  }

  {
    const { res, state } = createMockRes();
    await tokenHandler(createMockReq({ query: { state: ["s1", "s2"] } }), res);
    assert.equal(state.statusCode, 400);
    assert.equal(state.jsonBody?.error, "Invalid state parameter");
  }
});

test("/privacy and /terms use public automagik-si/workit and automagik.dev/.si domains", async () => {
  for (const h of [privacyHandler, termsHandler]) {
    const { res, state } = createMockRes();
    await h(createMockReq(), res);
    assert.equal(state.statusCode, 200);
    const html = String(state.body);
    assert.doesNotMatch(html, /namastex\.io/i);
    assert.doesNotMatch(html, /automagik-dev\/workit/i);
    assert.match(html, /https:\/\/github\.com\/automagik-si\/workit/);
    assert.match(html, /automagik\.(dev|si)/);
  }
});
