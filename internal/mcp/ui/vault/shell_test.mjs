import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  IDLE_TIMEOUT_MS,
  buildVerifyPayload,
  createVaultShell,
  encodeBase64URL,
} from "./shell.js";
import { buildVaultBundle } from "./build.mjs";

const here = dirname(fileURLToPath(import.meta.url));

function makeMockElement() {
  const listeners = new Map();
  let textVal = "";
  return {
    get textContent() {
      return textVal;
    },
    set textContent(v) {
      textVal = String(v);
    },
    set innerHTML(_v) {
      throw new Error("forbidden innerHTML write");
    },
    set outerHTML(_v) {
      throw new Error("forbidden outerHTML write");
    },
    insertAdjacentHTML() {
      throw new Error("forbidden insertAdjacentHTML call");
    },
    addEventListener(name, fn) {
      listeners.set(name, fn);
    },
    click() {
      const fn = listeners.get("click");
      if (fn) fn();
    },
  };
}

function makeMockDOM() {
  const elements = new Map([
    ["vault-subject", makeMockElement()],
    ["vault-meta", makeMockElement()],
    ["vault-permit", makeMockElement()],
    ["vault-status", makeMockElement()],
    ["vault-lock-btn", makeMockElement()],
    ["vault-logout-btn", makeMockElement()],
  ]);
  const docListeners = new Map();
  const winListeners = new Map();

  const document = {
    visibilityState: "visible",
    getElementById(id) {
      return elements.get(id) || null;
    },
    addEventListener(name, fn) {
      const arr = docListeners.get(name) || [];
      arr.push(fn);
      docListeners.set(name, arr);
    },
    dispatch(name, event) {
      for (const fn of docListeners.get(name) || []) {
        fn(event);
      }
    },
  };

  const window = {
    addEventListener(name, fn) {
      const arr = winListeners.get(name) || [];
      arr.push(fn);
      winListeners.set(name, arr);
    },
    dispatch(name, event) {
      for (const fn of winListeners.get(name) || []) {
        fn(event);
      }
    },
  };

  return { document, window, elements };
}

test("deterministic bundle matches shell.js and forbids unsafe APIs", () => {
  const src = readFileSync(resolve(here, "shell.js"), "utf8");
  const built = readFileSync(resolve(here, "../assets/vault.js"), "utf8");
  assert.equal(built, buildVaultBundle(src));

  const forbidden = [
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "document.write",
    "localStorage",
    "sessionStorage",
    "indexedDB",
    "serviceWorker",
    "eval(",
    "new Function",
    "getClientExtensionResults",
    "toJSON",
  ];
  for (const token of forbidden) {
    assert.equal(src.includes(token), false, "shell.js must not reference " + token);
    assert.equal(built.includes(token), false, "vault.js must not reference " + token);
  }
});

test("verifyAction strips prf and clientExtensionResults from network payload", async () => {
  const { document, window } = makeMockDOM();
  const capturedRequests = [];
  let extCalled = false;
  let toJSONCalled = false;

  const mockFetch = async (url, init) => {
    capturedRequests.push({ url, init });
    if (url === "/vault/v1/session") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          authenticated: true,
          subject: "user-alpha",
          csrf_token: "csrf-token-value",
          rp_id: "automagik.si",
          has_vault: false,
        }),
      };
    }
    if (url === "/vault/v1/challenge") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          challenge_id: encodeBase64URL(new Uint8Array(32).fill(1)),
          challenge: encodeBase64URL(new Uint8Array(32).fill(2)),
          rp_id: "automagik.si",
          action: "vault_unlock",
        }),
      };
    }
    if (url === "/vault/v1/verify") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          permit_id: "permit-value",
          action: "vault_unlock",
          expires_at: "2026-12-15T15:00:00Z",
        }),
      };
    }
    throw new Error("unexpected url " + url);
  };

  const mockNav = {
    credentials: {
      async get() {
        return {
          rawId: new Uint8Array([10, 11, 12]).buffer,
          prf: { results: { first: new Uint8Array(32).fill(9) } },
          clientExtensionResults: { prf: { results: { first: new Uint8Array(32).fill(9) } } },
          getClientExtensionResults() {
            extCalled = true;
            return { prf: { results: { first: new Uint8Array(32).fill(9) } } };
          },
          toJSON() {
            toJSONCalled = true;
            return { prf: "leak" };
          },
          response: {
            clientDataJSON: new Uint8Array([123, 125]).buffer,
            authenticatorData: new Uint8Array(37).fill(3).buffer,
            signature: new Uint8Array([4, 5, 6]).buffer,
            userHandle: new Uint8Array([7, 8]).buffer,
          },
        };
      },
    },
  };

  const shell = createVaultShell({
    document,
    window,
    fetch: mockFetch,
    navigator: mockNav,
    setTimeout: () => 1,
    clearTimeout: () => {},
  });

  await shell.loadSession();
  const prfInput = new Uint8Array(32).fill(5);
  await shell.verifyAction("vault_unlock", { prfFirstInput: prfInput });

  assert.equal(extCalled, false);
  assert.equal(toJSONCalled, false);

  const verifyReq = capturedRequests.find((r) => r.url === "/vault/v1/verify");
  assert.ok(verifyReq);
  assert.equal(verifyReq.init.headers["X-Workit-Vault-CSRF"], "csrf-token-value");
  assert.equal(verifyReq.init.credentials, "same-origin");
  assert.equal(verifyReq.init.mode, "same-origin");
  assert.equal(verifyReq.init.cache, "no-store");

  const parsed = JSON.parse(verifyReq.init.body);
  assert.deepEqual(
    Object.keys(parsed).sort(),
    ["authenticator_data", "challenge_id", "client_data_json", "raw_id", "signature", "user_handle"],
  );
  assert.equal(verifyReq.init.body.includes("prf"), false);
  assert.equal(verifyReq.init.body.includes("clientExtensionResults"), false);
  assert.equal(verifyReq.init.body.includes("extensions"), false);
});

test("textContent-only rendering prevents XSS injection", async () => {
  const { document, window, elements } = makeMockDOM();
  const payload = '<img src=x onerror="alert(1)"><script>alert(2)</script>';

  const shell = createVaultShell({
    document,
    window,
    fetch: async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        authenticated: true,
        subject: payload,
        csrf_token: "csrf-xss-test",
        rp_id: "automagik.si",
        has_vault: false,
      }),
    }),
    navigator: {},
    setTimeout: () => 1,
    clearTimeout: () => {},
  });

  await shell.loadSession();
  assert.equal(elements.get("vault-subject").textContent, payload);
});

test("clears DOM and sensitive buffers on pagehide, visibilitychange, lock, and 2-min idle", async () => {
  const { document, window, elements } = makeMockDOM();
  let scheduledFn = null;
  let scheduledDelay = null;

  const shell = createVaultShell({
    document,
    window,
    fetch: async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        authenticated: true,
        subject: "user-beta",
        csrf_token: "csrf-life-test",
        rp_id: "automagik.si",
        has_vault: true,
        vault_epoch: 1,
        vault_revision: 2,
      }),
    }),
    navigator: {},
    setTimeout: (fn, ms) => {
      scheduledFn = fn;
      scheduledDelay = ms;
      return 42;
    },
    clearTimeout: () => {
      scheduledFn = null;
    },
  });

  shell.installLifecycleGuards();

  // 1. 2-minute idle timer clears buffers and DOM
  await shell.loadSession();
  const bufIdle = shell.trackBuffer(new Uint8Array([1, 2, 3, 4]));
  assert.equal(scheduledDelay, IDLE_TIMEOUT_MS);
  assert.equal(IDLE_TIMEOUT_MS, 120000);
  scheduledFn();
  assert.deepEqual(Array.from(bufIdle), [0, 0, 0, 0]);
  assert.equal(elements.get("vault-subject").textContent, "");
  assert.equal(shell.getState().locked, true);
  assert.equal(shell.getState().hasCsrfToken, false);

  // 2. pagehide clears buffers and DOM
  await shell.loadSession();
  const bufHide = shell.trackBuffer(new Uint8Array([5, 6, 7, 8]));
  window.dispatch("pagehide", {});
  assert.deepEqual(Array.from(bufHide), [0, 0, 0, 0]);
  assert.equal(elements.get("vault-subject").textContent, "");
  assert.equal(shell.getState().locked, true);

  // 3. visibilitychange hidden clears buffers
  await shell.loadSession();
  const bufVis = shell.trackBuffer(new Uint8Array([9, 10, 11, 12]));
  document.visibilityState = "hidden";
  document.dispatch("visibilitychange", {});
  assert.deepEqual(Array.from(bufVis), [0, 0, 0, 0]);
  assert.equal(shell.getState().locked, true);

  // 4. explicit lock button clears buffers
  document.visibilityState = "visible";
  await shell.loadSession();
  const bufLock = shell.trackBuffer(new Uint8Array([13, 14, 15, 16]));
  elements.get("vault-lock-btn").click();
  assert.deepEqual(Array.from(bufLock), [0, 0, 0, 0]);
  assert.equal(shell.getState().locked, true);
});

test("rejects bfcache restored pages (pageshow event.persisted)", async () => {
  const { document, window, elements } = makeMockDOM();
  const shell = createVaultShell({
    document,
    window,
    fetch: async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        authenticated: true,
        subject: "user-gamma",
        csrf_token: "csrf-bfcache-test",
        rp_id: "automagik.si",
        has_vault: false,
      }),
    }),
    navigator: { credentials: { get: async () => ({}) } },
    setTimeout: () => 1,
    clearTimeout: () => {},
  });

  shell.installLifecycleGuards();
  await shell.loadSession();
  const buf = shell.trackBuffer(new Uint8Array([21, 22, 23]));

  window.dispatch("pageshow", { persisted: true });
  assert.deepEqual(Array.from(buf), [0, 0, 0]);
  assert.equal(shell.getState().restoredFromBFCache, true);
  assert.equal(shell.getState().locked, true);
  assert.equal(elements.get("vault-subject").textContent, "");

  await assert.rejects(() => shell.verifyAction("vault_unlock"), /restored page/);
  const reloaded = await shell.loadSession();
  assert.equal(reloaded, null);
});

test("buildVerifyPayload omits user_handle when absent or empty", () => {
  const out = buildVerifyPayload("chal-id", {
    rawId: new Uint8Array([1, 2]),
    response: {
      clientDataJSON: new Uint8Array([3, 4]),
      authenticatorData: new Uint8Array(37),
      signature: new Uint8Array([5, 6]),
      userHandle: null,
    },
  });
  assert.equal("user_handle" in out, false);
});
