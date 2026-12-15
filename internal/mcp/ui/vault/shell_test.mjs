import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

import { buildVaultBundle } from "./build.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const bundlePath = resolve(here, "../assets/vault.js");

function loadCommittedVaultBundle() {
  const code = readFileSync(bundlePath, "utf8");
  const sandbox = {
    module: { exports: {} },
    crypto: globalThis.crypto,
    TextEncoder,
    TextDecoder,
    Uint8Array,
    ArrayBuffer,
    DataView,
    BigInt,
    btoa,
    atob,
    Buffer,
    AbortController,
    setTimeout,
    clearTimeout,
  };
  vm.runInNewContext(code, sandbox);
  return sandbox.module.exports;
}

const {
  IDLE_TIMEOUT_MS,
  buildVerifyPayload,
  createVaultShell,
  encodeBase64URL,
} = loadCommittedVaultBundle();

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

test("deterministic bundle matches sources and forbids unsafe APIs", async () => {
  const shellSrc = readFileSync(resolve(here, "shell.js"), "utf8");
  const built = readFileSync(bundlePath, "utf8");

  if (existsSync(resolve(here, "node_modules/esbuild"))) {
    assert.equal(built, await buildVaultBundle());
  }

  const forbiddenEverywhere = [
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
    "toJSON",
  ];
  for (const name of ["shell.js", "crypto.mjs", "wrap.mjs", "prf.mjs", "trust.mjs", "unlock.mjs", "entry.mjs"]) {
    const src = readFileSync(resolve(here, name), "utf8");
    for (const token of forbiddenEverywhere) {
      assert.equal(src.includes(token), false, name + " must not reference " + token);
    }
  }
  for (const token of forbiddenEverywhere) {
    assert.equal(built.includes(token), false, "vault.js must not reference " + token);
  }
  assert.equal(shellSrc.includes("getClientExtensionResults"), false, "shell.js must never call getClientExtensionResults");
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
  assert.equal(verifyReq.init.referrer, "");
  assert.equal(verifyReq.init.referrerPolicy, "same-origin");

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

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

test("late session responses after lock, pagehide, hidden, idle, and bfcache do not undo wipe", async () => {
  const triggers = [
    {
      name: "lock",
      fire: ({ shell }) => shell.lock(),
    },
    {
      name: "pagehide",
      fire: ({ window }) => window.dispatch("pagehide", {}),
    },
    {
      name: "hidden",
      fire: ({ document }) => {
        document.visibilityState = "hidden";
        document.dispatch("visibilitychange", {});
      },
    },
    {
      name: "idle",
      fire: ({ shell }) => shell.clearSensitiveState("idle"),
    },
    {
      name: "bfcache-persisted",
      fire: ({ window }) => window.dispatch("pageshow", { persisted: true }),
    },
  ];

  for (const trig of triggers) {
    const { document, window, elements } = makeMockDOM();
    const pendingFetch = deferred();
    let seenSignal = null;

    const shell = createVaultShell({
      document,
      window,
      fetch: async (_url, init) => {
        seenSignal = init.signal;
        return pendingFetch.promise;
      },
      navigator: {},
      setTimeout: () => 1,
      clearTimeout: () => {},
    });
    shell.installLifecycleGuards();

    const loadPromise = shell.loadSession();
    assert.ok(seenSignal, trig.name + ": fetch must receive AbortSignal");
    assert.equal(seenSignal.aborted, false);

    trig.fire({ shell, document, window });
    assert.equal(seenSignal.aborted, true, trig.name + ": clearSensitiveState must abort active fetch");

    // Simulate a late synthetic response that ignores AbortSignal and still resolves.
    pendingFetch.resolve({
      ok: true,
      status: 200,
      json: async () => ({
        authenticated: true,
        subject: "late-user",
        csrf_token: "late-csrf-token",
        rp_id: "automagik.si",
        has_vault: true,
        vault_epoch: 1,
        vault_revision: 1,
      }),
    });

    const result = await loadPromise;
    assert.equal(result, null, trig.name + ": stale loadSession must return null");
    assert.equal(shell.getState().locked, true, trig.name + ": must stay locked");
    assert.equal(shell.getState().hasCsrfToken, false, trig.name + ": must not restore csrfToken");
    assert.equal(elements.get("vault-subject").textContent, "", trig.name + ": DOM subject must stay empty");
  }
});

test("late verify responses after lock, hidden, idle, and bfcache do not restore permit", async () => {
  const triggers = [
    { name: "lock", fire: ({ shell }) => shell.lock() },
    {
      name: "hidden",
      fire: ({ document }) => {
        document.visibilityState = "hidden";
        document.dispatch("visibilitychange", {});
      },
    },
    { name: "idle", fire: ({ fireIdle }) => fireIdle() },
    { name: "bfcache-persisted", fire: ({ window }) => window.dispatch("pageshow", { persisted: true }) },
  ];

  for (const trig of triggers) {
    const { document, window, elements } = makeMockDOM();
    const pendingVerify = deferred();
    let idleCb = null;
    let verifySignal = null;

    const shell = createVaultShell({
      document,
      window,
      fetch: async (url, init) => {
        if (url === "/vault/v1/session") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              authenticated: true,
              subject: "user-late-verify",
              csrf_token: "csrf-verify-test",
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
              challenge_id: encodeBase64URL(new Uint8Array(32).fill(4)),
              challenge: encodeBase64URL(new Uint8Array(32).fill(5)),
              rp_id: "automagik.si",
              action: "vault_unlock",
            }),
          };
        }
        if (url === "/vault/v1/verify") {
          verifySignal = init.signal;
          return pendingVerify.promise;
        }
        throw new Error("unexpected url " + url);
      },
      navigator: {
        credentials: {
          async get() {
            return {
              rawId: new Uint8Array([1, 2, 3]).buffer,
              response: {
                clientDataJSON: new Uint8Array([123, 125]).buffer,
                authenticatorData: new Uint8Array(37).fill(1).buffer,
                signature: new Uint8Array([9, 8, 7]).buffer,
                userHandle: null,
              },
            };
          },
        },
      },
      setTimeout: (fn) => {
        idleCb = fn;
        return 7;
      },
      clearTimeout: () => {
        idleCb = null;
      },
    });
    shell.installLifecycleGuards();

    await shell.loadSession();
    const verifyPromise = shell.verifyAction("vault_unlock");

    // Wait until /vault/v1/verify fetch has been initiated.
    while (!verifySignal) {
      await new Promise((r) => setImmediate(r));
    }

    trig.fire({ shell, document, window, fireIdle: () => idleCb && idleCb() });
    assert.equal(verifySignal.aborted, true, trig.name + ": verify fetch must be aborted");

    pendingVerify.resolve({
      ok: true,
      status: 200,
      json: async () => ({
        permit_id: "late-permit",
        action: "vault_unlock",
        expires_at: "2026-12-15T15:00:00Z",
      }),
    });

    await assert.rejects(() => verifyPromise, /cancelled after state clear/);
    assert.equal(shell.getState().locked, true, trig.name + ": must remain locked");
    assert.equal(shell.getState().hasActivePermit, false, trig.name + ": must not store late permit");
    assert.equal(elements.get("vault-permit").textContent, "", trig.name + ": DOM permit must stay empty");
  }
});

test("logout from locked state obtains CSRF without unlocking and confirms server logout", async () => {
  const { document, window, elements } = makeMockDOM();
  const calls = [];
  const pendingLogout = deferred();

  const shell = createVaultShell({
    document,
    window,
    fetch: async (url, init) => {
      calls.push({ url, method: init.method, csrf: init.headers["X-Workit-Vault-CSRF"] || null });
      if (url === "/vault/v1/session") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            authenticated: true,
            subject: "user-locked-logout",
            csrf_token: "fresh-logout-csrf",
            rp_id: "automagik.si",
            has_vault: true,
            vault_epoch: 1,
            vault_revision: 1,
          }),
        };
      }
      if (url === "/vault/auth/logout") {
        return pendingLogout.promise;
      }
      throw new Error("unexpected url " + url);
    },
    navigator: {},
    setTimeout: () => 1,
    clearTimeout: () => {},
  });

  await shell.loadSession();
  const buf = shell.trackBuffer(new Uint8Array([9, 9, 9]));

  // Lock first — clears local CSRF token and buffers.
  shell.lock();
  assert.deepEqual(Array.from(buf), [0, 0, 0]);
  assert.equal(shell.getState().hasCsrfToken, false);
  assert.equal(shell.getState().locked, true);

  // Initiate logout while locked — must NOT claim "Signed out." before server confirms!
  const logoutPromise = shell.logout();
  assert.notEqual(elements.get("vault-status").textContent, "Signed out.");

  while (!calls.some((c) => c.url === "/vault/auth/logout")) {
    await new Promise((r) => setImmediate(r));
  }

  // Must remain locked with no stored CSRF token or subject even after fetching /vault/v1/session.
  assert.equal(shell.getState().locked, true);
  assert.equal(shell.getState().hasCsrfToken, false);
  assert.equal(elements.get("vault-subject").textContent, "");
  assert.notEqual(elements.get("vault-status").textContent, "Signed out.");

  const logoutCall = calls.find((c) => c.url === "/vault/auth/logout");
  assert.equal(logoutCall.method, "POST");
  assert.equal(logoutCall.csrf, "fresh-logout-csrf");

  pendingLogout.resolve({ ok: true, status: 204 });
  const ok = await logoutPromise;
  assert.equal(ok, true);
  assert.equal(elements.get("vault-status").textContent, "Signed out.");
});

test("logout reports explicit failure with retry guidance when POST logout fails, and succeeds on 401 session absence", async () => {
  // 1. Failed POST /vault/auth/logout (HTTP 500) must NOT report "Signed out."
  {
    const { document, window, elements } = makeMockDOM();
    const shell = createVaultShell({
      document,
      window,
      fetch: async (url) => {
        if (url === "/vault/v1/session") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              authenticated: true,
              subject: "user-fail-logout",
              csrf_token: "csrf-fail-logout",
              rp_id: "automagik.si",
              has_vault: false,
            }),
          };
        }
        if (url === "/vault/auth/logout") {
          return { ok: false, status: 500 };
        }
        throw new Error("unexpected url " + url);
      },
      navigator: {},
      setTimeout: () => 1,
      clearTimeout: () => {},
    });

    await shell.loadSession();
    const ok = await shell.logout();
    assert.equal(ok, false);
    assert.equal(shell.getState().locked, true);
    assert.equal(shell.getState().hasCsrfToken, false);
    assert.notEqual(elements.get("vault-status").textContent, "Signed out.");
    assert.match(elements.get("vault-status").textContent, /failed.*retry/i);
  }

  // 2. Network error on POST /vault/auth/logout must NOT report "Signed out."
  {
    const { document, window, elements } = makeMockDOM();
    const shell = createVaultShell({
      document,
      window,
      fetch: async (url) => {
        if (url === "/vault/v1/session") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              authenticated: true,
              subject: "user-net-logout",
              csrf_token: "csrf-net-logout",
              rp_id: "automagik.si",
              has_vault: false,
            }),
          };
        }
        if (url === "/vault/auth/logout") {
          throw new Error("network down");
        }
        throw new Error("unexpected url " + url);
      },
      navigator: {},
      setTimeout: () => 1,
      clearTimeout: () => {},
    });

    await shell.loadSession();
    const ok = await shell.logout();
    assert.equal(ok, false);
    assert.notEqual(elements.get("vault-status").textContent, "Signed out.");
    assert.match(elements.get("vault-status").textContent, /failed.*retry/i);
  }

  // 3. Locked -> logout when GET /vault/v1/session returns 401 confirms already signed out.
  {
    const { document, window, elements } = makeMockDOM();
    let postCalls = 0;
    const shell = createVaultShell({
      document,
      window,
      fetch: async (url) => {
        if (url === "/vault/v1/session") {
          return { ok: false, status: 401 };
        }
        postCalls += 1;
        return { ok: true, status: 204 };
      },
      navigator: {},
      setTimeout: () => 1,
      clearTimeout: () => {},
    });

    const ok = await shell.logout();
    assert.equal(ok, true);
    assert.equal(postCalls, 0);
    assert.equal(elements.get("vault-status").textContent, "Signed out.");
  }
});
