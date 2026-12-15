export const IDLE_TIMEOUT_MS = 120000;

const ALLOWED_VERIFY_KEYS = Object.freeze([
  "challenge_id",
  "raw_id",
  "client_data_json",
  "authenticator_data",
  "signature",
  "user_handle",
]);

const SENSITIVE_TEXT_ELEMENT_IDS = Object.freeze([
  "vault-subject",
  "vault-meta",
  "vault-permit",
  "vault-recovery-display",
  "vault-recovery-print-view",
  "vault-grants-list",
  "vault-slots-list",
  "vault-exec-output",
  "vault-guidance",
  "vault-error",
  "lease-proposal-summary",
  "lease-active-list",
]);

const SENSITIVE_INPUT_IDS = Object.freeze([
  "vault-recovery-input",
  "vault-recovery-confirm",
  "vault-reset-confirm-text",
  "vault-exec-args-input",
  "lease-pairing-ref-input",
]);

const SENSITIVE_CHECKBOX_IDS = Object.freeze([
  "vault-remove-slot-confirm",
  "vault-reset-confirm-check",
  "vault-delete-grant-confirm",
  "vault-exec-approve-check",
  "lease-approve-confirm",
]);

const SENSITIVE_SELECT_IDS = Object.freeze([
  "vault-create-cred-select",
  "vault-recovery-cred-select",
  "vault-add-slot-select",
  "vault-remove-slot-select",
  "vault-reset-cred-select",
  "vault-grant-select",
  "lease-revoke-select",
]);

function toUint8Array(input) {
  if (input instanceof Uint8Array) {
    return input;
  }
  if (input instanceof ArrayBuffer) {
    return new Uint8Array(input);
  }
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  throw new TypeError("expected ArrayBuffer or Uint8Array");
}

export function encodeBase64URL(input) {
  const bytes = toUint8Array(input);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  let std;
  if (typeof btoa === "function") {
    std = btoa(binary);
  } else if (typeof Buffer !== "undefined") {
    std = Buffer.from(bytes).toString("base64");
  } else {
    throw new Error("base64 encoder unavailable");
  }
  return std.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function decodeBase64URL(encoded) {
  if (typeof encoded !== "string" || encoded.length === 0) {
    throw new TypeError("base64url input must be a non-empty string");
  }
  if (!/^[A-Za-z0-9_-]+$/.test(encoded)) {
    throw new TypeError("non-canonical base64url input");
  }
  const padLen = (4 - (encoded.length % 4)) % 4;
  const std = encoded.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
  let out;
  if (typeof atob === "function") {
    const bin = atob(std);
    out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      out[i] = bin.charCodeAt(i);
    }
  } else if (typeof Buffer !== "undefined") {
    const buf = Buffer.from(std, "base64");
    out = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  } else {
    throw new Error("base64 decoder unavailable");
  }
  if (encodeBase64URL(out) !== encoded) {
    throw new TypeError("non-canonical base64url encoding");
  }
  return out;
}

export function buildVerifyPayload(challengeId, assertion) {
  if (typeof challengeId !== "string" || challengeId.length === 0) {
    throw new TypeError("challenge_id is required");
  }
  if (!assertion || typeof assertion !== "object" || !assertion.response) {
    throw new TypeError("valid WebAuthn assertion is required");
  }
  const resp = assertion.response;
  const payload = Object.create(null);
  payload.challenge_id = challengeId;
  payload.raw_id = encodeBase64URL(assertion.rawId);
  payload.client_data_json = encodeBase64URL(resp.clientDataJSON);
  payload.authenticator_data = encodeBase64URL(resp.authenticatorData);
  payload.signature = encodeBase64URL(resp.signature);

  if (resp.userHandle !== null && resp.userHandle !== undefined) {
    const handleBytes = toUint8Array(resp.userHandle);
    if (handleBytes.length > 0) {
      payload.user_handle = encodeBase64URL(handleBytes);
    }
  }

  for (const key of Object.keys(payload)) {
    if (!ALLOWED_VERIFY_KEYS.includes(key)) {
      throw new Error("unexpected verify payload key: " + key);
    }
  }
  return payload;
}

export function createVaultShell(env) {
  const doc = env.document;
  const win = env.window;
  const fetchFn = env.fetch;
  const nav = env.navigator;
  const setTimer = env.setTimeout || setTimeout;
  const clearTimer = env.clearTimeout || clearTimeout;

  let csrfToken = null;
  let sessionSubject = "";
  let rpId = "automagik.si";
  let activePermit = null;
  let locked = false;
  let restoredFromBFCache = false;
  let idleTimerId = null;
  let opGeneration = 0;
  const activeControllers = new Set();
  const trackedBuffers = [];
  const clearListeners = new Set();

  function beginAbortableOp() {
    if (typeof AbortController !== "function") {
      return { signal: undefined, finish() {} };
    }
    const controller = new AbortController();
    activeControllers.add(controller);
    return {
      signal: controller.signal,
      finish() {
        activeControllers.delete(controller);
      },
    };
  }

  function abortActiveOps() {
    for (const controller of activeControllers) {
      try {
        controller.abort();
      } catch {
        // Ignore abort errors from custom host environments.
      }
    }
    activeControllers.clear();
  }

  function setText(id, text) {
    if (!doc || typeof doc.getElementById !== "function") {
      return;
    }
    const el = doc.getElementById(id);
    if (el) {
      el.textContent = String(text);
    }
  }

  function clearInputValue(id) {
    if (!doc || typeof doc.getElementById !== "function") {
      return;
    }
    const el = doc.getElementById(id);
    if (el && "value" in el) {
      el.value = "";
    }
  }

  function clearCheckbox(id) {
    if (!doc || typeof doc.getElementById !== "function") {
      return;
    }
    const el = doc.getElementById(id);
    if (el && "checked" in el) {
      el.checked = false;
    }
  }

  function clearSelect(id) {
    if (!doc || typeof doc.getElementById !== "function") {
      return;
    }
    const el = doc.getElementById(id);
    if (el && typeof el.removeChild === "function") {
      while (el.firstChild) {
        el.removeChild(el.firstChild);
      }
    }
    if (el && "value" in el) {
      el.value = "";
    }
  }

  function clearLink(id) {
    if (!doc || typeof doc.getElementById !== "function") {
      return;
    }
    const el = doc.getElementById(id);
    if (!el) {
      return;
    }
    el.textContent = "";
    if (typeof el.removeAttribute === "function") {
      el.removeAttribute("href");
    } else if ("href" in el) {
      el.href = "";
    }
  }

  function getGeneration() {
    return opGeneration;
  }

  function assertGeneration(expectedGen) {
    if (expectedGen !== opGeneration || restoredFromBFCache || locked) {
      throw new Error("vault operation cancelled after state clear");
    }
  }

  function trackBuffer(buf) {
    if (buf instanceof Uint8Array) {
      trackedBuffers.push(buf);
    }
    return buf;
  }

  function wipeBuffers() {
    while (trackedBuffers.length > 0) {
      const buf = trackedBuffers.pop();
      if (buf instanceof Uint8Array) {
        buf.fill(0);
      }
    }
  }

  function stopIdleTimer() {
    if (idleTimerId !== null) {
      clearTimer(idleTimerId);
      idleTimerId = null;
    }
  }

  function resetIdleTimer() {
    stopIdleTimer();
    if (locked || restoredFromBFCache || !csrfToken) {
      return;
    }
    idleTimerId = setTimer(() => {
      clearSensitiveState("idle");
    }, IDLE_TIMEOUT_MS);
  }

  function onClear(fn) {
    if (typeof fn === "function") {
      clearListeners.add(fn);
    }
  }

  function clearSensitiveState(reason) {
    opGeneration += 1;
    abortActiveOps();
    stopIdleTimer();
    wipeBuffers();
    csrfToken = null;
    sessionSubject = "";
    activePermit = null;
    locked = true;

    for (const fn of clearListeners) {
      try {
        fn(reason);
      } catch {
        // Best-effort clear callback.
      }
    }

    for (const id of SENSITIVE_TEXT_ELEMENT_IDS) {
      setText(id, "");
    }
    for (const id of SENSITIVE_INPUT_IDS) {
      clearInputValue(id);
    }
    for (const id of SENSITIVE_CHECKBOX_IDS) {
      clearCheckbox(id);
    }
    for (const id of SENSITIVE_SELECT_IDS) {
      clearSelect(id);
    }
    clearLink("vault-authorize-link");

    if (reason === "bfcache-restored") {
      setText("vault-status", "Page restored from cache. Reload and sign in again.");
    } else if (reason === "idle") {
      setText("vault-status", "Vault locked after inactivity.");
    } else if (reason === "pagehide" || reason === "hidden") {
      setText("vault-status", "Vault state cleared.");
    } else if (reason === "logout-pending") {
      setText("vault-status", "Signing out...");
    } else {
      setText("vault-status", "Vault locked.");
    }
  }

  function sameOriginFetchOptions(method, extraHeaders, body, signal) {
    const headers = Object.assign({ Accept: "application/json" }, extraHeaders || {});
    const opts = {
      method,
      credentials: "same-origin",
      mode: "same-origin",
      cache: "no-store",
      referrer: "",
      referrerPolicy: "same-origin",
      headers,
    };
    if (body !== undefined) {
      opts.body = body;
    }
    if (signal !== undefined) {
      opts.signal = signal;
    }
    return opts;
  }

  async function fetchVaultAPI(path, method, jsonBody, expectedGen) {
    if (restoredFromBFCache) {
      throw new Error("restored page cannot perform vault operations");
    }
    if (locked || !csrfToken) {
      throw new Error("vault session is locked or unauthenticated");
    }
    const gen = typeof expectedGen === "number" ? expectedGen : opGeneration;
    assertGeneration(gen);
    resetIdleTimer();

    const tokenForOp = csrfToken;
    const ensureCurrent = () => {
      assertGeneration(gen);
    };

    const headers = {};
    let body;
    if (method !== "GET" && method !== "HEAD") {
      headers["X-Workit-Vault-CSRF"] = tokenForOp;
    }
    if (jsonBody !== undefined) {
      headers["Content-Type"] = "application/json";
      body = typeof jsonBody === "string" ? jsonBody : JSON.stringify(jsonBody);
    }

    const op = beginAbortableOp();
    let resp;
    try {
      resp = await fetchFn(path, sameOriginFetchOptions(method, headers, body, op.signal));
    } finally {
      op.finish();
    }
    ensureCurrent();

    if (resp.status === 204) {
      resetIdleTimer();
      return { status: 204, data: null };
    }

    let data = null;
    try {
      data = await resp.json();
    } catch {
      data = null;
    }
    ensureCurrent();

    if (!resp.ok) {
      const msg = (data && (data.error_description || data.error)) || "HTTP " + String(resp.status);
      const err = new Error(String(msg));
      err.status = resp.status;
      err.code = data && data.error ? String(data.error) : "request_failed";
      throw err;
    }
    resetIdleTimer();
    return { status: resp.status, data };
  }

  async function loadSession() {
    if (restoredFromBFCache) {
      clearSensitiveState("bfcache-restored");
      return null;
    }
    const gen = opGeneration;
    const op = beginAbortableOp();
    let resp;
    try {
      resp = await fetchFn("/vault/v1/session", sameOriginFetchOptions("GET", null, undefined, op.signal));
    } catch (err) {
      op.finish();
      if (gen !== opGeneration || restoredFromBFCache) {
        return null;
      }
      throw err;
    }
    op.finish();
    if (gen !== opGeneration || restoredFromBFCache) {
      return null;
    }
    if (!resp.ok) {
      clearSensitiveState("unauthenticated");
      setText("vault-status", "Sign in with Automagik ID to access your browser vault.");
      return null;
    }
    let data;
    try {
      data = await resp.json();
    } catch (err) {
      if (gen !== opGeneration || restoredFromBFCache) {
        return null;
      }
      throw err;
    }
    if (gen !== opGeneration || restoredFromBFCache) {
      return null;
    }
    if (!data || data.authenticated !== true || typeof data.csrf_token !== "string" || !data.csrf_token) {
      clearSensitiveState("invalid-session");
      return null;
    }
    locked = false;
    csrfToken = data.csrf_token;
    sessionSubject = typeof data.subject === "string" ? data.subject : "";
    rpId = typeof data.rp_id === "string" && data.rp_id ? data.rp_id : "automagik.si";
    setText("vault-subject", sessionSubject);
    setText(
      "vault-meta",
      data.has_vault ? "Vault epoch " + String(data.vault_epoch) + " (rev " + String(data.vault_revision) + ")" : "No vault enrolled yet",
    );
    setText("vault-status", "Authenticated");
    resetIdleTimer();
    return data;
  }

  async function runVerifiedCeremony(action, options) {
    if (restoredFromBFCache) {
      throw new Error("restored page cannot perform vault operations");
    }
    if (locked || !csrfToken) {
      throw new Error("vault session is locked or unauthenticated");
    }
    if (!nav || !nav.credentials || typeof nav.credentials.get !== "function") {
      throw new Error("WebAuthn credentials API unavailable");
    }
    const opts = options || {};
    const gen = typeof opts.expectedGen === "number" ? opts.expectedGen : opGeneration;
    assertGeneration(gen);
    resetIdleTimer();

    const tokenForOp = csrfToken;
    const ensureCurrent = () => {
      assertGeneration(gen);
    };
    const chReq = { action };
    if (typeof opts.epoch === "number") {
      chReq.epoch = opts.epoch;
    }
    if (typeof opts.revision === "number") {
      chReq.revision = opts.revision;
    }
    if (typeof opts.proposalDigest === "string" && opts.proposalDigest) {
      chReq.proposal_digest = opts.proposalDigest;
    }
    if (typeof opts.credentialId === "string" && opts.credentialId) {
      chReq.credential_id = opts.credentialId;
    }

    const chOp = beginAbortableOp();
    let chResp;
    try {
      chResp = await fetchFn(
        "/vault/v1/challenge",
        sameOriginFetchOptions(
          "POST",
          {
            "Content-Type": "application/json",
            "X-Workit-Vault-CSRF": tokenForOp,
          },
          JSON.stringify(chReq),
          chOp.signal,
        ),
      );
    } finally {
      chOp.finish();
    }
    ensureCurrent();
    if (!chResp.ok) {
      throw new Error("challenge request failed: " + String(chResp.status));
    }
    const chData = await chResp.json();
    ensureCurrent();

    const challengeBytes = trackBuffer(decodeBase64URL(chData.challenge));

    let publicKey;
    if (typeof opts.buildPublicKey === "function") {
      publicKey = opts.buildPublicKey(
        challengeBytes,
        typeof chData.rp_id === "string" && chData.rp_id ? chData.rp_id : rpId,
      );
    } else {
      publicKey = {
        challenge: challengeBytes,
        rpId: typeof chData.rp_id === "string" && chData.rp_id ? chData.rp_id : rpId,
        userVerification: "required",
      };
      if (opts.allowCredentials) {
        publicKey.allowCredentials = opts.allowCredentials;
      }
      if (opts.prfFirstInput instanceof Uint8Array) {
        publicKey.extensions = { prf: { eval: { first: opts.prfFirstInput } } };
      } else if (opts.prfEvalByCredential) {
        publicKey.extensions = { prf: { evalByCredential: opts.prfEvalByCredential } };
      }
    }

    const credOp = beginAbortableOp();
    let assertion;
    try {
      const credReq = { publicKey };
      if (credOp.signal !== undefined) {
        credReq.signal = credOp.signal;
      }
      assertion = await nav.credentials.get(credReq);
    } finally {
      credOp.finish();
    }
    ensureCurrent();

    const verifyBody = buildVerifyPayload(chData.challenge_id, assertion);

    const verOp = beginAbortableOp();
    let verResp;
    try {
      verResp = await fetchFn(
        "/vault/v1/verify",
        sameOriginFetchOptions(
          "POST",
          {
            "Content-Type": "application/json",
            "X-Workit-Vault-CSRF": tokenForOp,
          },
          JSON.stringify(verifyBody),
          verOp.signal,
        ),
      );
    } finally {
      verOp.finish();
    }
    ensureCurrent();
    if (!verResp.ok) {
      throw new Error("verify request failed: " + String(verResp.status));
    }
    const permit = await verResp.json();
    ensureCurrent();

    activePermit = permit;
    setText("vault-permit", "Verified action: " + String(permit.action || action));
    resetIdleTimer();
    return { permit, assertion, rawIdB64Url: verifyBody.raw_id };
  }

  async function verifyAction(action, options) {
    const res = await runVerifiedCeremony(action, options);
    return res.permit;
  }

  async function logout() {
    let token = csrfToken;
    clearSensitiveState("logout-pending");
    const gen = opGeneration;

    if (!token) {
      const sessOp = beginAbortableOp();
      let sessResp;
      try {
        sessResp = await fetchFn("/vault/v1/session", sameOriginFetchOptions("GET", null, undefined, sessOp.signal));
      } catch {
        sessOp.finish();
        if (gen !== opGeneration) {
          return false;
        }
        setText("vault-status", "Local vault cleared, but sign out failed. Check connection and retry.");
        return false;
      }
      sessOp.finish();
      if (gen !== opGeneration) {
        return false;
      }
      if (sessResp.status === 401) {
        setText("vault-status", "Signed out.");
        return true;
      }
      if (!sessResp.ok) {
        setText("vault-status", "Local vault cleared, but sign out failed (HTTP " + String(sessResp.status) + "). Please retry.");
        return false;
      }
      let sessData;
      try {
        sessData = await sessResp.json();
      } catch {
        if (gen !== opGeneration) {
          return false;
        }
        setText("vault-status", "Local vault cleared, but sign out failed. Please retry.");
        return false;
      }
      if (gen !== opGeneration) {
        return false;
      }
      if (!sessData || sessData.authenticated !== true || typeof sessData.csrf_token !== "string" || !sessData.csrf_token) {
        setText("vault-status", "Local vault cleared, but sign out could not be confirmed. Please retry.");
        return false;
      }
      // Keep vault locked and local state wiped; use token solely to authorize server logout.
      token = sessData.csrf_token;
    }

    const outOp = beginAbortableOp();
    let outResp;
    try {
      outResp = await fetchFn(
        "/vault/auth/logout",
        sameOriginFetchOptions("POST", { "X-Workit-Vault-CSRF": token }, undefined, outOp.signal),
      );
    } catch {
      outOp.finish();
      if (gen !== opGeneration) {
        return false;
      }
      setText("vault-status", "Local vault cleared, but server sign out failed. Check connection and retry.");
      return false;
    } finally {
      token = null;
    }
    outOp.finish();
    if (gen !== opGeneration) {
      return false;
    }
    if (outResp.status === 200 || outResp.status === 204 || outResp.status === 401) {
      setText("vault-status", "Signed out.");
      return true;
    }
    setText("vault-status", "Local vault cleared, but server sign out failed (HTTP " + String(outResp.status) + "). Please retry.");
    return false;
  }

  function installLifecycleGuards() {
    if (win && typeof win.addEventListener === "function") {
      win.addEventListener("pagehide", () => {
        clearSensitiveState("pagehide");
      });
      win.addEventListener("pageshow", (event) => {
        if (event && event.persisted === true) {
          restoredFromBFCache = true;
          clearSensitiveState("bfcache-restored");
        }
      });
    }
    if (doc && typeof doc.addEventListener === "function") {
      doc.addEventListener("visibilitychange", () => {
        if (doc.visibilityState === "hidden") {
          clearSensitiveState("hidden");
        }
      });
      for (const evtName of ["pointerdown", "keydown"]) {
        doc.addEventListener(evtName, () => {
          resetIdleTimer();
        });
      }
    }
    if (doc && typeof doc.getElementById === "function") {
      const lockBtn = doc.getElementById("vault-lock-btn");
      if (lockBtn && typeof lockBtn.addEventListener === "function") {
        lockBtn.addEventListener("click", () => {
          clearSensitiveState("locked");
        });
      }
      const logoutBtn = doc.getElementById("vault-logout-btn");
      if (logoutBtn && typeof logoutBtn.addEventListener === "function") {
        logoutBtn.addEventListener("click", () => {
          void logout();
        });
      }
    }
  }

  return {
    loadSession,
    verifyAction,
    runVerifiedCeremony,
    fetchVaultAPI,
    logout,
    lock: () => clearSensitiveState("locked"),
    trackBuffer,
    clearSensitiveState,
    onClear,
    setText,
    getGeneration,
    assertGeneration,
    installLifecycleGuards,
    getState: () => ({
      locked,
      restoredFromBFCache,
      hasCsrfToken: Boolean(csrfToken),
      hasActivePermit: Boolean(activePermit),
      trackedBufferCount: trackedBuffers.length,
      generation: opGeneration,
    }),
  };
}
