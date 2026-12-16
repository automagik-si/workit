import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const here = dirname(fileURLToPath(import.meta.url));
const bundlePath = resolve(here, "../assets/vault.js");
const templatePath = resolve(here, "../templates/vault.html");
const vectorsPath = resolve(here, "../../../grantseal/testdata/v1/vectors.json");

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
    URL,
    AbortController,
    setTimeout,
    clearTimeout,
  };
  vm.runInNewContext(code, sandbox);
  return sandbox.module.exports;
}

const vault = loadCommittedVaultBundle();

function fromHex(h) {
  return new Uint8Array(Buffer.from(h, "hex"));
}

function toHex(bytes) {
  return Buffer.from(bytes).toString("hex");
}

function extractTemplateElementIds() {
  const html = readFileSync(templatePath, "utf8");
  const ids = new Set();
  for (const m of html.matchAll(/\bid="([^"]+)"/g)) {
    ids.add(m[1]);
  }
  return Array.from(ids);
}

function makeMockElement(tagName = "div") {
  const listeners = new Map();
  const attrs = new Map();
  const children = [];
  let textVal = "";
  let textUpdateCount = 0;
  let inputVal = "";
  let checkedVal = false;
  const el = {
    tagName: tagName.toUpperCase(),
    get textUpdateCount() {
      return textUpdateCount;
    },
    get firstChild() {
      return children.length > 0 ? children[0] : null;
    },
    get children() {
      return children;
    },
    get options() {
      return children;
    },
    appendChild(child) {
      children.push(child);
      return child;
    },
    removeChild(child) {
      const idx = children.indexOf(child);
      if (idx >= 0) children.splice(idx, 1);
      return child;
    },
    setAttribute(k, v) {
      attrs.set(String(k), String(v));
    },
    getAttribute(k) {
      return attrs.has(String(k)) ? attrs.get(String(k)) : null;
    },
    removeAttribute(k) {
      attrs.delete(String(k));
    },
    get href() {
      return attrs.get("href") || "";
    },
    set href(v) {
      attrs.set("href", String(v));
    },
    get textContent() {
      return textVal;
    },
    set textContent(v) {
      textVal = String(v);
      textUpdateCount += 1;
    },
    get value() {
      return inputVal;
    },
    set value(v) {
      inputVal = String(v);
    },
    get checked() {
      return checkedVal;
    },
    set checked(v) {
      checkedVal = Boolean(v);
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
      const arr = listeners.get(name) || [];
      arr.push(fn);
      listeners.set(name, arr);
    },
    hasListener(name) {
      return (listeners.get(name) || []).length > 0;
    },
    click() {
      for (const fn of listeners.get("click") || []) {
        fn();
      }
    },
    dispatch(name, evt) {
      for (const fn of listeners.get(name) || []) {
        fn(evt);
      }
    },
  };
  return el;
}

function makeTemplateDOM(extraIds = []) {
  const allIds = new Set([...extractTemplateElementIds(), ...extraIds]);
  const elements = new Map();
  for (const id of allIds) {
    elements.set(id, makeMockElement());
  }
  const execOpSelect = elements.get("vault-exec-op-select");
  if (execOpSelect) {
    execOpSelect.value = "gmail_search";
  }
  const docListeners = new Map();
  const winListeners = new Map();
  let printCount = 0;

  const document = {
    readyState: "complete",
    visibilityState: "visible",
    getElementById: (id) => elements.get(id) || null,
    createElement: (tag) => makeMockElement(tag),
    addEventListener(name, fn) {
      const arr = docListeners.get(name) || [];
      arr.push(fn);
      docListeners.set(name, arr);
    },
    dispatch(name, evt) {
      for (const fn of docListeners.get(name) || []) fn(evt);
    },
  };

  const window = {
    location: { origin: "https://workit.automagik.si" },
    print() {
      printCount += 1;
    },
    getPrintCount() {
      return printCount;
    },
    addEventListener(name, fn) {
      const arr = winListeners.get(name) || [];
      arr.push(fn);
      winListeners.set(name, arr);
    },
    dispatch(name, evt) {
      for (const fn of winListeners.get(name) || []) fn(evt);
    },
  };

  return { document, window, elements };
}

async function waitForCondition(predicate, description, elements, timeoutMs = 2000) {
  const deadline = Date.now() + timeoutMs;
  let attempts = 0;
  while (true) {
    if (predicate()) {
      return;
    }
    if (Date.now() >= deadline) {
      const statusText = elements && elements.get("vault-status") ? elements.get("vault-status").textContent : "";
      const errorText = elements && elements.get("vault-error") ? elements.get("vault-error").textContent : "";
      throw new Error(
        `Timed out after ${timeoutMs}ms waiting for: ${description} (status=${JSON.stringify(statusText)}, error=${JSON.stringify(errorText)})`,
      );
    }
    attempts += 1;
    if (attempts <= 5) {
      await Promise.resolve();
    } else {
      await new Promise((r) => setTimeout(r, attempts <= 20 ? 0 : 5));
    }
  }
}

// Helper to sign and seal a valid vault grant using the real local/interop pinned signer key
// matching vectors.json (vault_mode_broker_session, "guest-v1-signer-01") so NO trust override is needed!
async function makePinnedSignedVaultGrant({
  environment,
  resourceURL,
  issuer,
  subject,
  vaultIdBytes,
  epoch,
  grantIdBytes,
  generation,
  provider,
  account,
  recipientPk,
  issuedAt,
  expiresAt,
  state,
  pendingUntil,
  revision,
}) {
  const vecs = JSON.parse(readFileSync(vectorsPath, "utf8"));
  const vCase = vecs.cases[1];
  const signerIdStr = Buffer.from(fromHex(vCase.signer_id_hex)).toString("utf8");
  const signerSeed = fromHex(vCase.signer_seed_hex);

  // Use Node's built-in Ed25519 signing (offline stdlib node:crypto) with the exact vector seed.
  const nodeCrypto = await import("node:crypto");
  const pkcs8Prefix = Buffer.from("302e020100300506032b657004220420", "hex");
  const privKey = nodeCrypto.createPrivateKey({
    key: Buffer.concat([pkcs8Prefix, Buffer.from(signerSeed)]),
    format: "der",
    type: "pkcs8",
  });

  const binding = {
    environment,
    resourceURL,
    issuer,
    subject,
    mode: "vault",
    vaultId: vaultIdBytes,
    epoch: BigInt(epoch),
    grantId: grantIdBytes,
    generation: BigInt(generation),
    provider,
    account,
    requestedScopes: ["https://www.googleapis.com/auth/gmail.readonly"],
    confirmedScopes: ["https://www.googleapis.com/auth/gmail.readonly"],
    ownerPublicKeyHash: vault.sha256Digest(recipientPk),
    issuedAt: BigInt(issuedAt),
    expiresAt: BigInt(expiresAt),
  };
  const outerB = vault.marshalGrantBinding(binding);
  const dek = vault.randomBytes(32);
  const nonce = vault.randomBytes(12);
  const plainP = vault.encodeFields(vault.utf8Bytes("workit/provider/v1"), outerB, vault.utf8Bytes("dummy-refresh-token"));
  const aad = vault.encodeFields(vault.utf8Bytes("workit/grant/v1"), outerB);
  const aesKey = await globalThis.crypto.subtle.importKey("raw", dek, { name: "AES-GCM" }, false, ["encrypt"]);
  const ctBuf = await globalThis.crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, aesKey, plainP);
  const sealedData = new Uint8Array(nonce.length + ctBuf.byteLength);
  sealedData.set(nonce, 0);
  sealedData.set(new Uint8Array(ctBuf), nonce.length);
  const wrapCtx = vault.encodeFields(outerB, vault.sha256Digest(sealedData));
  const wrappedDEK = await vault.sealKey32(recipientPk, dek, vault.PURPOSE_OWNER_DEK, wrapCtx);
  const blob = vault.encodeFields(vault.utf8Bytes("workit/sealed/v1"), outerB, sealedData, wrappedDEK);
  const blobDigest = vault.sha256Digest(blob);
  const bindingDigest = vault.sha256Digest(outerB);
  const receiptMsg = vault.encodeFields(vault.utf8Bytes("workit/receipt/v1"), blobDigest);
  const receiptSig = new Uint8Array(nodeCrypto.sign(null, Buffer.from(receiptMsg), privKey));

  const signOfferFn = (transcriptBytes) => {
    const offerMsg = vault.encodeFields(vault.utf8Bytes("workit/offer/v1"), transcriptBytes);
    return new Uint8Array(nodeCrypto.sign(null, Buffer.from(offerMsg), privKey));
  };

  return {
    grantRow: {
      grant_id: vault.encodeBase64URL(grantIdBytes),
      provider,
      account,
      generation,
      state,
      revision: revision || 1,
      epoch,
      expires_at: new Date(expiresAt * 1000).toISOString(),
      pending_until: pendingUntil ? new Date(pendingUntil * 1000).toISOString() : undefined,
      requested_scopes: binding.requestedScopes,
      confirmed_scopes: binding.confirmedScopes,
      blob: vault.encodeBase64URL(blob),
      blob_hash: vault.encodeBase64URL(blobDigest),
      binding_hash: vault.encodeBase64URL(bindingDigest),
      signer_id: vault.encodeBase64URL(vault.utf8Bytes(signerIdStr)),
      receipt: vault.encodeBase64URL(receiptSig),
    },
    signerIdStr,
    outerB,
    blobDigest,
    dek,
    signOfferFn,
  };
}

test("committed vault.js opens both frozen Go 1.26 grantseal vectors and seals guest-use frame", async () => {
  const vecs = JSON.parse(readFileSync(vectorsPath, "utf8"));
  assert.equal(vecs.cases.length, 2);

  for (const c of vecs.cases) {
    const ownerSeed = fromHex(c.owner_seed_hex);
    const ownerPub = fromHex(c.owner_pub_hex);
    const derivedPub = vault.deriveXWingPublicKey(ownerSeed);
    assert.equal(toHex(derivedPub), c.owner_pub_hex, "owner public key derivation mismatch for " + c.name);
    assert.equal(vault.verifyXWingPublicKey(ownerSeed, ownerPub), true);

    const signerId = fromHex(c.signer_id_hex);
    const signerPub = fromHex(c.signer_pub_hex);
    const trustSet = new Map([[Buffer.from(signerId).toString("utf8"), signerPub]]);

    const blob = fromHex(c.blob_hex);
    assert.equal(vault.verifyReceipt(trustSet, signerId, fromHex(c.receipt_sig_hex), blob), true);

    const opened = await vault.openGrantDEK(ownerSeed, blob, ownerPub);
    assert.equal(toHex(opened.dek), c.dek_hex, "DEK mismatch for " + c.name);
    assert.equal(toHex(opened.blobDigest), c.blob_digest_hex);
    assert.equal(toHex(opened.bindingDigest), c.binding_digest_hex);

    const q = {
      action: c.action,
      clientId: c.client_id,
      sid: c.sid,
      allowedOps: c.allowed_ops,
      resourceConstraints: c.resource_constraints,
      maxCalls: BigInt(c.max_calls),
      deadline: BigInt(c.deadline),
      requestHash: fromHex(c.request_hash_hex),
    };
    const qBytes = vault.marshalOperationProposal(q);
    assert.equal(toHex(qBytes), c.proposal_hex);

    const tBytes = vault.marshalGuestOfferTranscript({
      binding: opened.binding,
      blobDigest: opened.blobDigest,
      proposal: q,
      bootId: fromHex(c.boot_id_hex),
      challenge: fromHex(c.challenge_hex),
      guestPublicKey: fromHex(c.guest_pub_hex),
      offerExpiry: BigInt(c.offer_expiry),
    });
    assert.equal(toHex(tBytes), c.transcript_hex);
    assert.equal(vault.verifyOffer(trustSet, signerId, fromHex(c.offer_sig_hex), tBytes), true);

    const guestSeed = fromHex(c.guest_seed_hex);
    const openedGuest = await vault.openKey32(guestSeed, fromHex(c.guest_frame_hex), vault.PURPOSE_GUEST_USE, tBytes);
    assert.equal(toHex(openedGuest), c.dek_hex);

    const freshFrame = await vault.sealGuestUse(fromHex(c.guest_pub_hex), opened.dek, tBytes);
    assert.equal(freshFrame.length, vault.FRAME_32_SIZE);
    const reopened = await vault.openKey32(guestSeed, freshFrame, vault.PURPOSE_GUEST_USE, tBytes);
    assert.equal(toHex(reopened), c.dek_hex);
  }
});

test("vault VMK and seed wrap/unwrap enforce context, recipient_pk equality, and tamper detection", async () => {
  const kp = vault.generateXWingKeyPair();
  const vaultId = new Uint8Array(16).fill(0x21);
  const vBytes = vault.buildVaultContextV({
    environment: "staging",
    resourceURL: "https://workit.automagik.si",
    issuer: "https://id.automagik.si/api/auth",
    subject: "user-01",
    rpId: "automagik.si",
    vaultId,
    epoch: 1n,
    vaultPublicKey: kp.publicKey,
  });

  const vmk = new Uint8Array(32).fill(0x41);
  const prfInput = new Uint8Array(32).fill(0x42);
  const prfOut = new Uint8Array(32).fill(0x43);
  const salt = new Uint8Array(32).fill(0x44);
  const seedSalt = new Uint8Array(32).fill(0x45);
  const slotId = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);

  const slot = { kind: "passkey", slotId, prfInput, salt, wrappedVMK: null };
  slot.wrappedVMK = await vault.wrapVMK(vBytes, slot, prfOut, vmk);
  assert.equal(slot.wrappedVMK.length, 60);

  const openedVmk = await vault.unwrapVMK(vBytes, slot, prfOut);
  assert.equal(toHex(openedVmk), toHex(vmk));

  const wrappedSeed = await vault.wrapSeed(vBytes, seedSalt, vmk, kp.seed);
  assert.equal(wrappedSeed.length, 60);

  const openedSeed = await vault.unwrapSeedAndVerify(vBytes, seedSalt, wrappedSeed, vmk, kp.publicKey);
  assert.equal(toHex(openedSeed), toHex(kp.seed));

  const badWrap = new Uint8Array(slot.wrappedVMK);
  badWrap[badWrap.length - 1] ^= 0xff;
  await assert.rejects(() => vault.unwrapVMK(vBytes, Object.assign({}, slot, { wrappedVMK: badWrap }), prfOut));

  const wrongV = vault.buildVaultContextV({
    environment: "staging",
    resourceURL: "https://workit.automagik.si",
    issuer: "https://id.automagik.si/api/auth",
    subject: "user-01",
    rpId: "automagik.si",
    vaultId,
    epoch: 2n,
    vaultPublicKey: kp.publicKey,
  });
  await assert.rejects(() => vault.unwrapVMK(wrongV, slot, prfOut));

  const otherKp = vault.generateXWingKeyPair();
  await assert.rejects(() => vault.unwrapSeedAndVerify(vBytes, seedSalt, wrappedSeed, vmk, otherKp.publicKey));
});

test("52-char RFC 4648 uppercase base32 recovery code enforces canonical encoding and spooler warning", () => {
  const gen = vault.generateRecoveryCode();
  assert.equal(gen.canonical.length, 52);
  assert.equal(gen.grouped.split("-").length, 13);
  assert.equal(gen.grouped.split("-").every((g) => g.length === 4), true);

  const decoded = vault.decodeRecoveryCode(gen.grouped);
  assert.equal(toHex(decoded), toHex(gen.bytes));

  assert.throws(() => vault.decodeRecoveryCode(gen.canonical + "="));
  assert.throws(() => vault.decodeRecoveryCode(gen.canonical.toLowerCase()));
  assert.throws(() => vault.decodeRecoveryCode(gen.canonical.slice(0, 51)));
  assert.throws(() => vault.decodeRecoveryCode("0".repeat(52)));

  const allZeroBytes = new Uint8Array(32);
  const zeroCode = vault.encodeRecoveryCode(allZeroBytes);
  assert.equal(zeroCode, "A".repeat(52));
  assert.throws(() => vault.decodeRecoveryCode("A".repeat(51) + "B"));

  const printText = vault.buildRecoveryPrintViewText(gen.grouped, "user-01");
  assert.equal(printText.includes("spooler"), true);
  assert.equal(printText.includes(gen.grouped), true);
});

test("PRF options support single and multi-credential evalByCredential and fail closed without silent downgrade", () => {
  const ch = new Uint8Array(32).fill(0x11);
  const c1 = new Uint8Array([1, 2, 3, 4]);
  const c2 = new Uint8Array([5, 6, 7, 8]);
  const in1 = new Uint8Array(32).fill(0x21);
  const in2 = new Uint8Array(32).fill(0x22);

  const single = vault.buildSingleCredentialPRFOptions({
    challenge: ch,
    rpId: "automagik.si",
    credentialId: c1,
    prfInput: in1,
    transports: ["internal"],
  });
  assert.equal(single.userVerification, "required");
  assert.equal(single.allowCredentials.length, 1);
  assert.equal(toHex(single.extensions.prf.eval.first), toHex(in1));

  const multi = vault.buildMultiCredentialPRFOptions({
    challenge: ch,
    rpId: "automagik.si",
    slots: [
      { credentialIdB64Url: vault.encodeBase64URL(c1), credentialId: c1, prfInput: in1 },
      { credentialIdB64Url: vault.encodeBase64URL(c2), credentialId: c2, prfInput: in2 },
    ],
  });
  assert.equal(multi.allowCredentials.length, 2);
  assert.equal(toHex(multi.extensions.prf.evalByCredential[vault.encodeBase64URL(c1)].first), toHex(in1));
  assert.equal(toHex(multi.extensions.prf.evalByCredential[vault.encodeBase64URL(c2)].first), toHex(in2));

  assert.throws(() => vault.extractPRFFirst32({ getClientExtensionResults: () => ({}) }), vault.PRFUnsupportedError);
  assert.throws(
    () => vault.extractPRFFirst32({ getClientExtensionResults: () => ({ prf: { results: { first: new Uint8Array(16) } } }) }),
    vault.PRFUnsupportedError,
  );
  const ok = vault.extractPRFFirst32({
    getClientExtensionResults: () => ({ prf: { results: { first: new Uint8Array(32).fill(0x77).buffer } } }),
  });
  assert.equal(ok.length, 32);
  assert.equal(ok[0], 0x77);
});

test("real entry.mjs IIFE (zero CommonJS bypass) wires ALL ceremonies, built-in pinned trust set, 2-phase unlock, and failed recovery confirmation", async () => {
  const { document, window, elements } = makeTemplateDOM();
  const capturedNetwork = [];

  const cred1Bytes = new Uint8Array([11, 12, 13, 14, 15, 16]);
  const cred2Bytes = new Uint8Array([21, 22, 23, 24, 25, 26]);
  const cred3Bytes = new Uint8Array([31, 32, 33, 34, 35, 36]);
  const cred1Id = vault.encodeBase64URL(cred1Bytes);
  const cred2Id = vault.encodeBase64URL(cred2Bytes);
  const cred3Id = vault.encodeBase64URL(cred3Bytes);

  const computeMockPRF = (credId, input32) => {
    const tag = new Uint8Array(1 + input32.length);
    tag[0] = credId === cred1Id ? 1 : credId === cred2Id ? 2 : 3;
    tag.set(input32, 1);
    return vault.sha256Digest(tag);
  };

  let storedVault = null;
  let storedSlots = [];
  let storedGrants = [];
  let nextPermitIdx = 1;
  const permitMap = new Map();
  let forceSelectedCred = cred1Id;
  let assertionCount = 0;
  let activeOffer = null;
  let nowSec = Math.floor(Date.now() / 1000);

  const mockFetch = async (url, init) => {
    const bodyText = init && init.body ? String(init.body) : "";
    capturedNetwork.push({ url, method: init.method, headers: init.headers, referrer: init.referrer, referrerPolicy: init.referrerPolicy, body: bodyText });
    // Finding 2 check on every browser request:
    assert.equal(init.mode, "same-origin");
    assert.equal(init.credentials, "same-origin");
    assert.equal(init.referrer, "");
    assert.equal(init.referrerPolicy, "same-origin");

    if (url === "/vault/v1/session") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          authenticated: true,
          subject: "user-iife-01",
          scopes: ["workit:read", "workit:write"],
          csrf_token: "csrf-iife-01",
          rp_id: "automagik.si",
          has_vault: Boolean(storedVault),
          vault_epoch: storedVault ? storedVault.epoch : 0,
          vault_revision: storedVault ? storedVault.revision : 0,
        }),
      };
    }
    if (url === "/vault/v1/manifest") {
      // Finding 10: bootstrap manifest MUST omit wrapped_seed, seed_salt, recipient_pk, salt, wrapped_vmk, blob, signer_id, receipt!
      return {
        ok: true,
        status: 200,
        json: async () => ({
          environment: "staging",
          resource_url: "https://workit.automagik.si",
          issuer: "https://id.automagik.si/api/auth",
          subject: "user-iife-01",
          rp_id: "automagik.si",
          has_vault: Boolean(storedVault),
          exists: Boolean(storedVault),
          vault: storedVault
            ? {
                vault_id: storedVault.vault_id,
                epoch: storedVault.epoch,
                revision: storedVault.revision,
                slots: storedSlots.map((s) => ({
                  kind: s.kind,
                  slot_id: s.slot_id,
                  epoch: s.epoch,
                  prf_input: s.prf_input,
                })),
              }
            : null,
          credentials: [
            { credential_id: cred1Id, active: true, device_type: "multiDevice", backed_up: true, prf_enabled: null },
            { credential_id: cred2Id, active: true, device_type: "singleDevice", backed_up: false, prf_enabled: false },
            { credential_id: cred3Id, active: true, device_type: "multiDevice", backed_up: true, prf_enabled: null },
          ],
          grants: storedGrants.map((g) => ({
            grant_id: g.grantRow.grant_id,
            provider: g.grantRow.provider,
            account: g.grantRow.account,
            generation: g.grantRow.generation,
            state: g.grantRow.state,
            revision: g.grantRow.revision,
            epoch: g.grantRow.epoch,
            expires_at: g.grantRow.expires_at,
            pending_until: g.grantRow.pending_until,
            blob_hash: g.grantRow.blob_hash,
            binding_hash: g.grantRow.binding_hash,
          })),
          guest_signers: [],
        }),
      };
    }
    if (url === "/vault/v1/challenge") {
      const req = JSON.parse(bodyText);
      const chId = vault.encodeBase64URL(new Uint8Array(32).fill(nextPermitIdx));
      return {
        ok: true,
        status: 200,
        json: async () => ({
          challenge_id: chId,
          challenge: vault.encodeBase64URL(new Uint8Array(32).fill(nextPermitIdx + 10)),
          rp_id: "automagik.si",
          action: req.action,
        }),
      };
    }
    if (url === "/vault/v1/verify") {
      const req = JSON.parse(bodyText);
      const pid = vault.encodeBase64URL(new Uint8Array(32).fill(nextPermitIdx + 50));
      nextPermitIdx += 1;
      permitMap.set(pid, { credId: req.raw_id });
      return {
        ok: true,
        status: 200,
        json: async () => ({ permit_id: pid, action: "verified", expires_at: "2026-12-15T20:00:00Z" }),
      };
    }
    if (url === "/vault/v1/unlock") {
      const req = JSON.parse(bodyText);
      assert.equal(init.headers["X-Workit-Vault-CSRF"], "csrf-iife-01");
      const meta = permitMap.get(req.permit_id);
      assert.ok(meta, "unlock requires verified permit");
      permitMap.delete(req.permit_id);
      const matchedSlots = storedSlots.filter((s) =>
        req.action === "vault_recover" ? s.kind === "recovery" : s.kind === "passkey" && s.slot_id === meta.credId,
      );
      return {
        ok: true,
        status: 200,
        json: async () => ({
          vault_id: storedVault.vault_id,
          epoch: storedVault.epoch,
          revision: storedVault.revision,
          recipient_pk: storedVault.recipient_pk,
          seed_salt: storedVault.seed_salt,
          wrapped_seed: storedVault.wrapped_seed,
          slots: matchedSlots,
          grants: storedGrants.map((g) => g.grantRow),
        }),
      };
    }
    if (url === "/vault/v1/create") {
      const req = JSON.parse(bodyText);
      storedVault = {
        vault_id: req.vault_id,
        epoch: 1,
        revision: 1,
        recipient_pk: req.recipient_pk,
        seed_salt: req.seed_salt,
        wrapped_seed: req.wrapped_seed,
      };
      storedSlots = [
        Object.assign({ kind: "passkey", epoch: 1 }, req.passkey_slot),
        Object.assign({ kind: "recovery", epoch: 1 }, req.recovery_slot),
      ];
      return { ok: true, status: 201, json: async () => ({ vault_id: req.vault_id, epoch: 1, revision: 1 }) };
    }
    if (url === "/vault/v1/slots/add") {
      const req = JSON.parse(bodyText);
      storedVault.revision += 1;
      storedSlots.push(req.slot);
      return {
        ok: true,
        status: 200,
        json: async () => ({ vault_id: storedVault.vault_id, epoch: storedVault.epoch, revision: storedVault.revision }),
      };
    }
    if (url.startsWith("/vault/v1/slots/") && init.method === "DELETE") {
      const slotId = url.slice("/vault/v1/slots/".length);
      storedSlots = storedSlots.filter((s) => !(s.kind === "passkey" && s.slot_id === slotId));
      storedVault.revision += 1;
      return {
        ok: true,
        status: 200,
        json: async () => ({ vault_id: storedVault.vault_id, epoch: storedVault.epoch, revision: storedVault.revision }),
      };
    }
    if (url === "/vault/v1/grants/start") {
      const req = JSON.parse(bodyText);
      const gid = new Uint8Array(16).fill(0x91);
      const signed = await makePinnedSignedVaultGrant({
        environment: "staging",
        resourceURL: "https://workit.automagik.si",
        issuer: "https://id.automagik.si/api/auth",
        subject: "user-iife-01",
        vaultIdBytes: vault.decodeBase64URL(storedVault.vault_id),
        epoch: storedVault.epoch,
        grantIdBytes: gid,
        generation: 1,
        provider: req.provider,
        account: "alice@example.test",
        recipientPk: vault.decodeBase64URL(storedVault.recipient_pk),
        issuedAt: nowSec - 10,
        expiresAt: nowSec + 86400,
        state: "pending",
        pendingUntil: nowSec + 300,
        revision: 1,
      });
      storedGrants = [signed];
      return {
        ok: true,
        status: 200,
        json: async () => ({
          grant_id: signed.grantRow.grant_id,
          vault_id: storedVault.vault_id,
          epoch: storedVault.epoch,
          authorize_url: "https://workit.automagik.si/connections/google/begin?ticket=t1",
          expires_at: new Date((nowSec + 300) * 1000).toISOString(),
        }),
      };
    }
    if (url === "/vault/v1/grants/ack") {
      const req = JSON.parse(bodyText);
      const g = storedGrants.find((item) => item.grantRow.grant_id === req.grant_id);
      assert.ok(g);
      g.grantRow.state = "current";
      g.grantRow.revision += 1;
      g.grantRow.pending_until = undefined;
      return {
        ok: true,
        status: 200,
        json: async () => ({
          grant_id: g.grantRow.grant_id,
          generation: g.grantRow.generation,
          state: "current",
          revision: g.grantRow.revision,
          expires_at: g.grantRow.expires_at,
        }),
      };
    }
    if (url.endsWith("/offer") && init.method === "POST") {
      const req = JSON.parse(bodyText);
      const g = storedGrants[0];
      const guestKp = vault.generateXWingKeyPair();
      const bootId = new Uint8Array(16).fill(0x55);
      const challenge = new Uint8Array(32).fill(0x66);
      const offerExpiry = nowSec + 60;
      const qBytes = vault.marshalOperationProposal({
        action: req.proposal.action,
        clientId: req.proposal.client_id,
        sid: req.proposal.sid,
        allowedOps: req.proposal.allowed_ops,
        resourceConstraints: req.proposal.resource_constraints,
        maxCalls: BigInt(req.proposal.max_calls),
        deadline: BigInt(req.proposal.deadline),
        requestHash: vault.decodeBase64URL(req.proposal.request_hash),
      });
      const transcriptBytes = vault.marshalGuestOfferTranscript({
        bindingBytes: g.outerB,
        blobDigest: g.blobDigest,
        proposalBytes: qBytes,
        bootId,
        challenge,
        guestPublicKey: guestKp.publicKey,
        offerExpiry: BigInt(offerExpiry),
      });
      const sig = g.signOfferFn(transcriptBytes);
      const offerId = vault.encodeBase64URL(new Uint8Array(32).fill(0x77));
      activeOffer = { offerId, guestSeed: guestKp.seed, transcriptBytes, expectedDek: g.dek };
      return {
        ok: true,
        status: 200,
        json: async () => ({
          offer_id: offerId,
          grant_id: g.grantRow.grant_id,
          generation: g.grantRow.generation,
          boot_id: vault.encodeBase64URL(bootId),
          challenge: vault.encodeBase64URL(challenge),
          guest_public_key: vault.encodeBase64URL(guestKp.publicKey),
          offer_expiry: offerExpiry,
          signer_id: vault.encodeBase64URL(vault.utf8Bytes(g.signerIdStr)),
          offer_signature: vault.encodeBase64URL(sig),
        }),
      };
    }
    if (url === "/vault/v1/execute") {
      const req = JSON.parse(bodyText);
      assert.ok(activeOffer && req.offer_id === activeOffer.offerId);
      const openedDek = await vault.openKey32(
        activeOffer.guestSeed,
        vault.decodeBase64URL(req.guest_frame),
        vault.PURPOSE_GUEST_USE,
        activeOffer.transcriptBytes,
      );
      assert.equal(toHex(openedDek), toHex(activeOffer.expectedDek));
      activeOffer = null;
      const g = storedGrants[0];
      let rotated = false;
      if (g.grantRow.generation === 1) {
        const nextSigned = await makePinnedSignedVaultGrant({
          environment: "staging",
          resourceURL: "https://workit.automagik.si",
          issuer: "https://id.automagik.si/api/auth",
          subject: "user-iife-01",
          vaultIdBytes: vault.decodeBase64URL(storedVault.vault_id),
          epoch: storedVault.epoch,
          grantIdBytes: vault.decodeBase64URL(g.grantRow.grant_id),
          generation: 2,
          provider: g.grantRow.provider,
          account: g.grantRow.account,
          recipientPk: vault.decodeBase64URL(storedVault.recipient_pk),
          issuedAt: nowSec - 5,
          expiresAt: nowSec + 86400,
          state: "current",
          revision: g.grantRow.revision + 2,
        });
        storedGrants[0] = nextSigned;
        rotated = true;
      } else {
        g.grantRow.revision += 2;
      }
      const curGrant = storedGrants[0].grantRow;
      return {
        ok: true,
        status: 200,
        json: async () => ({
          grant_id: curGrant.grant_id,
          generation: curGrant.generation,
          rotated,
          tool: req.request.tool,
          is_error: false,
          content: [{ type: "text", text: "Inbox subject: Quarterly Report gen " + String(curGrant.generation) }],
        }),
      };
    }
    if (url.startsWith("/vault/v1/grants/") && init.method === "DELETE") {
      const req = JSON.parse(bodyText);
      const targetId = url.slice("/vault/v1/grants/".length);
      const g = storedGrants.find((item) => item.grantRow.grant_id === targetId);
      if (!g) {
        return { ok: false, status: 404, json: async () => ({ error_description: "vault grant not found" }) };
      }
      if (
        req.expected_epoch !== g.grantRow.epoch ||
        req.expected_generation !== g.grantRow.generation ||
        req.expected_revision !== g.grantRow.revision
      ) {
        return {
          ok: false,
          status: 409,
          json: async () => ({
            error_description:
              "grant head compare-and-swap conflict: got rev " +
              String(req.expected_revision) +
              " want " +
              String(g.grantRow.revision),
          }),
        };
      }
      storedGrants = storedGrants.filter((item) => item.grantRow.grant_id !== targetId);
      return { ok: true, status: 204 };
    }
    if (url === "/vault/v1/reset") {
      const req = JSON.parse(bodyText);
      storedVault = {
        vault_id: req.vault_id,
        epoch: storedVault.epoch + 1,
        revision: storedVault.revision + 1,
        recipient_pk: req.recipient_pk,
        seed_salt: req.seed_salt,
        wrapped_seed: req.wrapped_seed,
      };
      storedSlots = [
        Object.assign({ kind: "passkey", epoch: storedVault.epoch }, req.passkey_slot),
        Object.assign({ kind: "recovery", epoch: storedVault.epoch }, req.recovery_slot),
      ];
      storedGrants = [];
      return {
        ok: true,
        status: 200,
        json: async () => ({ vault_id: storedVault.vault_id, epoch: storedVault.epoch, revision: storedVault.revision }),
      };
    }
    throw new Error("unexpected fetch url: " + init.method + " " + url);
  };

  window.fetch = mockFetch;
  window.setTimeout = () => 1;
  window.clearTimeout = () => {};
  window.navigator = {
    credentials: {
      async get(req) {
        assertionCount += 1;
        const pk = req.publicKey;
        const allowIds = (pk.allowCredentials || []).map((d) => vault.encodeBase64URL(d.id));
        const chosen = allowIds.includes(forceSelectedCred) ? forceSelectedCred : allowIds[0] || forceSelectedCred;
        const chosenBytes = vault.decodeBase64URL(chosen);
        let prfInput = null;
        if (pk.extensions && pk.extensions.prf) {
          if (pk.extensions.prf.eval && pk.extensions.prf.eval.first) {
            prfInput = pk.extensions.prf.eval.first;
          } else if (pk.extensions.prf.evalByCredential && pk.extensions.prf.evalByCredential[chosen]) {
            prfInput = pk.extensions.prf.evalByCredential[chosen].first;
          }
        }
        return {
          rawId: chosenBytes.buffer,
          getClientExtensionResults() {
            if (!prfInput) return {};
            return { prf: { results: { first: computeMockPRF(chosen, prfInput).buffer } } };
          },
          response: {
            clientDataJSON: new Uint8Array([123, 125]).buffer,
            authenticatorData: new Uint8Array(37).fill(5).buffer,
            signature: new Uint8Array(64).fill(6).buffer,
          },
        };
      },
    },
  };

  // Load committed IIFE WITHOUT module/CommonJS exports — exact browser execution!
  const code = readFileSync(bundlePath, "utf8");
  const browserSandbox = {
    window,
    document,
    navigator: window.navigator,
    crypto: globalThis.crypto,
    TextEncoder,
    TextDecoder,
    Uint8Array,
    ArrayBuffer,
    DataView,
    BigInt,
    btoa,
    atob,
    URL,
    AbortController,
    setTimeout,
    clearTimeout,
  };
  vm.runInNewContext(code, browserSandbox);
  await waitForCondition(
    () =>
      elements.get("vault-meta").textContent === "No vault enrolled yet" &&
      elements.get("vault-create-cred-select").value === cred1Id &&
      elements.get("vault-grants-list").textContent === "No vault grants enrolled",
    "initial session and manifest bootstrap",
    elements,
  );

  // Verify initial session + manifest bootstrap populated credential selector and registered handlers!
  assert.equal(elements.get("vault-meta").textContent, "No vault enrolled yet");
  assert.equal(elements.get("vault-create-cred-select").value, cred1Id);
  assert.equal(elements.get("vault-create-btn").hasListener("click"), true);
  assert.equal(elements.get("vault-unlock-btn").hasListener("click"), true);
  assert.equal(elements.get("vault-add-slot-btn").hasListener("click"), true);
  assert.equal(elements.get("vault-remove-slot-btn").hasListener("click"), true);
  assert.equal(elements.get("vault-recovery-unlock-btn").hasListener("click"), true);
  assert.equal(elements.get("vault-reset-btn").hasListener("click"), true);
  assert.equal(elements.get("vault-connect-google-btn").hasListener("click"), true);
  assert.equal(elements.get("vault-ack-grant-btn").hasListener("click"), true);
  assert.equal(elements.get("vault-exec-btn").hasListener("click"), true);
  assert.equal(elements.get("vault-delete-grant-btn").hasListener("click"), true);
  assert.equal(elements.get("vault-remove-slot-select").hasListener("change"), true);
  assert.equal(elements.get("vault-grant-select").hasListener("change"), true);
  assert.equal(elements.get("vault-exec-op-select").hasListener("change"), true);
  assert.equal(elements.get("vault-exec-args-input").hasListener("input"), true);

  // 1. Setup / Create Vault through DOM: verify print view spooler warning + mismatched re-entry blocks commit!
  elements.get("vault-create-btn").click();
  await waitForCondition(
    () => elements.get("vault-recovery-display").textContent.split("-").length === 13,
    "initial recovery code generation display",
    elements,
  );
  const generatedCode1 = elements.get("vault-recovery-display").textContent;
  assert.equal(generatedCode1.split("-").length, 13);
  assert.equal(elements.get("vault-recovery-print-view").textContent.includes("spooler"), true);
  elements.get("vault-recovery-print-btn").click();
  assert.equal(window.getPrintCount(), 1);

  // Enter WRONG recovery code -> MUST block commit (no POST /vault/v1/create)!
  elements.get("vault-recovery-confirm").value = "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA";
  elements.get("vault-recovery-confirm-btn").click();
  await waitForCondition(
    () => elements.get("vault-error").textContent.includes("does not match"),
    "mismatched recovery code error",
    elements,
  );
  assert.equal(elements.get("vault-error").textContent.includes("does not match"), true);
  assert.equal(capturedNetwork.some((r) => r.url === "/vault/v1/create"), false);

  // Enter VALID recovery code -> commit succeeds!
  const grantsUpdatesBeforeCreate = elements.get("vault-grants-list").textUpdateCount;
  elements.get("vault-recovery-confirm").value = generatedCode1;
  elements.get("vault-recovery-confirm-btn").click();
  await waitForCondition(
    () =>
      Boolean(storedVault && storedVault.epoch === 1) &&
      elements.get("vault-recovery-display").textContent === "" &&
      elements.get("vault-slots-list").textContent === "1 passkey slot(s), 1 recovery slot(s)" &&
      elements.get("vault-grants-list").textUpdateCount > grantsUpdatesBeforeCreate,
    "vault creation commit and post-create manifest render",
    elements,
  );
  assert.equal(storedVault.epoch, 1);
  assert.equal(elements.get("vault-recovery-display").textContent, "");

  // 2. Lock -> Unlock DIRECTLY via served button WITHOUT manual session reload!
  elements.get("vault-lock-btn").click();
  assert.equal(elements.get("vault-status").textContent, "Vault locked.");
  const unlocksBeforeFirstUnlock = capturedNetwork.filter((r) => r.url === "/vault/v1/unlock").length;
  const statusUpdatesBeforeFirstUnlock = elements.get("vault-status").textUpdateCount;
  const grantsUpdatesBeforeFirstUnlock = elements.get("vault-grants-list").textUpdateCount;
  elements.get("vault-unlock-btn").click();
  await waitForCondition(
    () =>
      capturedNetwork.filter((r) => r.url === "/vault/v1/unlock").length > unlocksBeforeFirstUnlock &&
      elements.get("vault-status").textUpdateCount > statusUpdatesBeforeFirstUnlock &&
      elements.get("vault-grants-list").textUpdateCount >= grantsUpdatesBeforeFirstUnlock + 2 &&
      elements.get("vault-status").textContent.includes("Vault unlocked"),
    "direct unlock after lock",
    elements,
  );
  assert.equal(elements.get("vault-error").textContent, "");
  assert.equal(elements.get("vault-status").textContent.includes("Vault unlocked"), true);
  assert.equal(capturedNetwork.some((r) => r.url === "/vault/v1/unlock"), true);

  // 3. Add 2nd passkey slot through DOM -> MUST perform TWO fresh WebAuthn assertions on cred2!
  elements.get("vault-add-slot-select").value = cred2Id;
  forceSelectedCred = cred2Id;
  const assertionsBeforeAdd = assertionCount;
  const grantsUpdatesBeforeAdd = elements.get("vault-grants-list").textUpdateCount;
  elements.get("vault-add-slot-btn").click();
  await waitForCondition(
    () =>
      storedSlots.filter((s) => s.kind === "passkey").length === 2 &&
      elements.get("vault-slots-list").textContent === "2 passkey slot(s), 1 recovery slot(s)" &&
      elements.get("vault-grants-list").textUpdateCount >= grantsUpdatesBeforeAdd + 2,
    "add second passkey slot and post-add manifest render",
    elements,
  );
  assert.equal(assertionCount - assertionsBeforeAdd, 2, "addPasskeySlot must execute 2 fresh assertions");
  assert.equal(storedSlots.filter((s) => s.kind === "passkey").length, 2);

  // 4. Remove passkey slot: blocked without checkbox, cleared on change event, cleared & blanked on intervening render,
  //    blocked on direct click-time slot replacement, succeeds with explicit re-selection and fresh confirmation!
  elements.get("vault-remove-slot-select").value = cred2Id;
  elements.get("vault-remove-slot-confirm").checked = true;
  elements.get("vault-remove-slot-select").dispatch("change");
  assert.equal(
    elements.get("vault-remove-slot-confirm").checked,
    false,
    "changing slot selection must immediately clear removal confirmation",
  );

  elements.get("vault-remove-slot-select").value = cred2Id;
  elements.get("vault-remove-slot-confirm").checked = false;
  elements.get("vault-remove-slot-btn").click();
  await waitForCondition(
    () => elements.get("vault-error").textContent.includes("confirmation box"),
    "remove slot blocked without confirmation checkbox",
    elements,
  );
  assert.equal(elements.get("vault-error").textContent.includes("confirmation box"), true);
  assert.equal(storedSlots.filter((s) => s.kind === "passkey").length, 2);

  // Intervening render case: slot 2 selected & confirmed -> replaced by slot 3 -> intervening Unlock render ->
  // MUST clear confirmation, MUST leave selector blank (NOT silently confirm slot 1), and clicking Remove issues 0 DELETEs!
  elements.get("vault-remove-slot-select").value = cred2Id;
  elements.get("vault-remove-slot-confirm").checked = true;
  const savedSlot2 = storedSlots.find((s) => s.kind === "passkey" && s.slot_id === cred2Id);
  assert.ok(savedSlot2);
  storedSlots = storedSlots.map((s) =>
    s.kind === "passkey" && s.slot_id === cred2Id
      ? Object.assign({}, s, { slot_id: cred3Id })
      : s,
  );
  storedVault.revision += 1;
  forceSelectedCred = cred1Id;
  const unlocksBeforeInterveningSlot = capturedNetwork.filter((r) => r.url === "/vault/v1/unlock").length;
  const statusUpdatesBeforeInterveningSlot = elements.get("vault-status").textUpdateCount;
  const grantsUpdatesBeforeInterveningSlot = elements.get("vault-grants-list").textUpdateCount;
  elements.get("vault-unlock-btn").click();
  await waitForCondition(
    () =>
      capturedNetwork.filter((r) => r.url === "/vault/v1/unlock").length > unlocksBeforeInterveningSlot &&
      elements.get("vault-status").textUpdateCount > statusUpdatesBeforeInterveningSlot &&
      elements.get("vault-grants-list").textUpdateCount >= grantsUpdatesBeforeInterveningSlot + 2 &&
      elements.get("vault-status").textContent === "Vault unlocked (epoch 1)" &&
      elements.get("vault-error").textContent === "" &&
      elements.get("vault-remove-slot-select").value === "" &&
      elements.get("vault-remove-slot-confirm").checked === false,
    "intervening unlock render after slot 2 replaced by slot 3",
    elements,
  );
  assert.equal(
    elements.get("vault-remove-slot-confirm").checked,
    false,
    "intervening unlock render must clear slot removal confirmation",
  );
  assert.equal(
    elements.get("vault-remove-slot-select").value,
    "",
    "intervening unlock render must leave disappeared slot selection blank instead of switching to slot 1",
  );
  const deletesBeforeInterveningRemove = capturedNetwork.filter(
    (r) => r.method === "DELETE" && r.url.startsWith("/vault/v1/slots/"),
  ).length;
  elements.get("vault-remove-slot-btn").click();
  await waitForCondition(
    () => elements.get("vault-error").textContent.includes("confirmation box"),
    "remove click after intervening unlock blocked without reconfirmation",
    elements,
  );
  assert.equal(
    capturedNetwork.filter((r) => r.method === "DELETE" && r.url.startsWith("/vault/v1/slots/")).length,
    deletesBeforeInterveningRemove,
    "remove click after intervening unlock must issue 0 DELETE requests",
  );
  // Even checking the box without explicitly choosing a target must issue 0 DELETEs and clear the checkbox:
  elements.get("vault-remove-slot-confirm").checked = true;
  elements.get("vault-remove-slot-btn").click();
  await waitForCondition(
    () =>
      elements.get("vault-remove-slot-confirm").checked === false &&
      elements.get("vault-error").textContent.includes("select an enrolled passkey slot"),
    "remove click with blank selection rejected",
    elements,
  );
  assert.equal(
    capturedNetwork.filter((r) => r.method === "DELETE" && r.url.startsWith("/vault/v1/slots/")).length,
    deletesBeforeInterveningRemove,
    "remove click with blank selection must issue 0 DELETE requests",
  );
  assert.equal(
    storedSlots.some((s) => s.kind === "passkey" && s.slot_id === cred1Id),
    true,
    "slot 1 must remain intact after intervening unlock render",
  );

  // Direct click-time concurrent replacement (no intervening render):
  // select slot 3 & confirm -> slot 3 replaced back by slot 2 -> click Remove -> 0 DELETEs, checkbox cleared, selector blank!
  elements.get("vault-remove-slot-select").value = cred3Id;
  elements.get("vault-remove-slot-select").dispatch("change");
  elements.get("vault-remove-slot-confirm").checked = true;
  storedSlots = storedSlots.map((s) =>
    s.kind === "passkey" && s.slot_id === cred3Id
      ? Object.assign({}, s, { slot_id: cred2Id })
      : s,
  );
  storedVault.revision += 1;
  const deletesBeforeRace = capturedNetwork.filter((r) => r.method === "DELETE" && r.url.startsWith("/vault/v1/slots/")).length;
  elements.get("vault-remove-slot-btn").click();
  await waitForCondition(
    () => elements.get("vault-error").textContent.includes("changed"),
    "direct click-time concurrent slot replacement error",
    elements,
  );
  const deletesAfterRace = capturedNetwork.filter((r) => r.method === "DELETE" && r.url.startsWith("/vault/v1/slots/")).length;
  assert.equal(deletesAfterRace, deletesBeforeRace, "concurrent slot replacement must not send DELETE for slot 1");
  assert.equal(elements.get("vault-remove-slot-confirm").checked, false, "confirmation checkbox must be cleared on target change");
  assert.equal(elements.get("vault-remove-slot-select").value, "", "disappeared slot selection must stay blank");
  assert.equal(elements.get("vault-error").textContent.includes("changed"), true);
  assert.equal(
    storedSlots.some((s) => s.kind === "passkey" && s.slot_id === cred1Id),
    true,
    "slot 1 must remain intact when selected slot was replaced concurrently",
  );

  // Now explicitly select and confirm removal of the newly displayed slot 2 -> succeeds cleanly!
  elements.get("vault-remove-slot-select").value = cred2Id;
  elements.get("vault-remove-slot-select").dispatch("change");
  elements.get("vault-remove-slot-confirm").checked = true;
  const grantsUpdatesBeforeRemove = elements.get("vault-grants-list").textUpdateCount;
  elements.get("vault-remove-slot-btn").click();
  await waitForCondition(
    () =>
      storedSlots.filter((s) => s.kind === "passkey").length === 1 &&
      elements.get("vault-slots-list").textContent === "1 passkey slot(s), 1 recovery slot(s)" &&
      elements.get("vault-grants-list").textUpdateCount >= grantsUpdatesBeforeRemove + 2,
    "explicit slot removal completion and manifest refresh",
    elements,
  );
  assert.equal(elements.get("vault-error").textContent, "");
  assert.equal(storedSlots.filter((s) => s.kind === "passkey").length, 1);
  assert.equal(storedSlots.some((s) => s.kind === "passkey" && s.slot_id === cred1Id), true);
  assert.equal(elements.get("vault-remove-slot-select").value, "", "removed slot must not silently select remaining slot 1");

  // 5. Connect Google -> Returning-Tab ACK (uses built-in pinned trust set!) -> Interactive Compiled Read -> Delete!
  forceSelectedCred = cred1Id;
  elements.get("vault-connect-google-btn").click();
  await waitForCondition(
    () =>
      elements.get("vault-authorize-link").getAttribute("href") === "/connections/google/begin?ticket=t1" &&
      elements.get("vault-status").textContent.includes("Provider authorization started"),
    "Google connect authorization link render",
    elements,
  );
  assert.equal(elements.get("vault-authorize-link").getAttribute("href"), "/connections/google/begin?ticket=t1");

  // Lock (simulate returning tab) and click ACK directly -> triggers session reload + unlock + verified ACK!
  elements.get("vault-lock-btn").click();
  elements.get("vault-ack-grant-btn").click();
  await waitForCondition(
    () =>
      storedGrants.length === 1 &&
      storedGrants[0].grantRow.state === "current" &&
      elements.get("vault-grants-list").textContent.includes("current, gen 1, rev 2"),
    "returning-tab grant ACK and manifest refresh",
    elements,
  );
  assert.equal(elements.get("vault-error").textContent, "");
  assert.equal(storedGrants[0].grantRow.state, "current");

  // User changes on grant select, read op select, or read args input must immediately clear corresponding approvals!
  elements.get("vault-delete-grant-confirm").checked = true;
  elements.get("vault-exec-approve-check").checked = true;
  elements.get("vault-exec-op-select").value = "gmail_get";
  elements.get("vault-exec-op-select").dispatch("change");
  assert.equal(elements.get("vault-exec-approve-check").checked, false, "changing read tool must clear read approval");
  elements.get("vault-exec-approve-check").checked = true;
  elements.get("vault-exec-args-input").value = '{"query":"Quarterly"}';
  elements.get("vault-exec-args-input").dispatch("input");
  assert.equal(elements.get("vault-exec-approve-check").checked, false, "editing read arguments must clear read approval");
  elements.get("vault-exec-approve-check").checked = true;
  elements.get("vault-grant-select").dispatch("change");
  assert.equal(elements.get("vault-delete-grant-confirm").checked, false, "changing grant selection must clear delete confirmation");
  assert.equal(elements.get("vault-exec-approve-check").checked, false, "changing grant selection must clear read approval");

  // Execute approved read: blocked without approval checkbox!
  elements.get("vault-exec-op-select").value = "gmail_search";
  elements.get("vault-exec-args-input").value = '{"query":"Quarterly"}';
  elements.get("vault-exec-approve-check").checked = false;
  elements.get("vault-exec-btn").click();
  await waitForCondition(
    () => elements.get("vault-error").textContent.includes("approval box"),
    "execute read blocked without approval checkbox",
    elements,
  );
  assert.equal(elements.get("vault-error").textContent.includes("approval box"), true);

  // Intervening render case (grant rotation): check grant deletion at gen 1 / rev 2 BEFORE approving read #1 ->
  // read #1 rotates grant to gen 2 / rev 4 -> MUST clear BOTH delete confirmation and read approval, and Delete issues 0 requests!
  elements.get("vault-delete-grant-confirm").checked = true;
  elements.get("vault-exec-approve-check").checked = true;
  elements.get("vault-exec-btn").click();
  await waitForCondition(
    () =>
      elements.get("vault-exec-output").textContent === "Inbox subject: Quarterly Report gen 2" &&
      elements.get("vault-grants-list").textContent.includes("gen 2, rev 4"),
    "first interactive read and gen 1 -> gen 2 rotation manifest refresh",
    elements,
  );
  assert.equal(elements.get("vault-error").textContent, "");
  assert.equal(elements.get("vault-exec-output").textContent, "Inbox subject: Quarterly Report gen 2");
  assert.equal(storedGrants[0].grantRow.generation, 2);
  assert.equal(storedGrants[0].grantRow.revision, 4);
  assert.equal(
    elements.get("vault-delete-grant-confirm").checked,
    false,
    "grant deletion confirmation checked at gen 1 / rev 2 must clear after read #1 rotates to gen 2 / rev 4",
  );
  assert.equal(
    elements.get("vault-exec-approve-check").checked,
    false,
    "read approval must be cleared after read #1",
  );
  const grantDeletesBeforePostRotDelete = capturedNetwork.filter(
    (r) => r.method === "DELETE" && r.url.startsWith("/vault/v1/grants/"),
  ).length;
  elements.get("vault-delete-grant-btn").click();
  await waitForCondition(
    () => elements.get("vault-error").textContent.includes("confirmation box"),
    "post-rotation grant delete blocked until reconfirmed",
    elements,
  );
  assert.equal(
    capturedNetwork.filter((r) => r.method === "DELETE" && r.url.startsWith("/vault/v1/grants/")).length,
    grantDeletesBeforePostRotDelete,
    "stale grant deletion confirmation must issue 0 DELETE requests after rotation",
  );
  assert.equal(storedGrants.length, 1);

  // Second read after Tier 1B rotation (gen 1 -> gen 2): first simulate concurrent grant revision drift ->
  // approval checkbox MUST clear and zero /execute sent; then re-approve -> triggers fresh verified unlock and succeeds on gen 2!
  const execCountBeforeDrift = capturedNetwork.filter((r) => r.url === "/vault/v1/execute").length;
  storedGrants[0].grantRow.revision += 1;
  elements.get("vault-exec-approve-check").checked = true;
  elements.get("vault-exec-btn").click();
  await waitForCondition(
    () =>
      elements.get("vault-exec-approve-check").checked === false &&
      elements.get("vault-error").textContent.includes("changed") &&
      elements.get("vault-grants-list").textContent.includes("gen 2, rev 5"),
    "read execution rejected on concurrent revision drift",
    elements,
  );
  assert.equal(elements.get("vault-exec-approve-check").checked, false, "exec approval checkbox must clear on version drift");
  assert.equal(elements.get("vault-error").textContent.includes("changed"), true);
  assert.equal(capturedNetwork.filter((r) => r.url === "/vault/v1/execute").length, execCountBeforeDrift);

  const unlocksBeforeGen2Read = capturedNetwork.filter((r) => r.url === "/vault/v1/unlock").length;
  elements.get("vault-exec-approve-check").checked = true;
  elements.get("vault-exec-btn").click();
  await waitForCondition(
    () =>
      elements.get("vault-grants-list").textContent.includes("gen 2, rev 7") &&
      elements.get("vault-exec-output").textContent === "Inbox subject: Quarterly Report gen 2",
    "second interactive read on rotated gen 2 grant",
    elements,
  );
  assert.equal(elements.get("vault-error").textContent, "");
  assert.equal(elements.get("vault-exec-output").textContent, "Inbox subject: Quarterly Report gen 2");
  const unlocksAfterGen2Read = capturedNetwork.filter((r) => r.url === "/vault/v1/unlock").length;
  assert.equal(unlocksAfterGen2Read, unlocksBeforeGen2Read + 1, "rotated grant must trigger fresh verified unlock");
  assert.equal(storedGrants[0].grantRow.revision, 7);

  // Intervening Unlock render on grant revision drift: check BOTH deletion and read approval -> bump rev 7 -> 8 ->
  // click Unlock -> BOTH checkboxes MUST clear and clicking Execute or Delete issues 0 requests!
  elements.get("vault-delete-grant-confirm").checked = true;
  elements.get("vault-exec-approve-check").checked = true;
  storedGrants[0].grantRow.revision += 1;
  const unlocksBeforeInterveningGrant = capturedNetwork.filter((r) => r.url === "/vault/v1/unlock").length;
  const statusUpdatesBeforeInterveningGrant = elements.get("vault-status").textUpdateCount;
  const grantsUpdatesBeforeInterveningGrant = elements.get("vault-grants-list").textUpdateCount;
  elements.get("vault-unlock-btn").click();
  await waitForCondition(
    () =>
      capturedNetwork.filter((r) => r.url === "/vault/v1/unlock").length > unlocksBeforeInterveningGrant &&
      elements.get("vault-status").textUpdateCount > statusUpdatesBeforeInterveningGrant &&
      elements.get("vault-grants-list").textUpdateCount >= grantsUpdatesBeforeInterveningGrant + 2 &&
      elements.get("vault-status").textContent === "Vault unlocked (epoch 1)" &&
      elements.get("vault-error").textContent === "" &&
      elements.get("vault-grants-list").textContent.includes("gen 2, rev 8"),
    "intervening unlock render after grant revision drift",
    elements,
  );
  assert.equal(
    elements.get("vault-delete-grant-confirm").checked,
    false,
    "intervening unlock render must clear grant delete confirmation on revision change",
  );
  assert.equal(
    elements.get("vault-exec-approve-check").checked,
    false,
    "intervening unlock render must clear read approval on revision change",
  );
  const execCountBeforeInterveningClick = capturedNetwork.filter((r) => r.url === "/vault/v1/execute").length;
  elements.get("vault-exec-btn").click();
  await waitForCondition(
    () => elements.get("vault-error").textContent.includes("approval box"),
    "execute after intervening unlock blocked without re-approval",
    elements,
  );
  assert.equal(
    capturedNetwork.filter((r) => r.url === "/vault/v1/execute").length,
    execCountBeforeInterveningClick,
    "execute after intervening unlock must issue 0 requests",
  );
  const grantDeletesBeforeInterveningClick = capturedNetwork.filter(
    (r) => r.method === "DELETE" && r.url.startsWith("/vault/v1/grants/"),
  ).length;
  elements.get("vault-delete-grant-btn").click();
  await waitForCondition(
    () => elements.get("vault-error").textContent.includes("confirmation box"),
    "delete grant after intervening unlock blocked without reconfirmation",
    elements,
  );
  assert.equal(
    capturedNetwork.filter((r) => r.method === "DELETE" && r.url.startsWith("/vault/v1/grants/")).length,
    grantDeletesBeforeInterveningClick,
    "delete grant after intervening unlock must issue 0 requests",
  );
  assert.equal(storedGrants.length, 1);

  // Direct click-time grant revision drift (no intervening render), then fresh confirmation using reconciled revision!
  const grantDeletesBeforeDrift = capturedNetwork.filter((r) => r.method === "DELETE" && r.url.startsWith("/vault/v1/grants/")).length;
  storedGrants[0].grantRow.revision += 1;
  elements.get("vault-delete-grant-confirm").checked = true;
  elements.get("vault-delete-grant-btn").click();
  await waitForCondition(
    () =>
      elements.get("vault-delete-grant-confirm").checked === false &&
      elements.get("vault-error").textContent.includes("changed") &&
      elements.get("vault-grants-list").textContent.includes("gen 2, rev 9"),
    "delete grant rejected on concurrent revision drift",
    elements,
  );
  assert.equal(elements.get("vault-delete-grant-confirm").checked, false, "delete grant checkbox must clear on version drift");
  assert.equal(elements.get("vault-error").textContent.includes("changed"), true);
  assert.equal(capturedNetwork.filter((r) => r.method === "DELETE" && r.url.startsWith("/vault/v1/grants/")).length, grantDeletesBeforeDrift);
  assert.equal(storedGrants.length, 1);

  elements.get("vault-delete-grant-confirm").checked = true;
  elements.get("vault-delete-grant-btn").click();
  await waitForCondition(
    () => storedGrants.length === 0 && elements.get("vault-grants-list").textContent === "No vault grants enrolled",
    "confirmed grant deletion and manifest refresh",
    elements,
  );
  assert.equal(elements.get("vault-error").textContent, "");
  assert.equal(storedGrants.length, 0);

  // 6. Recovery Unlock + Epoch Renewal (advances epoch 1 -> 2 + shows provider reauthorization guidance)!
  elements.get("vault-recovery-input").value = generatedCode1;
  elements.get("vault-recovery-cred-select").value = cred3Id;
  forceSelectedCred = cred3Id;
  elements.get("vault-recovery-unlock-btn").click();
  await waitForCondition(
    () => {
      const code2 = elements.get("vault-recovery-display").textContent;
      return code2.split("-").length === 13 && code2 !== generatedCode1;
    },
    "recovery epoch renewal new recovery code display",
    elements,
  );
  const generatedCode2 = elements.get("vault-recovery-display").textContent;
  assert.equal(generatedCode2.split("-").length, 13);
  assert.notEqual(generatedCode2, generatedCode1);
  const grantsUpdatesBeforeRecover = elements.get("vault-grants-list").textUpdateCount;
  elements.get("vault-recovery-confirm").value = generatedCode2;
  elements.get("vault-recovery-confirm-btn").click();
  await waitForCondition(
    () =>
      storedVault.epoch === 2 &&
      elements.get("vault-recovery-display").textContent === "" &&
      elements.get("vault-guidance").textContent.includes("reconnect") &&
      elements.get("vault-remove-slot-select").children.some((opt) => opt.value === cred3Id) &&
      elements.get("vault-grants-list").textUpdateCount > grantsUpdatesBeforeRecover,
    "recovery epoch renewal commit and manifest refresh",
    elements,
  );
  assert.equal(storedVault.epoch, 2);
  assert.equal(elements.get("vault-guidance").textContent.includes("reconnect"), true);

  // 7. Destructive Reset (blocked without checkbox + RESET, succeeds with both -> epoch 2 -> 3)!
  elements.get("vault-reset-cred-select").value = cred1Id;
  elements.get("vault-reset-confirm-check").checked = true;
  elements.get("vault-reset-confirm-text").value = "NOPE";
  elements.get("vault-reset-btn").click();
  await waitForCondition(
    () => elements.get("vault-error").textContent.includes("RESET"),
    "destructive reset blocked on mismatched RESET phrase",
    elements,
  );
  assert.equal(elements.get("vault-error").textContent.includes("RESET"), true);
  assert.equal(storedVault.epoch, 2);

  elements.get("vault-reset-confirm-text").value = "RESET";
  forceSelectedCred = cred1Id;
  elements.get("vault-reset-btn").click();
  await waitForCondition(
    () => {
      const code3 = elements.get("vault-recovery-display").textContent;
      return code3.split("-").length === 13 && code3 !== generatedCode2;
    },
    "destructive reset new recovery code display",
    elements,
  );
  const generatedCode3 = elements.get("vault-recovery-display").textContent;
  assert.equal(generatedCode3.split("-").length, 13);
  const grantsUpdatesBeforeReset = elements.get("vault-grants-list").textUpdateCount;
  elements.get("vault-recovery-confirm").value = generatedCode3;
  elements.get("vault-recovery-confirm-btn").click();
  await waitForCondition(
    () =>
      storedVault.epoch === 3 &&
      elements.get("vault-recovery-display").textContent === "" &&
      elements.get("vault-guidance").textContent.includes("reconnect") &&
      elements.get("vault-remove-slot-select").children.some((opt) => opt.value === cred1Id) &&
      elements.get("vault-grants-list").textUpdateCount > grantsUpdatesBeforeReset,
    "destructive reset commit and manifest refresh",
    elements,
  );
  assert.equal(storedVault.epoch, 3);
  assert.equal(elements.get("vault-guidance").textContent.includes("reconnect"), true);

  // Verify zero recovery code or extension results ever crossed the network!
  const allWire = capturedNetwork.map((r) => r.body).join("\n");
  assert.equal(allWire.includes(generatedCode1), false);
  assert.equal(allWire.includes(generatedCode1.replace(/-/g, "")), false);
  assert.equal(allWire.includes(generatedCode2), false);
  assert.equal(allWire.includes(generatedCode3), false);
  assert.equal(allWire.includes("clientExtensionResults"), false);
});

test("Finding 4: shared pre-open verifier rejects mismatched grant row, expired pending ACK, and stale/delayed expired offer after WebAuthn", async () => {
  const { document, window } = makeTemplateDOM();
  const kp = vault.generateXWingKeyPair();
  const vaultIdBytes = new Uint8Array(16).fill(0x33);
  const grantIdBytes = new Uint8Array(16).fill(0x44);
  let clockSec = 1797331200;

  const signedPending = await makePinnedSignedVaultGrant({
    environment: "staging",
    resourceURL: "https://workit.automagik.si",
    issuer: "https://id.automagik.si/api/auth",
    subject: "user-f4",
    vaultIdBytes,
    epoch: 1,
    grantIdBytes,
    generation: 1,
    provider: "google",
    account: "alice@example.test",
    recipientPk: kp.publicKey,
    issuedAt: clockSec - 10,
    expiresAt: clockSec + 3600,
    state: "pending",
    pendingUntil: clockSec + 60,
    revision: 1,
  });

  const manifest = {
    environment: "staging",
    resource_url: "https://workit.automagik.si",
    issuer: "https://id.automagik.si/api/auth",
    subject: "user-f4",
    rp_id: "automagik.si",
    has_vault: true,
    vault: {
      vault_id: vault.encodeBase64URL(vaultIdBytes),
      epoch: 1,
      revision: 1,
      slots: [],
    },
    credentials: [],
    grants: [],
  };

  // Direct unit checks on shared verifier using built-in pinned trust set:
  const pinned = vault.getPinnedGuestTrustSet();
  assert.ok(
    vault.verifySelectedGrantPreOpen({
      manifest,
      grant: signedPending.grantRow,
      trustSet: pinned,
      vaultId: vaultIdBytes,
      epoch: 1,
      recipientPk: kp.publicKey,
      requirePending: true,
      requireCurrent: false,
      nowSec: clockSec,
    }),
  );

  // Mismatched selected row fields MUST be rejected BEFORE opening W!
  for (const [field, badVal] of [
    ["grant_id", vault.encodeBase64URL(new Uint8Array(16).fill(0x99))],
    ["generation", 2],
    ["epoch", 2],
    ["blob_hash", vault.encodeBase64URL(new Uint8Array(32).fill(0x99))],
    ["binding_hash", vault.encodeBase64URL(new Uint8Array(32).fill(0x99))],
    ["provider", "m365"],
    ["account", "mallory@example.test"],
  ]) {
    const tampered = Object.assign({}, signedPending.grantRow, { [field]: badVal });
    assert.throws(
      () =>
        vault.verifySelectedGrantPreOpen({
          manifest,
          grant: tampered,
          trustSet: pinned,
          vaultId: vaultIdBytes,
          epoch: 1,
          recipientPk: kp.publicKey,
          requirePending: true,
          requireCurrent: false,
          nowSec: clockSec,
        }),
      /does not match/,
      "expected rejection for mismatched " + field,
    );
  }

  // Row epoch must be a positive safe integer unconditionally (absent, string, zero, or negative MUST fail)!
  for (const [label, badEpoch] of [
    ["absent", undefined],
    ["string", "2"],
    ["zero", 0],
    ["negative", -1],
  ]) {
    const tampered = Object.assign({}, signedPending.grantRow, { epoch: badEpoch });
    if (badEpoch === undefined) {
      delete tampered.epoch;
    }
    assert.throws(
      () =>
        vault.verifySelectedGrantPreOpen({
          manifest,
          grant: tampered,
          trustSet: pinned,
          vaultId: vaultIdBytes,
          epoch: 1,
          recipientPk: kp.publicKey,
          requirePending: true,
          requireCurrent: false,
          nowSec: clockSec,
        }),
      /positive safe integer epoch/,
      "expected rejection for invalid row.epoch: " + label,
    );
  }

  // Strictly exclusive pending deadline: nowSec === pendingUntil MUST fail!
  assert.throws(
    () =>
      vault.verifySelectedGrantPreOpen({
        manifest,
        grant: signedPending.grantRow,
        trustSet: pinned,
        vaultId: vaultIdBytes,
        epoch: 1,
        recipientPk: kp.publicKey,
        requirePending: true,
        requireCurrent: false,
        nowSec: clockSec + 60,
      }),
    /expired/,
  );

  // End-to-end client test: clock advances past offer_expiry during WebAuthn/server offer -> rejected BEFORE execute!
  const cred1Bytes = new Uint8Array([1, 2, 3, 4, 5, 6]);
  const cred1Id = vault.encodeBase64URL(cred1Bytes);
  const prfInput = new Uint8Array(32).fill(0x12);
  const prfOut = new Uint8Array(32).fill(0x13);
  const salt = new Uint8Array(32).fill(0x14);
  const seedSalt = new Uint8Array(32).fill(0x15);
  const vmk = new Uint8Array(32).fill(0x16);
  const vBytes = vault.buildVaultContextV({
    environment: manifest.environment,
    resourceURL: manifest.resource_url,
    issuer: manifest.issuer,
    subject: manifest.subject,
    rpId: manifest.rp_id,
    vaultId: vaultIdBytes,
    epoch: 1n,
    vaultPublicKey: kp.publicKey,
  });
  const pkSlot = { kind: "passkey", slotId: cred1Bytes, prfInput, salt, wrappedVMK: null };
  pkSlot.wrappedVMK = await vault.wrapVMK(vBytes, pkSlot, prfOut, vmk);
  const wrappedSeed = await vault.wrapSeed(vBytes, seedSalt, vmk, kp.seed);

  const signedCurrent = await makePinnedSignedVaultGrant({
    environment: manifest.environment,
    resourceURL: manifest.resource_url,
    issuer: manifest.issuer,
    subject: manifest.subject,
    vaultIdBytes,
    epoch: 1,
    grantIdBytes,
    generation: 1,
    provider: "google",
    account: "alice@example.test",
    recipientPk: kp.publicKey,
    issuedAt: clockSec - 10,
    expiresAt: clockSec + 3600,
    state: "current",
    revision: 2,
  });

  manifest.vault.slots = [{ kind: "passkey", slot_id: cred1Id, epoch: 1, prf_input: vault.encodeBase64URL(prfInput) }];
  let executeCalled = false;
  let ackCalled = false;

  const shell = vault.createVaultShell({
    document,
    window,
    setTimeout: () => 1,
    clearTimeout: () => {},
    navigator: {
      credentials: {
        async get() {
          return {
            rawId: cred1Bytes.buffer,
            getClientExtensionResults: () => ({ prf: { results: { first: prfOut.buffer } } }),
            response: {
              clientDataJSON: new Uint8Array([123, 125]).buffer,
              authenticatorData: new Uint8Array(37).fill(5).buffer,
              signature: new Uint8Array(64).fill(6).buffer,
            },
          };
        },
      },
    },
    fetch: async (url) => {
      if (url === "/vault/v1/session") {
        return { ok: true, status: 200, json: async () => ({ authenticated: true, subject: "user-f4", csrf_token: "csrf-f4", rp_id: "automagik.si", has_vault: true }) };
      }
      if (url === "/vault/v1/manifest") {
        return { ok: true, status: 200, json: async () => manifest };
      }
      if (url === "/vault/v1/challenge") {
        return { ok: true, status: 200, json: async () => ({ challenge_id: vault.encodeBase64URL(new Uint8Array(32).fill(1)), challenge: vault.encodeBase64URL(new Uint8Array(32).fill(2)), rp_id: "automagik.si" }) };
      }
      if (url === "/vault/v1/verify") {
        return { ok: true, status: 200, json: async () => ({ permit_id: vault.encodeBase64URL(new Uint8Array(32).fill(3)), action: "ok" }) };
      }
      if (url === "/vault/v1/unlock") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            vault_id: manifest.vault.vault_id,
            epoch: 1,
            revision: 1,
            recipient_pk: vault.encodeBase64URL(kp.publicKey),
            seed_salt: vault.encodeBase64URL(seedSalt),
            wrapped_seed: vault.encodeBase64URL(wrappedSeed),
            slots: [{ kind: "passkey", slot_id: cred1Id, epoch: 1, prf_input: vault.encodeBase64URL(prfInput), salt: vault.encodeBase64URL(salt), wrapped_vmk: vault.encodeBase64URL(pkSlot.wrappedVMK) }],
            grants: [signedCurrent.grantRow],
          }),
        };
      }
      if (url.endsWith("/offer")) {
        // Simulate server delay: clock advances past offer_expiry before offer arrives!
        const expiredOfferTime = clockSec + 30;
        clockSec += 35;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            offer_id: vault.encodeBase64URL(new Uint8Array(32).fill(9)),
            grant_id: signedCurrent.grantRow.grant_id,
            generation: 1,
            boot_id: vault.encodeBase64URL(new Uint8Array(16).fill(1)),
            challenge: vault.encodeBase64URL(new Uint8Array(32).fill(2)),
            guest_public_key: vault.encodeBase64URL(vault.generateXWingKeyPair().publicKey),
            offer_expiry: expiredOfferTime,
            signer_id: signedCurrent.grantRow.signer_id,
            offer_signature: vault.encodeBase64URL(new Uint8Array(64).fill(3)),
          }),
        };
      }
      if (url === "/vault/v1/execute") {
        executeCalled = true;
        return { ok: true, status: 200, json: async () => ({}) };
      }
      if (url === "/vault/v1/grants/ack") {
        ackCalled = true;
        return { ok: true, status: 200, json: async () => ({}) };
      }
      throw new Error("unexpected url " + url);
    },
  });

  const client = vault.createVaultClient(shell, { nowSec: () => clockSec });
  await shell.loadSession();
  await client.unlockWithPasskey();

  // Delayed/expired offer MUST throw BEFORE execute is called!
  await assert.rejects(
    () =>
      client.executeInteractiveRead({
        grant: signedCurrent.grantRow,
        allowedOps: ["gmail_search"],
        resourceConstraints: { provider: "google", account: "alice@example.test", tool: "gmail_search" },
        requestRaw: '{"tool":"gmail_search","arguments":{}}',
      }),
    /expired/,
  );
  assert.equal(executeCalled, false);

  // Expired pending ACK (advance clock past pending_until) MUST throw BEFORE POST /grants/ack!
  clockSec = 1797331200 + 61;
  await assert.rejects(
    () => client.ackPendingGrant({ grant: signedPending.grantRow }),
    /expired/,
  );
  assert.equal(ackCalled, false);
});

test("Finding 5: addPasskeySlot aborts without submitting on differing 2nd PRF output or 2nd assertion cancellation", async () => {
  const { document, window } = makeTemplateDOM();
  const cred1Bytes = new Uint8Array([1, 2, 3, 4]);
  const cred2Bytes = new Uint8Array([5, 6, 7, 8]);
  const cred1Id = vault.encodeBase64URL(cred1Bytes);
  const cred2Id = vault.encodeBase64URL(cred2Bytes);

  let mode = "differ"; // "differ" | "cancel"
  let addCallCount = 0;
  let cred2AssertNum = 0;

  const shell = vault.createVaultShell({
    document,
    window,
    setTimeout: () => 1,
    clearTimeout: () => {},
    navigator: {
      credentials: {
        async get(req) {
          const allowIds = (req.publicKey.allowCredentials || []).map((d) => vault.encodeBase64URL(d.id));
          const chosen = allowIds[0] || cred1Id;
          if (chosen === cred2Id) {
            cred2AssertNum += 1;
            if (cred2AssertNum === 2 && mode === "cancel") {
              throw new Error("NotAllowedError: user cancelled second assertion");
            }
            const outByte = cred2AssertNum === 1 ? 0xaa : 0xbb; // differs on 2nd assertion!
            return {
              rawId: cred2Bytes.buffer,
              getClientExtensionResults: () => ({ prf: { results: { first: new Uint8Array(32).fill(outByte).buffer } } }),
              response: {
                clientDataJSON: new Uint8Array([123, 125]).buffer,
                authenticatorData: new Uint8Array(37).fill(5).buffer,
                signature: new Uint8Array(64).fill(6).buffer,
              },
            };
          }
          return {
            rawId: cred1Bytes.buffer,
            getClientExtensionResults: () => ({ prf: { results: { first: new Uint8Array(32).fill(0x11).buffer } } }),
            response: {
              clientDataJSON: new Uint8Array([123, 125]).buffer,
              authenticatorData: new Uint8Array(37).fill(5).buffer,
              signature: new Uint8Array(64).fill(6).buffer,
            },
          };
        },
      },
    },
    fetch: async (url, init) => {
      if (url === "/vault/v1/session") {
        return { ok: true, status: 200, json: async () => ({ authenticated: true, subject: "u5", csrf_token: "csrf-5", rp_id: "automagik.si", has_vault: false }) };
      }
      if (url === "/vault/v1/manifest") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            environment: "staging",
            resource_url: "https://workit.automagik.si",
            issuer: "https://id.automagik.si/api/auth",
            subject: "u5",
            rp_id: "automagik.si",
            has_vault: Boolean(stored),
            vault: stored ? { vault_id: stored.vault_id, epoch: 1, revision: 1, slots: [] } : null,
            credentials: [],
            grants: [],
          }),
        };
      }
      if (url === "/vault/v1/challenge") {
        return { ok: true, status: 200, json: async () => ({ challenge_id: vault.encodeBase64URL(new Uint8Array(32).fill(1)), challenge: vault.encodeBase64URL(new Uint8Array(32).fill(2)), rp_id: "automagik.si" }) };
      }
      if (url === "/vault/v1/verify") {
        return { ok: true, status: 200, json: async () => ({ permit_id: vault.encodeBase64URL(new Uint8Array(32).fill(3)), action: "ok" }) };
      }
      if (url === "/vault/v1/create") {
        stored = JSON.parse(init.body);
        return { ok: true, status: 201, json: async () => ({ vault_id: stored.vault_id, epoch: 1, revision: 1 }) };
      }
      if (url === "/vault/v1/slots/add") {
        addCallCount += 1;
        return { ok: true, status: 200, json: async () => ({ epoch: 1, revision: 2 }) };
      }
      throw new Error("unexpected url " + url);
    },
  });

  let stored = null;
  const client = vault.createVaultClient(shell);
  await shell.loadSession();
  await client.createVault({
    credentialId: cred1Id,
    confirmRecoveryCode: async ({ grouped }) => grouped,
  });

  // Case A: 2nd assertion produces differing PRF output -> aborts WITHOUT POST /vault/v1/slots/add!
  mode = "differ";
  cred2AssertNum = 0;
  await assert.rejects(() => client.addPasskeySlot({ newCredentialId: cred2Id }));
  assert.equal(cred2AssertNum, 2);
  assert.equal(addCallCount, 0);

  // Case B: user cancels 2nd assertion -> aborts WITHOUT POST /vault/v1/slots/add!
  mode = "cancel";
  cred2AssertNum = 0;
  await assert.rejects(() => client.addPasskeySlot({ newCredentialId: cred2Id }), /cancelled/);
  assert.equal(cred2AssertNum, 2);
  assert.equal(addCallCount, 0);
});

test("Finding 6: delayed Web Crypto unwrap/recovery across lock, pagehide, visibilitychange, idle, and bfcache leaves zero state or DOM repopulation", async () => {
  for (const trigger of ["lock", "pagehide", "hidden", "idle", "bfcache"]) {
    const { document, window, elements } = makeTemplateDOM();
    let idleCb = null;
    const kp = vault.generateXWingKeyPair();
    const vaultIdBytes = new Uint8Array(16).fill(0x51);
    const credBytes = new Uint8Array([9, 8, 7, 6]);
    const credId = vault.encodeBase64URL(credBytes);
    const prfInput = new Uint8Array(32).fill(0x52);
    const prfOut = new Uint8Array(32).fill(0x53);
    const salt = new Uint8Array(32).fill(0x54);
    const seedSalt = new Uint8Array(32).fill(0x55);
    const vmk = new Uint8Array(32).fill(0x56);

    const vBytes = vault.buildVaultContextV({
      environment: "staging",
      resourceURL: "https://workit.automagik.si",
      issuer: "https://id.automagik.si/api/auth",
      subject: "u6",
      rpId: "automagik.si",
      vaultId: vaultIdBytes,
      epoch: 1n,
      vaultPublicKey: kp.publicKey,
    });
    const pkSlot = { kind: "passkey", slotId: credBytes, prfInput, salt, wrappedVMK: null };
    pkSlot.wrappedVMK = await vault.wrapVMK(vBytes, pkSlot, prfOut, vmk);
    const wrappedSeed = await vault.wrapSeed(vBytes, seedSalt, vmk, kp.seed);

    // Pause during Web Crypto subtle.decrypt inside unwrapVMK/unwrapSeedAndVerify!
    let releaseDecrypt = null;
    let decryptStarted = null;
    const decryptReady = new Promise((r) => {
      decryptStarted = r;
    });
    const origSubtle = globalThis.crypto.subtle;
    const delayedCrypto = {
      getRandomValues: (arr) => globalThis.crypto.getRandomValues(arr),
      subtle: {
        importKey: (...args) => origSubtle.importKey(...args),
        deriveKey: (...args) => origSubtle.deriveKey(...args),
        encrypt: (...args) => origSubtle.encrypt(...args),
        decrypt: async (...args) => {
          decryptStarted();
          await new Promise((r) => {
            releaseDecrypt = r;
          });
          return origSubtle.decrypt(...args);
        },
      },
    };

    // Load fresh bundle instance bound to delayedCrypto so real subtle.decrypt pauses mid-unwrap!
    const code = readFileSync(bundlePath, "utf8");
    const sb = {
      module: { exports: {} },
      crypto: delayedCrypto,
      TextEncoder,
      TextDecoder,
      Uint8Array,
      ArrayBuffer,
      DataView,
      BigInt,
      btoa,
      atob,
      Buffer,
      URL,
      AbortController,
      setTimeout,
      clearTimeout,
    };
    vm.runInNewContext(code, sb);
    const delayedVault = sb.module.exports;

    const shell = delayedVault.createVaultShell({
      document,
      window,
      setTimeout: (fn) => {
        idleCb = fn;
        return 42;
      },
      clearTimeout: () => {
        idleCb = null;
      },
      navigator: {
        credentials: {
          async get() {
            return {
              rawId: credBytes.buffer,
              getClientExtensionResults: () => ({ prf: { results: { first: prfOut.buffer } } }),
              response: {
                clientDataJSON: new Uint8Array([123, 125]).buffer,
                authenticatorData: new Uint8Array(37).fill(5).buffer,
                signature: new Uint8Array(64).fill(6).buffer,
              },
            };
          },
        },
      },
      fetch: async (url) => {
        if (url === "/vault/v1/session") {
          return { ok: true, status: 200, json: async () => ({ authenticated: true, subject: "u6", csrf_token: "csrf-6", rp_id: "automagik.si", has_vault: true }) };
        }
        if (url === "/vault/v1/manifest") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              environment: "staging",
              resource_url: "https://workit.automagik.si",
              issuer: "https://id.automagik.si/api/auth",
              subject: "u6",
              rp_id: "automagik.si",
              has_vault: true,
              vault: {
                vault_id: vault.encodeBase64URL(vaultIdBytes),
                epoch: 1,
                revision: 1,
                slots: [{ kind: "passkey", slot_id: credId, epoch: 1, prf_input: vault.encodeBase64URL(prfInput) }],
              },
              credentials: [],
              grants: [],
            }),
          };
        }
        if (url === "/vault/v1/challenge") {
          return { ok: true, status: 200, json: async () => ({ challenge_id: vault.encodeBase64URL(new Uint8Array(32).fill(1)), challenge: vault.encodeBase64URL(new Uint8Array(32).fill(2)), rp_id: "automagik.si" }) };
        }
        if (url === "/vault/v1/verify") {
          return { ok: true, status: 200, json: async () => ({ permit_id: vault.encodeBase64URL(new Uint8Array(32).fill(3)), action: "vault_unlock" }) };
        }
        if (url === "/vault/v1/unlock") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              vault_id: vault.encodeBase64URL(vaultIdBytes),
              epoch: 1,
              revision: 1,
              recipient_pk: vault.encodeBase64URL(kp.publicKey),
              seed_salt: vault.encodeBase64URL(seedSalt),
              wrapped_seed: vault.encodeBase64URL(wrappedSeed),
              slots: [{ kind: "passkey", slot_id: credId, epoch: 1, prf_input: vault.encodeBase64URL(prfInput), salt: vault.encodeBase64URL(salt), wrapped_vmk: vault.encodeBase64URL(pkSlot.wrappedVMK) }],
              grants: [],
            }),
          };
        }
        throw new Error("unexpected url " + url);
      },
    });
    shell.installLifecycleGuards();
    const client = delayedVault.createVaultClient(shell);
    await shell.loadSession();

    const unlockPromise = client.unlockWithPasskey();
    await decryptReady;

    // Trigger clear while Web Crypto decrypt is still in flight!
    if (trigger === "lock") {
      shell.lock();
    } else if (trigger === "pagehide") {
      window.dispatch("pagehide", {});
    } else if (trigger === "hidden") {
      document.visibilityState = "hidden";
      document.dispatch("visibilitychange", {});
    } else if (trigger === "idle") {
      assert.ok(idleCb);
      idleCb();
    } else if (trigger === "bfcache") {
      window.dispatch("pageshow", { persisted: true });
    }

    releaseDecrypt();
    await assert.rejects(() => unlockPromise, /cancelled after state clear/);

    assert.equal(client.getUnlockedState().unlocked, false, trigger + ": must remain locked");
    assert.equal(shell.getState().trackedBufferCount, 0, trigger + ": zero tracked buffers");
    assert.equal(elements.get("vault-status").textContent.includes("unlocked"), false, trigger + ": status must not repopulate");
    assert.equal(elements.get("vault-recovery-display").textContent, "");
  }
});

test("Phase 2B-7: delegated lease lookup, offer verification, guest-use approval, listing, and revoke", async () => {
  const { window, document, elements } = makeTemplateDOM();
  const nodeCrypto = await import("node:crypto");
  const vecs = JSON.parse(readFileSync(vectorsPath, "utf8"));
  const vCase = vecs.cases[1];
  const signerIdBytes = fromHex(vCase.signer_id_hex);
  const signerSeed = fromHex(vCase.signer_seed_hex);
  const pkcs8Prefix = Buffer.from("302e020100300506032b657004220420", "hex");
  const signerPriv = nodeCrypto.createPrivateKey({
    key: Buffer.concat([pkcs8Prefix, Buffer.from(signerSeed)]),
    format: "der",
    type: "pkcs8",
  });

  const credBytes = new Uint8Array(16).fill(0x51);
  const credId = vault.encodeBase64URL(credBytes);
  const prfInput = new Uint8Array(32).fill(0x52);
  const prfOut = new Uint8Array(32).fill(0x53);
  const vmk = new Uint8Array(32).fill(0x54);
  const salt = new Uint8Array(32).fill(0x55);
  const seedSalt = new Uint8Array(32).fill(0x56);
  const vaultIdBytes = new Uint8Array(16).fill(0x57);
  const grantIdBytes = new Uint8Array(16).fill(0x58);
  const kp = await vault.generateXWingKeyPair();
  const guestKP = await vault.generateXWingKeyPair();

  const nowSec = Math.floor(Date.now() / 1000);
  const vBytes = vault.buildVaultContextV({
    environment: "production",
    resourceURL: "https://workit.automagik.si",
    issuer: "https://id.automagik.si",
    subject: "user-lease-ui",
    rpId: "automagik.si",
    vaultId: vaultIdBytes,
    epoch: 1n,
    vaultPublicKey: kp.publicKey,
  });
  const pkSlot = {
    kind: "passkey",
    slotId: credBytes,
    prfInput,
    salt,
    wrappedVMK: null,
  };
  pkSlot.wrappedVMK = await vault.wrapVMK(vBytes, pkSlot, prfOut, vmk);
  const wrappedSeed = await vault.wrapSeed(vBytes, seedSalt, vmk, kp.seed);

  const signedGrant = await makePinnedSignedVaultGrant({
    environment: "production",
    resourceURL: "https://workit.automagik.si",
    issuer: "https://id.automagik.si",
    subject: "user-lease-ui",
    vaultIdBytes,
    epoch: 1,
    grantIdBytes,
    generation: 1,
    provider: "google",
    account: "lease-ui@example.test",
    recipientPk: kp.publicKey,
    issuedAt: nowSec - 60,
    expiresAt: nowSec + 86400,
    state: "current",
    revision: 2,
  });

  const pairingRef = vault.encodeBase64URL(new Uint8Array(32).fill(0x61));
  const proposalDigestBytes = vault.sha256Digest(vault.utf8Bytes("immutable-lease-proposal-1"));
  const proposalDigest = vault.encodeBase64URL(proposalDigestBytes);
  const offerId = vault.encodeBase64URL(new Uint8Array(32).fill(0x62));
  const bootId = new Uint8Array(16).fill(0x63);
  const challenge = new Uint8Array(32).fill(0x64);
  const sid = vault.encodeBase64URL(new Uint8Array(16).fill(0x65));
  const leaseId = vault.encodeBase64URL(new Uint8Array(16).fill(0x66));
  const deadline = nowSec + 1800;
  const offerExpiry = nowSec + 55;

  const qBytes = vault.marshalOperationProposal({
    action: "lease_approve",
    clientId: "broker-client-ui",
    sid,
    allowedOps: ["gmail_search"],
    resourceConstraints: { account: "lease-ui@example.test", provider: "google" },
    maxCalls: 10n,
    deadline: BigInt(deadline),
    requestHash: proposalDigestBytes,
  });
  const tBytes = vault.marshalGuestOfferTranscript({
    bindingBytes: signedGrant.outerB,
    blobDigest: signedGrant.blobDigest,
    proposalBytes: qBytes,
    bootId,
    challenge,
    guestPublicKey: guestKP.publicKey,
    offerExpiry: BigInt(offerExpiry),
  });
  const offerMsg = vault.encodeFields(vault.utf8Bytes("workit/offer/v1"), tBytes);
  const offerSig = new Uint8Array(nodeCrypto.sign(null, Buffer.from(offerMsg), signerPriv));

  let activeLeases = [];
  let permitSeq = 0;

  const shell = vault.createVaultShell({
    window,
    document,
    setTimeout: () => 1,
    clearTimeout: () => {},
    navigator: {
      credentials: {
        get: async () => ({
          rawId: credBytes.buffer,
          response: {
            clientDataJSON: vault.utf8Bytes("{}").buffer,
            authenticatorData: new Uint8Array(37).buffer,
            signature: new Uint8Array(64).buffer,
          },
          getClientExtensionResults: () => ({ prf: { results: { first: prfOut.buffer } } }),
        }),
      },
    },
    fetch: async (url, init) => {
      const method = (init && init.method) || "GET";
      if (url === "/vault/v1/session") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            authenticated: true,
            subject: "user-lease-ui",
            csrf_token: "csrf-lease-ui",
            scopes: ["workit:read", "workit:write"],
          }),
        };
      }
      if (url === "/vault/v1/manifest") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            environment: "production",
            resource_url: "https://workit.automagik.si",
            issuer: "https://id.automagik.si",
            subject: "user-lease-ui",
            rp_id: "automagik.si",
            has_vault: true,
            delegated_leases_enabled: true,
            vault: {
              vault_id: vault.encodeBase64URL(vaultIdBytes),
              epoch: 1,
              revision: 1,
              slots: [{ kind: "passkey", slot_id: credId, epoch: 1, prf_input: vault.encodeBase64URL(prfInput) }],
            },
            credentials: [{ credential_id: credId, active: true }],
            grants: [signedGrant.grantRow],
          }),
        };
      }
      if (url === "/vault/v1/challenge") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            challenge_id: vault.encodeBase64URL(new Uint8Array(32).fill(1)),
            challenge: vault.encodeBase64URL(new Uint8Array(32).fill(2)),
            rp_id: "automagik.si",
          }),
        };
      }
      if (url === "/vault/v1/verify") {
        permitSeq += 1;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            permit_id: vault.encodeBase64URL(new Uint8Array(32).fill(10 + permitSeq)),
          }),
        };
      }
      if (url === "/vault/v1/unlock") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            vault_id: vault.encodeBase64URL(vaultIdBytes),
            epoch: 1,
            revision: 1,
            recipient_pk: vault.encodeBase64URL(kp.publicKey),
            seed_salt: vault.encodeBase64URL(seedSalt),
            wrapped_seed: vault.encodeBase64URL(wrappedSeed),
            slots: [
              {
                kind: "passkey",
                slot_id: credId,
                epoch: 1,
                prf_input: vault.encodeBase64URL(prfInput),
                salt: vault.encodeBase64URL(salt),
                wrapped_vmk: vault.encodeBase64URL(pkSlot.wrappedVMK),
              },
            ],
            grants: [signedGrant.grantRow],
          }),
        };
      }
      if (url === "/leases/v1/proposals/lookup" && method === "POST") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            pairing_ref: pairingRef,
            proposal_digest: proposalDigest,
            client_id: "broker-client-ui",
            sid,
            provider: "google",
            account: "lease-ui@example.test",
            allowed_ops: ["gmail_search"],
            resource_constraints: { account: "lease-ui@example.test", provider: "google" },
            requested_duration_s: 1800,
            max_calls: 10,
            data_categories: ["Gmail message search results (message and thread IDs)"],
            disclosure_summary: "Broker client broker-client-ui will receive Gmail search results",
            expires_at: new Date((nowSec + 300) * 1000).toISOString(),
            max_expires_at: new Date(deadline * 1000).toISOString(),
            grant: signedGrant.grantRow,
          }),
        };
      }
      if (url === "/leases/v1/proposals/offer" && method === "POST") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            offer_id: offerId,
            grant_id: signedGrant.grantRow.grant_id,
            generation: 1,
            boot_id: vault.encodeBase64URL(bootId),
            challenge: vault.encodeBase64URL(challenge),
            guest_public_key: vault.encodeBase64URL(guestKP.publicKey),
            offer_expiry: offerExpiry,
            signer_id: vault.encodeBase64URL(signerIdBytes),
            offer_signature: vault.encodeBase64URL(offerSig),
            proposal: {
              action: "lease_approve",
              client_id: "broker-client-ui",
              sid,
              allowed_ops: ["gmail_search"],
              resource_constraints: { account: "lease-ui@example.test", provider: "google" },
              max_calls: 10,
              deadline,
              request_hash: proposalDigest,
            },
          }),
        };
      }
      if (url === "/leases/v1/approve" && method === "POST") {
        const parsed = JSON.parse(init.body);
        const frameBytes = vault.decodeBase64URL(parsed.guest_frame);
        assert.equal(frameBytes.length, 1191, "guest_frame must be exact 1191-byte X-Wing HPKE frame");
        const created = {
          lease_id: leaseId,
          client_id: "broker-client-ui",
          provider: "google",
          account: "lease-ui@example.test",
          allowed_ops: ["gmail_search"],
          max_calls: 10,
          used_calls: 0,
          expires_at: new Date(deadline * 1000).toISOString(),
          grant_id: signedGrant.grantRow.grant_id,
          generation: 1,
          rotated: false,
        };
        activeLeases = [created];
        return { ok: true, status: 201, json: async () => created };
      }
      if (url === "/leases/v1" && method === "GET") {
        return { ok: true, status: 200, json: async () => ({ leases: activeLeases }) };
      }
      if (url === "/leases/v1/" + encodeURIComponent(leaseId) && method === "DELETE") {
        activeLeases = [];
        return { ok: true, status: 204, json: async () => null };
      }
      throw new Error("unexpected fetch " + method + " " + url);
    },
  });

  const client = vault.createVaultClient(shell);
  await shell.loadSession();
  const manifest = await client.loadManifest();
  await client.unlockWithPasskey({ manifest });

  const proposal = await client.lookupLeaseProposal({ pairingRef });
  assert.equal(proposal.client_id, "broker-client-ui");
  assert.equal(proposal.proposal_digest, proposalDigest);

  const unlockedGrant = client.getUnlockedGrants()[0];
  const approved = await client.approveLeaseProposal({ manifest, proposal, grant: unlockedGrant });
  assert.equal(approved.lease_id, leaseId);

  const listed = await client.listActiveLeases();
  assert.equal(listed.length, 1);
  assert.equal(listed[0].lease_id, leaseId);

  await client.revokeLease(leaseId);
  const afterRevoke = await client.listActiveLeases();
  assert.equal(afterRevoke.length, 0);
  assert.equal(elements.get("vault-status").textContent, "Delegated lease revoked immediately");
});

test("Phase 2B-7 R1 Finding 11: approveLeaseProposal rejects mismatched constraints, sid, and deadline before sealing", async () => {
  const { window, document } = makeTemplateDOM();
  const nodeCrypto = await import("node:crypto");
  const vecs = JSON.parse(readFileSync(vectorsPath, "utf8"));
  const vCase = vecs.cases[1];
  const signerIdBytes = fromHex(vCase.signer_id_hex);
  const signerSeed = fromHex(vCase.signer_seed_hex);
  const pkcs8Prefix = Buffer.from("302e020100300506032b657004220420", "hex");
  const signerPriv = nodeCrypto.createPrivateKey({
    key: Buffer.concat([pkcs8Prefix, Buffer.from(signerSeed)]),
    format: "der",
    type: "pkcs8",
  });

  const credBytes = new Uint8Array(16).fill(0x71);
  const credId = vault.encodeBase64URL(credBytes);
  const prfInput = new Uint8Array(32).fill(0x72);
  const prfOut = new Uint8Array(32).fill(0x73);
  const vmk = new Uint8Array(32).fill(0x74);
  const salt = new Uint8Array(32).fill(0x75);
  const seedSalt = new Uint8Array(32).fill(0x76);
  const vaultIdBytes = new Uint8Array(16).fill(0x77);
  const grantIdBytes = new Uint8Array(16).fill(0x78);
  const kp = await vault.generateXWingKeyPair();
  const guestKP = await vault.generateXWingKeyPair();

  const nowSec = Math.floor(Date.now() / 1000);
  const vBytes = vault.buildVaultContextV({
    environment: "production",
    resourceURL: "https://workit.automagik.si",
    issuer: "https://id.automagik.si",
    subject: "user-lease-neg",
    rpId: "automagik.si",
    vaultId: vaultIdBytes,
    epoch: 1n,
    vaultPublicKey: kp.publicKey,
  });
  const pkSlot = { kind: "passkey", slotId: credBytes, prfInput, salt, wrappedVMK: null };
  pkSlot.wrappedVMK = await vault.wrapVMK(vBytes, pkSlot, prfOut, vmk);
  const wrappedSeed = await vault.wrapSeed(vBytes, seedSalt, vmk, kp.seed);

  const signedGrant = await makePinnedSignedVaultGrant({
    environment: "production",
    resourceURL: "https://workit.automagik.si",
    issuer: "https://id.automagik.si",
    subject: "user-lease-neg",
    vaultIdBytes,
    epoch: 1,
    grantIdBytes,
    generation: 1,
    provider: "google",
    account: "lease-neg@example.test",
    recipientPk: kp.publicKey,
    issuedAt: nowSec - 60,
    expiresAt: nowSec + 86400,
    state: "current",
    revision: 2,
  });

  const pairingRef = vault.encodeBase64URL(new Uint8Array(32).fill(0x81));
  const proposalDigestBytes = vault.sha256Digest(vault.utf8Bytes("immutable-lease-neg"));
  const proposalDigest = vault.encodeBase64URL(proposalDigestBytes);
  const offerId = vault.encodeBase64URL(new Uint8Array(32).fill(0x82));
  const bootId = new Uint8Array(16).fill(0x83);
  const challenge = new Uint8Array(32).fill(0x84);
  const reviewedSid = vault.encodeBase64URL(new Uint8Array(16).fill(0x85));
  const wrongSid = vault.encodeBase64URL(new Uint8Array(16).fill(0x86));
  const reviewedDeadline = nowSec + 600;
  const offerExpiry = nowSec + 55;

  function buildSignedOffer(offerProposalOverrides) {
    const p = Object.assign(
      {
        action: "lease_approve",
        client_id: "broker-client-neg",
        sid: reviewedSid,
        allowed_ops: ["gmail_search"],
        resource_constraints: {
          account: "lease-neg@example.test",
          label: "INBOX",
          provider: "google",
        },
        max_calls: 5,
        deadline: reviewedDeadline,
        request_hash: proposalDigest,
      },
      offerProposalOverrides,
    );
    const qBytes = vault.marshalOperationProposal({
      action: p.action,
      clientId: p.client_id,
      sid: p.sid,
      allowedOps: p.allowed_ops,
      resourceConstraints: p.resource_constraints,
      maxCalls: BigInt(p.max_calls),
      deadline: BigInt(p.deadline),
      requestHash: proposalDigestBytes,
    });
    const tBytes = vault.marshalGuestOfferTranscript({
      bindingBytes: signedGrant.outerB,
      blobDigest: signedGrant.blobDigest,
      proposalBytes: qBytes,
      bootId,
      challenge,
      guestPublicKey: guestKP.publicKey,
      offerExpiry: BigInt(offerExpiry),
    });
    const offerMsg = vault.encodeFields(vault.utf8Bytes("workit/offer/v1"), tBytes);
    const offerSig = new Uint8Array(nodeCrypto.sign(null, Buffer.from(offerMsg), signerPriv));
    return {
      offer_id: offerId,
      grant_id: signedGrant.grantRow.grant_id,
      generation: 1,
      boot_id: vault.encodeBase64URL(bootId),
      challenge: vault.encodeBase64URL(challenge),
      guest_public_key: vault.encodeBase64URL(guestKP.publicKey),
      offer_expiry: offerExpiry,
      signer_id: vault.encodeBase64URL(signerIdBytes),
      offer_signature: vault.encodeBase64URL(offerSig),
      proposal: p,
    };
  }

  let currentOfferPayload = null;
  let approvePostCount = 0;
  let permitSeq = 0;

  const shell = vault.createVaultShell({
    window,
    document,
    setTimeout: () => 1,
    clearTimeout: () => {},
    navigator: {
      credentials: {
        get: async () => ({
          rawId: credBytes.buffer,
          response: {
            clientDataJSON: vault.utf8Bytes("{}").buffer,
            authenticatorData: new Uint8Array(37).buffer,
            signature: new Uint8Array(64).buffer,
          },
          getClientExtensionResults: () => ({ prf: { results: { first: prfOut.buffer } } }),
        }),
      },
    },
    fetch: async (url, init) => {
      const method = (init && init.method) || "GET";
      if (url === "/vault/v1/session") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            authenticated: true,
            subject: "user-lease-neg",
            csrf_token: "csrf-lease-neg",
            scopes: ["workit:read", "workit:write"],
          }),
        };
      }
      if (url === "/vault/v1/manifest") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            environment: "production",
            resource_url: "https://workit.automagik.si",
            issuer: "https://id.automagik.si",
            subject: "user-lease-neg",
            rp_id: "automagik.si",
            has_vault: true,
            delegated_leases_enabled: true,
            vault: {
              vault_id: vault.encodeBase64URL(vaultIdBytes),
              epoch: 1,
              revision: 1,
              slots: [{ kind: "passkey", slot_id: credId, epoch: 1, prf_input: vault.encodeBase64URL(prfInput) }],
            },
            credentials: [{ credential_id: credId, active: true }],
            grants: [signedGrant.grantRow],
          }),
        };
      }
      if (url === "/vault/v1/challenge") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            challenge_id: vault.encodeBase64URL(new Uint8Array(32).fill(3)),
            challenge: vault.encodeBase64URL(new Uint8Array(32).fill(4)),
            rp_id: "automagik.si",
          }),
        };
      }
      if (url === "/vault/v1/verify") {
        permitSeq += 1;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            permit_id: vault.encodeBase64URL(new Uint8Array(32).fill(20 + permitSeq)),
          }),
        };
      }
      if (url === "/vault/v1/unlock") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            vault_id: vault.encodeBase64URL(vaultIdBytes),
            epoch: 1,
            revision: 1,
            recipient_pk: vault.encodeBase64URL(kp.publicKey),
            seed_salt: vault.encodeBase64URL(seedSalt),
            wrapped_seed: vault.encodeBase64URL(wrappedSeed),
            slots: [
              {
                kind: "passkey",
                slot_id: credId,
                epoch: 1,
                prf_input: vault.encodeBase64URL(prfInput),
                salt: vault.encodeBase64URL(salt),
                wrapped_vmk: vault.encodeBase64URL(pkSlot.wrappedVMK),
              },
            ],
            grants: [signedGrant.grantRow],
          }),
        };
      }
      if (url === "/leases/v1/proposals/offer" && method === "POST") {
        return { ok: true, status: 200, json: async () => currentOfferPayload };
      }
      if (url === "/leases/v1/approve" && method === "POST") {
        approvePostCount += 1;
        return { ok: true, status: 201, json: async () => ({}) };
      }
      throw new Error("unexpected fetch " + method + " " + url);
    },
  });

  const client = vault.createVaultClient(shell);
  await shell.loadSession();
  const manifest = await client.loadManifest();
  await client.unlockWithPasskey({ manifest });
  const unlockedGrant = client.getUnlockedGrants()[0];

  const reviewedProposal = {
    pairing_ref: pairingRef,
    proposal_digest: proposalDigest,
    client_id: "broker-client-neg",
    sid: reviewedSid,
    provider: "google",
    account: "lease-neg@example.test",
    allowed_ops: ["gmail_search"],
    resource_constraints: {
      account: "lease-neg@example.test",
      label: "INBOX",
      provider: "google",
    },
    requested_duration_s: 600,
    max_calls: 5,
    data_categories: ["Gmail message search results (message and thread IDs)"],
    disclosure_summary: "Broker client broker-client-neg will receive Gmail search results",
    expires_at: new Date((nowSec + 300) * 1000).toISOString(),
    max_expires_at: new Date(reviewedDeadline * 1000).toISOString(),
    grant: signedGrant.grantRow,
  };

  // Case 1: mismatched resource_constraints in offered Q (label dropped/altered).
  currentOfferPayload = buildSignedOffer({
    resource_constraints: { account: "lease-neg@example.test", label: "SENT", provider: "google" },
  });
  await assert.rejects(
    () => client.approveLeaseProposal({ manifest, proposal: reviewedProposal, grant: unlockedGrant }),
    /resource_constraints mismatch/,
  );
  assert.equal(approvePostCount, 0, "mismatched constraints must fail before /leases/v1/approve");

  // Case 2: mismatched sid / family binding in offered Q.
  currentOfferPayload = buildSignedOffer({ sid: wrongSid });
  await assert.rejects(
    () => client.approveLeaseProposal({ manifest, proposal: reviewedProposal, grant: unlockedGrant }),
    /does not match the reviewed immutable proposal/,
  );
  assert.equal(approvePostCount, 0, "mismatched sid must fail before /leases/v1/approve");

  // Case 3: offered Q deadline exceeds reviewed max_expires_at.
  currentOfferPayload = buildSignedOffer({ deadline: reviewedDeadline + 120 });
  await assert.rejects(
    () => client.approveLeaseProposal({ manifest, proposal: reviewedProposal, grant: unlockedGrant }),
    /deadline exceeds reviewed max_expires_at/,
  );
  assert.equal(approvePostCount, 0, "mismatched deadline must fail before /leases/v1/approve");
});

test("Phase 2B-7 R1 Findings 10 & 12: real vault.js IIFE sequences lookups, clears confirm on grant drift, and empties lease-revoke-select on lock/logout/pagehide", async () => {
  const { window, document, elements } = makeTemplateDOM();
  const code = readFileSync(bundlePath, "utf8");
  const nowSec = Math.floor(Date.now() / 1000);
  const vaultId = vault.encodeBase64URL(new Uint8Array(16).fill(0x91));
  const grantId = vault.encodeBase64URL(new Uint8Array(16).fill(0x92));
  const credId = vault.encodeBase64URL(new Uint8Array(16).fill(0x93));
  const prfInput = vault.encodeBase64URL(new Uint8Array(32).fill(0x94));
  const refSlow = vault.encodeBase64URL(new Uint8Array(32).fill(0xa1));
  const refFast = vault.encodeBase64URL(new Uint8Array(32).fill(0xa2));
  const sidSlow = vault.encodeBase64URL(new Uint8Array(16).fill(0xb1));
  const sidFast = vault.encodeBase64URL(new Uint8Array(16).fill(0xb2));
  const leaseId = vault.encodeBase64URL(new Uint8Array(16).fill(0xc1));

  let grantGen = 1;
  let grantRev = 2;
  let offerCalls = 0;
  let releaseSlowLookup = null;

  const makeGrantRow = () => ({
    grant_id: grantId,
    provider: "google",
    account: "lease-dom@example.test",
    generation: grantGen,
    state: "current",
    revision: grantRev,
    epoch: 1,
    expires_at: new Date((nowSec + 86400) * 1000).toISOString(),
    blob_hash: vault.encodeBase64URL(new Uint8Array(32).fill(grantGen)),
    binding_hash: vault.encodeBase64URL(new Uint8Array(32).fill(grantRev)),
  });

  const activeLeaseList = [
    {
      lease_id: leaseId,
      client_id: "broker-active",
      provider: "google",
      account: "lease-dom@example.test",
      allowed_ops: ["gmail_search"],
      resource_constraints: { account: "lease-dom@example.test", provider: "google" },
      max_calls: 10,
      used_calls: 1,
      issued_at: new Date((nowSec - 10) * 1000).toISOString(),
      expires_at: new Date((nowSec + 1800) * 1000).toISOString(),
      grant_id: grantId,
      generation: 1,
    },
  ];

  window.fetch = async (url, init) => {
    const method = (init && init.method) || "GET";
    if (url === "/vault/v1/session") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          authenticated: true,
          subject: "user-dom-r1",
          csrf_token: "csrf-dom-r1",
          scopes: ["workit:read", "workit:write"],
        }),
      };
    }
    if (url === "/vault/v1/manifest") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          environment: "production",
          resource_url: "https://workit.automagik.si",
          issuer: "https://id.automagik.si",
          subject: "user-dom-r1",
          rp_id: "automagik.si",
          has_vault: true,
          delegated_leases_enabled: true,
          vault: {
            vault_id: vaultId,
            epoch: 1,
            revision: 1,
            slots: [{ kind: "passkey", slot_id: credId, epoch: 1, prf_input: prfInput }],
          },
          credentials: [{ credential_id: credId, active: true }],
          grants: [makeGrantRow()],
        }),
      };
    }
    if (url === "/leases/v1" && method === "GET") {
      return { ok: true, status: 200, json: async () => ({ leases: activeLeaseList }) };
    }
    if (url === "/vault/auth/logout" && method === "POST") {
      return { ok: true, status: 204, json: async () => null };
    }
    if (url === "/leases/v1/proposals/lookup" && method === "POST") {
      const body = JSON.parse(init.body);
      if (body.pairing_ref === refSlow) {
        await new Promise((resolve) => {
          releaseSlowLookup = resolve;
        });
        return {
          ok: true,
          status: 200,
          json: async () => ({
            pairing_ref: refSlow,
            proposal_digest: vault.encodeBase64URL(new Uint8Array(32).fill(0xd1)),
            client_id: "client-slow-stale",
            sid: sidSlow,
            provider: "google",
            account: "lease-dom@example.test",
            allowed_ops: ["gmail_search"],
            resource_constraints: { account: "lease-dom@example.test", provider: "google" },
            requested_duration_s: 600,
            max_calls: 5,
            data_categories: ["Gmail message search results (message and thread IDs)"],
            disclosure_summary: "Broker client client-slow-stale will receive Gmail search results",
            expires_at: new Date((nowSec + 300) * 1000).toISOString(),
            max_expires_at: new Date((nowSec + 600) * 1000).toISOString(),
            grant: makeGrantRow(),
          }),
        };
      }
      if (body.pairing_ref === refFast) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            pairing_ref: refFast,
            proposal_digest: vault.encodeBase64URL(new Uint8Array(32).fill(0xd2)),
            client_id: "client-fast-current",
            sid: sidFast,
            provider: "google",
            account: "lease-dom@example.test",
            allowed_ops: ["calendar_list_events"],
            resource_constraints: { account: "lease-dom@example.test", provider: "google" },
            requested_duration_s: 900,
            max_calls: 8,
            data_categories: ["Google Calendar events"],
            disclosure_summary: "Broker client client-fast-current will receive Google Calendar events",
            expires_at: new Date((nowSec + 300) * 1000).toISOString(),
            max_expires_at: new Date((nowSec + 900) * 1000).toISOString(),
            grant: makeGrantRow(),
          }),
        };
      }
    }
    if (url === "/leases/v1/proposals/offer" && method === "POST") {
      offerCalls += 1;
      throw new Error("offer should not be called after grant drift");
    }
    throw new Error("unexpected fetch " + method + " " + url);
  };
  window.navigator = { credentials: { get: async () => { throw new Error("unexpected webauthn"); } } };
  window.setTimeout = () => 1;
  window.clearTimeout = () => {};

  const sandbox = {
    window,
    document,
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
    URL,
    AbortController,
    setTimeout,
    clearTimeout,
  };
  vm.runInNewContext(code, sandbox);

  const revokeSelect = elements.get("lease-revoke-select");
  await waitForCondition(
    () => revokeSelect.options.length === 1 && revokeSelect.value === leaseId,
    "initial bootstrap populates lease-revoke-select",
    elements,
  );

  // Finding 10a: Reversed slow/fast lookup responses must keep newer target & discard stale slow lookup!
  const refInput = elements.get("lease-pairing-ref-input");
  const summaryEl = elements.get("lease-proposal-summary");
  const confirmBox = elements.get("lease-approve-confirm");

  refInput.value = refSlow;
  elements.get("lease-lookup-btn").click();
  await waitForCondition(() => typeof releaseSlowLookup === "function", "slow lookup in flight", elements);

  refInput.value = refFast;
  refInput.dispatch("input");
  elements.get("lease-lookup-btn").click();
  await waitForCondition(
    () => summaryEl.textContent.includes("client-fast-current") && summaryEl.textContent.includes("Google Calendar events"),
    "fast lookup displayed with recipient client and data categories",
    elements,
  );
  assert.equal(confirmBox.checked, false, "fresh lookup starts unchecked");
  assert.equal(summaryEl.textContent.includes(sidFast), true, "summary displays verifiable sid");

  confirmBox.checked = true;
  releaseSlowLookup();
  await new Promise((r) => setTimeout(r, 25));

  assert.equal(refInput.value, refFast, "input retains newer pairing ref");
  assert.equal(summaryEl.textContent.includes("client-fast-current"), true, "stale slow lookup must NOT overwrite newer summary");
  assert.equal(summaryEl.textContent.includes("client-slow-stale"), false, "stale slow client must be ignored");
  assert.equal(confirmBox.checked, true, "discarded stale lookup must not corrupt newer confirmation");

  // Finding 10b: Manifest refresh changing ONLY grant generation/revision clears confirmation and blocks approve!
  grantGen = 2;
  grantRev = 3;
  elements.get("lease-refresh-btn").click();
  await waitForCondition(
    () => confirmBox.checked === false && elements.get("vault-grants-list").textContent.includes("gen 2, rev 3"),
    "manifest refresh with grant drift clears lease-approve-confirm",
    elements,
  );

  // Also test click-time grant drift during approve click (check box, bump grant gen/rev on server before approve).
  confirmBox.checked = true;
  grantGen = 3;
  grantRev = 4;
  elements.get("lease-approve-btn").click();
  await waitForCondition(
    () => confirmBox.checked === false && elements.get("vault-error").textContent.includes("changed"),
    "approve rejects on grant drift via sameGrantTarget",
    elements,
  );
  assert.equal(offerCalls, 0, "grant drift must reject before requesting lease offer");

  // Finding 12: lease-revoke-select MUST be emptied (0 options, empty value) on lock, sign-out, and pagehide!
  elements.get("lease-refresh-btn").click();
  await waitForCondition(
    () => revokeSelect.options.length === 1 && revokeSelect.value === leaseId,
    "repopulate lease-revoke-select before lock",
    elements,
  );

  // 12a. Lock button clears selector
  elements.get("vault-lock-btn").click();
  await waitForCondition(
    () => revokeSelect.options.length === 0 && revokeSelect.value === "",
    "lock empties lease-revoke-select",
    elements,
  );
  assert.equal(revokeSelect.options.length, 0);
  assert.equal(revokeSelect.value, "");

  // 12b. Repopulate, then sign-out clears selector
  elements.get("lease-refresh-btn").click();
  await waitForCondition(
    () => revokeSelect.options.length === 1 && revokeSelect.value === leaseId,
    "repopulate lease-revoke-select before sign-out",
    elements,
  );
  elements.get("vault-logout-btn").click();
  await waitForCondition(
    () => revokeSelect.options.length === 0 && revokeSelect.value === "",
    "sign-out empties lease-revoke-select",
    elements,
  );
  assert.equal(revokeSelect.options.length, 0);
  assert.equal(revokeSelect.value, "");

  // 12c. Repopulate, then pagehide clears selector
  elements.get("lease-refresh-btn").click();
  await waitForCondition(
    () => revokeSelect.options.length === 1 && revokeSelect.value === leaseId,
    "repopulate lease-revoke-select before pagehide",
    elements,
  );
  window.dispatch("pagehide", {});
  assert.equal(revokeSelect.options.length, 0, "pagehide must empty lease-revoke-select options");
  assert.equal(revokeSelect.value, "", "pagehide must clear lease-revoke-select value");
});

test("Phase 2B-7 R2 Finding 2: clearing input or unchecking confirm during approval aborts with zero POST /leases/v1/approve and preserves newer review UI", async () => {
  const code = readFileSync(bundlePath, "utf8");
  const { window, document, elements } = makeTemplateDOM();
  const nodeCrypto = await import("node:crypto");
  const vecs = JSON.parse(readFileSync(vectorsPath, "utf8"));
  const vCase = vecs.cases[1];
  const signerIdBytes = fromHex(vCase.signer_id_hex);
  const signerSeed = fromHex(vCase.signer_seed_hex);
  const pkcs8Prefix = Buffer.from("302e020100300506032b657004220420", "hex");
  const signerPriv = nodeCrypto.createPrivateKey({
    key: Buffer.concat([pkcs8Prefix, Buffer.from(signerSeed)]),
    format: "der",
    type: "pkcs8",
  });

  const credBytes = new Uint8Array(16).fill(0x71);
  const credId = vault.encodeBase64URL(credBytes);
  const prfInput = new Uint8Array(32).fill(0x72);
  const prfOut = new Uint8Array(32).fill(0x73);
  const vmk = new Uint8Array(32).fill(0x74);
  const salt = new Uint8Array(32).fill(0x75);
  const seedSalt = new Uint8Array(32).fill(0x76);
  const vaultIdBytes = new Uint8Array(16).fill(0x77);
  const grantIdBytes = new Uint8Array(16).fill(0x78);
  const kp = await vault.generateXWingKeyPair();
  const guestKP = await vault.generateXWingKeyPair();

  const nowSec = Math.floor(Date.now() / 1000);
  const vBytes = vault.buildVaultContextV({
    environment: "production",
    resourceURL: "https://workit.automagik.si",
    issuer: "https://id.automagik.si",
    subject: "user-lease-r2",
    rpId: "automagik.si",
    vaultId: vaultIdBytes,
    epoch: 1n,
    vaultPublicKey: kp.publicKey,
  });
  const pkSlot = {
    kind: "passkey",
    slotId: credBytes,
    prfInput,
    salt,
    wrappedVMK: null,
  };
  pkSlot.wrappedVMK = await vault.wrapVMK(vBytes, pkSlot, prfOut, vmk);
  const wrappedSeed = await vault.wrapSeed(vBytes, seedSalt, vmk, kp.seed);

  const signedGrant = await makePinnedSignedVaultGrant({
    environment: "production",
    resourceURL: "https://workit.automagik.si",
    issuer: "https://id.automagik.si",
    subject: "user-lease-r2",
    vaultIdBytes,
    epoch: 1,
    grantIdBytes,
    generation: 1,
    provider: "google",
    account: "lease-r2@example.test",
    recipientPk: kp.publicKey,
    issuedAt: nowSec - 60,
    expiresAt: nowSec + 86400,
    state: "current",
    revision: 2,
  });

  const pairingRefA = vault.encodeBase64URL(new Uint8Array(32).fill(0x81));
  const pairingRefB = vault.encodeBase64URL(new Uint8Array(32).fill(0x82));
  const proposalDigestBytes = vault.sha256Digest(vault.utf8Bytes("immutable-lease-r2-proposal-a"));
  const proposalDigestA = vault.encodeBase64URL(proposalDigestBytes);
  const proposalDigestB = vault.encodeBase64URL(vault.sha256Digest(vault.utf8Bytes("immutable-lease-r2-proposal-b")));
  const offerId = vault.encodeBase64URL(new Uint8Array(32).fill(0x83));
  const bootId = new Uint8Array(16).fill(0x84);
  const challenge = new Uint8Array(32).fill(0x85);
  const sidA = vault.encodeBase64URL(new Uint8Array(16).fill(0x86));
  const sidB = vault.encodeBase64URL(new Uint8Array(16).fill(0x87));
  const leaseId = vault.encodeBase64URL(new Uint8Array(16).fill(0x88));
  const deadline = nowSec + 1800;
  const offerExpiry = nowSec + 55;

  const qBytes = vault.marshalOperationProposal({
    action: "lease_approve",
    clientId: "broker-client-r2-a",
    sid: sidA,
    allowedOps: ["gmail_search"],
    resourceConstraints: { account: "lease-r2@example.test", provider: "google" },
    maxCalls: 5n,
    deadline: BigInt(deadline),
    requestHash: proposalDigestBytes,
  });
  const tBytes = vault.marshalGuestOfferTranscript({
    bindingBytes: signedGrant.outerB,
    blobDigest: signedGrant.blobDigest,
    proposalBytes: qBytes,
    bootId,
    challenge,
    guestPublicKey: guestKP.publicKey,
    offerExpiry: BigInt(offerExpiry),
  });
  const offerMsg = vault.encodeFields(vault.utf8Bytes("workit/offer/v1"), tBytes);
  const offerSig = new Uint8Array(nodeCrypto.sign(null, Buffer.from(offerMsg), signerPriv));

  let permitSeq = 0;
  let verifyCount = 0;
  let pauseOnVerifySeq = 0;
  let releaseVerify = null;
  let pauseOnOffer = false;
  let releaseOffer = null;
  let pauseOnApprove = false;
  let releaseApprove = null;
  let approvePostCount = 0;

  window.fetch = async (url, init) => {
    const method = (init && init.method) || "GET";
    if (url === "/vault/v1/session") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          authenticated: true,
          subject: "user-lease-r2",
          csrf_token: "csrf-lease-r2",
          scopes: ["workit:read", "workit:write"],
        }),
      };
    }
    if (url === "/vault/v1/manifest") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          environment: "production",
          resource_url: "https://workit.automagik.si",
          issuer: "https://id.automagik.si",
          subject: "user-lease-r2",
          rp_id: "automagik.si",
          has_vault: true,
          delegated_leases_enabled: true,
          vault: {
            vault_id: vault.encodeBase64URL(vaultIdBytes),
            epoch: 1,
            revision: 1,
            slots: [{ kind: "passkey", slot_id: credId, epoch: 1, prf_input: vault.encodeBase64URL(prfInput) }],
          },
          credentials: [{ credential_id: credId, active: true }],
          grants: [signedGrant.grantRow],
        }),
      };
    }
    if (url === "/vault/v1/challenge") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          challenge_id: vault.encodeBase64URL(new Uint8Array(32).fill(1)),
          challenge: vault.encodeBase64URL(new Uint8Array(32).fill(2)),
          rp_id: "automagik.si",
        }),
      };
    }
    if (url === "/vault/v1/verify") {
      verifyCount += 1;
      const curVerify = verifyCount;
      if (pauseOnVerifySeq === curVerify) {
        await new Promise((resolve) => {
          releaseVerify = resolve;
        });
      }
      permitSeq += 1;
      return {
        ok: true,
        status: 200,
        json: async () => ({
          permit_id: vault.encodeBase64URL(new Uint8Array(32).fill(20 + permitSeq)),
        }),
      };
    }
    if (url === "/vault/v1/unlock") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          vault_id: vault.encodeBase64URL(vaultIdBytes),
          epoch: 1,
          revision: 1,
          recipient_pk: vault.encodeBase64URL(kp.publicKey),
          seed_salt: vault.encodeBase64URL(seedSalt),
          wrapped_seed: vault.encodeBase64URL(wrappedSeed),
          slots: [
            {
              kind: "passkey",
              slot_id: credId,
              epoch: 1,
              prf_input: vault.encodeBase64URL(prfInput),
              salt: vault.encodeBase64URL(salt),
              wrapped_vmk: vault.encodeBase64URL(pkSlot.wrappedVMK),
            },
          ],
          grants: [signedGrant.grantRow],
        }),
      };
    }
    if (url === "/leases/v1/proposals/lookup" && method === "POST") {
      const body = JSON.parse(init.body);
      if (body.pairing_ref === pairingRefB) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            pairing_ref: pairingRefB,
            proposal_digest: proposalDigestB,
            client_id: "broker-client-r2-b-newer",
            sid: sidB,
            provider: "google",
            account: "lease-r2@example.test",
            allowed_ops: ["gmail_search"],
            resource_constraints: { account: "lease-r2@example.test", provider: "google" },
            requested_duration_s: 1800,
            max_calls: 5,
            data_categories: ["Gmail messages"],
            disclosure_summary: "Newer reviewed lease proposal B",
            expires_at: new Date((nowSec + 300) * 1000).toISOString(),
            max_expires_at: new Date((nowSec + 1800) * 1000).toISOString(),
            grant: signedGrant.grantRow,
          }),
        };
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          pairing_ref: pairingRefA,
          proposal_digest: proposalDigestA,
          client_id: "broker-client-r2-a",
          sid: sidA,
          provider: "google",
          account: "lease-r2@example.test",
          allowed_ops: ["gmail_search"],
          resource_constraints: { account: "lease-r2@example.test", provider: "google" },
          requested_duration_s: 1800,
          max_calls: 5,
          data_categories: ["Gmail messages"],
          disclosure_summary: "Reviewed lease proposal A",
          expires_at: new Date((nowSec + 300) * 1000).toISOString(),
          max_expires_at: new Date((nowSec + 1800) * 1000).toISOString(),
          grant: signedGrant.grantRow,
        }),
      };
    }
    if (url === "/leases/v1/proposals/offer" && method === "POST") {
      if (pauseOnOffer) {
        await new Promise((resolve) => {
          releaseOffer = resolve;
        });
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          offer_id: offerId,
          grant_id: signedGrant.grantRow.grant_id,
          generation: 1,
          boot_id: vault.encodeBase64URL(bootId),
          challenge: vault.encodeBase64URL(challenge),
          guest_public_key: vault.encodeBase64URL(guestKP.publicKey),
          offer_expiry: offerExpiry,
          signer_id: vault.encodeBase64URL(signerIdBytes),
          offer_signature: vault.encodeBase64URL(offerSig),
          proposal: {
            action: "lease_approve",
            client_id: "broker-client-r2-a",
            sid: sidA,
            allowed_ops: ["gmail_search"],
            resource_constraints: { account: "lease-r2@example.test", provider: "google" },
            max_calls: 5,
            deadline,
            request_hash: proposalDigestA,
          },
        }),
      };
    }
    if (url === "/leases/v1/approve" && method === "POST") {
      approvePostCount += 1;
      if (pauseOnApprove) {
        await new Promise((resolve) => {
          releaseApprove = resolve;
        });
      }
      return {
        ok: true,
        status: 201,
        json: async () => ({
          lease_id: leaseId,
          client_id: "broker-client-r2-a",
          provider: "google",
          account: "lease-r2@example.test",
          allowed_ops: ["gmail_search"],
          resource_constraints: { account: "lease-r2@example.test", provider: "google" },
          max_calls: 5,
          used_calls: 0,
          generation: 1,
          rotated: false,
          expires_at: new Date(deadline * 1000).toISOString(),
        }),
      };
    }
    if (url === "/leases/v1" && method === "GET") {
      return { ok: true, status: 200, json: async () => ({ leases: [] }) };
    }
    throw new Error("unexpected fetch " + method + " " + url);
  };
  window.navigator = {
    credentials: {
      get: async () => ({
        rawId: credBytes.buffer,
        response: {
          clientDataJSON: vault.utf8Bytes("{}").buffer,
          authenticatorData: new Uint8Array(37).buffer,
          signature: new Uint8Array(64).buffer,
        },
        getClientExtensionResults: () => ({ prf: { results: { first: prfOut.buffer } } }),
      }),
    },
  };
  window.setTimeout = () => 1;
  window.clearTimeout = () => {};

  const sandbox = {
    window,
    document,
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
    URL,
    AbortController,
    setTimeout,
    clearTimeout,
  };
  vm.runInNewContext(code, sandbox);

  const refInput = elements.get("lease-pairing-ref-input");
  const summaryEl = elements.get("lease-proposal-summary");
  const confirmBox = elements.get("lease-approve-confirm");
  const errorEl = elements.get("vault-error");

  await waitForCondition(
    () => elements.get("vault-grants-list").textContent.includes("lease-r2@example.test"),
    "initial bootstrap loaded manifest",
    elements,
  );

  // Unlock once so approve clicks exercise the two lease_approve ceremonies (offer + final approve).
  elements.get("vault-unlock-btn").click();
  await waitForCondition(
    () => elements.get("vault-status").textContent.includes("unlocked"),
    "vault unlocked via passkey",
    elements,
  );

  // Case 2a: Clear pairing ref input DURING the final verification response (right before POST /leases/v1/approve).
  refInput.value = pairingRefA;
  elements.get("lease-lookup-btn").click();
  await waitForCondition(
    () => summaryEl.textContent.includes("broker-client-r2-a"),
    "proposal A displayed",
    elements,
  );
  confirmBox.checked = true;

  // Next two /vault/v1/verify calls are offerCeremony (verifyCount+1) and final approveCeremony (verifyCount+2).
  pauseOnVerifySeq = verifyCount + 2;
  releaseVerify = null;
  elements.get("lease-approve-btn").click();
  await waitForCondition(
    () => typeof releaseVerify === "function",
    "paused at final verification response before POST /leases/v1/approve",
    elements,
  );

  // User clears the pairing ref input and dispatches its input event during final verification!
  refInput.value = "";
  refInput.dispatch("input");
  assert.equal(summaryEl.textContent, "", "clearing input must clear summary");
  assert.equal(confirmBox.checked, false, "clearing input must uncheck confirmation");

  releaseVerify();
  await waitForCondition(
    () => errorEl.textContent.includes("changed before approval"),
    "approval aborted cleanly after input cleared during final verification",
    elements,
  );
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(approvePostCount, 0, "clearing input during final verification must send ZERO POST /leases/v1/approve calls");

  // Case 2b: Uncheck confirmation DURING /leases/v1/proposals/offer (before opening W!).
  errorEl.textContent = "";
  pauseOnVerifySeq = 0;
  pauseOnOffer = true;
  releaseOffer = null;
  refInput.value = pairingRefA;
  elements.get("lease-lookup-btn").click();
  await waitForCondition(
    () => summaryEl.textContent.includes("broker-client-r2-a"),
    "proposal A re-displayed for case 2b",
    elements,
  );
  confirmBox.checked = true;
  const verifyBeforeCase2b = verifyCount;
  elements.get("lease-approve-btn").click();
  await waitForCondition(
    () => typeof releaseOffer === "function",
    "paused at offer response before opening W",
    elements,
  );
  confirmBox.checked = false;
  releaseOffer();
  await waitForCondition(
    () => errorEl.textContent.includes("changed before approval"),
    "approval aborted cleanly after unchecking confirm before opening W",
    elements,
  );
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(approvePostCount, 0, "unchecking confirm before opening W must send ZERO POST /leases/v1/approve calls");
  assert.equal(verifyCount, verifyBeforeCase2b + 1, "must abort before second verify ceremony when unchecked before opening W");

  // Case 2c: On completion of an already-submitted POST /leases/v1/approve, DO NOT clobber a newer review UI!
  errorEl.textContent = "";
  pauseOnOffer = false;
  pauseOnApprove = true;
  releaseApprove = null;
  refInput.value = pairingRefA;
  elements.get("lease-lookup-btn").click();
  await waitForCondition(
    () => summaryEl.textContent.includes("broker-client-r2-a"),
    "proposal A re-displayed for case 2c",
    elements,
  );
  confirmBox.checked = true;
  elements.get("lease-approve-btn").click();
  await waitForCondition(
    () => typeof releaseApprove === "function",
    "POST /leases/v1/approve in flight",
    elements,
  );
  assert.equal(approvePostCount, 1, "one legitimate POST /leases/v1/approve sent");

  // While approval A is in flight on the wire, user starts reviewing proposal B!
  refInput.value = pairingRefB;
  refInput.dispatch("input");
  elements.get("lease-lookup-btn").click();
  await waitForCondition(
    () => summaryEl.textContent.includes("broker-client-r2-b-newer"),
    "newer proposal B displayed while approval A completes",
    elements,
  );
  confirmBox.checked = true;

  releaseApprove();
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(refInput.value, pairingRefB, "completed old approval must NOT clear newer pairing ref input");
  assert.equal(summaryEl.textContent.includes("broker-client-r2-b-newer"), true, "completed old approval must NOT clear newer proposal summary");
  assert.equal(confirmBox.checked, true, "completed old approval must NOT clear newer confirmation checkbox");
});

test("Phase 2B-7 R3: delayed rev 1 manifest GET cannot roll back rev 2 or cancel newer lease approval, while forward rev 3 still invalidates confirmation", async () => {
  const code = readFileSync(bundlePath, "utf8");
  const nodeCrypto = await import("node:crypto");
  const vecs = JSON.parse(readFileSync(vectorsPath, "utf8"));
  const vCase = vecs.cases[1];
  const signerIdBytes = fromHex(vCase.signer_id_hex);
  const signerSeed = fromHex(vCase.signer_seed_hex);
  const pkcs8Prefix = Buffer.from("302e020100300506032b657004220420", "hex");
  const signerPriv = nodeCrypto.createPrivateKey({
    key: Buffer.concat([pkcs8Prefix, Buffer.from(signerSeed)]),
    format: "der",
    type: "pkcs8",
  });

  const credBytes1 = new Uint8Array(16).fill(0x91);
  const credId1 = vault.encodeBase64URL(credBytes1);
  const credBytes2 = new Uint8Array(16).fill(0x92);
  const credId2 = vault.encodeBase64URL(credBytes2);
  const credBytes3 = new Uint8Array(16).fill(0x93);
  const credId3 = vault.encodeBase64URL(credBytes3);
  const prfInput1 = new Uint8Array(32).fill(0x94);
  const prfInput2 = new Uint8Array(32).fill(0x95);
  const prfInput3 = new Uint8Array(32).fill(0x96);
  const prfOut = new Uint8Array(32).fill(0x97);
  const vmk = new Uint8Array(32).fill(0x98);
  const salt = new Uint8Array(32).fill(0x99);
  const seedSalt = new Uint8Array(32).fill(0x9a);
  const vaultIdBytes = new Uint8Array(16).fill(0x9b);
  const grantIdBytes = new Uint8Array(16).fill(0x9c);
  const kp = await vault.generateXWingKeyPair();
  const guestKP = await vault.generateXWingKeyPair();

  const nowSec = Math.floor(Date.now() / 1000);
  const vBytes = vault.buildVaultContextV({
    environment: "production",
    resourceURL: "https://workit.automagik.si",
    issuer: "https://id.automagik.si",
    subject: "user-lease-r3",
    rpId: "automagik.si",
    vaultId: vaultIdBytes,
    epoch: 1n,
    vaultPublicKey: kp.publicKey,
  });
  const pkSlot1 = {
    kind: "passkey",
    slotId: credBytes1,
    prfInput: prfInput1,
    salt,
    wrappedVMK: null,
  };
  pkSlot1.wrappedVMK = await vault.wrapVMK(vBytes, pkSlot1, prfOut, vmk);
  const wrappedSeed = await vault.wrapSeed(vBytes, seedSalt, vmk, kp.seed);

  const signedGrant = await makePinnedSignedVaultGrant({
    environment: "production",
    resourceURL: "https://workit.automagik.si",
    issuer: "https://id.automagik.si",
    subject: "user-lease-r3",
    vaultIdBytes,
    epoch: 1,
    grantIdBytes,
    generation: 1,
    provider: "google",
    account: "lease-r3@example.test",
    recipientPk: kp.publicKey,
    issuedAt: nowSec - 60,
    expiresAt: nowSec + 86400,
    state: "current",
    revision: 1,
  });

  const pairingRefA = vault.encodeBase64URL(new Uint8Array(32).fill(0xa1));
  const pairingRefB = vault.encodeBase64URL(new Uint8Array(32).fill(0xa2));
  const proposalDigestBytesA = vault.sha256Digest(vault.utf8Bytes("immutable-lease-r3-proposal-a"));
  const proposalDigestBytesB = vault.sha256Digest(vault.utf8Bytes("immutable-lease-r3-proposal-b"));
  const proposalDigestA = vault.encodeBase64URL(proposalDigestBytesA);
  const proposalDigestB = vault.encodeBase64URL(proposalDigestBytesB);
  const offerIdA = vault.encodeBase64URL(new Uint8Array(32).fill(0xa3));
  const offerIdB = vault.encodeBase64URL(new Uint8Array(32).fill(0xa4));
  const bootId = new Uint8Array(16).fill(0xa5);
  const challengeA = new Uint8Array(32).fill(0xa6);
  const challengeB = new Uint8Array(32).fill(0xa7);
  const sidA = vault.encodeBase64URL(new Uint8Array(16).fill(0xa8));
  const sidB = vault.encodeBase64URL(new Uint8Array(16).fill(0xa9));
  const leaseIdA = vault.encodeBase64URL(new Uint8Array(16).fill(0xaa));
  const leaseIdB = vault.encodeBase64URL(new Uint8Array(16).fill(0xab));
  const deadline = nowSec + 1800;
  const offerExpiry = nowSec + 55;

  function signOffer(clientId, sid, requestHashBytes, challengeBytes) {
    const qBytes = vault.marshalOperationProposal({
      action: "lease_approve",
      clientId,
      sid,
      allowedOps: ["gmail_search"],
      resourceConstraints: { account: "lease-r3@example.test", provider: "google" },
      maxCalls: 5n,
      deadline: BigInt(deadline),
      requestHash: requestHashBytes,
    });
    const tBytes = vault.marshalGuestOfferTranscript({
      bindingBytes: signedGrant.outerB,
      blobDigest: signedGrant.blobDigest,
      proposalBytes: qBytes,
      bootId,
      challenge: challengeBytes,
      guestPublicKey: guestKP.publicKey,
      offerExpiry: BigInt(offerExpiry),
    });
    const offerMsg = vault.encodeFields(vault.utf8Bytes("workit/offer/v1"), tBytes);
    return new Uint8Array(nodeCrypto.sign(null, Buffer.from(offerMsg), signerPriv));
  }

  const offerSigA = signOffer("broker-client-r3-a", sidA, proposalDigestBytesA, challengeA);
  const offerSigB = signOffer("broker-client-r3-b", sidB, proposalDigestBytesB, challengeB);

  function buildManifestForRevision(rev) {
    const slots = [{ kind: "passkey", slot_id: credId1, epoch: 1, prf_input: vault.encodeBase64URL(prfInput1) }];
    const credentials = [{ credential_id: credId1, active: true }];
    if (rev >= 2) {
      slots.push({ kind: "passkey", slot_id: credId2, epoch: 1, prf_input: vault.encodeBase64URL(prfInput2) });
      credentials.push({ credential_id: credId2, active: true });
    }
    if (rev >= 3) {
      slots.push({ kind: "passkey", slot_id: credId3, epoch: 1, prf_input: vault.encodeBase64URL(prfInput3) });
      credentials.push({ credential_id: credId3, active: true });
    }
    return {
      environment: "production",
      resource_url: "https://workit.automagik.si",
      issuer: "https://id.automagik.si",
      subject: "user-lease-r3",
      rp_id: "automagik.si",
      has_vault: true,
      delegated_leases_enabled: true,
      vault: {
        vault_id: vault.encodeBase64URL(vaultIdBytes),
        epoch: 1,
        revision: rev,
        slots,
      },
      credentials,
      grants: [signedGrant.grantRow],
    };
  }

  async function mountHarness() {
    const { window, document, elements } = makeTemplateDOM();
    let currentRevision = 1;
    let permitSeq = 0;
    let verifyCount = 0;
    let pauseOnVerifySeq = 0;
    let releaseVerify = null;
    let holdManifestAfterApproveA = false;
    let holdNextManifest = false;
    let heldManifest = null;
    let holdNextLeases = false;
    let heldLeases = null;
    let leasesCompletedCount = 0;
    let activeLeases = [];
    const offerRequests = [];
    const approveRequests = [];

    window.fetch = async (url, init) => {
      const method = (init && init.method) || "GET";
      if (url === "/vault/v1/session") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            authenticated: true,
            subject: "user-lease-r3",
            csrf_token: "csrf-lease-r3",
            scopes: ["workit:read", "workit:write"],
          }),
        };
      }
      if (url === "/vault/v1/manifest") {
        const snapshotRev = currentRevision;
        const payload = buildManifestForRevision(snapshotRev);
        if (holdNextManifest) {
          holdNextManifest = false;
          await new Promise((resolve) => {
            heldManifest = { rev: snapshotRev, release: resolve };
          });
        }
        return {
          ok: true,
          status: 200,
          json: async () => payload,
        };
      }
      if (url === "/vault/v1/challenge") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            challenge_id: vault.encodeBase64URL(new Uint8Array(32).fill(1)),
            challenge: vault.encodeBase64URL(new Uint8Array(32).fill(2)),
            rp_id: "automagik.si",
          }),
        };
      }
      if (url === "/vault/v1/verify") {
        verifyCount += 1;
        const curVerify = verifyCount;
        if (pauseOnVerifySeq === curVerify) {
          await new Promise((resolve) => {
            releaseVerify = resolve;
          });
        }
        permitSeq += 1;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            permit_id: vault.encodeBase64URL(new Uint8Array(32).fill(40 + permitSeq)),
          }),
        };
      }
      if (url === "/vault/v1/unlock") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            vault_id: vault.encodeBase64URL(vaultIdBytes),
            epoch: 1,
            revision: currentRevision,
            recipient_pk: vault.encodeBase64URL(kp.publicKey),
            seed_salt: vault.encodeBase64URL(seedSalt),
            wrapped_seed: vault.encodeBase64URL(wrappedSeed),
            slots: [
              {
                kind: "passkey",
                slot_id: credId1,
                epoch: 1,
                prf_input: vault.encodeBase64URL(prfInput1),
                salt: vault.encodeBase64URL(salt),
                wrapped_vmk: vault.encodeBase64URL(pkSlot1.wrappedVMK),
              },
            ],
            grants: [signedGrant.grantRow],
          }),
        };
      }
      if (url === "/leases/v1/proposals/lookup" && method === "POST") {
        const body = JSON.parse(init.body);
        const isB = body.pairing_ref === pairingRefB;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            pairing_ref: isB ? pairingRefB : pairingRefA,
            proposal_digest: isB ? proposalDigestB : proposalDigestA,
            client_id: isB ? "broker-client-r3-b" : "broker-client-r3-a",
            sid: isB ? sidB : sidA,
            provider: "google",
            account: "lease-r3@example.test",
            allowed_ops: ["gmail_search"],
            resource_constraints: { account: "lease-r3@example.test", provider: "google" },
            requested_duration_s: 1800,
            max_calls: 5,
            data_categories: ["Gmail messages"],
            disclosure_summary: isB ? "Reviewed lease proposal B" : "Reviewed lease proposal A",
            expires_at: new Date((nowSec + 300) * 1000).toISOString(),
            max_expires_at: new Date((nowSec + 1800) * 1000).toISOString(),
            grant: signedGrant.grantRow,
          }),
        };
      }
      if (url === "/leases/v1/proposals/offer" && method === "POST") {
        const body = JSON.parse(init.body);
        offerRequests.push(body);
        const isB = body.pairing_ref === pairingRefB;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            offer_id: isB ? offerIdB : offerIdA,
            grant_id: signedGrant.grantRow.grant_id,
            generation: 1,
            boot_id: vault.encodeBase64URL(bootId),
            challenge: vault.encodeBase64URL(isB ? challengeB : challengeA),
            guest_public_key: vault.encodeBase64URL(guestKP.publicKey),
            offer_expiry: offerExpiry,
            signer_id: vault.encodeBase64URL(signerIdBytes),
            offer_signature: vault.encodeBase64URL(isB ? offerSigB : offerSigA),
            proposal: {
              action: "lease_approve",
              client_id: isB ? "broker-client-r3-b" : "broker-client-r3-a",
              sid: isB ? sidB : sidA,
              allowed_ops: ["gmail_search"],
              resource_constraints: { account: "lease-r3@example.test", provider: "google" },
              max_calls: 5,
              deadline,
              request_hash: isB ? proposalDigestB : proposalDigestA,
            },
          }),
        };
      }
      if (url === "/leases/v1/approve" && method === "POST") {
        const body = JSON.parse(init.body);
        approveRequests.push(body);
        const isB = body.pairing_ref === pairingRefB;
        if (!isB && holdManifestAfterApproveA) {
          holdManifestAfterApproveA = false;
          holdNextManifest = true;
        }
        const approvedLease = {
          lease_id: isB ? leaseIdB : leaseIdA,
          client_id: isB ? "broker-client-r3-b" : "broker-client-r3-a",
          provider: "google",
          account: "lease-r3@example.test",
          allowed_ops: ["gmail_search"],
          resource_constraints: { account: "lease-r3@example.test", provider: "google" },
          max_calls: 5,
          used_calls: 0,
          generation: 1,
          rotated: false,
          expires_at: new Date(deadline * 1000).toISOString(),
        };
        activeLeases = activeLeases.concat([approvedLease]);
        return {
          ok: true,
          status: 201,
          json: async () => approvedLease,
        };
      }
      if (url === "/leases/v1" && method === "GET") {
        const snapshot = activeLeases.slice();
        if (holdNextLeases) {
          holdNextLeases = false;
          await new Promise((resolve) => {
            heldLeases = { snapshot, release: resolve };
          });
        }
        return {
          ok: true,
          status: 200,
          json: async () => {
            leasesCompletedCount += 1;
            return { leases: snapshot };
          },
        };
      }
      throw new Error("unexpected fetch " + method + " " + url);
    };

    window.navigator = {
      credentials: {
        get: async () => ({
          rawId: credBytes1.buffer,
          response: {
            clientDataJSON: vault.utf8Bytes("{}").buffer,
            authenticatorData: new Uint8Array(37).buffer,
            signature: new Uint8Array(64).buffer,
          },
          getClientExtensionResults: () => ({ prf: { results: { first: prfOut.buffer } } }),
        }),
      },
    };
    window.setTimeout = () => 1;
    window.clearTimeout = () => {};

    const sandbox = {
      window,
      document,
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
      URL,
      AbortController,
      setTimeout,
      clearTimeout,
    };
    vm.runInNewContext(code, sandbox);

    await waitForCondition(
      () => elements.get("vault-meta").textContent.includes("rev 1") &&
        elements.get("vault-grants-list").textContent.includes("lease-r3@example.test"),
      "initial bootstrap loaded rev 1 manifest",
      elements,
    );
    elements.get("vault-unlock-btn").click();
    await waitForCondition(
      () => elements.get("vault-status").textContent.includes("unlocked"),
      "vault unlocked via passkey",
      elements,
    );

    return {
      elements,
      offerRequests,
      approveRequests,
      setRevision(rev) {
        currentRevision = rev;
      },
      setHoldManifestAfterApproveA(val) {
        holdManifestAfterApproveA = val;
      },
      setHoldNextLeases(val) {
        holdNextLeases = val;
      },
      setActiveLeases(list) {
        activeLeases = list.slice();
      },
      getHeldManifest() {
        return heldManifest;
      },
      clearHeldManifest() {
        heldManifest = null;
      },
      getHeldLeases() {
        return heldLeases;
      },
      clearHeldLeases() {
        heldLeases = null;
      },
      getVerifyCount() {
        return verifyCount;
      },
      setPauseOnVerifySeq(seq) {
        pauseOnVerifySeq = seq;
        releaseVerify = null;
      },
      getReleaseVerify() {
        return releaseVerify;
      },
      getLeasesCompletedCount() {
        return leasesCompletedCount;
      },
    };
  }

  // Sub-case (i): Delayed rev 1 GET without Approve clicked for B.
  {
    const h = await mountHarness();
    const refInput = h.elements.get("lease-pairing-ref-input");
    const summaryEl = h.elements.get("lease-proposal-summary");
    const confirmBox = h.elements.get("lease-approve-confirm");
    const vaultMetaEl = h.elements.get("vault-meta");
    const vaultSlotsEl = h.elements.get("vault-slots-list");
    const errorEl = h.elements.get("vault-error");

    h.setHoldManifestAfterApproveA(true);
    refInput.value = pairingRefA;
    h.elements.get("lease-lookup-btn").click();
    await waitForCondition(
      () => summaryEl.textContent.includes("broker-client-r3-a"),
      "proposal A displayed for sub-case (i)",
      h.elements,
    );
    confirmBox.checked = true;
    h.elements.get("lease-approve-btn").click();
    await waitForCondition(
      () => h.getHeldManifest() !== null && h.getHeldManifest().rev === 1,
      "approval A returned 201 and its rev 1 manifest GET is held",
      h.elements,
    );
    assert.equal(h.approveRequests.length, 1, "approval A posted HTTP 201");
    assert.equal(h.approveRequests[0].pairing_ref, pairingRefA);

    // Advance mock vault to epoch 1, rev 2 (added passkey slot, same grant) and look up B.
    h.setRevision(2);
    refInput.value = pairingRefB;
    refInput.dispatch("input");
    h.elements.get("lease-lookup-btn").click();
    await waitForCondition(
      () => summaryEl.textContent.includes("broker-client-r3-b") && vaultMetaEl.textContent.includes("rev 2"),
      "proposal B looked up at rev 2",
      h.elements,
    );
    assert.equal(vaultSlotsEl.textContent.includes("2 passkey slot(s)"), true, "rev 2 slot count rendered");
    confirmBox.checked = true;

    // Deliver A's delayed rev 1 manifest response and wait for A's subsequent GET /leases/v1.
    const leasesBefore = h.getLeasesCompletedCount();
    const releaseRev1 = h.getHeldManifest().release;
    h.clearHeldManifest();
    releaseRev1();
    await waitForCondition(
      () => h.getLeasesCompletedCount() >= leasesBefore + 1,
      "approval A follow-up GET /leases/v1 completed after delayed rev 1 manifest",
      h.elements,
    );
    await new Promise((r) => setTimeout(r, 20));

    assert.equal(vaultMetaEl.textContent.includes("rev 2"), true, "delayed rev 1 GET must NOT roll back vault-meta from rev 2");
    assert.equal(vaultSlotsEl.textContent.includes("2 passkey slot(s)"), true, "delayed rev 1 GET must NOT roll back slot list");
    assert.equal(refInput.value, pairingRefB, "B pairing ref must survive delayed rev 1 GET");
    assert.equal(summaryEl.textContent.includes("broker-client-r3-b"), true, "B proposal summary must survive delayed rev 1 GET");
    assert.equal(confirmBox.checked, true, "B confirmation checkbox must stay checked after delayed rev 1 GET");
    assert.equal(errorEl.textContent, "", "no error should be reported");
    assert.equal(
      h.elements.get("lease-active-list").textContent.includes("broker-client-r3-a"),
      true,
      "approval A follow-up active lease refresh must still render lease A",
    );

    // Sub-case (iii): Genuine forward change control (rev 2 -> rev 3 MUST advance vault-meta and clear confirmation).
    h.setRevision(3);
    h.elements.get("lease-refresh-btn").click();
    await waitForCondition(
      () => vaultMetaEl.textContent.includes("rev 3"),
      "genuinely newer manifest refresh advanced vault-meta to rev 3",
      h.elements,
    );
    assert.equal(vaultSlotsEl.textContent.includes("3 passkey slot(s)"), true, "rev 3 slot count rendered");
    assert.equal(
      confirmBox.checked,
      false,
      "genuine forward rev 3 refresh MUST still clear lease-approve-confirm",
    );

    // Also verify out-of-order GET /leases/v1 responses cannot overwrite a newer lease list.
    const olderLeases = [
      {
        lease_id: leaseIdA,
        client_id: "broker-client-r3-older-stale",
        provider: "google",
        account: "lease-r3@example.test",
        max_calls: 5,
        used_calls: 0,
        expires_at: new Date(deadline * 1000).toISOString(),
      },
    ];
    const newerLeases = [
      {
        lease_id: leaseIdB,
        client_id: "broker-client-r3-newer-fresh",
        provider: "google",
        account: "lease-r3@example.test",
        max_calls: 5,
        used_calls: 1,
        expires_at: new Date(deadline * 1000).toISOString(),
      },
    ];
    h.setActiveLeases(olderLeases);
    h.setHoldNextLeases(true);
    h.elements.get("lease-refresh-btn").click();
    await waitForCondition(
      () => h.getHeldLeases() !== null,
      "older GET /leases/v1 held in flight",
      h.elements,
    );
    h.setActiveLeases(newerLeases);
    h.elements.get("lease-refresh-btn").click();
    await waitForCondition(
      () => h.elements.get("lease-active-list").textContent.includes("broker-client-r3-newer-fresh"),
      "newer GET /leases/v1 rendered",
      h.elements,
    );
    const leasesBeforeStaleRelease = h.getLeasesCompletedCount();
    const releaseStaleLeases = h.getHeldLeases().release;
    h.clearHeldLeases();
    releaseStaleLeases();
    await waitForCondition(
      () => h.getLeasesCompletedCount() >= leasesBeforeStaleRelease + 1,
      "older GET /leases/v1 resolved after newer list",
      h.elements,
    );
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(
      h.elements.get("lease-active-list").textContent.includes("broker-client-r3-newer-fresh"),
      true,
      "stale GET /leases/v1 must NOT overwrite newer active lease list",
    );
    assert.equal(
      h.elements.get("lease-active-list").textContent.includes("broker-client-r3-older-stale"),
      false,
      "stale GET /leases/v1 client must not appear in newer list",
    );
  }

  // Sub-case (ii): Delayed rev 1 GET while B's Approve verification is paused -> B succeeds with HTTP 201 at rev 2.
  {
    const h = await mountHarness();
    const refInput = h.elements.get("lease-pairing-ref-input");
    const summaryEl = h.elements.get("lease-proposal-summary");
    const confirmBox = h.elements.get("lease-approve-confirm");
    const vaultMetaEl = h.elements.get("vault-meta");
    const vaultSlotsEl = h.elements.get("vault-slots-list");
    const errorEl = h.elements.get("vault-error");

    h.setHoldManifestAfterApproveA(true);
    refInput.value = pairingRefA;
    h.elements.get("lease-lookup-btn").click();
    await waitForCondition(
      () => summaryEl.textContent.includes("broker-client-r3-a"),
      "proposal A displayed for sub-case (ii)",
      h.elements,
    );
    confirmBox.checked = true;
    h.elements.get("lease-approve-btn").click();
    await waitForCondition(
      () => h.getHeldManifest() !== null && h.getHeldManifest().rev === 1,
      "approval A returned 201 and its rev 1 manifest GET is held",
      h.elements,
    );

    h.setRevision(2);
    refInput.value = pairingRefB;
    refInput.dispatch("input");
    h.elements.get("lease-lookup-btn").click();
    await waitForCondition(
      () => summaryEl.textContent.includes("broker-client-r3-b") && vaultMetaEl.textContent.includes("rev 2"),
      "proposal B looked up at rev 2 for sub-case (ii)",
      h.elements,
    );
    confirmBox.checked = true;

    // Click Approve for B and pause B's first WebAuthn verification response.
    h.setPauseOnVerifySeq(h.getVerifyCount() + 1);
    h.elements.get("lease-approve-btn").click();
    await waitForCondition(
      () => typeof h.getReleaseVerify() === "function",
      "B first WebAuthn verification paused",
      h.elements,
    );

    // Deliver A's delayed rev 1 manifest response and wait for A's follow-up GET /leases/v1.
    const leasesBefore = h.getLeasesCompletedCount();
    const releaseRev1 = h.getHeldManifest().release;
    h.clearHeldManifest();
    releaseRev1();
    await waitForCondition(
      () => h.getLeasesCompletedCount() >= leasesBefore + 1,
      "approval A follow-up GET /leases/v1 completed while B verify paused",
      h.elements,
    );
    await new Promise((r) => setTimeout(r, 20));

    assert.equal(vaultMetaEl.textContent.includes("rev 2"), true, "rev 2 must survive while B verify is paused");
    assert.equal(vaultSlotsEl.textContent.includes("2 passkey slot(s)"), true, "rev 2 slots must survive while B verify is paused");
    assert.equal(confirmBox.checked, true, "B confirmation must remain checked while B verify is paused");
    assert.equal(errorEl.textContent, "", "delayed rev 1 GET must not abort paused B approval");

    // Resume B's verification and assert B's approval POST succeeds cleanly at rev 2!
    const releaseBVerify = h.getReleaseVerify();
    releaseBVerify();
    await waitForCondition(
      () => h.approveRequests.length === 2,
      "proposal B approval POST succeeded after resuming verification",
      h.elements,
    );
    await waitForCondition(
      () => h.elements.get("lease-active-list").textContent.includes("broker-client-r3-b"),
      "active leases list refreshed with lease B",
      h.elements,
    );
    assert.equal(errorEl.textContent, "", "B approval must complete with zero error");
    assert.equal(h.approveRequests[1].pairing_ref, pairingRefB, "second approval POST must be for proposal B");
    assert.equal(h.approveRequests[1].expected_revision, 2, "B approval POST must bind expected_revision=2");
    assert.equal(
      h.offerRequests[h.offerRequests.length - 1].expected_revision,
      2,
      "B offer POST must bind expected_revision=2",
    );
    assert.equal(vaultMetaEl.textContent.includes("rev 2"), true, "vault-meta must remain at rev 2 after B approval");
  }

  // Direct client-level check against the committed bundle: superseded loadManifest() returns null and preserves cachedManifest rev 2.
  {
    const { window, document, elements } = makeTemplateDOM();
    let manifestCall = 0;
    let releaseFirstManifest = null;
    window.fetch = async (url) => {
      if (url === "/vault/v1/session") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            authenticated: true,
            subject: "user-lease-r3",
            csrf_token: "csrf-lease-r3-client",
            scopes: ["workit:read"],
          }),
        };
      }
      if (url === "/vault/v1/manifest") {
        manifestCall += 1;
        if (manifestCall === 1) {
          const rev1 = buildManifestForRevision(1);
          await new Promise((resolve) => {
            releaseFirstManifest = resolve;
          });
          return { ok: true, status: 200, json: async () => rev1 };
        }
        return { ok: true, status: 200, json: async () => buildManifestForRevision(2) };
      }
      throw new Error("unexpected fetch " + url);
    };
    const shell = vault.createVaultShell({
      window,
      document,
      fetch: window.fetch,
      setTimeout: () => 1,
      clearTimeout: () => {},
    });
    const client = vault.createVaultClient(shell, { pinnedTrustSet: vault.getPinnedGuestTrustSet() });
    await shell.loadSession();

    const pRev1 = client.loadManifest();
    await waitForCondition(() => typeof releaseFirstManifest === "function", "first loadManifest in flight", elements);
    const rev2 = await client.loadManifest();
    assert.equal(rev2.vault.revision, 2, "newer loadManifest returns rev 2");
    assert.equal(client.getManifest().vault.revision, 2, "client cachedManifest is rev 2");

    releaseFirstManifest();
    const staleResult = await pRev1;
    assert.equal(staleResult, null, "superseded loadManifest must return null");
    assert.equal(client.getManifest().vault.revision, 2, "superseded loadManifest must leave cachedManifest at rev 2");
    assert.equal(
      elements.get("vault-meta").textContent.includes("rev 2"),
      true,
      "superseded loadManifest must leave vault-meta at rev 2",
    );
  }
});

test("Phase 2B-7 R4: older unlock never discards newer pending manifest GET or rolls back applied manifest, and rejects epoch drift", async () => {
  const code = readFileSync(bundlePath, "utf8");
  const nodeCrypto = await import("node:crypto");
  const vecs = JSON.parse(readFileSync(vectorsPath, "utf8"));
  const vCase = vecs.cases[1];
  const signerIdBytes = fromHex(vCase.signer_id_hex);
  const signerSeed = fromHex(vCase.signer_seed_hex);
  const pkcs8Prefix = Buffer.from("302e020100300506032b657004220420", "hex");
  const signerPriv = nodeCrypto.createPrivateKey({
    key: Buffer.concat([pkcs8Prefix, Buffer.from(signerSeed)]),
    format: "der",
    type: "pkcs8",
  });

  const credBytes1 = new Uint8Array(16).fill(0xb1);
  const credId1 = vault.encodeBase64URL(credBytes1);
  const credBytes2 = new Uint8Array(16).fill(0xb2);
  const credId2 = vault.encodeBase64URL(credBytes2);
  const credBytes3 = new Uint8Array(16).fill(0xb3);
  const credId3 = vault.encodeBase64URL(credBytes3);
  const prfInput1 = new Uint8Array(32).fill(0xb4);
  const prfInput2 = new Uint8Array(32).fill(0xb5);
  const prfInput3 = new Uint8Array(32).fill(0xb6);
  const prfOut = new Uint8Array(32).fill(0xb7);
  const vmk = new Uint8Array(32).fill(0xb8);
  const salt = new Uint8Array(32).fill(0xb9);
  const recSalt = new Uint8Array(32).fill(0xba);
  const recSlotId = new Uint8Array(16).fill(0xbb);
  const seedSalt = new Uint8Array(32).fill(0xbc);
  const vaultIdBytes = new Uint8Array(16).fill(0xbd);
  const grantIdBytes = new Uint8Array(16).fill(0xbe);
  const kp = await vault.generateXWingKeyPair();
  const guestKP = await vault.generateXWingKeyPair();
  const recovery = vault.generateRecoveryCode();

  const nowSec = Math.floor(Date.now() / 1000);
  const vBytes = vault.buildVaultContextV({
    environment: "production",
    resourceURL: "https://workit.automagik.si",
    issuer: "https://id.automagik.si",
    subject: "user-lease-r4",
    rpId: "automagik.si",
    vaultId: vaultIdBytes,
    epoch: 1n,
    vaultPublicKey: kp.publicKey,
  });
  const pkSlot1 = {
    kind: "passkey",
    slotId: credBytes1,
    prfInput: prfInput1,
    salt,
    wrappedVMK: null,
  };
  pkSlot1.wrappedVMK = await vault.wrapVMK(vBytes, pkSlot1, prfOut, vmk);
  const recSlot = {
    kind: "recovery",
    slotId: recSlotId,
    prfInput: null,
    salt: recSalt,
    wrappedVMK: null,
  };
  recSlot.wrappedVMK = await vault.wrapVMK(vBytes, recSlot, recovery.bytes, vmk);
  const wrappedSeed = await vault.wrapSeed(vBytes, seedSalt, vmk, kp.seed);

  const signedGrant = await makePinnedSignedVaultGrant({
    environment: "production",
    resourceURL: "https://workit.automagik.si",
    issuer: "https://id.automagik.si",
    subject: "user-lease-r4",
    vaultIdBytes,
    epoch: 1,
    grantIdBytes,
    generation: 1,
    provider: "google",
    account: "lease-r4@example.test",
    recipientPk: kp.publicKey,
    issuedAt: nowSec - 60,
    expiresAt: nowSec + 86400,
    state: "current",
    revision: 1,
  });

  function makeGrantSummary(grantRow, revOverride) {
    return {
      grant_id: grantRow.grant_id,
      provider: grantRow.provider,
      account: grantRow.account,
      generation: grantRow.generation,
      state: grantRow.state,
      revision: revOverride !== undefined ? revOverride : grantRow.revision,
      epoch: grantRow.epoch,
      expires_at: grantRow.expires_at,
      blob_hash: grantRow.blob_hash,
      binding_hash: grantRow.binding_hash,
    };
  }

  const pairingRefA = vault.encodeBase64URL(new Uint8Array(32).fill(0xc1));
  const pairingRefB = vault.encodeBase64URL(new Uint8Array(32).fill(0xc2));
  const proposalDigestBytesA = vault.sha256Digest(vault.utf8Bytes("immutable-lease-r4-proposal-a"));
  const proposalDigestBytesB = vault.sha256Digest(vault.utf8Bytes("immutable-lease-r4-proposal-b"));
  const proposalDigestA = vault.encodeBase64URL(proposalDigestBytesA);
  const proposalDigestB = vault.encodeBase64URL(proposalDigestBytesB);
  const offerIdA = vault.encodeBase64URL(new Uint8Array(32).fill(0xc3));
  const offerIdB = vault.encodeBase64URL(new Uint8Array(32).fill(0xc4));
  const bootId = new Uint8Array(16).fill(0xc5);
  const challengeA = new Uint8Array(32).fill(0xc6);
  const challengeB = new Uint8Array(32).fill(0xc7);
  const sidA = vault.encodeBase64URL(new Uint8Array(16).fill(0xc8));
  const sidB = vault.encodeBase64URL(new Uint8Array(16).fill(0xc9));
  const deadline = nowSec + 1800;
  const offerExpiry = nowSec + 55;

  function signOffer(clientId, sid, requestHashBytes, challengeBytes) {
    const qBytes = vault.marshalOperationProposal({
      action: "lease_approve",
      clientId,
      sid,
      allowedOps: ["gmail_search"],
      resourceConstraints: { account: "lease-r4@example.test", provider: "google" },
      maxCalls: 5n,
      deadline: BigInt(deadline),
      requestHash: requestHashBytes,
    });
    const tBytes = vault.marshalGuestOfferTranscript({
      bindingBytes: signedGrant.outerB,
      blobDigest: signedGrant.blobDigest,
      proposalBytes: qBytes,
      bootId,
      challenge: challengeBytes,
      guestPublicKey: guestKP.publicKey,
      offerExpiry: BigInt(offerExpiry),
    });
    const offerMsg = vault.encodeFields(vault.utf8Bytes("workit/offer/v1"), tBytes);
    return new Uint8Array(nodeCrypto.sign(null, Buffer.from(offerMsg), signerPriv));
  }

  const offerSigA = signOffer("broker-client-r4-a", sidA, proposalDigestBytesA, challengeA);
  const offerSigB = signOffer("broker-client-r4-b", sidB, proposalDigestBytesB, challengeB);

  function buildManifestForVersion(epoch, rev, grantRevOverride) {
    const slots = [{ kind: "passkey", slot_id: credId1, epoch, prf_input: vault.encodeBase64URL(prfInput1) }];
    const credentials = [{ credential_id: credId1, active: true }];
    if (rev >= 2) {
      slots.push({ kind: "passkey", slot_id: credId2, epoch, prf_input: vault.encodeBase64URL(prfInput2) });
      credentials.push({ credential_id: credId2, active: true });
    }
    if (rev >= 3) {
      slots.push({ kind: "passkey", slot_id: credId3, epoch, prf_input: vault.encodeBase64URL(prfInput3) });
      credentials.push({ credential_id: credId3, active: true });
    }
    return {
      environment: "production",
      resource_url: "https://workit.automagik.si",
      issuer: "https://id.automagik.si",
      subject: "user-lease-r4",
      rp_id: "automagik.si",
      has_vault: true,
      delegated_leases_enabled: true,
      vault: {
        vault_id: vault.encodeBase64URL(vaultIdBytes),
        epoch,
        revision: rev,
        slots,
      },
      credentials,
      // Summary-only manifest grants matching internal/mcp/vault_http.go (no blob/signer_id/receipt).
      grants: epoch === 1 ? [makeGrantSummary(signedGrant.grantRow, grantRevOverride)] : [],
    };
  }

  function buildUnlockResponse(epoch, rev) {
    return {
      vault_id: vault.encodeBase64URL(vaultIdBytes),
      epoch,
      revision: rev,
      recipient_pk: vault.encodeBase64URL(kp.publicKey),
      seed_salt: vault.encodeBase64URL(seedSalt),
      wrapped_seed: vault.encodeBase64URL(wrappedSeed),
      slots: [
        {
          kind: "passkey",
          slot_id: credId1,
          epoch,
          prf_input: vault.encodeBase64URL(prfInput1),
          salt: vault.encodeBase64URL(salt),
          wrapped_vmk: vault.encodeBase64URL(pkSlot1.wrappedVMK),
        },
        {
          kind: "recovery",
          slot_id: vault.encodeBase64URL(recSlotId),
          epoch,
          salt: vault.encodeBase64URL(recSalt),
          wrapped_vmk: vault.encodeBase64URL(recSlot.wrappedVMK),
        },
      ],
      grants: epoch === 1 ? [signedGrant.grantRow] : [],
    };
  }

  async function mountLockedIIFEHarness(initialRev) {
    const { window, document, elements } = makeTemplateDOM();
    let currentRevision = initialRev;
    let permitSeq = 0;
    let holdNextManifest = false;
    let heldManifest = null;
    let holdNextUnlock = false;
    let heldUnlock = null;
    let leasesCompletedCount = 0;
    const approveRequests = [];

    window.fetch = async (url, init) => {
      const method = (init && init.method) || "GET";
      if (url === "/vault/v1/session") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            authenticated: true,
            subject: "user-lease-r4",
            csrf_token: "csrf-lease-r4",
            scopes: ["workit:read", "workit:write"],
          }),
        };
      }
      if (url === "/vault/v1/manifest") {
        const snapshotRev = currentRevision;
        const payload = buildManifestForVersion(1, snapshotRev);
        if (holdNextManifest) {
          holdNextManifest = false;
          await new Promise((resolve) => {
            heldManifest = { rev: snapshotRev, release: resolve };
          });
        }
        return {
          ok: true,
          status: 200,
          json: async () => payload,
        };
      }
      if (url === "/vault/v1/challenge") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            challenge_id: vault.encodeBase64URL(new Uint8Array(32).fill(1)),
            challenge: vault.encodeBase64URL(new Uint8Array(32).fill(2)),
            rp_id: "automagik.si",
          }),
        };
      }
      if (url === "/vault/v1/verify") {
        permitSeq += 1;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            permit_id: vault.encodeBase64URL(new Uint8Array(32).fill(60 + permitSeq)),
          }),
        };
      }
      if (url === "/vault/v1/unlock") {
        const body = JSON.parse(init.body);
        const snapshotRev = Number(body.expected_revision || currentRevision);
        const payload = buildUnlockResponse(1, snapshotRev);
        if (holdNextUnlock) {
          holdNextUnlock = false;
          await new Promise((resolve) => {
            heldUnlock = { rev: snapshotRev, release: resolve };
          });
        }
        return {
          ok: true,
          status: 200,
          json: async () => payload,
        };
      }
      if (url === "/leases/v1/proposals/lookup" && method === "POST") {
        const body = JSON.parse(init.body);
        const isB = body.pairing_ref === pairingRefB;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            pairing_ref: isB ? pairingRefB : pairingRefA,
            proposal_digest: isB ? proposalDigestB : proposalDigestA,
            client_id: isB ? "broker-client-r4-b" : "broker-client-r4-a",
            sid: isB ? sidB : sidA,
            provider: "google",
            account: "lease-r4@example.test",
            allowed_ops: ["gmail_search"],
            resource_constraints: { account: "lease-r4@example.test", provider: "google" },
            requested_duration_s: 1800,
            max_calls: 5,
            data_categories: ["Gmail messages"],
            disclosure_summary: isB ? "Reviewed lease proposal B" : "Reviewed lease proposal A",
            expires_at: new Date((nowSec + 300) * 1000).toISOString(),
            max_expires_at: new Date((nowSec + 1800) * 1000).toISOString(),
            grant: makeGrantSummary(signedGrant.grantRow),
          }),
        };
      }
      if (url === "/leases/v1/proposals/offer" && method === "POST") {
        const body = JSON.parse(init.body);
        const isB = body.pairing_ref === pairingRefB;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            offer_id: isB ? offerIdB : offerIdA,
            grant_id: signedGrant.grantRow.grant_id,
            generation: 1,
            boot_id: vault.encodeBase64URL(bootId),
            challenge: vault.encodeBase64URL(isB ? challengeB : challengeA),
            guest_public_key: vault.encodeBase64URL(guestKP.publicKey),
            offer_expiry: offerExpiry,
            signer_id: vault.encodeBase64URL(signerIdBytes),
            offer_signature: vault.encodeBase64URL(isB ? offerSigB : offerSigA),
            proposal: {
              action: "lease_approve",
              client_id: isB ? "broker-client-r4-b" : "broker-client-r4-a",
              sid: isB ? sidB : sidA,
              allowed_ops: ["gmail_search"],
              resource_constraints: { account: "lease-r4@example.test", provider: "google" },
              max_calls: 5,
              deadline,
              request_hash: isB ? proposalDigestB : proposalDigestA,
            },
          }),
        };
      }
      if (url === "/leases/v1/approve" && method === "POST") {
        approveRequests.push(JSON.parse(init.body));
        return { ok: true, status: 201, json: async () => ({ lease_id: "unexpected" }) };
      }
      if (url === "/leases/v1" && method === "GET") {
        return {
          ok: true,
          status: 200,
          json: async () => {
            leasesCompletedCount += 1;
            return { leases: [] };
          },
        };
      }
      throw new Error("unexpected fetch " + method + " " + url);
    };

    window.navigator = {
      credentials: {
        get: async () => ({
          rawId: credBytes1.buffer,
          response: {
            clientDataJSON: vault.utf8Bytes("{}").buffer,
            authenticatorData: new Uint8Array(37).buffer,
            signature: new Uint8Array(64).buffer,
          },
          getClientExtensionResults: () => ({ prf: { results: { first: prfOut.buffer } } }),
        }),
      },
    };
    window.setTimeout = () => 1;
    window.clearTimeout = () => {};

    const sandbox = {
      window,
      document,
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
      URL,
      AbortController,
      setTimeout,
      clearTimeout,
    };
    vm.runInNewContext(code, sandbox);

    await waitForCondition(
      () =>
        elements.get("vault-meta").textContent === "Vault epoch 1 (rev " + String(initialRev) + ")" &&
        elements.get("vault-grants-list").textContent.includes("lease-r4@example.test") &&
        leasesCompletedCount >= 1,
      "initial bootstrap loaded locked rev " + String(initialRev),
      elements,
    );

    return {
      elements,
      approveRequests,
      setRevision(rev) {
        currentRevision = rev;
      },
      setHoldNextManifest(val) {
        holdNextManifest = val;
      },
      getHeldManifest() {
        return heldManifest;
      },
      clearHeldManifest() {
        heldManifest = null;
      },
      setHoldNextUnlock(val) {
        holdNextUnlock = val;
      },
      getHeldUnlock() {
        return heldUnlock;
      },
      clearHeldUnlock() {
        heldUnlock = null;
      },
      getLeasesCompletedCount() {
        return leasesCompletedCount;
      },
    };
  }

  // Release order 1: newer pending rev 3 manifest GET overlaps older rev 2 passkey unlock.
  {
    const h = await mountLockedIIFEHarness(2);
    const refInput = h.elements.get("lease-pairing-ref-input");
    const summaryEl = h.elements.get("lease-proposal-summary");
    const confirmBox = h.elements.get("lease-approve-confirm");
    const vaultMetaEl = h.elements.get("vault-meta");
    const vaultSlotsEl = h.elements.get("vault-slots-list");
    const statusEl = h.elements.get("vault-status");
    const errorEl = h.elements.get("vault-error");

    refInput.value = pairingRefB;
    h.elements.get("lease-lookup-btn").click();
    await waitForCondition(
      () =>
        summaryEl.textContent.includes("broker-client-r4-b") &&
        vaultMetaEl.textContent === "Vault epoch 1 (rev 2)",
      "proposal B reviewed at rev 2",
      h.elements,
    );
    assert.equal(vaultSlotsEl.textContent, "2 passkey slot(s), 0 recovery slot(s)");
    confirmBox.checked = true;

    // Click Unlock and hold rev 2 POST /vault/v1/unlock.
    h.setHoldNextUnlock(true);
    h.elements.get("vault-unlock-btn").click();
    await waitForCondition(
      () => h.getHeldUnlock() !== null && h.getHeldUnlock().rev === 2,
      "rev 2 POST /vault/v1/unlock held in flight",
      h.elements,
    );

    // Advance mock vault to rev 3 (3 passkey slots) and click Refresh active leases, holding its rev 3 GET.
    h.setRevision(3);
    h.setHoldNextManifest(true);
    const leasesBefore = h.getLeasesCompletedCount();
    h.elements.get("lease-refresh-btn").click();
    await waitForCondition(
      () => h.getHeldManifest() !== null && h.getHeldManifest().rev === 3,
      "rev 3 GET /vault/v1/manifest held in flight",
      h.elements,
    );

    // Release rev 2 unlock first and wait for unlocked status.
    const releaseUnlock = h.getHeldUnlock().release;
    h.clearHeldUnlock();
    releaseUnlock();
    await waitForCondition(
      () => statusEl.textContent.includes("Vault unlocked (epoch 1)"),
      "rev 2 unlock completed",
      h.elements,
    );

    // Release newer rev 3 GET and wait for the follow-up GET /leases/v1.
    const releaseRev3 = h.getHeldManifest().release;
    h.clearHeldManifest();
    releaseRev3();
    await waitForCondition(
      () => h.getLeasesCompletedCount() >= leasesBefore + 1,
      "follow-up GET /leases/v1 completed after rev 3 manifest",
      h.elements,
    );
    await new Promise((r) => setTimeout(r, 20));

    assert.equal(vaultMetaEl.textContent, "Vault epoch 1 (rev 3)", "rev 2 unlock must NOT discard newer rev 3 GET");
    assert.equal(vaultSlotsEl.textContent, "3 passkey slot(s), 0 recovery slot(s)", "rev 3 slot count must render");
    assert.equal(confirmBox.checked, false, "forward rev 3 refresh must clear confirmation checkbox");
    assert.equal(h.getLeasesCompletedCount() - leasesBefore, 1, "exactly 1 lease-list GET completed");
    assert.equal(errorEl.textContent, "", "no error should be reported");
  }

  // Release order 2: newer rev 2 manifest GET already applied before older rev 1 unlock finishes.
  {
    const h = await mountLockedIIFEHarness(1);
    const refInput = h.elements.get("lease-pairing-ref-input");
    const summaryEl = h.elements.get("lease-proposal-summary");
    const confirmBox = h.elements.get("lease-approve-confirm");
    const vaultMetaEl = h.elements.get("vault-meta");
    const vaultSlotsEl = h.elements.get("vault-slots-list");
    const statusEl = h.elements.get("vault-status");
    const errorEl = h.elements.get("vault-error");

    refInput.value = pairingRefA;
    h.elements.get("lease-lookup-btn").click();
    await waitForCondition(
      () =>
        summaryEl.textContent.includes("broker-client-r4-a") &&
        vaultMetaEl.textContent === "Vault epoch 1 (rev 1)",
      "proposal A reviewed at rev 1",
      h.elements,
    );
    assert.equal(vaultSlotsEl.textContent, "1 passkey slot(s), 0 recovery slot(s)");
    confirmBox.checked = true;

    // Click Approve A at rev 1 while vault is locked; hold A's automatic POST /vault/v1/unlock.
    h.setHoldNextUnlock(true);
    h.elements.get("lease-approve-btn").click();
    await waitForCondition(
      () => h.getHeldUnlock() !== null && h.getHeldUnlock().rev === 1,
      "A automatic rev 1 POST /vault/v1/unlock held in flight",
      h.elements,
    );

    // Advance mock vault to rev 2 (2 passkey slots), look up B, verify rev 2 UI, and check B's confirmation.
    h.setRevision(2);
    refInput.value = pairingRefB;
    refInput.dispatch("input");
    h.elements.get("lease-lookup-btn").click();
    await waitForCondition(
      () =>
        summaryEl.textContent.includes("broker-client-r4-b") &&
        vaultMetaEl.textContent === "Vault epoch 1 (rev 2)",
      "proposal B reviewed at rev 2 while A unlock held",
      h.elements,
    );
    assert.equal(vaultSlotsEl.textContent, "2 passkey slot(s), 0 recovery slot(s)");
    confirmBox.checked = true;

    // Release A's rev 1 unlock response and wait for A to abort cleanly without rolling back rev 2 or B's UI.
    const releaseAUnlock = h.getHeldUnlock().release;
    h.clearHeldUnlock();
    releaseAUnlock();
    await waitForCondition(
      () =>
        statusEl.textContent.includes("Vault unlocked (epoch 1)") &&
        errorEl.textContent.includes("reviewed lease proposal or confirmation changed"),
      "A rev 1 unlock resolved and A approval aborted cleanly",
      h.elements,
    );
    await new Promise((r) => setTimeout(r, 20));

    assert.equal(vaultMetaEl.textContent, "Vault epoch 1 (rev 2)", "vault-meta must remain at rev 2");
    assert.equal(vaultSlotsEl.textContent, "2 passkey slot(s), 0 recovery slot(s)", "slots must NOT roll back from 2 to 1");
    assert.equal(confirmBox.checked, true, "B confirmation checkbox must stay checked");
    assert.equal(summaryEl.textContent.includes("broker-client-r4-b"), true, "B summary must stay visible");
    assert.equal(refInput.value, pairingRefB, "B pairing ref must remain in input");
    assert.equal(h.approveRequests.length, 0, "ZERO POST /leases/v1/approve requests may be sent");
  }

  // Direct client checks for BOTH unlockWithPasskey and unlockWithRecoveryCode:
  // (a) newer rev 3 already applied before older rev 2 unlock finishes -> keeps rev 3 and reconciles unlocked grants;
  // (b) newer epoch 2 already applied before older epoch 1 unlock finishes -> rejects with retry error and stays locked.
  for (const mode of ["passkey", "recovery"]) {
    // (a) Same epoch, newer rev 3 applied before older rev 2 unlock completes.
    {
      const { window, document, elements } = makeTemplateDOM();
      let currentEpoch = 1;
      let currentRevision = 2;
      let grantRevOverride = 1;
      let permitSeq = 0;
      let holdNextUnlock = false;
      let heldUnlock = null;

      window.fetch = async (url, init) => {
        if (url === "/vault/v1/session") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              authenticated: true,
              subject: "user-lease-r4",
              csrf_token: "csrf-r4-direct-" + mode,
              scopes: ["workit:read"],
            }),
          };
        }
        if (url === "/vault/v1/manifest") {
          return {
            ok: true,
            status: 200,
            json: async () => buildManifestForVersion(currentEpoch, currentRevision, grantRevOverride),
          };
        }
        if (url === "/vault/v1/challenge") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              challenge_id: vault.encodeBase64URL(new Uint8Array(32).fill(1)),
              challenge: vault.encodeBase64URL(new Uint8Array(32).fill(2)),
              rp_id: "automagik.si",
            }),
          };
        }
        if (url === "/vault/v1/verify") {
          permitSeq += 1;
          return {
            ok: true,
            status: 200,
            json: async () => ({
              permit_id: vault.encodeBase64URL(new Uint8Array(32).fill(80 + permitSeq)),
            }),
          };
        }
        if (url === "/vault/v1/unlock") {
          const body = JSON.parse(init.body);
          const payload = buildUnlockResponse(Number(body.expected_epoch), Number(body.expected_revision));
          if (holdNextUnlock) {
            holdNextUnlock = false;
            await new Promise((resolve) => {
              heldUnlock = { release: resolve };
            });
          }
          return { ok: true, status: 200, json: async () => payload };
        }
        throw new Error("unexpected fetch " + url);
      };
      window.navigator = {
        credentials: {
          get: async () => ({
            rawId: credBytes1.buffer,
            response: {
              clientDataJSON: vault.utf8Bytes("{}").buffer,
              authenticatorData: new Uint8Array(37).buffer,
              signature: new Uint8Array(64).buffer,
            },
            getClientExtensionResults: () => ({ prf: { results: { first: prfOut.buffer } } }),
          }),
        },
      };

      const shell = vault.createVaultShell({
        window,
        document,
        navigator: window.navigator,
        fetch: window.fetch,
        setTimeout: () => 1,
        clearTimeout: () => {},
      });
      const client = vault.createVaultClient(shell, { pinnedTrustSet: vault.getPinnedGuestTrustSet() });
      await shell.loadSession();

      const rev2 = await client.loadManifest();
      assert.equal(rev2.vault.revision, 2);

      holdNextUnlock = true;
      const unlockPromise =
        mode === "passkey"
          ? client.unlockWithPasskey({ manifest: rev2 })
          : client.unlockWithRecoveryCode({ manifest: rev2, recoveryCode: recovery.grouped });
      await waitForCondition(() => heldUnlock !== null, mode + " rev 2 unlock held in flight", elements);

      currentRevision = 3;
      grantRevOverride = 3;
      const rev3 = await client.loadManifest();
      assert.equal(rev3.vault.revision, 3);
      assert.equal(client.getManifest().vault.revision, 3);

      const releaseUnlock = heldUnlock.release;
      heldUnlock = null;
      releaseUnlock();

      const unlockResult = await unlockPromise;
      assert.equal(unlockResult.revision, 3, mode + " unlock must publish rev 3 when rev 3 manifest already applied");
      assert.equal(client.getManifest().vault.revision, 3, mode + " unlock must preserve rev 3 cachedManifest");
      assert.equal(client.getUnlockedState().unlocked, true, mode + " vault must be unlocked");
      assert.equal(client.getUnlockedState().revision, 3, mode + " unlocked revision must track rev 3");
      const grants = client.getUnlockedGrants();
      assert.equal(grants.length, 1, mode + " unlocked grants must remain reconciled against rev 3");
      assert.equal(grants[0].revision, 3, mode + " unlocked grant summary fields must reflect rev 3");
      assert.equal(grants[0].blob, signedGrant.grantRow.blob, mode + " unlocked grant blob must be preserved");
    }

    // (b) Newer epoch 2 already applied before older epoch 1 unlock finishes -> must reject and stay locked.
    {
      const { window, document, elements } = makeTemplateDOM();
      let currentEpoch = 1;
      let currentRevision = 2;
      let permitSeq = 0;
      let holdNextUnlock = false;
      let heldUnlock = null;

      window.fetch = async (url, init) => {
        if (url === "/vault/v1/session") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              authenticated: true,
              subject: "user-lease-r4",
              csrf_token: "csrf-r4-epoch-" + mode,
              scopes: ["workit:read"],
            }),
          };
        }
        if (url === "/vault/v1/manifest") {
          return {
            ok: true,
            status: 200,
            json: async () => buildManifestForVersion(currentEpoch, currentRevision),
          };
        }
        if (url === "/vault/v1/challenge") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              challenge_id: vault.encodeBase64URL(new Uint8Array(32).fill(1)),
              challenge: vault.encodeBase64URL(new Uint8Array(32).fill(2)),
              rp_id: "automagik.si",
            }),
          };
        }
        if (url === "/vault/v1/verify") {
          permitSeq += 1;
          return {
            ok: true,
            status: 200,
            json: async () => ({
              permit_id: vault.encodeBase64URL(new Uint8Array(32).fill(90 + permitSeq)),
            }),
          };
        }
        if (url === "/vault/v1/unlock") {
          const body = JSON.parse(init.body);
          const payload = buildUnlockResponse(Number(body.expected_epoch), Number(body.expected_revision));
          if (holdNextUnlock) {
            holdNextUnlock = false;
            await new Promise((resolve) => {
              heldUnlock = { release: resolve };
            });
          }
          return { ok: true, status: 200, json: async () => payload };
        }
        throw new Error("unexpected fetch " + url);
      };
      window.navigator = {
        credentials: {
          get: async () => ({
            rawId: credBytes1.buffer,
            response: {
              clientDataJSON: vault.utf8Bytes("{}").buffer,
              authenticatorData: new Uint8Array(37).buffer,
              signature: new Uint8Array(64).buffer,
            },
            getClientExtensionResults: () => ({ prf: { results: { first: prfOut.buffer } } }),
          }),
        },
      };

      const shell = vault.createVaultShell({
        window,
        document,
        navigator: window.navigator,
        fetch: window.fetch,
        setTimeout: () => 1,
        clearTimeout: () => {},
      });
      const client = vault.createVaultClient(shell, { pinnedTrustSet: vault.getPinnedGuestTrustSet() });
      await shell.loadSession();

      const ep1 = await client.loadManifest();
      assert.equal(ep1.vault.epoch, 1);

      holdNextUnlock = true;
      const unlockPromise =
        mode === "passkey"
          ? client.unlockWithPasskey({ manifest: ep1 })
          : client.unlockWithRecoveryCode({ manifest: ep1, recoveryCode: recovery.grouped });
      await waitForCondition(() => heldUnlock !== null, mode + " epoch 1 unlock held in flight", elements);

      currentEpoch = 2;
      currentRevision = 1;
      const ep2 = await client.loadManifest();
      assert.equal(ep2.vault.epoch, 2);
      assert.equal(client.getManifest().vault.epoch, 2);

      const releaseUnlock = heldUnlock.release;
      heldUnlock = null;
      releaseUnlock();

      await assert.rejects(
        () => unlockPromise,
        /vault state changed during unlock; retry/,
        mode + " older epoch 1 unlock must reject when epoch 2 manifest already applied",
      );
      assert.equal(client.getUnlockedState().unlocked, false, mode + " vault must remain locked on epoch drift");
      assert.equal(client.getUnlockedGrants().length, 0, mode + " unlocked grants must remain empty");
      assert.equal(client.getManifest().vault.epoch, 2, mode + " cachedManifest must stay at epoch 2");
    }
  }

  // Genuine lock / clearSensitiveState still invalidates an in-flight loadManifest() and wipes all state.
  for (const clearMode of ["clearSensitiveState", "clientLock"]) {
    const { window, document, elements } = makeTemplateDOM();
    let holdNextManifest = false;
    let releaseHeldManifest = null;
    let permitSeq = 0;

    window.fetch = async (url, init) => {
      if (url === "/vault/v1/session") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            authenticated: true,
            subject: "user-lease-r4",
            csrf_token: "csrf-r4-" + clearMode,
            scopes: ["workit:read"],
          }),
        };
      }
      if (url === "/vault/v1/manifest") {
        const payload = buildManifestForVersion(1, 2);
        if (holdNextManifest) {
          holdNextManifest = false;
          await new Promise((resolve) => {
            releaseHeldManifest = resolve;
          });
        }
        return { ok: true, status: 200, json: async () => payload };
      }
      if (url === "/vault/v1/challenge") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            challenge_id: vault.encodeBase64URL(new Uint8Array(32).fill(1)),
            challenge: vault.encodeBase64URL(new Uint8Array(32).fill(2)),
            rp_id: "automagik.si",
          }),
        };
      }
      if (url === "/vault/v1/verify") {
        permitSeq += 1;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            permit_id: vault.encodeBase64URL(new Uint8Array(32).fill(100 + permitSeq)),
          }),
        };
      }
      if (url === "/vault/v1/unlock") {
        const body = JSON.parse(init.body);
        return {
          ok: true,
          status: 200,
          json: async () => buildUnlockResponse(Number(body.expected_epoch), Number(body.expected_revision)),
        };
      }
      throw new Error("unexpected fetch " + url);
    };
    window.navigator = {
      credentials: {
        get: async () => ({
          rawId: credBytes1.buffer,
          response: {
            clientDataJSON: vault.utf8Bytes("{}").buffer,
            authenticatorData: new Uint8Array(37).buffer,
            signature: new Uint8Array(64).buffer,
          },
          getClientExtensionResults: () => ({ prf: { results: { first: prfOut.buffer } } }),
        }),
      },
    };

    const shell = vault.createVaultShell({
      window,
      document,
      navigator: window.navigator,
      fetch: window.fetch,
      setTimeout: () => 1,
      clearTimeout: () => {},
    });
    const client = vault.createVaultClient(shell, { pinnedTrustSet: vault.getPinnedGuestTrustSet() });
    await shell.loadSession();
    const manifest = await client.loadManifest();
    await client.unlockWithPasskey({ manifest });
    assert.equal(client.getUnlockedState().unlocked, true);

    holdNextManifest = true;
    const inflightManifest = client.loadManifest();
    await waitForCondition(
      () => typeof releaseHeldManifest === "function",
      "in-flight loadManifest held before " + clearMode,
      elements,
    );

    if (clearMode === "clearSensitiveState") {
      shell.clearSensitiveState("manual-test-clear");
    } else {
      client.lock();
    }
    assert.equal(client.getUnlockedState().unlocked, false, clearMode + " must wipe unlocked state");
    assert.equal(client.getManifest(), null, clearMode + " must wipe cachedManifest");
    assert.equal(client.getUnlockedGrants().length, 0, clearMode + " must wipe unlocked grants");

    const release = releaseHeldManifest;
    releaseHeldManifest = null;
    release();

    await assert.rejects(() => inflightManifest, /vault operation cancelled after state clear/);
    assert.equal(
      client.getManifest(),
      null,
      "in-flight manifest completing after " + clearMode + " must not repopulate cache",
    );
    assert.equal(client.getUnlockedState().unlocked, false, "vault must remain locked after " + clearMode);
  }
});

test("Phase 2B-8: real vault.js IIFE renders textContent-only single-write approval preview, seals X-Wing guest frame, and clears on lock/pagehide", async () => {
  const { window, document, elements } = makeTemplateDOM();
  const code = readFileSync(bundlePath, "utf8");
  const nodeCrypto = await import("node:crypto");
  const vecs = JSON.parse(readFileSync(vectorsPath, "utf8"));
  const vCase = vecs.cases[1];
  const signerIdBytes = fromHex(vCase.signer_id_hex);
  const signerSeed = fromHex(vCase.signer_seed_hex);
  const pkcs8Prefix = Buffer.from("302e020100300506032b657004220420", "hex");
  const signerPriv = nodeCrypto.createPrivateKey({
    key: Buffer.concat([pkcs8Prefix, Buffer.from(signerSeed)]),
    format: "der",
    type: "pkcs8",
  });

  const credBytes = new Uint8Array(16).fill(0x51);
  const credId = vault.encodeBase64URL(credBytes);
  const prfInput = new Uint8Array(32).fill(0x52);
  const prfOut = new Uint8Array(32).fill(0x53);
  const vmk = new Uint8Array(32).fill(0x54);
  const salt = new Uint8Array(32).fill(0x55);
  const seedSalt = new Uint8Array(32).fill(0x56);
  const vaultIdBytes = new Uint8Array(16).fill(0x57);
  const grantIdBytes = new Uint8Array(16).fill(0x58);
  const kp = await vault.generateXWingKeyPair();
  const guestKP = await vault.generateXWingKeyPair();

  const nowSec = Math.floor(Date.now() / 1000);
  const vBytes = vault.buildVaultContextV({
    environment: "production",
    resourceURL: "https://workit.automagik.si",
    issuer: "https://id.automagik.si",
    subject: "user-lease-2b8",
    rpId: "automagik.si",
    vaultId: vaultIdBytes,
    epoch: 1n,
    vaultPublicKey: kp.publicKey,
  });
  const pkSlot = { kind: "passkey", slotId: credBytes, prfInput, salt, wrappedVMK: null };
  pkSlot.wrappedVMK = await vault.wrapVMK(vBytes, pkSlot, prfOut, vmk);
  const wrappedSeed = await vault.wrapSeed(vBytes, seedSalt, vmk, kp.seed);

  const account = "lease-write-ui@example.test";
  const signedGrant = await makePinnedSignedVaultGrant({
    environment: "production",
    resourceURL: "https://workit.automagik.si",
    issuer: "https://id.automagik.si",
    subject: "user-lease-2b8",
    vaultIdBytes,
    epoch: 1,
    grantIdBytes,
    generation: 1,
    provider: "google",
    account,
    recipientPk: kp.publicKey,
    issuedAt: nowSec - 60,
    expiresAt: nowSec + 86400,
    state: "current",
    revision: 1,
  });

  const op = "docs.documents.batchUpdate";
  const httpMethod = "POST";
  const target = "docs.googleapis.com/v1/documents/doc-2b8-1:batchUpdate";
  const fullURL = "https://" + target;
  const bodyObj = {
    requests: [{ insertText: { text: "<img src=x onerror=alert(1)><script>evil()</script>", location: { index: 1 } } }],
  };
  const bodyBytes = vault.utf8Bytes(JSON.stringify(bodyObj));
  const bodyShaBytes = vault.sha256Digest(bodyBytes);
  const bodyShaHex = toHex(bodyShaBytes);
  const targetShaHex = toHex(vault.sha256Digest(vault.utf8Bytes(httpMethod + " " + fullURL)));
  const previewFramed = vault.encodeFields(
    vault.utf8Bytes("workit/lease-write-preview/v1"),
    vault.utf8Bytes("google"),
    vault.utf8Bytes(account),
    vault.utf8Bytes(op),
    vault.utf8Bytes(httpMethod),
    vault.utf8Bytes(fullURL),
    bodyShaBytes,
  );
  const previewShaHex = toHex(vault.sha256Digest(previewFramed));

  const pairingRef = vault.encodeBase64URL(new Uint8Array(32).fill(0x59));
  const proposalDigestBytes = vault.sha256Digest(vault.utf8Bytes("write-lease-proposal-2b8"));
  const proposalDigest = vault.encodeBase64URL(proposalDigestBytes);
  const sid = vault.encodeBase64URL(new Uint8Array(16).fill(0x5a));
  const offerId = vault.encodeBase64URL(new Uint8Array(32).fill(0x5b));
  const bootId = new Uint8Array(16).fill(0x5c);
  const challenge = new Uint8Array(32).fill(0x5d);
  const deadline = nowSec + 600;
  const offerExpiry = nowSec + 55;

  const writeConstraints = {
    account,
    provider: "google",
    write_body_sha256: bodyShaHex,
    write_op: op,
    write_preview_sha256: previewShaHex,
    write_target_sha256: targetShaHex,
  };
  const writePreview = {
    op,
    http_method: httpMethod,
    url_template: "https://docs.googleapis.com/v1/documents/{documentId}:batchUpdate",
    target,
    params: { documentId: "doc-2b8-1" },
    body_bytes: bodyBytes.length,
    body_sha256: bodyShaHex,
    target_sha256: targetShaHex,
    preview_sha256: previewShaHex,
    canonical_body: JSON.stringify(bodyObj),
  };

  const qBytes = vault.marshalOperationProposal({
    action: "lease_approve",
    clientId: "broker-client-2b8",
    sid,
    allowedOps: [op],
    resourceConstraints: writeConstraints,
    maxCalls: 1n,
    deadline: BigInt(deadline),
    requestHash: proposalDigestBytes,
  });
  const tBytes = vault.marshalGuestOfferTranscript({
    bindingBytes: signedGrant.outerB,
    blobDigest: signedGrant.blobDigest,
    proposalBytes: qBytes,
    bootId,
    challenge,
    guestPublicKey: guestKP.publicKey,
    offerExpiry: BigInt(offerExpiry),
  });
  const offerMsg = vault.encodeFields(vault.utf8Bytes("workit/offer/v1"), tBytes);
  const offerSig = new Uint8Array(nodeCrypto.sign(null, Buffer.from(offerMsg), signerPriv));

  let permitSeq = 0;
  const approvePosts = [];
  let activeLeases = [];

  window.fetch = async (url, init) => {
    const method = (init && init.method) || "GET";
    if (url === "/vault/v1/session") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          authenticated: true,
          subject: "user-lease-2b8",
          csrf_token: "csrf-2b8",
          scopes: ["workit:read", "workit:write"],
        }),
      };
    }
    if (url === "/vault/v1/manifest") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          environment: "production",
          resource_url: "https://workit.automagik.si",
          issuer: "https://id.automagik.si",
          subject: "user-lease-2b8",
          rp_id: "automagik.si",
          has_vault: true,
          delegated_leases_enabled: true,
          vault: {
            vault_id: vault.encodeBase64URL(vaultIdBytes),
            epoch: 1,
            revision: 1,
            slots: [{ kind: "passkey", slot_id: credId, epoch: 1, prf_input: vault.encodeBase64URL(prfInput) }],
          },
          credentials: [{ credential_id: credId, active: true }],
          grants: [signedGrant.grantRow],
        }),
      };
    }
    if (url === "/vault/v1/challenge") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          challenge_id: vault.encodeBase64URL(new Uint8Array(32).fill(1)),
          challenge: vault.encodeBase64URL(new Uint8Array(32).fill(2)),
          rp_id: "automagik.si",
        }),
      };
    }
    if (url === "/vault/v1/verify") {
      permitSeq += 1;
      return {
        ok: true,
        status: 200,
        json: async () => ({
          permit_id: vault.encodeBase64URL(new Uint8Array(32).fill(40 + permitSeq)),
        }),
      };
    }
    if (url === "/vault/v1/unlock") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          vault_id: vault.encodeBase64URL(vaultIdBytes),
          epoch: 1,
          revision: 1,
          recipient_pk: vault.encodeBase64URL(kp.publicKey),
          seed_salt: vault.encodeBase64URL(seedSalt),
          wrapped_seed: vault.encodeBase64URL(wrappedSeed),
          slots: [
            {
              kind: "passkey",
              slot_id: credId,
              epoch: 1,
              prf_input: vault.encodeBase64URL(prfInput),
              salt: vault.encodeBase64URL(salt),
              wrapped_vmk: vault.encodeBase64URL(pkSlot.wrappedVMK),
            },
          ],
          grants: [signedGrant.grantRow],
        }),
      };
    }
    if (url === "/leases/v1/proposals/lookup" && method === "POST") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          pairing_ref: pairingRef,
          proposal_digest: proposalDigest,
          client_id: "broker-client-2b8",
          sid,
          provider: "google",
          account,
          allowed_ops: [op],
          resource_constraints: writeConstraints,
          requested_duration_s: 600,
          max_calls: 1,
          data_categories: ["Google Docs write (single approved mutation)"],
          disclosure_summary:
            "EXPLICIT ONE-WRITE APPROVAL ONLY: broker client broker-client-2b8 may execute at most 1 Google write call. App op constraints may be narrower than provider OAuth permissions.",
          write_preview: writePreview,
          expires_at: new Date((nowSec + 300) * 1000).toISOString(),
          max_expires_at: new Date(deadline * 1000).toISOString(),
          grant: signedGrant.grantRow,
        }),
      };
    }
    if (url === "/leases/v1/proposals/offer" && method === "POST") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          offer_id: offerId,
          grant_id: signedGrant.grantRow.grant_id,
          generation: 1,
          boot_id: vault.encodeBase64URL(bootId),
          challenge: vault.encodeBase64URL(challenge),
          guest_public_key: vault.encodeBase64URL(guestKP.publicKey),
          offer_expiry: offerExpiry,
          signer_id: vault.encodeBase64URL(signerIdBytes),
          offer_signature: vault.encodeBase64URL(offerSig),
          proposal: {
            action: "lease_approve",
            client_id: "broker-client-2b8",
            sid,
            allowed_ops: [op],
            resource_constraints: writeConstraints,
            max_calls: 1,
            deadline,
            request_hash: proposalDigest,
          },
        }),
      };
    }
    if (url === "/leases/v1/approve" && method === "POST") {
      const req = JSON.parse(init.body);
      approvePosts.push(req);
      activeLeases = [
        {
          lease_id: "lease-2b8-1",
          client_id: "broker-client-2b8",
          provider: "google",
          account,
          allowed_ops: [op],
          used_calls: 0,
          max_calls: 1,
          expires_at: new Date(deadline * 1000).toISOString(),
        },
      ];
      return { ok: true, status: 201, json: async () => activeLeases[0] };
    }
    if (url === "/leases/v1" && method === "GET") {
      return { ok: true, status: 200, json: async () => ({ leases: activeLeases }) };
    }
    throw new Error("unexpected fetch " + method + " " + url);
  };

  window.navigator = {
    credentials: {
      get: async () => ({
        rawId: credBytes.buffer,
        response: {
          clientDataJSON: vault.utf8Bytes("{}").buffer,
          authenticatorData: new Uint8Array(37).buffer,
          signature: new Uint8Array(64).buffer,
        },
        getClientExtensionResults: () => ({ prf: { results: { first: prfOut.buffer } } }),
      }),
    },
  };
  window.setTimeout = () => 1;
  window.clearTimeout = () => {};

  const sandbox = {
    window,
    document,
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
    URL,
    AbortController,
    setTimeout,
    clearTimeout,
  };
  vm.runInNewContext(code, sandbox);

  await waitForCondition(
    () => elements.get("vault-meta").textContent === "Vault epoch 1 (rev 1)",
    "initial bootstrap loaded",
    elements,
  );

  const refInput = elements.get("lease-pairing-ref-input");
  const summaryEl = elements.get("lease-proposal-summary");
  const confirmBox = elements.get("lease-approve-confirm");
  const statusEl = elements.get("vault-status");

  refInput.value = pairingRef;
  elements.get("lease-lookup-btn").click();
  await waitForCondition(
    () => summaryEl.textContent.includes("EXPLICIT SINGLE GOOGLE WRITE APPROVAL (max 1 call)"),
    "single-write proposal summary rendered",
    elements,
  );

  const text = summaryEl.textContent;
  assert.equal(text.includes("Compiled Op ID: " + op), true);
  assert.equal(text.includes("HTTP Method: POST"), true);
  assert.equal(text.includes("Exact Target: " + target), true);
  assert.equal(text.includes("Parameters: documentId=doc-2b8-1"), true);
  assert.equal(text.includes("Body Size: " + String(bodyBytes.length) + " bytes"), true);
  assert.equal(text.includes("Body SHA-256: " + bodyShaHex), true);
  assert.equal(text.includes("Target SHA-256: " + targetShaHex), true);
  assert.equal(text.includes("Preview SHA-256: " + previewShaHex), true);
  assert.equal(text.includes("Body (complete canonical JSON): " + JSON.stringify(bodyObj)), true);
  assert.equal(text.includes("<img src=x onerror=alert(1)><script>evil()</script>"), true, "XSS payload rendered literally via textContent only");
  assert.equal(text.includes("EXPLICIT ONE-WRITE APPROVAL ONLY"), true);

  confirmBox.checked = true;
  elements.get("lease-approve-btn").click();
  await waitForCondition(
    () => approvePosts.length === 1 && statusEl.textContent.includes("Delegated lease approved"),
    "single-write lease approved",
    elements,
  );

  const frameBytes = vault.decodeBase64URL(approvePosts[0].guest_frame);
  assert.equal(frameBytes.length, vault.FRAME_32_SIZE, "guest_frame must be 1191-byte X-Wing frame");
  const openedDek = await vault.openKey32(guestKP.seed, frameBytes, vault.PURPOSE_GUEST_USE, tBytes);
  assert.equal(toHex(openedDek), toHex(signedGrant.dek), "sealed guest-use frame must open to exact grant DEK under write Q");

  // Re-lookup write proposal, check confirm, then verify pagehide clears all write-preview DOM & input state.
  refInput.value = pairingRef;
  elements.get("lease-lookup-btn").click();
  await waitForCondition(
    () => summaryEl.textContent.includes("EXPLICIT SINGLE GOOGLE WRITE APPROVAL (max 1 call)"),
    "second write proposal summary rendered",
    elements,
  );
  confirmBox.checked = true;
  window.dispatch("pagehide");
  assert.equal(summaryEl.textContent, "", "pagehide must clear write proposal summary");
  assert.equal(refInput.value, "", "pagehide must clear pairing ref input");
  assert.equal(confirmBox.checked, false, "pagehide must uncheck confirm box");
  assert.equal(elements.get("lease-revoke-select").options.length, 0, "pagehide must clear revoke select");
});

test("Phase 2B-8: approveLeaseProposal fails closed BEFORE opening W on tampered write_preview, constraints, provider, max_calls, or offer", async () => {
  const { window, document } = makeTemplateDOM();
  const nodeCrypto = await import("node:crypto");
  const vecs = JSON.parse(readFileSync(vectorsPath, "utf8"));
  const vCase = vecs.cases[1];
  const signerIdBytes = fromHex(vCase.signer_id_hex);
  const signerSeed = fromHex(vCase.signer_seed_hex);
  const pkcs8Prefix = Buffer.from("302e020100300506032b657004220420", "hex");
  const signerPriv = nodeCrypto.createPrivateKey({
    key: Buffer.concat([pkcs8Prefix, Buffer.from(signerSeed)]),
    format: "der",
    type: "pkcs8",
  });

  const credBytes = new Uint8Array(16).fill(0x61);
  const credId = vault.encodeBase64URL(credBytes);
  const prfInput = new Uint8Array(32).fill(0x62);
  const prfOut = new Uint8Array(32).fill(0x63);
  const vmk = new Uint8Array(32).fill(0x64);
  const salt = new Uint8Array(32).fill(0x65);
  const seedSalt = new Uint8Array(32).fill(0x66);
  const vaultIdBytes = new Uint8Array(16).fill(0x67);
  const grantIdBytes = new Uint8Array(16).fill(0x68);
  const kp = await vault.generateXWingKeyPair();
  const guestKP = await vault.generateXWingKeyPair();

  const nowSec = Math.floor(Date.now() / 1000);
  const vBytes = vault.buildVaultContextV({
    environment: "production",
    resourceURL: "https://workit.automagik.si",
    issuer: "https://id.automagik.si",
    subject: "user-lease-2b8-neg",
    rpId: "automagik.si",
    vaultId: vaultIdBytes,
    epoch: 1n,
    vaultPublicKey: kp.publicKey,
  });
  const pkSlot = { kind: "passkey", slotId: credBytes, prfInput, salt, wrappedVMK: null };
  pkSlot.wrappedVMK = await vault.wrapVMK(vBytes, pkSlot, prfOut, vmk);
  const wrappedSeed = await vault.wrapSeed(vBytes, seedSalt, vmk, kp.seed);

  const account = "lease-write-neg@example.test";
  const signedGrant = await makePinnedSignedVaultGrant({
    environment: "production",
    resourceURL: "https://workit.automagik.si",
    issuer: "https://id.automagik.si",
    subject: "user-lease-2b8-neg",
    vaultIdBytes,
    epoch: 1,
    grantIdBytes,
    generation: 1,
    provider: "google",
    account,
    recipientPk: kp.publicKey,
    issuedAt: nowSec - 60,
    expiresAt: nowSec + 86400,
    state: "current",
    revision: 1,
  });

  const op = "docs.documents.create";
  const httpMethod = "POST";
  const target = "docs.googleapis.com/v1/documents";
  const fullURL = "https://" + target;
  const bodyBytes = vault.utf8Bytes(JSON.stringify({ title: "Immutable Title" }));
  const bodyShaBytes = vault.sha256Digest(bodyBytes);
  const bodyShaHex = toHex(bodyShaBytes);
  const targetShaHex = toHex(vault.sha256Digest(vault.utf8Bytes(httpMethod + " " + fullURL)));
  const previewShaHex = toHex(
    vault.sha256Digest(
      vault.encodeFields(
        vault.utf8Bytes("workit/lease-write-preview/v1"),
        vault.utf8Bytes("google"),
        vault.utf8Bytes(account),
        vault.utf8Bytes(op),
        vault.utf8Bytes(httpMethod),
        vault.utf8Bytes(fullURL),
        bodyShaBytes,
      ),
    ),
  );

  const pairingRef = vault.encodeBase64URL(new Uint8Array(32).fill(0x69));
  const proposalDigestBytes = vault.sha256Digest(vault.utf8Bytes("write-lease-neg-2b8"));
  const proposalDigest = vault.encodeBase64URL(proposalDigestBytes);
  const sid = vault.encodeBase64URL(new Uint8Array(16).fill(0x6a));
  const offerId = vault.encodeBase64URL(new Uint8Array(32).fill(0x6b));
  const bootId = new Uint8Array(16).fill(0x6c);
  const challenge = new Uint8Array(32).fill(0x6d);
  const deadline = nowSec + 600;
  const offerExpiry = nowSec + 55;

  const baseWriteConstraints = {
    account,
    provider: "google",
    write_body_sha256: bodyShaHex,
    write_op: op,
    write_preview_sha256: previewShaHex,
    write_target_sha256: targetShaHex,
  };
  const baseWritePreview = {
    op,
    http_method: httpMethod,
    url_template: "https://docs.googleapis.com/v1/documents",
    target,
    params: {},
    body_bytes: bodyBytes.length,
    body_sha256: bodyShaHex,
    target_sha256: targetShaHex,
    preview_sha256: previewShaHex,
    canonical_body: '{"title":"Immutable Title"}',
  };

  function makeReviewedProposal(overrides = {}) {
    return Object.assign(
      {
        pairing_ref: pairingRef,
        proposal_digest: proposalDigest,
        client_id: "broker-client-2b8-neg",
        sid,
        provider: "google",
        account,
        allowed_ops: [op],
        resource_constraints: Object.assign({}, baseWriteConstraints),
        requested_duration_s: 600,
        max_calls: 1,
        data_categories: ["Google Docs write"],
        disclosure_summary: "EXPLICIT ONE-WRITE APPROVAL ONLY",
        write_preview: Object.assign({}, baseWritePreview),
        expires_at: new Date((nowSec + 300) * 1000).toISOString(),
        max_expires_at: new Date(deadline * 1000).toISOString(),
        grant: signedGrant.grantRow,
      },
      overrides,
    );
  }

  function buildSignedOffer(offerProposalOverrides) {
    const p = Object.assign(
      {
        action: "lease_approve",
        client_id: "broker-client-2b8-neg",
        sid,
        allowed_ops: [op],
        resource_constraints: Object.assign({}, baseWriteConstraints),
        max_calls: 1,
        deadline,
        request_hash: proposalDigest,
      },
      offerProposalOverrides,
    );
    const qBytes = vault.marshalOperationProposal({
      action: p.action,
      clientId: p.client_id,
      sid: p.sid,
      allowedOps: p.allowed_ops,
      resourceConstraints: p.resource_constraints,
      maxCalls: BigInt(p.max_calls),
      deadline: BigInt(p.deadline),
      requestHash: proposalDigestBytes,
    });
    const tBytes = vault.marshalGuestOfferTranscript({
      bindingBytes: signedGrant.outerB,
      blobDigest: signedGrant.blobDigest,
      proposalBytes: qBytes,
      bootId,
      challenge,
      guestPublicKey: guestKP.publicKey,
      offerExpiry: BigInt(offerExpiry),
    });
    const offerMsg = vault.encodeFields(vault.utf8Bytes("workit/offer/v1"), tBytes);
    const offerSig = new Uint8Array(nodeCrypto.sign(null, Buffer.from(offerMsg), signerPriv));
    return {
      offer_id: offerId,
      grant_id: signedGrant.grantRow.grant_id,
      generation: 1,
      boot_id: vault.encodeBase64URL(bootId),
      challenge: vault.encodeBase64URL(challenge),
      guest_public_key: vault.encodeBase64URL(guestKP.publicKey),
      offer_expiry: offerExpiry,
      signer_id: vault.encodeBase64URL(signerIdBytes),
      offer_signature: vault.encodeBase64URL(offerSig),
      proposal: p,
    };
  }

  let ceremonyCount = 0;
  let offerCount = 0;
  let approveCount = 0;
  let permitSeq = 0;
  let currentOfferPayload = null;

  const shell = vault.createVaultShell({
    window,
    document,
    setTimeout: () => 1,
    clearTimeout: () => {},
    navigator: {
      credentials: {
        get: async () => {
          ceremonyCount += 1;
          return {
            rawId: credBytes.buffer,
            response: {
              clientDataJSON: vault.utf8Bytes("{}").buffer,
              authenticatorData: new Uint8Array(37).buffer,
              signature: new Uint8Array(64).buffer,
            },
            getClientExtensionResults: () => ({ prf: { results: { first: prfOut.buffer } } }),
          };
        },
      },
    },
    fetch: async (url, init) => {
      const method = (init && init.method) || "GET";
      if (url === "/vault/v1/session") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            authenticated: true,
            subject: "user-lease-2b8-neg",
            csrf_token: "csrf-2b8-neg",
            scopes: ["workit:read", "workit:write"],
          }),
        };
      }
      if (url === "/vault/v1/manifest") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            environment: "production",
            resource_url: "https://workit.automagik.si",
            issuer: "https://id.automagik.si",
            subject: "user-lease-2b8-neg",
            rp_id: "automagik.si",
            has_vault: true,
            delegated_leases_enabled: true,
            vault: {
              vault_id: vault.encodeBase64URL(vaultIdBytes),
              epoch: 1,
              revision: 1,
              slots: [{ kind: "passkey", slot_id: credId, epoch: 1, prf_input: vault.encodeBase64URL(prfInput) }],
            },
            credentials: [{ credential_id: credId, active: true }],
            grants: [signedGrant.grantRow],
          }),
        };
      }
      if (url === "/vault/v1/challenge") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            challenge_id: vault.encodeBase64URL(new Uint8Array(32).fill(3)),
            challenge: vault.encodeBase64URL(new Uint8Array(32).fill(4)),
            rp_id: "automagik.si",
          }),
        };
      }
      if (url === "/vault/v1/verify") {
        permitSeq += 1;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            permit_id: vault.encodeBase64URL(new Uint8Array(32).fill(60 + permitSeq)),
          }),
        };
      }
      if (url === "/vault/v1/unlock") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            vault_id: vault.encodeBase64URL(vaultIdBytes),
            epoch: 1,
            revision: 1,
            recipient_pk: vault.encodeBase64URL(kp.publicKey),
            seed_salt: vault.encodeBase64URL(seedSalt),
            wrapped_seed: vault.encodeBase64URL(wrappedSeed),
            slots: [
              {
                kind: "passkey",
                slot_id: credId,
                epoch: 1,
                prf_input: vault.encodeBase64URL(prfInput),
                salt: vault.encodeBase64URL(salt),
                wrapped_vmk: vault.encodeBase64URL(pkSlot.wrappedVMK),
              },
            ],
            grants: [signedGrant.grantRow],
          }),
        };
      }
      if (url === "/leases/v1/proposals/offer" && method === "POST") {
        offerCount += 1;
        return { ok: true, status: 200, json: async () => currentOfferPayload };
      }
      if (url === "/leases/v1/approve" && method === "POST") {
        approveCount += 1;
        return { ok: true, status: 201, json: async () => ({}) };
      }
      throw new Error("unexpected fetch " + method + " " + url);
    },
  });

  const client = vault.createVaultClient(shell);
  await shell.loadSession();
  const manifest = await client.loadManifest();
  await client.unlockWithPasskey({ manifest });
  const unlockedGrant = client.getUnlockedGrants()[0];

  const baselineCeremonies = ceremonyCount;
  const fakeHash = "a".repeat(64);

  const preOpenCases = [
    {
      name: "tampered target URL vs target_sha256",
      proposal: makeReviewedProposal({
        write_preview: Object.assign({}, baseWritePreview, { target: "docs.googleapis.com/v1/documents/evil" }),
      }),
      errRe: /target does not match target_sha256/,
    },
    {
      name: "tampered body_sha256 breaks canonical_body check",
      proposal: makeReviewedProposal({
        write_preview: Object.assign({}, baseWritePreview, { body_sha256: fakeHash }),
        resource_constraints: Object.assign({}, baseWriteConstraints, { write_body_sha256: fakeHash }),
      }),
      errRe: /canonical_body does not match body_sha256/,
    },
    {
      name: "tampered preview_sha256 matching constraints still fails preview recomputation",
      proposal: makeReviewedProposal({
        write_preview: Object.assign({}, baseWritePreview, { preview_sha256: fakeHash }),
        resource_constraints: Object.assign({}, baseWriteConstraints, { write_preview_sha256: fakeHash }),
      }),
      errRe: /does not match preview_sha256/,
    },
    {
      name: "tampered preview_sha256 vs resource_constraints",
      proposal: makeReviewedProposal({
        write_preview: Object.assign({}, baseWritePreview, { preview_sha256: fakeHash }),
      }),
      errRe: /do not match reviewed write_\* resource_constraints/,
    },
    {
      name: "max_calls != 1",
      proposal: makeReviewedProposal({ max_calls: 2 }),
      errRe: /max_calls === 1/,
    },
    {
      name: "non-google provider m365",
      proposal: makeReviewedProposal({
        provider: "m365",
        resource_constraints: Object.assign({}, baseWriteConstraints, { provider: "m365" }),
      }),
      errRe: /google provider only/,
    },
    {
      name: "write_preview without write_* constraints",
      proposal: makeReviewedProposal({
        resource_constraints: { account, provider: "google" },
      }),
      errRe: /mismatch between write_preview and write_\* resource_constraints/,
    },
    {
      name: "write_* constraints without write_preview",
      proposal: makeReviewedProposal({ write_preview: undefined }),
      errRe: /mismatch between write_preview and write_\* resource_constraints/,
    },
    {
      name: "extra read constraint mixed into write proposal",
      proposal: makeReviewedProposal({
        resource_constraints: Object.assign({}, baseWriteConstraints, { label: "INBOX" }),
      }),
      errRe: /exact write binding keys only/,
    },
  ];

  for (const tc of preOpenCases) {
    await assert.rejects(
      () => client.approveLeaseProposal({ manifest, proposal: tc.proposal, grant: unlockedGrant }),
      tc.errRe,
      tc.name,
    );
  }
  assert.equal(ceremonyCount, baselineCeremonies, "all pre-open failures must run ZERO WebAuthn ceremonies");
  assert.equal(offerCount, 0, "all pre-open failures must send ZERO /leases/v1/proposals/offer calls");
  assert.equal(approveCount, 0, "all pre-open failures must send ZERO /leases/v1/approve calls");

  // Post-offer tampering by compromised server MUST fail before opening W or calling /leases/v1/approve.
  const validReviewed = makeReviewedProposal();
  currentOfferPayload = buildSignedOffer({ max_calls: 2 });
  await assert.rejects(
    () => client.approveLeaseProposal({ manifest, proposal: validReviewed, grant: unlockedGrant }),
    /does not match the reviewed immutable proposal/,
  );

  currentOfferPayload = buildSignedOffer({
    resource_constraints: Object.assign({}, baseWriteConstraints, { write_body_sha256: fakeHash }),
  });
  await assert.rejects(
    () => client.approveLeaseProposal({ manifest, proposal: validReviewed, grant: unlockedGrant }),
    /resource_constraints mismatch/,
  );

  currentOfferPayload = buildSignedOffer({
    allowed_ops: ["tasks.tasks.insert"],
  });
  await assert.rejects(
    () => client.approveLeaseProposal({ manifest, proposal: validReviewed, grant: unlockedGrant }),
    /allowed_ops mismatch/,
  );
  assert.equal(approveCount, 0, "post-offer tampering must send ZERO /leases/v1/approve calls");
});

test("Phase 2B-8 R1: Go-parity 2079-byte Sheets multi-row fixture renders untruncated and all display tampering fails closed before W", async () => {
  const { window, document, elements } = makeTemplateDOM();
  const code = readFileSync(bundlePath, "utf8");
  const nodeCrypto = await import("node:crypto");
  const vecs = JSON.parse(readFileSync(vectorsPath, "utf8"));
  const vCase = vecs.cases[1];
  const signerIdBytes = fromHex(vCase.signer_id_hex);
  const signerSeed = fromHex(vCase.signer_seed_hex);
  const pkcs8Prefix = Buffer.from("302e020100300506032b657004220420", "hex");
  const signerPriv = nodeCrypto.createPrivateKey({
    key: Buffer.concat([pkcs8Prefix, Buffer.from(signerSeed)]),
    format: "der",
    type: "pkcs8",
  });

  const nowSec = Math.floor(Date.now() / 1000);
  const vaultIdBytes = new Uint8Array(16).fill(0x71);
  const grantIdBytes = new Uint8Array(16).fill(0x72);
  const credBytes = new Uint8Array(16).fill(0x73);
  const credId = vault.encodeBase64URL(credBytes);
  const prfInput = new Uint8Array(32).fill(0x74);
  const prfOut = new Uint8Array(32).fill(0x75);
  const salt = new Uint8Array(32).fill(0x76);
  const seedSalt = new Uint8Array(32).fill(0x77);
  const vmk = new Uint8Array(32).fill(0x78);

  const kp = await vault.generateXWingKeyPair();
  const guestKP = await vault.generateXWingKeyPair();
  const vBytes = vault.buildVaultContextV({
    environment: "production",
    resourceURL: "https://workit.automagik.si",
    issuer: "https://id.automagik.si",
    subject: "user-lease-2b8-r1",
    rpId: "automagik.si",
    vaultId: vaultIdBytes,
    epoch: 1n,
    vaultPublicKey: kp.publicKey,
  });
  const pkSlot = { kind: "passkey", slotId: credBytes, prfInput, salt, wrappedVMK: null };
  pkSlot.wrappedVMK = await vault.wrapVMK(vBytes, pkSlot, prfOut, vmk);
  const wrappedSeed = await vault.wrapSeed(vBytes, seedSalt, vmk, kp.seed);

  const account = "lease-write-r1@example.test";
  const signedGrant = await makePinnedSignedVaultGrant({
    environment: "production",
    resourceURL: "https://workit.automagik.si",
    issuer: "https://id.automagik.si",
    subject: "user-lease-2b8-r1",
    vaultIdBytes,
    epoch: 1,
    grantIdBytes,
    generation: 1,
    provider: "google",
    account,
    recipientPk: kp.publicKey,
    issuedAt: nowSec - 60,
    expiresAt: nowSec + 86400,
    state: "current",
    revision: 1,
  });

  const op = "sheets.spreadsheets.values.update";
  const httpMethod = "PUT";
  const urlTemplate = "https://sheets.googleapis.com/v4/spreadsheets/{spreadsheetId}/values/{range}";
  const params = {
    spreadsheetId: "sheet-r1-01",
    range: "Sheet1!A1:A2",
    valueInputOption: "RAW",
  };
  // Exact Go url.PathEscape("Sheet1!A1:A2") === "Sheet1%21A1:A2" and url.Values.Encode() === "valueInputOption=RAW".
  const target = "sheets.googleapis.com/v4/spreadsheets/sheet-r1-01/values/Sheet1%21A1:A2?valueInputOption=RAW";
  const fullURL = "https://" + target;
  const deadline = nowSec + 600;
  const offerExpiry = nowSec + 55;
  const bootId = new Uint8Array(16).fill(0x7c);
  const challenge = new Uint8Array(32).fill(0x7d);

  function buildSheetsFixture(month, fillByte) {
    const bodyStr = JSON.stringify({ values: [["q".repeat(2050)], [month]] });
    const bodyBytes = vault.utf8Bytes(bodyStr);
    assert.equal(bodyBytes.length, 2079, "2079-byte multi-row Sheets fixture must be exact");
    const bodyShaBytes = vault.sha256Digest(bodyBytes);
    const bodyShaHex = toHex(bodyShaBytes);
    const targetShaHex = toHex(vault.sha256Digest(vault.utf8Bytes(httpMethod + " " + fullURL)));
    const previewShaHex = toHex(
      vault.sha256Digest(
        vault.encodeFields(
          vault.utf8Bytes("workit/lease-write-preview/v1"),
          vault.utf8Bytes("google"),
          vault.utf8Bytes(account),
          vault.utf8Bytes(op),
          vault.utf8Bytes(httpMethod),
          vault.utf8Bytes(fullURL),
          bodyShaBytes,
        ),
      ),
    );
    const pairingRef = vault.encodeBase64URL(new Uint8Array(32).fill(fillByte));
    const proposalDigestBytes = vault.sha256Digest(vault.utf8Bytes("sheets-r1-" + month));
    const proposalDigest = vault.encodeBase64URL(proposalDigestBytes);
    const sid = vault.encodeBase64URL(new Uint8Array(16).fill(fillByte + 1));
    const offerId = vault.encodeBase64URL(new Uint8Array(32).fill(fillByte + 2));
    const constraints = {
      account,
      provider: "google",
      write_body_sha256: bodyShaHex,
      write_op: op,
      write_preview_sha256: previewShaHex,
      write_target_sha256: targetShaHex,
    };
    const writePreview = {
      op,
      http_method: httpMethod,
      url_template: urlTemplate,
      target,
      params: Object.assign({}, params),
      body_bytes: bodyBytes.length,
      body_sha256: bodyShaHex,
      target_sha256: targetShaHex,
      preview_sha256: previewShaHex,
      canonical_body: bodyStr,
    };
    const proposal = {
      pairing_ref: pairingRef,
      proposal_digest: proposalDigest,
      client_id: "broker-client-r1-" + month,
      sid,
      provider: "google",
      account,
      allowed_ops: [op],
      resource_constraints: constraints,
      requested_duration_s: 600,
      max_calls: 1,
      data_categories: ["Explicit single Google Workspace write: " + op + " (PUT)"],
      disclosure_summary: "Explicit one-write approval only (max 1 call). App op constraints may be narrower than provider OAuth permissions.",
      write_preview: writePreview,
      expires_at: new Date((nowSec + 300) * 1000).toISOString(),
      max_expires_at: new Date(deadline * 1000).toISOString(),
      grant: signedGrant.grantRow,
    };
    const qBytes = vault.marshalOperationProposal({
      action: "lease_approve",
      clientId: proposal.client_id,
      sid,
      allowedOps: [op],
      resourceConstraints: constraints,
      maxCalls: 1n,
      deadline: BigInt(deadline),
      requestHash: proposalDigestBytes,
    });
    const tBytes = vault.marshalGuestOfferTranscript({
      bindingBytes: signedGrant.outerB,
      blobDigest: signedGrant.blobDigest,
      proposalBytes: qBytes,
      bootId,
      challenge,
      guestPublicKey: guestKP.publicKey,
      offerExpiry: BigInt(offerExpiry),
    });
    const offerMsg = vault.encodeFields(vault.utf8Bytes("workit/offer/v1"), tBytes);
    const offerSig = new Uint8Array(nodeCrypto.sign(null, Buffer.from(offerMsg), signerPriv));
    const offer = {
      offer_id: offerId,
      grant_id: signedGrant.grantRow.grant_id,
      generation: 1,
      boot_id: vault.encodeBase64URL(bootId),
      challenge: vault.encodeBase64URL(challenge),
      guest_public_key: vault.encodeBase64URL(guestKP.publicKey),
      offer_expiry: offerExpiry,
      signer_id: vault.encodeBase64URL(signerIdBytes),
      offer_signature: vault.encodeBase64URL(offerSig),
      proposal: {
        action: "lease_approve",
        client_id: proposal.client_id,
        sid,
        allowed_ops: [op],
        resource_constraints: constraints,
        max_calls: 1,
        deadline,
        request_hash: proposalDigest,
      },
    };
    return { pairingRef, proposal, offer, tBytes, bodyStr, bodyShaHex, previewShaHex };
  }

  const jan = buildSheetsFixture("January", 0x81);
  const oct = buildSheetsFixture("October", 0x91);
  assert.notEqual(jan.bodyShaHex, oct.bodyShaHex);
  assert.notEqual(jan.previewShaHex, oct.previewShaHex);

  const badLookupRef = vault.encodeBase64URL(new Uint8Array(32).fill(0xa1));
  const badLookupProposal = Object.assign({}, jan.proposal, {
    pairing_ref: badLookupRef,
    write_preview: Object.assign({}, jan.proposal.write_preview, {
      canonical_body: oct.bodyStr, // 1-row mismatch against jan's body_sha256!
    }),
  });

  const proposalsByRef = new Map([
    [jan.pairingRef, jan.proposal],
    [oct.pairingRef, oct.proposal],
    [badLookupRef, badLookupProposal],
  ]);
  const offersByRef = new Map([
    [jan.pairingRef, jan.offer],
    [oct.pairingRef, oct.offer],
  ]);

  let permitSeq = 0;
  let iifeCeremonies = 0;
  let iifeOffers = 0;
  const iifeApproves = [];

  window.fetch = async (url, init) => {
    const method = (init && init.method) || "GET";
    if (url === "/vault/v1/session") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          authenticated: true,
          subject: "user-lease-2b8-r1",
          csrf_token: "csrf-2b8-r1",
          scopes: ["workit:read", "workit:write"],
        }),
      };
    }
    if (url === "/vault/v1/manifest") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          environment: "production",
          resource_url: "https://workit.automagik.si",
          issuer: "https://id.automagik.si",
          subject: "user-lease-2b8-r1",
          rp_id: "automagik.si",
          has_vault: true,
          delegated_leases_enabled: true,
          vault: {
            vault_id: vault.encodeBase64URL(vaultIdBytes),
            epoch: 1,
            revision: 1,
            slots: [{ kind: "passkey", slot_id: credId, epoch: 1, prf_input: vault.encodeBase64URL(prfInput) }],
          },
          credentials: [{ credential_id: credId, active: true }],
          grants: [signedGrant.grantRow],
        }),
      };
    }
    if (url === "/vault/v1/challenge") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          challenge_id: vault.encodeBase64URL(new Uint8Array(32).fill(5)),
          challenge: vault.encodeBase64URL(new Uint8Array(32).fill(6)),
          rp_id: "automagik.si",
        }),
      };
    }
    if (url === "/vault/v1/verify") {
      permitSeq += 1;
      return {
        ok: true,
        status: 200,
        json: async () => ({
          permit_id: vault.encodeBase64URL(new Uint8Array(32).fill(80 + permitSeq)),
        }),
      };
    }
    if (url === "/vault/v1/unlock") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          vault_id: vault.encodeBase64URL(vaultIdBytes),
          epoch: 1,
          revision: 1,
          recipient_pk: vault.encodeBase64URL(kp.publicKey),
          seed_salt: vault.encodeBase64URL(seedSalt),
          wrapped_seed: vault.encodeBase64URL(wrappedSeed),
          slots: [
            {
              kind: "passkey",
              slot_id: credId,
              epoch: 1,
              prf_input: vault.encodeBase64URL(prfInput),
              salt: vault.encodeBase64URL(salt),
              wrapped_vmk: vault.encodeBase64URL(pkSlot.wrappedVMK),
            },
          ],
          grants: [signedGrant.grantRow],
        }),
      };
    }
    if (url === "/leases/v1/proposals/lookup" && method === "POST") {
      const req = JSON.parse(init.body);
      const found = proposalsByRef.get(req.pairing_ref);
      return { ok: true, status: 200, json: async () => found };
    }
    if (url === "/leases/v1/proposals/offer" && method === "POST") {
      iifeOffers += 1;
      const req = JSON.parse(init.body);
      return { ok: true, status: 200, json: async () => offersByRef.get(req.pairing_ref) };
    }
    if (url === "/leases/v1/approve" && method === "POST") {
      const req = JSON.parse(init.body);
      iifeApproves.push(req);
      return { ok: true, status: 201, json: async () => ({ lease_id: "lease-r1-" + String(iifeApproves.length) }) };
    }
    if (url === "/leases/v1" && method === "GET") {
      return { ok: true, status: 200, json: async () => ({ leases: [] }) };
    }
    throw new Error("unexpected fetch " + method + " " + url);
  };
  window.navigator = {
    credentials: {
      get: async () => {
        iifeCeremonies += 1;
        return {
          rawId: credBytes.buffer,
          response: {
            clientDataJSON: vault.utf8Bytes("{}").buffer,
            authenticatorData: new Uint8Array(37).buffer,
            signature: new Uint8Array(64).buffer,
          },
          getClientExtensionResults: () => ({ prf: { results: { first: prfOut.buffer } } }),
        };
      },
    },
  };
  window.setTimeout = () => 1;
  window.clearTimeout = () => {};

  const sandbox = {
    window,
    document,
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
    URL,
    AbortController,
    setTimeout,
    clearTimeout,
  };
  vm.runInNewContext(code, sandbox);

  await waitForCondition(
    () => elements.get("vault-meta").textContent === "Vault epoch 1 (rev 1)",
    "R1 bootstrap loaded",
    elements,
  );

  const refInput = elements.get("lease-pairing-ref-input");
  const summaryEl = elements.get("lease-proposal-summary");
  const confirmBox = elements.get("lease-approve-confirm");
  const errorEl = elements.get("vault-error");

  // 1. Lookup January -> complete untruncated 2,079-byte body including "January" MUST be visible!
  refInput.value = jan.pairingRef;
  elements.get("lease-lookup-btn").click();
  await waitForCondition(
    () => summaryEl.textContent.includes('"January"'),
    "January untruncated body rendered",
    elements,
  );
  assert.equal(summaryEl.textContent.includes("Body Size: 2079 bytes"), true);
  assert.equal(summaryEl.textContent.includes("Body (complete canonical JSON): " + jan.bodyStr), true);
  assert.equal(summaryEl.textContent.includes('"October"'), false);

  // Approve January and verify distinct guest frame opens under January Q.
  confirmBox.checked = true;
  elements.get("lease-approve-btn").click();
  await waitForCondition(() => iifeApproves.length === 1, "January lease approved", elements);
  const janDek = await vault.openKey32(
    guestKP.seed,
    vault.decodeBase64URL(iifeApproves[0].guest_frame),
    vault.PURPOSE_GUEST_USE,
    jan.tBytes,
  );
  assert.equal(toHex(janDek), toHex(signedGrant.dek));

  // 2. Lookup October -> complete untruncated 2,079-byte body including "October" MUST be visible!
  refInput.value = oct.pairingRef;
  elements.get("lease-lookup-btn").click();
  await waitForCondition(
    () => summaryEl.textContent.includes('"October"'),
    "October untruncated body rendered",
    elements,
  );
  assert.equal(summaryEl.textContent.includes("Body Size: 2079 bytes"), true);
  assert.equal(summaryEl.textContent.includes("Body (complete canonical JSON): " + oct.bodyStr), true);
  assert.equal(summaryEl.textContent.includes('"January"'), false);

  confirmBox.checked = true;
  elements.get("lease-approve-btn").click();
  await waitForCondition(() => iifeApproves.length === 2, "October lease approved", elements);
  const octDek = await vault.openKey32(
    guestKP.seed,
    vault.decodeBase64URL(iifeApproves[1].guest_frame),
    vault.PURPOSE_GUEST_USE,
    oct.tBytes,
  );
  assert.equal(toHex(octDek), toHex(signedGrant.dek));

  // 3. Lookup-time rejection in real vault.js IIFE when server returns inconsistent write_preview!
  const ceremoniesBeforeBadLookup = iifeCeremonies;
  const offersBeforeBadLookup = iifeOffers;
  const approvesBeforeBadLookup = iifeApproves.length;
  refInput.value = badLookupRef;
  elements.get("lease-lookup-btn").click();
  await waitForCondition(
    () => errorEl.textContent.includes("canonical_body does not match body_sha256"),
    "inconsistent write_preview rejected at lookup time",
    elements,
  );
  assert.equal(summaryEl.textContent, "", "rejected lookup must leave proposal summary empty");
  assert.equal(confirmBox.checked, false, "rejected lookup must leave confirm unchecked");
  // Even if someone forces confirm checked and clicks approve, displayedLeaseProposal is null -> 0 ceremonies/POSTs!
  confirmBox.checked = true;
  elements.get("lease-approve-btn").click();
  await waitForCondition(
    () => errorEl.textContent.includes("look up a valid lease pairing reference before approving"),
    "approve refused after rejected lookup",
    elements,
  );
  assert.equal(iifeCeremonies, ceremoniesBeforeBadLookup);
  assert.equal(iifeOffers, offersBeforeBadLookup);
  assert.equal(iifeApproves.length, approvesBeforeBadLookup);

  // 4. Exhaustive pre-open display-consistency checks via createVaultClient (0 ceremonies, 0 offers, 0 approves).
  let directCeremonies = 0;
  let directOffers = 0;
  let directApproves = 0;
  const directShell = vault.createVaultShell({
    window: makeTemplateDOM().window,
    document: makeTemplateDOM().document,
    setTimeout: () => 1,
    clearTimeout: () => {},
    navigator: {
      credentials: {
        get: async () => {
          directCeremonies += 1;
          return {
            rawId: credBytes.buffer,
            response: {
              clientDataJSON: vault.utf8Bytes("{}").buffer,
              authenticatorData: new Uint8Array(37).buffer,
              signature: new Uint8Array(64).buffer,
            },
            getClientExtensionResults: () => ({ prf: { results: { first: prfOut.buffer } } }),
          };
        },
      },
    },
    fetch: async (url, init) => {
      const method = (init && init.method) || "GET";
      if (url === "/leases/v1/proposals/offer" && method === "POST") {
        directOffers += 1;
        throw new Error("offer must not be called");
      }
      if (url === "/leases/v1/approve" && method === "POST") {
        directApproves += 1;
        throw new Error("approve must not be called");
      }
      return window.fetch(url, init);
    },
  });
  const directClient = vault.createVaultClient(directShell);
  await directShell.loadSession();
  const directManifest = await directClient.loadManifest();
  await directClient.unlockWithPasskey({ manifest: directManifest });
  const directGrant = directClient.getUnlockedGrants()[0];
  const baseDirectCeremonies = directCeremonies;

  // Build an oversized (65,537-byte) self-consistent proposal to verify the 64 KiB cap is enforced client-side too.
  const overBodyStr = JSON.stringify({ values: [["x".repeat(65537 - 17)]] });
  const overBodyBytes = vault.utf8Bytes(overBodyStr);
  assert.equal(overBodyBytes.length, 65537);
  const overBodyShaBytes = vault.sha256Digest(overBodyBytes);
  const overBodyShaHex = toHex(overBodyShaBytes);
  const overPreviewShaHex = toHex(
    vault.sha256Digest(
      vault.encodeFields(
        vault.utf8Bytes("workit/lease-write-preview/v1"),
        vault.utf8Bytes("google"),
        vault.utf8Bytes(account),
        vault.utf8Bytes(op),
        vault.utf8Bytes(httpMethod),
        vault.utf8Bytes(fullURL),
        overBodyShaBytes,
      ),
    ),
  );

  const protoPollutedParams = JSON.parse(
    '{"spreadsheetId":"sheet-r1-01","range":"Sheet1!A1:A2","valueInputOption":"RAW","__proto__":"evil"}',
  );

  const tamperCases = [
    {
      name: "1-byte altered canonical_body",
      proposal: Object.assign({}, jan.proposal, {
        write_preview: Object.assign({}, jan.proposal.write_preview, {
          canonical_body: jan.bodyStr.replace("January", "Januarz"),
        }),
      }),
      errRe: /canonical_body does not match body_sha256/,
    },
    {
      name: "off-by-1 body_bytes",
      proposal: Object.assign({}, jan.proposal, {
        write_preview: Object.assign({}, jan.proposal.write_preview, {
          body_bytes: 2078,
        }),
      }),
      errRe: /body_bytes does not match canonical_body UTF-8 byte length/,
    },
    {
      name: "forged path param spreadsheetId",
      proposal: Object.assign({}, jan.proposal, {
        write_preview: Object.assign({}, jan.proposal.write_preview, {
          params: Object.assign({}, params, { spreadsheetId: "sheet-forged" }),
        }),
      }),
      errRe: /url_template and params do not reconstruct target/,
    },
    {
      name: "forged query param valueInputOption",
      proposal: Object.assign({}, jan.proposal, {
        write_preview: Object.assign({}, jan.proposal.write_preview, {
          params: Object.assign({}, params, { valueInputOption: "USER_ENTERED" }),
        }),
      }),
      errRe: /url_template and params do not reconstruct target/,
    },
    {
      name: "extra unexpected param",
      proposal: Object.assign({}, jan.proposal, {
        write_preview: Object.assign({}, jan.proposal.write_preview, {
          params: Object.assign({}, params, { extraParam: "1" }),
        }),
      }),
      errRe: /url_template and params do not reconstruct target/,
    },
    {
      name: "missing required path param",
      proposal: Object.assign({}, jan.proposal, {
        write_preview: Object.assign({}, jan.proposal.write_preview, {
          params: { spreadsheetId: "sheet-r1-01", valueInputOption: "RAW" },
        }),
      }),
      errRe: /missing required path parameter/,
    },
    {
      name: "prototype pollution key in params",
      proposal: Object.assign({}, jan.proposal, {
        write_preview: Object.assign({}, jan.proposal.write_preview, {
          params: protoPollutedParams,
        }),
      }),
      errRe: /params contains disallowed key/,
    },
    {
      name: "non-string param value",
      proposal: Object.assign({}, jan.proposal, {
        write_preview: Object.assign({}, jan.proposal.write_preview, {
          params: Object.assign({}, params, { valueInputOption: 123 }),
        }),
      }),
      errRe: /params values must be non-empty strings/,
    },
    {
      name: "altered url_template",
      proposal: Object.assign({}, jan.proposal, {
        write_preview: Object.assign({}, jan.proposal.write_preview, {
          url_template: "https://sheets.googleapis.com/v4/spreadsheets/{spreadsheetId}/other/{range}",
        }),
      }),
      errRe: /url_template and params do not reconstruct target/,
    },
    {
      name: "oversized 65,537-byte canonical_body",
      proposal: Object.assign({}, jan.proposal, {
        resource_constraints: Object.assign({}, jan.proposal.resource_constraints, {
          write_body_sha256: overBodyShaHex,
          write_preview_sha256: overPreviewShaHex,
        }),
        write_preview: Object.assign({}, jan.proposal.write_preview, {
          canonical_body: overBodyStr,
          body_bytes: overBodyBytes.length,
          body_sha256: overBodyShaHex,
          preview_sha256: overPreviewShaHex,
        }),
      }),
      errRe: /canonical_body exceeds 64 KiB/,
    },
  ];

  for (const tc of tamperCases) {
    await assert.rejects(() => directClient.validateLeaseProposalPreview(tc.proposal), tc.errRe, "lookup validate: " + tc.name);
    await assert.rejects(
      () => directClient.approveLeaseProposal({ manifest: directManifest, proposal: tc.proposal, grant: directGrant }),
      tc.errRe,
      "approve pre-open: " + tc.name,
    );
  }
  assert.equal(directCeremonies, baseDirectCeremonies, "all display tampering must run ZERO WebAuthn ceremonies");
  assert.equal(directOffers, 0, "all display tampering must send ZERO offer POSTs");
  assert.equal(directApproves, 0, "all display tampering must send ZERO approve POSTs");
});
