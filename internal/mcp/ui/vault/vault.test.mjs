import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const here = dirname(fileURLToPath(import.meta.url));
const bundlePath = resolve(here, "../assets/vault.js");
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

function makeMockElement() {
  const listeners = new Map();
  let textVal = "";
  let inputVal = "";
  return {
    get textContent() {
      return textVal;
    },
    set textContent(v) {
      textVal = String(v);
    },
    get value() {
      return inputVal;
    },
    set value(v) {
      inputVal = String(v);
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
  };
}

function makeMockDOM() {
  const ids = [
    "vault-subject",
    "vault-meta",
    "vault-permit",
    "vault-status",
    "vault-error",
    "vault-grants-list",
    "vault-recovery-display",
    "vault-recovery-input",
    "vault-recovery-confirm",
    "vault-exec-output",
    "vault-lock-btn",
    "vault-logout-btn",
  ];
  const elements = new Map(ids.map((id) => [id, makeMockElement()]));
  const docListeners = new Map();
  const winListeners = new Map();
  return {
    elements,
    document: {
      visibilityState: "visible",
      getElementById: (id) => elements.get(id) || null,
      addEventListener(name, fn) {
        const arr = docListeners.get(name) || [];
        arr.push(fn);
        docListeners.set(name, arr);
      },
      dispatch(name, evt) {
        for (const fn of docListeners.get(name) || []) fn(evt);
      },
    },
    window: {
      addEventListener(name, fn) {
        const arr = winListeners.get(name) || [];
        arr.push(fn);
        winListeners.set(name, arr);
      },
      dispatch(name, evt) {
        for (const fn of winListeners.get(name) || []) fn(evt);
      },
    },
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

  // Tampered wrappedVMK MUST fail authentication.
  const badWrap = new Uint8Array(slot.wrappedVMK);
  badWrap[badWrap.length - 1] ^= 0xff;
  await assert.rejects(() => vault.unwrapVMK(vBytes, Object.assign({}, slot, { wrappedVMK: badWrap }), prfOut));

  // Wrong epoch in V MUST fail authentication.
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

  // Mismatched expected recipient_pk MUST fail seed verification.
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

  // Reject padding, lowercase, wrong length, invalid alphabet, and non-canonical trailing bits.
  assert.throws(() => vault.decodeRecoveryCode(gen.canonical + "="));
  assert.throws(() => vault.decodeRecoveryCode(gen.canonical.toLowerCase()));
  assert.throws(() => vault.decodeRecoveryCode(gen.canonical.slice(0, 51)));
  assert.throws(() => vault.decodeRecoveryCode("0".repeat(52)));

  // Flip last char to set non-zero trailing unused 4 bits (32 bytes = 256 bits, 52*5 = 260 bits -> 4 trailing zero bits).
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

  // Missing or wrong-length PRF output MUST throw PRFUnsupportedError.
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

test("full vault client ceremony: create, add 2nd passkey, multi-passkey unlock, unsupported PRF refusal, recovery, and zero secret leakage", async () => {
  const { document, window, elements } = makeMockDOM();
  const capturedNetwork = [];
  const cred1Bytes = new Uint8Array([11, 12, 13, 14, 15, 16]);
  const cred2Bytes = new Uint8Array([21, 22, 23, 24, 25, 26]);
  const cred3Bytes = new Uint8Array([31, 32, 33, 34, 35, 36]);
  const cred1Id = vault.encodeBase64URL(cred1Bytes);
  const cred2Id = vault.encodeBase64URL(cred2Bytes);
  const cred3Id = vault.encodeBase64URL(cred3Bytes);

  // Deterministic per-(credential, prfInput) mock PRF hardware outputs.
  const computeMockPRF = (credId, input32) => {
    const tag = new Uint8Array(1 + input32.length);
    tag[0] = credId === cred1Id ? 1 : credId === cred2Id ? 2 : 3;
    tag.set(input32, 1);
    return vault.sha256Digest(tag);
  };

  let storedVault = null;
  let storedSlots = [];
  let nextPermitIdx = 1;
  let prfDisabledForNextCall = false;
  let forceSelectedCred = cred1Id;

  const mockFetch = async (url, init) => {
    const bodyText = init && init.body ? String(init.body) : "";
    capturedNetwork.push({ url, method: init.method, body: bodyText });

    if (url === "/vault/v1/session") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          authenticated: true,
          subject: "user-multi-01",
          scopes: ["workit:read", "workit:write"],
          csrf_token: "csrf-session-01",
          rp_id: "automagik.si",
          has_vault: Boolean(storedVault),
          vault_epoch: storedVault ? storedVault.epoch : 0,
          vault_revision: storedVault ? storedVault.revision : 0,
        }),
      };
    }
    if (url === "/vault/v1/manifest") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          environment: "staging",
          resource_url: "https://workit.automagik.si",
          issuer: "https://id.automagik.si/api/auth",
          subject: "user-multi-01",
          rp_id: "automagik.si",
          has_vault: Boolean(storedVault),
          vault: storedVault ? Object.assign({}, storedVault, { slots: storedSlots.slice() }) : null,
          credentials: [
            { credential_id: cred1Id, active: true, device_type: "multiDevice", backed_up: true, prf_enabled: null },
            { credential_id: cred2Id, active: true, device_type: "singleDevice", backed_up: false, prf_enabled: false },
            { credential_id: cred3Id, active: true, device_type: "multiDevice", backed_up: true, prf_enabled: null },
          ],
          grants: [],
          guest_signers: [],
        }),
      };
    }
    if (url === "/vault/v1/challenge") {
      const req = JSON.parse(bodyText);
      return {
        ok: true,
        status: 200,
        json: async () => ({
          challenge_id: vault.encodeBase64URL(new Uint8Array(32).fill(nextPermitIdx)),
          challenge: vault.encodeBase64URL(new Uint8Array(32).fill(nextPermitIdx + 10)),
          rp_id: "automagik.si",
          action: req.action,
        }),
      };
    }
    if (url === "/vault/v1/verify") {
      const pid = vault.encodeBase64URL(new Uint8Array(32).fill(nextPermitIdx + 50));
      nextPermitIdx += 1;
      return {
        ok: true,
        status: 200,
        json: async () => ({ permit_id: pid, action: "verified", expires_at: "2026-12-15T17:00:00Z" }),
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
      return {
        ok: true,
        status: 200,
        json: async () => ({ vault_id: storedVault.vault_id, epoch: storedVault.epoch, revision: storedVault.revision }),
      };
    }
    throw new Error("unexpected fetch url: " + url);
  };

  const mockNav = {
    credentials: {
      async get(req) {
        const pk = req.publicKey;
        const allowIds = (pk.allowCredentials || []).map((d) => vault.encodeBase64URL(d.id));
        const chosen = allowIds.includes(forceSelectedCred) ? forceSelectedCred : allowIds[0];
        const chosenBytes = vault.decodeBase64URL(chosen);
        let prfInput = null;
        if (pk.extensions && pk.extensions.prf) {
          if (pk.extensions.prf.eval && pk.extensions.prf.eval.first) {
            prfInput = pk.extensions.prf.eval.first;
          } else if (pk.extensions.prf.evalByCredential && pk.extensions.prf.evalByCredential[chosen]) {
            prfInput = pk.extensions.prf.evalByCredential[chosen].first;
          }
        }
        const prfDisabled = prfDisabledForNextCall;
        prfDisabledForNextCall = false;
        return {
          rawId: chosenBytes.buffer,
          getClientExtensionResults() {
            if (prfDisabled || !prfInput) return {};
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

  const shell = vault.createVaultShell({
    document,
    window,
    fetch: mockFetch,
    navigator: mockNav,
    setTimeout: () => 1,
    clearTimeout: () => {},
  });
  shell.installLifecycleGuards();
  const client = vault.createVaultClient(shell);
  await shell.loadSession();

  // 1. Create vault with passkey #1 and confirmed 52-char recovery code.
  let savedRecoveryCode = "";
  const created = await client.createVault({
    credentialId: cred1Id,
    confirmRecoveryCode: async ({ grouped, printText }) => {
      assert.equal(printText.includes("spooler"), true);
      savedRecoveryCode = grouped;
      return grouped;
    },
  });
  assert.equal(created.epoch, 1);
  assert.equal(client.getUnlockedState().unlocked, true);

  // 2. Add second passkey (even though prf_enabled hint is false, real assertion works!).
  forceSelectedCred = cred2Id;
  const added = await client.addPasskeySlot({ newCredentialId: cred2Id });
  assert.equal(added.epoch, 1);
  assert.equal(added.revision, 2);

  // 3. Lock and re-authenticate, then unlock via multi-credential evalByCredential selecting passkey #2!
  client.lock();
  assert.equal(client.getUnlockedState().unlocked, false);
  await shell.loadSession();
  forceSelectedCred = cred2Id;
  const unlocked2 = await client.unlockWithPasskey();
  assert.equal(unlocked2.credentialId, cred2Id);
  assert.equal(client.getUnlockedState().unlocked, true);

  // 4. Unsupported PRF on assertion MUST keep vault locked with clear error & zero downgrade.
  client.lock();
  await shell.loadSession();
  prfDisabledForNextCall = true;
  await assert.rejects(() => client.unlockWithPasskey(), vault.PRFUnsupportedError);
  assert.equal(client.getUnlockedState().unlocked, false);
  assert.equal(elements.get("vault-error").textContent.includes("no silent downgrade"), true);

  // 5. Recover using saved 52-char recovery code + replacement passkey #3 -> advances to epoch 2!
  forceSelectedCred = cred3Id;
  let newRecoveryCode = "";
  const recovered = await client.recoverVault({
    recoveryCode: savedRecoveryCode,
    replacementCredentialId: cred3Id,
    confirmNewRecoveryCode: async ({ grouped }) => {
      newRecoveryCode = grouped;
      return grouped;
    },
  });
  assert.equal(recovered.epoch, 2);
  assert.notEqual(newRecoveryCode, savedRecoveryCode);

  // 6. Verify ZERO PRF outputs, recovery code, or extension results ever crossed the network!
  const allWire = capturedNetwork.map((r) => r.body).join("\n");
  assert.equal(allWire.includes(savedRecoveryCode), false);
  assert.equal(allWire.includes(savedRecoveryCode.replace(/-/g, "")), false);
  assert.equal(allWire.includes(newRecoveryCode), false);
  assert.equal(allWire.includes("clientExtensionResults"), false);
  assert.equal(allWire.includes("getClientExtensionResults"), false);
});
