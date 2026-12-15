import {
  ID_SIZE,
  constantTimeEqual,
  generateXWingKeyPair,
  marshalGuestOfferTranscript,
  marshalOperationProposal,
  openGrantDEK,
  parseSealedBlob,
  randomBytes,
  sealGuestUse,
  sha256Digest,
  utf8Bytes,
  verifyOffer,
  verifyReceipt,
  verifyXWingPublicKey,
  wipeBytes,
} from "./crypto.mjs";
import {
  PRF_INPUT_SIZE,
  SALT_SIZE,
  VMK_SIZE,
  buildVaultContextV,
  decodeRecoveryCode,
  generateRecoveryCode,
  unwrapSeedAndVerify,
  unwrapVMK,
  wrapSeed,
  wrapVMK,
} from "./wrap.mjs";
import {
  PRFUnsupportedError,
  buildMultiCredentialPRFOptions,
  buildSingleCredentialPRFOptions,
  extractPRFFirst32,
} from "./prf.mjs";
import { decodeBase64URL, encodeBase64URL } from "./shell.js";

export const VAULT_EXECUTE_CLIENT_ID = "workit-vault-ui";

export function buildRecoveryPrintViewText(groupedRecoveryCode, subject) {
  return [
    "WORKIT BROWSER VAULT — OFFLINE RECOVERY CODE",
    "============================================",
    "Account subject: " + String(subject || "(current user)"),
    "",
    "Recovery code (52-char RFC 4648 base32, 13x4 groups):",
    String(groupedRecoveryCode),
    "",
    "SECURITY WARNING:",
    "- Store this printout offline in a physically secure location.",
    "- Printing sends this code through your operating system print spooler and printer memory.",
    "- Workit never stores a copy or hash of this recovery code and cannot recover it for you.",
  ].join("\n");
}

function normalizeTrustSet(trustSetInput) {
  const out = new Map();
  if (!trustSetInput) {
    return out;
  }
  if (typeof trustSetInput.entries === "function" && typeof trustSetInput.get === "function") {
    for (const [k, v] of trustSetInput.entries()) {
      out.set(String(k), v instanceof Uint8Array ? v : decodeBase64URL(String(v)));
    }
    return out;
  }
  if (Array.isArray(trustSetInput)) {
    for (const item of trustSetInput) {
      if (item && item.signer_id && item.public_key) {
        const idStr = new TextDecoder("utf-8", { fatal: true }).decode(decodeBase64URL(item.signer_id));
        out.set(idStr, decodeBase64URL(item.public_key));
      }
    }
    return out;
  }
  if (typeof trustSetInput === "object") {
    for (const key of Object.keys(trustSetInput)) {
      const val = trustSetInput[key];
      out.set(key, val instanceof Uint8Array ? val : decodeBase64URL(String(val)));
    }
  }
  return out;
}

function buildContextFromManifest(manifest, override) {
  const v = override || (manifest && manifest.vault);
  if (!manifest || !v) {
    throw new Error("vault manifest is required");
  }
  const vaultId = v.vaultId instanceof Uint8Array ? v.vaultId : decodeBase64URL(v.vault_id);
  const recipientPk = v.recipientPk instanceof Uint8Array ? v.recipientPk : decodeBase64URL(v.recipient_pk);
  return {
    vBytes: buildVaultContextV({
      environment: manifest.environment,
      resourceURL: manifest.resource_url,
      issuer: manifest.issuer,
      subject: manifest.subject,
      rpId: manifest.rp_id,
      vaultId,
      epoch: BigInt(v.epoch),
      vaultPublicKey: recipientPk,
    }),
    vaultId,
    recipientPk,
  };
}

export function createVaultClient(shell, config) {
  const cfg = config || {};
  let unlockedVMK = null;
  let unlockedSeed = null;
  let unlockedVaultId = null;
  let unlockedEpoch = 0;
  let unlockedRecipientPk = null;
  let cachedManifest = null;
  const pinnedTrustSet = normalizeTrustSet(cfg.pinnedTrustSet);

  function wipeUnlockedMaterial() {
    if (unlockedVMK) {
      wipeBytes(unlockedVMK);
      unlockedVMK = null;
    }
    if (unlockedSeed) {
      wipeBytes(unlockedSeed);
      unlockedSeed = null;
    }
    if (unlockedVaultId) {
      wipeBytes(unlockedVaultId);
      unlockedVaultId = null;
    }
    if (unlockedRecipientPk) {
      wipeBytes(unlockedRecipientPk);
      unlockedRecipientPk = null;
    }
    unlockedEpoch = 0;
    cachedManifest = null;
  }

  if (typeof shell.onClear === "function") {
    shell.onClear(() => {
      wipeUnlockedMaterial();
    });
  }

  function setUnlockedMaterial(vmk, seed, vaultId, epoch, recipientPk) {
    wipeUnlockedMaterial();
    unlockedVMK = shell.trackBuffer(new Uint8Array(vmk));
    unlockedSeed = shell.trackBuffer(new Uint8Array(seed));
    unlockedVaultId = shell.trackBuffer(new Uint8Array(vaultId));
    unlockedRecipientPk = shell.trackBuffer(new Uint8Array(recipientPk));
    unlockedEpoch = Number(epoch);
  }

  function resolveTrustSet(explicitTrustSet) {
    if (explicitTrustSet) {
      const normalized = normalizeTrustSet(explicitTrustSet);
      if (normalized.size === 0) {
        throw new Error("explicit guest trust set is empty");
      }
      return normalized;
    }
    if (pinnedTrustSet.size > 0) {
      return pinnedTrustSet;
    }
    throw new Error("pinned guest verification trust set is required");
  }

  async function loadManifest() {
    const res = await shell.fetchVaultAPI("/vault/v1/manifest", "GET");
    cachedManifest = res.data;
    if (cachedManifest && cachedManifest.has_vault && cachedManifest.vault) {
      shell.setText(
        "vault-meta",
        "Vault epoch " + String(cachedManifest.vault.epoch) + " (rev " + String(cachedManifest.vault.revision) + ")",
      );
      const grantCount = Array.isArray(cachedManifest.grants) ? cachedManifest.grants.length : 0;
      shell.setText("vault-grants-list", grantCount > 0 ? String(grantCount) + " vault grant(s) enrolled" : "No vault grants enrolled");
    } else {
      shell.setText("vault-meta", "No vault enrolled yet");
    }
    return cachedManifest;
  }

  async function buildFreshEpochMaterial(manifest, vaultId, epoch, passkeyCredIdB64, prfInput32, prfOut32, confirmRecoveryFn) {
    const credIdBytes = decodeBase64URL(passkeyCredIdB64);
    const vmk = shell.trackBuffer(randomBytes(VMK_SIZE));
    const kp = generateXWingKeyPair();
    const seed = shell.trackBuffer(kp.seed);
    const recipientPk = kp.publicKey;
    const seedSalt = randomBytes(SALT_SIZE);
    const pkSalt = randomBytes(SALT_SIZE);
    const recSalt = randomBytes(SALT_SIZE);
    const recSlotId = randomBytes(ID_SIZE);
    const recovery = generateRecoveryCode();
    shell.trackBuffer(recovery.bytes);

    try {
      if (!verifyXWingPublicKey(seed, recipientPk)) {
        throw new Error("derived X-Wing public key self-check failed");
      }

      const vBytes = buildVaultContextV({
        environment: manifest.environment,
        resourceURL: manifest.resource_url,
        issuer: manifest.issuer,
        subject: manifest.subject,
        rpId: manifest.rp_id,
        vaultId,
        epoch: BigInt(epoch),
        vaultPublicKey: recipientPk,
      });

      const pkSlot = {
        kind: "passkey",
        slotId: credIdBytes,
        prfInput: prfInput32,
        salt: pkSalt,
        wrappedVMK: null,
      };
      pkSlot.wrappedVMK = await wrapVMK(vBytes, pkSlot, prfOut32, vmk);

      const recSlot = {
        kind: "recovery",
        slotId: recSlotId,
        prfInput: null,
        salt: recSalt,
        wrappedVMK: null,
      };
      recSlot.wrappedVMK = await wrapVMK(vBytes, recSlot, recovery.bytes, vmk);

      const wrappedSeed = await wrapSeed(vBytes, seedSalt, vmk, seed);

      // Show recovery code once locally and require explicit re-entry + test-open before committing!
      shell.setText("vault-recovery-display", recovery.grouped);
      if (typeof confirmRecoveryFn !== "function") {
        throw new Error("explicit recovery code re-entry confirmation is required before committing");
      }
      const reentered = await confirmRecoveryFn({
        grouped: recovery.grouped,
        canonical: recovery.canonical,
        printText: buildRecoveryPrintViewText(recovery.grouped, manifest.subject),
      });
      const reenteredBytes = decodeRecoveryCode(reentered);
      try {
        if (!constantTimeEqual(reenteredBytes, recovery.bytes)) {
          throw new Error("re-entered recovery code does not match generated recovery code");
        }
        // Local test-open of BOTH recovery slot and passkey slot AND seed -> recipientPK!
        const testVmkRec = await unwrapVMK(vBytes, recSlot, reenteredBytes);
        const testSeedRec = await unwrapSeedAndVerify(vBytes, seedSalt, wrappedSeed, testVmkRec, recipientPk);
        const okRec = constantTimeEqual(testVmkRec, vmk) && constantTimeEqual(testSeedRec, seed);
        wipeBytes(testVmkRec);
        wipeBytes(testSeedRec);
        if (!okRec) {
          throw new Error("recovery slot test-open verification failed");
        }
      } finally {
        wipeBytes(reenteredBytes);
      }

      const testVmkPk = await unwrapVMK(vBytes, pkSlot, prfOut32);
      const testSeedPk = await unwrapSeedAndVerify(vBytes, seedSalt, wrappedSeed, testVmkPk, recipientPk);
      const okPk = constantTimeEqual(testVmkPk, vmk) && constantTimeEqual(testSeedPk, seed);
      wipeBytes(testVmkPk);
      wipeBytes(testSeedPk);
      if (!okPk) {
        throw new Error("passkey slot test-open verification failed");
      }

      // Wipe recovery bytes and display text immediately after local confirmation.
      wipeBytes(recovery.bytes);
      shell.setText("vault-recovery-display", "");

      return {
        vmk,
        seed,
        vaultId,
        recipientPk,
        payload: {
          vault_id: encodeBase64URL(vaultId),
          recipient_pk: encodeBase64URL(recipientPk),
          seed_salt: encodeBase64URL(seedSalt),
          wrapped_seed: encodeBase64URL(wrappedSeed),
          passkey_slot: {
            slot_id: passkeyCredIdB64,
            prf_input: encodeBase64URL(prfInput32),
            salt: encodeBase64URL(pkSalt),
            wrapped_vmk: encodeBase64URL(pkSlot.wrappedVMK),
          },
          recovery_slot: {
            slot_id: encodeBase64URL(recSlotId),
            salt: encodeBase64URL(recSalt),
            wrapped_vmk: encodeBase64URL(recSlot.wrappedVMK),
          },
        },
      };
    } catch (err) {
      wipeBytes(vmk);
      wipeBytes(seed);
      wipeBytes(recovery.bytes);
      shell.setText("vault-recovery-display", "");
      throw err;
    }
  }

  async function createVault(opts) {
    const manifest = (opts && opts.manifest) || (await loadManifest());
    if (manifest.has_vault) {
      throw new Error("vault already exists for this account");
    }
    const credIdB64 = opts && opts.credentialId;
    if (typeof credIdB64 !== "string" || credIdB64.length === 0) {
      throw new Error("active passkey credentialId is required to create vault");
    }
    const credIdBytes = decodeBase64URL(credIdB64);
    const prfInput = randomBytes(PRF_INPUT_SIZE);

    const ceremony = await shell.runVerifiedCeremony("vault_create", {
      epoch: 0,
      revision: 0,
      credentialId: credIdB64,
      buildPublicKey: (challengeBytes, rpId) =>
        buildSingleCredentialPRFOptions({
          challenge: challengeBytes,
          rpId,
          credentialId: credIdBytes,
          prfInput,
          transports: opts && opts.transports,
        }),
    });

    const prfOut = extractPRFFirst32(ceremony.assertion);
    shell.trackBuffer(prfOut);
    try {
      const vaultId = randomBytes(ID_SIZE);
      const built = await buildFreshEpochMaterial(
        manifest,
        vaultId,
        1,
        ceremony.rawIdB64Url,
        prfInput,
        prfOut,
        opts && opts.confirmRecoveryCode,
      );
      const createBody = Object.assign({ permit_id: ceremony.permit.permit_id }, built.payload);
      const res = await shell.fetchVaultAPI("/vault/v1/create", "POST", createBody);
      setUnlockedMaterial(built.vmk, built.seed, built.vaultId, res.data.epoch, built.recipientPk);
      shell.setText("vault-status", "Vault created and unlocked");
      return res.data;
    } finally {
      wipeBytes(prfOut);
    }
  }

  async function unlockWithPasskey(opts) {
    const manifest = (opts && opts.manifest) || (await loadManifest());
    if (!manifest || !manifest.has_vault || !manifest.vault) {
      throw new Error("no vault enrolled for this account");
    }
    const passkeySlots = (manifest.vault.slots || []).filter((s) => s.kind === "passkey");
    if (passkeySlots.length === 0) {
      throw new Error("no passkey slots enrolled; use your recovery code");
    }

    const activeCredMap = new Map();
    for (const c of manifest.credentials || []) {
      if (c && c.active && c.credential_id) {
        activeCredMap.set(c.credential_id, c);
      }
    }

    let selectedSlots = passkeySlots;
    if (opts && typeof opts.credentialId === "string" && opts.credentialId.length > 0) {
      selectedSlots = passkeySlots.filter((s) => s.slot_id === opts.credentialId);
      if (selectedSlots.length === 0) {
        throw new Error("requested credential_id is not enrolled in this vault");
      }
    }

    const ceremonyOpts = {
      epoch: manifest.vault.epoch,
      revision: manifest.vault.revision,
    };

    if (selectedSlots.length === 1) {
      const single = selectedSlots[0];
      const credMeta = activeCredMap.get(single.slot_id);
      ceremonyOpts.credentialId = single.slot_id;
      ceremonyOpts.buildPublicKey = (challengeBytes, rpId) =>
        buildSingleCredentialPRFOptions({
          challenge: challengeBytes,
          rpId,
          credentialId: decodeBase64URL(single.slot_id),
          prfInput: decodeBase64URL(single.prf_input),
          transports: credMeta && credMeta.transports,
        });
    } else {
      const multiSlots = selectedSlots.map((sl) => {
        const credMeta = activeCredMap.get(sl.slot_id);
        return {
          credentialIdB64Url: sl.slot_id,
          credentialId: decodeBase64URL(sl.slot_id),
          prfInput: decodeBase64URL(sl.prf_input),
          transports: credMeta && credMeta.transports,
        };
      });
      ceremonyOpts.buildPublicKey = (challengeBytes, rpId) =>
        buildMultiCredentialPRFOptions({
          challenge: challengeBytes,
          rpId,
          slots: multiSlots,
        });
    }

    const ceremony = await shell.runVerifiedCeremony("vault_unlock", ceremonyOpts);

    let prfOut;
    try {
      prfOut = extractPRFFirst32(ceremony.assertion);
    } catch (err) {
      // Unsupported PRF: explain clearly, keep vault locked, zero silent downgrade!
      wipeUnlockedMaterial();
      shell.setText("vault-error", err.message);
      shell.setText("vault-status", "Vault locked (WebAuthn PRF unavailable on this passkey/browser)");
      throw err;
    }

    shell.trackBuffer(prfOut);
    try {
      const matchedSlot = passkeySlots.find((s) => s.slot_id === ceremony.rawIdB64Url);
      if (!matchedSlot) {
        throw new Error("verified passkey is not an enrolled slot in this vault");
      }
      const ctx = buildContextFromManifest(manifest);
      const vmk = await unwrapVMK(
        ctx.vBytes,
        {
          kind: "passkey",
          slotId: decodeBase64URL(matchedSlot.slot_id),
          prfInput: decodeBase64URL(matchedSlot.prf_input),
          salt: decodeBase64URL(matchedSlot.salt),
          wrappedVMK: decodeBase64URL(matchedSlot.wrapped_vmk),
        },
        prfOut,
      );
      try {
        const seed = await unwrapSeedAndVerify(
          ctx.vBytes,
          decodeBase64URL(manifest.vault.seed_salt),
          decodeBase64URL(manifest.vault.wrapped_seed),
          vmk,
          ctx.recipientPk,
        );
        setUnlockedMaterial(vmk, seed, ctx.vaultId, manifest.vault.epoch, ctx.recipientPk);
        wipeBytes(seed);
      } finally {
        wipeBytes(vmk);
      }

      shell.setText("vault-error", "");
      shell.setText("vault-status", "Vault unlocked (epoch " + String(manifest.vault.epoch) + ")");
      return {
        vaultId: manifest.vault.vault_id,
        epoch: manifest.vault.epoch,
        revision: manifest.vault.revision,
        credentialId: ceremony.rawIdB64Url,
        permit: ceremony.permit,
      };
    } finally {
      wipeBytes(prfOut);
    }
  }

  async function unlockWithRecoveryCode(opts) {
    const manifest = (opts && opts.manifest) || (await loadManifest());
    if (!manifest || !manifest.has_vault || !manifest.vault) {
      throw new Error("no vault enrolled for this account");
    }
    const recSlot = (manifest.vault.slots || []).find((s) => s.kind === "recovery");
    if (!recSlot) {
      throw new Error("no recovery slot found in vault manifest");
    }
    const recoveryBytes = decodeRecoveryCode(opts && opts.recoveryCode);
    shell.trackBuffer(recoveryBytes);
    try {
      const ctx = buildContextFromManifest(manifest);
      const vmk = await unwrapVMK(
        ctx.vBytes,
        {
          kind: "recovery",
          slotId: decodeBase64URL(recSlot.slot_id),
          prfInput: null,
          salt: decodeBase64URL(recSlot.salt),
          wrappedVMK: decodeBase64URL(recSlot.wrapped_vmk),
        },
        recoveryBytes,
      );
      try {
        const seed = await unwrapSeedAndVerify(
          ctx.vBytes,
          decodeBase64URL(manifest.vault.seed_salt),
          decodeBase64URL(manifest.vault.wrapped_seed),
          vmk,
          ctx.recipientPk,
        );
        setUnlockedMaterial(vmk, seed, ctx.vaultId, manifest.vault.epoch, ctx.recipientPk);
        wipeBytes(seed);
      } finally {
        wipeBytes(vmk);
      }
      shell.setText("vault-error", "");
      shell.setText("vault-status", "Vault unlocked locally with recovery code");
      return {
        vaultId: manifest.vault.vault_id,
        epoch: manifest.vault.epoch,
        revision: manifest.vault.revision,
      };
    } finally {
      wipeBytes(recoveryBytes);
    }
  }

  async function addPasskeySlot(opts) {
    const manifest = (opts && opts.manifest) || (await loadManifest());
    if (!manifest || !manifest.has_vault || !manifest.vault) {
      throw new Error("no vault enrolled");
    }
    if (!unlockedVMK || unlockedEpoch !== manifest.vault.epoch) {
      throw new Error("vault must be unlocked (via passkey or recovery code) before adding a second passkey");
    }
    const newCredIdB64 = opts && opts.newCredentialId;
    if (typeof newCredIdB64 !== "string" || newCredIdB64.length === 0) {
      throw new Error("newCredentialId is required");
    }
    const newCredIdBytes = decodeBase64URL(newCredIdB64);
    const prfInput = randomBytes(PRF_INPUT_SIZE);
    const salt = randomBytes(SALT_SIZE);

    const ceremony = await shell.runVerifiedCeremony("vault_add_slot", {
      epoch: manifest.vault.epoch,
      revision: manifest.vault.revision,
      credentialId: newCredIdB64,
      buildPublicKey: (challengeBytes, rpId) =>
        buildSingleCredentialPRFOptions({
          challenge: challengeBytes,
          rpId,
          credentialId: newCredIdBytes,
          prfInput,
          transports: opts && opts.transports,
        }),
    });

    const prfOut = extractPRFFirst32(ceremony.assertion);
    shell.trackBuffer(prfOut);
    try {
      const ctx = buildContextFromManifest(manifest);
      const newSlot = {
        kind: "passkey",
        slotId: newCredIdBytes,
        prfInput,
        salt,
        wrappedVMK: null,
      };
      newSlot.wrappedVMK = await wrapVMK(ctx.vBytes, newSlot, prfOut, unlockedVMK);

      // Test-open reproduction of the new wrap BEFORE CAS append!
      const reopenedVmk = await unwrapVMK(ctx.vBytes, newSlot, prfOut);
      const matches = constantTimeEqual(reopenedVmk, unlockedVMK);
      wipeBytes(reopenedVmk);
      if (!matches) {
        throw new Error("new passkey wrap test-open failed");
      }

      const res = await shell.fetchVaultAPI("/vault/v1/slots/add", "POST", {
        permit_id: ceremony.permit.permit_id,
        vault_id: manifest.vault.vault_id,
        expected_epoch: manifest.vault.epoch,
        expected_revision: manifest.vault.revision,
        slot: {
          kind: "passkey",
          slot_id: ceremony.rawIdB64Url,
          epoch: manifest.vault.epoch,
          prf_input: encodeBase64URL(prfInput),
          salt: encodeBase64URL(salt),
          wrapped_vmk: encodeBase64URL(newSlot.wrappedVMK),
        },
      });
      shell.setText("vault-status", "Added passkey slot (rev " + String(res.data.revision) + ")");
      return res.data;
    } finally {
      wipeBytes(prfOut);
    }
  }

  async function removePasskeySlot(opts) {
    const manifest = (opts && opts.manifest) || (await loadManifest());
    if (!manifest || !manifest.has_vault || !manifest.vault) {
      throw new Error("no vault enrolled");
    }
    const slotIdB64 = opts && opts.slotId;
    if (typeof slotIdB64 !== "string" || slotIdB64.length === 0) {
      throw new Error("slotId is required");
    }

    const ceremony = await shell.runVerifiedCeremony("vault_remove_slot", {
      epoch: manifest.vault.epoch,
      revision: manifest.vault.revision,
    });

    const res = await shell.fetchVaultAPI("/vault/v1/slots/" + slotIdB64, "DELETE", {
      permit_id: ceremony.permit.permit_id,
      vault_id: manifest.vault.vault_id,
      expected_epoch: manifest.vault.epoch,
      expected_revision: manifest.vault.revision,
      kind: (opts && opts.kind) || "passkey",
    });
    shell.setText("vault-status", "Removed passkey slot (rev " + String(res.data.revision) + ")");
    return res.data;
  }

  async function recoverVault(opts) {
    const manifest = (opts && opts.manifest) || (await loadManifest());
    if (!manifest || !manifest.has_vault || !manifest.vault) {
      throw new Error("no vault enrolled");
    }
    // Step 1: prove recovery code opens the existing vault locally.
    await unlockWithRecoveryCode({ manifest, recoveryCode: opts && opts.recoveryCode });

    // Step 2: require fresh UV + working 32B replacement PRF on active replacement ID credential!
    const replCredIdB64 = opts && opts.replacementCredentialId;
    if (typeof replCredIdB64 !== "string" || replCredIdB64.length === 0) {
      throw new Error("replacementCredentialId is required to complete recovery");
    }
    const replCredIdBytes = decodeBase64URL(replCredIdB64);
    const prfInput = randomBytes(PRF_INPUT_SIZE);

    const ceremony = await shell.runVerifiedCeremony("vault_recover", {
      epoch: manifest.vault.epoch,
      revision: manifest.vault.revision,
      credentialId: replCredIdB64,
      buildPublicKey: (challengeBytes, rpId) =>
        buildSingleCredentialPRFOptions({
          challenge: challengeBytes,
          rpId,
          credentialId: replCredIdBytes,
          prfInput,
          transports: opts && opts.transports,
        }),
    });

    const prfOut = extractPRFFirst32(ceremony.assertion);
    shell.trackBuffer(prfOut);
    try {
      const vaultId = decodeBase64URL(manifest.vault.vault_id);
      const nextEpoch = manifest.vault.epoch + 1;
      const built = await buildFreshEpochMaterial(
        manifest,
        vaultId,
        nextEpoch,
        ceremony.rawIdB64Url,
        prfInput,
        prfOut,
        opts && opts.confirmNewRecoveryCode,
      );
      const resetBody = Object.assign(
        {
          permit_id: ceremony.permit.permit_id,
          action: "vault_recover",
          confirm_destructive: false,
          expected_epoch: manifest.vault.epoch,
          expected_revision: manifest.vault.revision,
        },
        built.payload,
      );
      const res = await shell.fetchVaultAPI("/vault/v1/reset", "POST", resetBody);
      setUnlockedMaterial(built.vmk, built.seed, built.vaultId, res.data.epoch, built.recipientPk);
      shell.setText("vault-status", "Vault recovered to epoch " + String(res.data.epoch));
      return res.data;
    } finally {
      wipeBytes(prfOut);
    }
  }

  async function destructiveResetVault(opts) {
    const manifest = (opts && opts.manifest) || (await loadManifest());
    if (!manifest || !manifest.has_vault || !manifest.vault) {
      throw new Error("no vault enrolled");
    }
    if (!opts || opts.confirmDestructive !== true) {
      throw new Error("explicit confirmDestructive=true is required for inaccessible-vault reset");
    }
    const replCredIdB64 = opts.replacementCredentialId;
    if (typeof replCredIdB64 !== "string" || replCredIdB64.length === 0) {
      throw new Error("replacementCredentialId is required for vault reset");
    }
    const replCredIdBytes = decodeBase64URL(replCredIdB64);
    const prfInput = randomBytes(PRF_INPUT_SIZE);

    const ceremony = await shell.runVerifiedCeremony("vault_reset", {
      epoch: manifest.vault.epoch,
      revision: manifest.vault.revision,
      credentialId: replCredIdB64,
      buildPublicKey: (challengeBytes, rpId) =>
        buildSingleCredentialPRFOptions({
          challenge: challengeBytes,
          rpId,
          credentialId: replCredIdBytes,
          prfInput,
          transports: opts.transports,
        }),
    });

    const prfOut = extractPRFFirst32(ceremony.assertion);
    shell.trackBuffer(prfOut);
    try {
      const vaultId = decodeBase64URL(manifest.vault.vault_id);
      const nextEpoch = manifest.vault.epoch + 1;
      const built = await buildFreshEpochMaterial(
        manifest,
        vaultId,
        nextEpoch,
        ceremony.rawIdB64Url,
        prfInput,
        prfOut,
        opts.confirmNewRecoveryCode,
      );
      const resetBody = Object.assign(
        {
          permit_id: ceremony.permit.permit_id,
          action: "vault_reset",
          confirm_destructive: true,
          expected_epoch: manifest.vault.epoch,
          expected_revision: manifest.vault.revision,
        },
        built.payload,
      );
      const res = await shell.fetchVaultAPI("/vault/v1/reset", "POST", resetBody);
      setUnlockedMaterial(built.vmk, built.seed, built.vaultId, res.data.epoch, built.recipientPk);
      shell.setText("vault-status", "Vault reset to epoch " + String(res.data.epoch));
      return res.data;
    } finally {
      wipeBytes(prfOut);
    }
  }

  async function startVaultGrant(opts) {
    const manifest = (opts && opts.manifest) || (await loadManifest());
    if (!manifest || !manifest.has_vault || !manifest.vault) {
      throw new Error("vault must exist before connecting a provider");
    }
    const ceremony = await shell.runVerifiedCeremony("vault_connect", {
      epoch: manifest.vault.epoch,
      revision: manifest.vault.revision,
    });
    const body = {
      permit_id: ceremony.permit.permit_id,
      provider: opts.provider,
      expected_epoch: manifest.vault.epoch,
      expected_revision: manifest.vault.revision,
    };
    if (Array.isArray(opts.services) && opts.services.length > 0) {
      body.services = opts.services;
    }
    if (typeof opts.readonly === "boolean") {
      body.readonly = opts.readonly;
    }
    const res = await shell.fetchVaultAPI("/vault/v1/grants/start", "POST", body);
    return res.data;
  }

  async function ackPendingGrant(opts) {
    const manifest = (opts && opts.manifest) || (await loadManifest());
    if (!manifest || !manifest.has_vault || !manifest.vault) {
      throw new Error("no vault enrolled");
    }
    if (!unlockedSeed || !unlockedRecipientPk || unlockedEpoch !== manifest.vault.epoch) {
      throw new Error("vault must be unlocked to verify and ACK pending grant");
    }
    const grant = opts && opts.grant;
    if (!grant || !grant.blob || !grant.signer_id || !grant.receipt) {
      throw new Error("pending grant metadata with blob and receipt is required");
    }
    const trustSet = resolveTrustSet(opts && opts.trustSet);
    const blobBytes = decodeBase64URL(grant.blob);
    const signerIdBytes = decodeBase64URL(grant.signer_id);
    const receiptBytes = decodeBase64URL(grant.receipt);

    verifyReceipt(trustSet, signerIdBytes, receiptBytes, blobBytes);

    // Test-open W locally with unlocked vault seed and verify binding context before ACKing!
    const opened = await openGrantDEK(unlockedSeed, blobBytes, unlockedRecipientPk);
    wipeBytes(opened.dek);

    const b = opened.binding;
    if (
      b.environment !== manifest.environment ||
      b.resourceURL !== manifest.resource_url ||
      b.issuer !== manifest.issuer ||
      b.subject !== manifest.subject ||
      b.mode !== "vault" ||
      !constantTimeEqual(b.vaultId, unlockedVaultId) ||
      b.epoch !== BigInt(manifest.vault.epoch)
    ) {
      throw new Error("pending grant binding mismatch against active vault");
    }

    const blobHashB64 = encodeBase64URL(opened.blobDigest);
    const bindingHashB64 = encodeBase64URL(opened.bindingDigest);

    const ceremony = await shell.runVerifiedCeremony("vault_connect", {
      epoch: manifest.vault.epoch,
      revision: manifest.vault.revision,
      proposalDigest: blobHashB64,
    });

    const res = await shell.fetchVaultAPI("/vault/v1/grants/ack", "POST", {
      permit_id: ceremony.permit.permit_id,
      grant_id: encodeBase64URL(b.grantId),
      epoch: manifest.vault.epoch,
      expected_revision: manifest.vault.revision,
      generation: Number(b.generation),
      blob_hash: blobHashB64,
      binding_hash: bindingHashB64,
    });
    shell.setText("vault-status", "Grant acknowledged (gen " + String(res.data.generation) + ")");
    return res.data;
  }

  async function executeInteractiveRead(opts) {
    const manifest = (opts && opts.manifest) || (await loadManifest());
    if (!manifest || !manifest.has_vault || !manifest.vault) {
      throw new Error("no vault enrolled");
    }
    if (!unlockedSeed || !unlockedRecipientPk || unlockedEpoch !== manifest.vault.epoch) {
      throw new Error("vault must be unlocked before interactive execution");
    }
    const grant = opts && opts.grant;
    if (!grant || !grant.grant_id || !grant.blob || !grant.signer_id || !grant.receipt) {
      throw new Error("grant metadata is required");
    }
    const trustSet = resolveTrustSet(opts && opts.trustSet);
    const blobBytes = decodeBase64URL(grant.blob);
    const signerIdBytes = decodeBase64URL(grant.signer_id);
    const receiptBytes = decodeBase64URL(grant.receipt);

    verifyReceipt(trustSet, signerIdBytes, receiptBytes, blobBytes);

    const parsedBlob = parseSealedBlob(blobBytes);
    const b = parsedBlob.binding;
    const expectedPubHash = sha256Digest(unlockedRecipientPk);
    if (
      b.environment !== manifest.environment ||
      b.resourceURL !== manifest.resource_url ||
      b.issuer !== manifest.issuer ||
      b.subject !== manifest.subject ||
      b.mode !== "vault" ||
      !constantTimeEqual(b.vaultId, unlockedVaultId) ||
      b.epoch !== BigInt(manifest.vault.epoch) ||
      !constantTimeEqual(b.ownerPublicKeyHash, expectedPubHash)
    ) {
      throw new Error("grant binding context mismatch");
    }

    const requestJson =
      typeof opts.requestRaw === "string" ? opts.requestRaw : JSON.stringify(opts.request);
    const requestHash = sha256Digest(utf8Bytes(requestJson));
    const requestHashB64 = encodeBase64URL(requestHash);

    const nowSec = typeof opts.nowSec === "number" ? opts.nowSec : Math.floor(Date.now() / 1000);
    const deadline = typeof opts.deadline === "number" ? opts.deadline : nowSec + 60;
    const proposal = {
      action: "mcp_read",
      client_id: VAULT_EXECUTE_CLIENT_ID,
      sid: "",
      allowed_ops: opts.allowedOps,
      resource_constraints: opts.resourceConstraints || undefined,
      max_calls: 1,
      deadline,
      request_hash: requestHashB64,
    };

    const offerCeremony = await shell.runVerifiedCeremony("vault_execute", {
      epoch: manifest.vault.epoch,
      revision: manifest.vault.revision,
      proposalDigest: requestHashB64,
    });

    const offerRes = await shell.fetchVaultAPI(
      "/vault/v1/grants/" + grant.grant_id + "/offer",
      "POST",
      {
        permit_id: offerCeremony.permit.permit_id,
        expected_epoch: manifest.vault.epoch,
        expected_revision: manifest.vault.revision,
        proposal,
      },
    );
    const offer = offerRes.data;

    if (typeof offer.offer_expiry !== "number" || offer.offer_expiry <= nowSec) {
      throw new Error("guest offer is expired or invalid");
    }

    const guestPub = decodeBase64URL(offer.guest_public_key);
    const qBytes = marshalOperationProposal({
      action: proposal.action,
      clientId: proposal.client_id,
      sid: proposal.sid,
      allowedOps: proposal.allowed_ops,
      resourceConstraints: proposal.resource_constraints,
      maxCalls: BigInt(proposal.max_calls),
      deadline: BigInt(proposal.deadline),
      requestHash,
    });
    const transcriptBytes = marshalGuestOfferTranscript({
      bindingBytes: parsedBlob.outerB,
      blobDigest: parsedBlob.blobDigest,
      proposalBytes: qBytes,
      bootId: decodeBase64URL(offer.boot_id),
      challenge: decodeBase64URL(offer.challenge),
      guestPublicKey: guestPub,
      offerExpiry: BigInt(offer.offer_expiry),
    });

    verifyOffer(
      trustSet,
      decodeBase64URL(offer.signer_id),
      decodeBase64URL(offer.offer_signature),
      transcriptBytes,
    );

    const opened = await openGrantDEK(unlockedSeed, blobBytes, unlockedRecipientPk);
    let guestFrame;
    try {
      guestFrame = await sealGuestUse(guestPub, opened.dek, transcriptBytes);
    } finally {
      wipeBytes(opened.dek);
    }

    const execCeremony = await shell.runVerifiedCeremony("vault_execute", {
      epoch: manifest.vault.epoch,
      revision: manifest.vault.revision,
      proposalDigest: requestHashB64,
    });

    const execPayloadText =
      '{"permit_id":' +
      JSON.stringify(execCeremony.permit.permit_id) +
      ',"expected_epoch":' +
      String(manifest.vault.epoch) +
      ',"expected_revision":' +
      String(manifest.vault.revision) +
      ',"offer_id":' +
      JSON.stringify(offer.offer_id) +
      ',"guest_frame":' +
      JSON.stringify(encodeBase64URL(guestFrame)) +
      ',"request":' +
      requestJson +
      "}";

    const execRes = await shell.fetchVaultAPI("/vault/v1/execute", "POST", execPayloadText);
    const rendered =
      execRes.data && Array.isArray(execRes.data.content)
        ? execRes.data.content.map((c) => String((c && c.text) || "")).join("\n")
        : JSON.stringify(execRes.data);
    shell.setText("vault-exec-output", rendered);
    return execRes.data;
  }

  async function deleteVaultGrant(opts) {
    const manifest = (opts && opts.manifest) || (await loadManifest());
    const grant = opts && opts.grant;
    if (!grant || !grant.grant_id) {
      throw new Error("grant is required");
    }
    const action = (opts && opts.action) || "vault_connect";
    const ceremony = await shell.runVerifiedCeremony(action, {
      epoch: grant.epoch || (manifest.vault && manifest.vault.epoch) || 1,
      revision: grant.revision || 0,
    });
    await shell.fetchVaultAPI("/vault/v1/grants/" + grant.grant_id, "DELETE", {
      permit_id: ceremony.permit.permit_id,
      action,
      expected_epoch: grant.epoch || (manifest.vault && manifest.vault.epoch) || 1,
      expected_generation: grant.generation || 0,
      expected_revision: grant.revision || 0,
    });
    shell.setText("vault-status", "Vault grant deleted");
    return true;
  }

  return {
    loadManifest,
    createVault,
    unlockWithPasskey,
    unlockWithRecoveryCode,
    addPasskeySlot,
    removePasskeySlot,
    recoverVault,
    destructiveResetVault,
    startVaultGrant,
    ackPendingGrant,
    executeInteractiveRead,
    deleteVaultGrant,
    lock: () => {
      wipeUnlockedMaterial();
      shell.lock();
    },
    getUnlockedState: () => ({
      unlocked: Boolean(unlockedVMK && unlockedSeed),
      epoch: unlockedEpoch,
      hasManifest: Boolean(cachedManifest),
    }),
  };
}
