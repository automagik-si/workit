import {
  ID_SIZE,
  constantTimeEqual,
  encodeFields,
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
import { getPinnedGuestTrustSet } from "./trust.mjs";

export const VAULT_EXECUTE_CLIENT_ID = "workit-vault-ui";

export const PROVIDER_REAUTH_GUIDANCE =
  "Vault epoch changed. Existing provider grants were retired — revoke old upstream tokens at Google/Microsoft if compromised, then reconnect each provider below.";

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
      out.set(String(k), v instanceof Uint8Array ? new Uint8Array(v) : decodeBase64URL(String(v)));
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
      out.set(key, val instanceof Uint8Array ? new Uint8Array(val) : decodeBase64URL(String(val)));
    }
  }
  return out;
}

function parseUnixTimestampSec(val) {
  if (typeof val === "number" && Number.isFinite(val)) {
    return Math.floor(val);
  }
  if (typeof val === "string" && val.length > 0) {
    const ms = Date.parse(val);
    if (!Number.isNaN(ms)) {
      return Math.floor(ms / 1000);
    }
  }
  return null;
}

function buildContextFromVault(manifest, vaultInfo) {
  if (!manifest || !vaultInfo) {
    throw new Error("vault manifest and unlocked vault material are required");
  }
  const vaultId =
    vaultInfo.vaultId instanceof Uint8Array ? vaultInfo.vaultId : decodeBase64URL(vaultInfo.vault_id);
  const recipientPk =
    vaultInfo.recipientPk instanceof Uint8Array
      ? vaultInfo.recipientPk
      : decodeBase64URL(vaultInfo.recipient_pk);
  return {
    vBytes: buildVaultContextV({
      environment: manifest.environment,
      resourceURL: manifest.resource_url,
      issuer: manifest.issuer,
      subject: manifest.subject,
      rpId: manifest.rp_id,
      vaultId,
      epoch: BigInt(vaultInfo.epoch),
      vaultPublicKey: recipientPk,
    }),
    vaultId,
    recipientPk,
  };
}

// Shared strict pre-open grant selection & freshness verifier used by BOTH ACK and execute
// BEFORE opening W or sealing "guest-use".
export function verifySelectedGrantPreOpen({
  manifest,
  grant,
  trustSet,
  vaultId,
  epoch,
  recipientPk,
  requirePending,
  requireCurrent,
  nowSec,
}) {
  if (!manifest || !grant || typeof grant !== "object") {
    throw new Error("manifest and selected grant record are required");
  }
  if (!grant.grant_id || !grant.blob || !grant.signer_id || !grant.receipt) {
    throw new Error("selected grant record must include grant_id, blob, signer_id, and receipt");
  }
  if (!grant.blob_hash || !grant.binding_hash) {
    throw new Error("selected grant record must include blob_hash and binding_hash");
  }
  if (!Number.isSafeInteger(grant.generation) || grant.generation <= 0) {
    throw new Error("selected grant record must include positive safe integer generation");
  }
  if (!Number.isSafeInteger(grant.epoch) || grant.epoch <= 0) {
    throw new Error("selected grant record must include positive safe integer epoch");
  }
  if (!Number.isSafeInteger(epoch) || epoch <= 0) {
    throw new Error("active vault epoch must be a positive safe integer");
  }
  if (typeof nowSec !== "number" || !Number.isFinite(nowSec) || nowSec <= 0) {
    throw new Error("valid current clock timestamp is required");
  }
  if (requirePending && grant.state !== "pending") {
    throw new Error("selected grant is not in pending state");
  }
  if (requireCurrent && grant.state !== "current") {
    throw new Error("selected grant is not in current state");
  }

  const blobBytes = decodeBase64URL(grant.blob);
  const signerIdBytes = decodeBase64URL(grant.signer_id);
  const receiptBytes = decodeBase64URL(grant.receipt);

  verifyReceipt(trustSet, signerIdBytes, receiptBytes, blobBytes);

  const parsed = parseSealedBlob(blobBytes);
  const b = parsed.binding;
  const blobHashB64 = encodeBase64URL(parsed.blobDigest);
  const bindingHashB64 = encodeBase64URL(parsed.bindingDigest);
  const parsedGrantIdB64 = encodeBase64URL(b.grantId);

  // Compare signed GrantBinding and computed digests against the selected grant row.
  if (
    parsedGrantIdB64 !== grant.grant_id ||
    b.generation !== BigInt(grant.generation) ||
    blobHashB64 !== grant.blob_hash ||
    bindingHashB64 !== grant.binding_hash ||
    b.provider !== grant.provider ||
    b.account !== grant.account ||
    b.epoch !== BigInt(grant.epoch) ||
    grant.epoch !== epoch
  ) {
    throw new Error("selected grant record does not match verified sealed blob binding or digests");
  }

  // Verify active vault context and full 32-byte SHA-256(vault.recipient_pk).
  const expectedPubHash = sha256Digest(recipientPk);
  if (
    b.environment !== manifest.environment ||
    b.resourceURL !== manifest.resource_url ||
    b.issuer !== manifest.issuer ||
    b.subject !== manifest.subject ||
    b.mode !== "vault" ||
    !constantTimeEqual(b.vaultId, vaultId) ||
    b.epoch !== BigInt(epoch) ||
    !constantTimeEqual(b.ownerPublicKeyHash, expectedPubHash)
  ) {
    throw new Error("grant binding mismatch against active vault context or recipient key");
  }

  // Strictly exclusive freshness enforcement: now < expiresAt (and now < pendingUntil for ACK).
  if (BigInt(nowSec) >= b.expiresAt) {
    throw new Error("grant binding is expired");
  }
  if (grant.expires_at !== undefined && grant.expires_at !== null) {
    const rowExp = parseUnixTimestampSec(grant.expires_at);
    if (rowExp === null || nowSec >= rowExp) {
      throw new Error("selected grant row is expired");
    }
  }
  if (requirePending) {
    const pendingDeadline = parseUnixTimestampSec(grant.pending_until);
    if (pendingDeadline === null || nowSec >= pendingDeadline) {
      throw new Error("pending grant ACK deadline has expired");
    }
  }

  return {
    parsed,
    blobBytes,
    blobHashB64,
    bindingHashB64,
  };
}

export function createVaultClient(shell, config) {
  const cfg = config || {};
  let unlockedVMK = null;
  let unlockedSeed = null;
  let unlockedVaultId = null;
  let unlockedEpoch = 0;
  let unlockedRevision = 0;
  let unlockedRecipientPk = null;
  let cachedManifest = null;
  let cachedUnlockedGrants = [];
  let manifestRequestSeq = 0;
  let manifestAppliedSeq = 0;

  const pinnedTrustSet =
    cfg.pinnedTrustSet !== undefined
      ? normalizeTrustSet(cfg.pinnedTrustSet)
      : getPinnedGuestTrustSet();

  const defaultNowSec =
    typeof cfg.nowSec === "function" ? cfg.nowSec : () => Math.floor(Date.now() / 1000);

  function sampleNowSec(opts) {
    if (opts && typeof opts.nowSecFn === "function") {
      return Math.floor(opts.nowSecFn());
    }
    if (opts && typeof opts.nowSec === "number") {
      return Math.floor(opts.nowSec);
    }
    return Math.floor(defaultNowSec());
  }

  function wipeUnlockedCryptoOnly() {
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
    unlockedRevision = 0;
    cachedUnlockedGrants = [];
  }

  function wipeUnlockedMaterial() {
    wipeUnlockedCryptoOnly();
    manifestRequestSeq += 1;
    manifestAppliedSeq = manifestRequestSeq;
    cachedManifest = null;
  }

  function clearStaleCachedManifestForVault(vaultIdB64, epoch) {
    if (
      cachedManifest &&
      (!cachedManifest.has_vault ||
        !cachedManifest.vault ||
        cachedManifest.vault.vault_id !== vaultIdB64 ||
        Number(cachedManifest.vault.epoch) !== Number(epoch))
    ) {
      cachedManifest = null;
    }
  }

  if (typeof shell.onClear === "function") {
    shell.onClear(() => {
      wipeUnlockedMaterial();
    });
  }

  function assertOpCurrent(gen) {
    if (typeof shell.assertGeneration === "function") {
      shell.assertGeneration(gen);
    }
  }

  function currentGen() {
    return typeof shell.getGeneration === "function" ? shell.getGeneration() : 0;
  }

  function setUnlockedMaterial(gen, vmk, seed, vaultId, epoch, revision, recipientPk, grants) {
    assertOpCurrent(gen);
    wipeUnlockedCryptoOnly();
    unlockedVMK = shell.trackBuffer(new Uint8Array(vmk));
    unlockedSeed = shell.trackBuffer(new Uint8Array(seed));
    unlockedVaultId = shell.trackBuffer(new Uint8Array(vaultId));
    unlockedRecipientPk = shell.trackBuffer(new Uint8Array(recipientPk));
    unlockedEpoch = Number(epoch);
    unlockedRevision = Number(revision || 0);
    cachedUnlockedGrants = Array.isArray(grants) ? grants.slice() : [];
  }

  function publishUnlockedVault(gen, manifest, unlockBaselineAppliedSeq, vmk, seed, ctx, unlockedData) {
    assertOpCurrent(gen);
    const liveManifest = cachedManifest;
    const newerManifestApplied = manifestAppliedSeq > unlockBaselineAppliedSeq;
    if (newerManifestApplied) {
      const compatible =
        Boolean(liveManifest && liveManifest.has_vault && liveManifest.vault) &&
        liveManifest.vault.vault_id === unlockedData.vault_id &&
        liveManifest.vault.epoch === unlockedData.epoch &&
        Number(liveManifest.vault.revision) >= Number(unlockedData.revision);
      if (!compatible) {
        throw new Error("vault state changed during unlock; retry");
      }
      setUnlockedMaterial(
        gen,
        vmk,
        seed,
        ctx.vaultId,
        unlockedData.epoch,
        liveManifest.vault.revision,
        ctx.recipientPk,
        unlockedData.grants || [],
      );
      reconcileUnlockedGrantsWithManifest(liveManifest);
      return Number(liveManifest.vault.revision);
    }
    if (liveManifest && liveManifest !== manifest) {
      const sameEpoch =
        Boolean(liveManifest.has_vault && liveManifest.vault) &&
        liveManifest.vault.vault_id === unlockedData.vault_id &&
        liveManifest.vault.epoch === unlockedData.epoch;
      if (!sameEpoch) {
        throw new Error("vault state changed during unlock; retry");
      }
      if (Number(liveManifest.vault.revision) >= Number(unlockedData.revision)) {
        setUnlockedMaterial(
          gen,
          vmk,
          seed,
          ctx.vaultId,
          unlockedData.epoch,
          liveManifest.vault.revision,
          ctx.recipientPk,
          unlockedData.grants || [],
        );
        reconcileUnlockedGrantsWithManifest(liveManifest);
        return Number(liveManifest.vault.revision);
      }
    }
    setUnlockedMaterial(
      gen,
      vmk,
      seed,
      ctx.vaultId,
      unlockedData.epoch,
      unlockedData.revision,
      ctx.recipientPk,
      unlockedData.grants || [],
    );
    if (!cachedManifest || cachedManifest === manifest) {
      cachedManifest = manifest;
    }
    reconcileUnlockedGrantsWithManifest(cachedManifest);
    return Number(unlockedData.revision);
  }

  function resolveTrustSet(explicitTrustSet) {
    if (explicitTrustSet !== undefined) {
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

  function reconcileUnlockedGrantsWithManifest(manifest) {
    if (!manifest || !manifest.has_vault || !manifest.vault) {
      cachedUnlockedGrants = [];
      return;
    }
    if (unlockedEpoch > 0 && manifest.vault.epoch !== unlockedEpoch) {
      cachedUnlockedGrants = [];
      return;
    }
    const manifestGrants = Array.isArray(manifest.grants) ? manifest.grants : [];
    const existingById = new Map();
    for (const cached of cachedUnlockedGrants) {
      if (cached && cached.grant_id) {
        existingById.set(cached.grant_id, cached);
      }
    }
    const nextUnlocked = [];
    for (const summary of manifestGrants) {
      if (!summary || !summary.grant_id) {
        continue;
      }
      const cached = existingById.get(summary.grant_id);
      if (
        cached &&
        cached.blob &&
        cached.signer_id &&
        cached.receipt &&
        cached.epoch === summary.epoch &&
        cached.generation === summary.generation &&
        cached.provider === summary.provider &&
        cached.account === summary.account &&
        cached.blob_hash === summary.blob_hash &&
        cached.binding_hash === summary.binding_hash
      ) {
        nextUnlocked.push(
          Object.assign({}, summary, {
            blob: cached.blob,
            signer_id: cached.signer_id,
            receipt: cached.receipt,
          }),
        );
      }
    }
    cachedUnlockedGrants = nextUnlocked;
  }

  async function loadManifest() {
    const gen = currentGen();
    const reqSeq = ++manifestRequestSeq;
    const res = await shell.fetchVaultAPI("/vault/v1/manifest", "GET", undefined, gen);
    assertOpCurrent(gen);
    if (reqSeq !== manifestRequestSeq || reqSeq < manifestAppliedSeq) {
      return null;
    }
    manifestAppliedSeq = reqSeq;
    cachedManifest = res.data;
    reconcileUnlockedGrantsWithManifest(cachedManifest);
    if (
      cachedManifest &&
      cachedManifest.has_vault &&
      cachedManifest.vault &&
      unlockedEpoch > 0 &&
      cachedManifest.vault.epoch === unlockedEpoch
    ) {
      unlockedRevision = Number(cachedManifest.vault.revision || 0);
    }
    if (cachedManifest && cachedManifest.has_vault && cachedManifest.vault) {
      shell.setText(
        "vault-meta",
        "Vault epoch " + String(cachedManifest.vault.epoch) + " (rev " + String(cachedManifest.vault.revision) + ")",
      );
      const grantCount = Array.isArray(cachedManifest.grants) ? cachedManifest.grants.length : 0;
      shell.setText(
        "vault-grants-list",
        grantCount > 0 ? String(grantCount) + " vault grant(s) enrolled" : "No vault grants enrolled",
      );
    } else {
      shell.setText("vault-meta", "No vault enrolled yet");
      shell.setText("vault-grants-list", "No vault grants enrolled");
    }
    return cachedManifest;
  }

  async function resolveManifest(opts, allowCached) {
    if (opts && opts.manifest) {
      return opts.manifest;
    }
    if (allowCached && cachedManifest) {
      return cachedManifest;
    }
    const loaded = await loadManifest();
    if (loaded) {
      return loaded;
    }
    if (cachedManifest) {
      return cachedManifest;
    }
    throw new Error("vault manifest refresh was superseded; retry");
  }

  async function buildFreshEpochMaterial(
    gen,
    manifest,
    vaultId,
    epoch,
    passkeyCredIdB64,
    prfInput32,
    prfOut32,
    confirmRecoveryFn,
  ) {
    assertOpCurrent(gen);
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
      assertOpCurrent(gen);

      const recSlot = {
        kind: "recovery",
        slotId: recSlotId,
        prfInput: null,
        salt: recSalt,
        wrappedVMK: null,
      };
      recSlot.wrappedVMK = await wrapVMK(vBytes, recSlot, recovery.bytes, vmk);
      assertOpCurrent(gen);

      const wrappedSeed = await wrapSeed(vBytes, seedSalt, vmk, seed);
      assertOpCurrent(gen);

      // Show recovery code once locally and require explicit re-entry + test-open before committing.
      const printText = buildRecoveryPrintViewText(recovery.grouped, manifest.subject);
      shell.setText("vault-recovery-display", recovery.grouped);
      shell.setText("vault-recovery-print-view", printText);
      if (typeof confirmRecoveryFn !== "function") {
        throw new Error("explicit recovery code re-entry confirmation is required before committing");
      }
      const reentered = await confirmRecoveryFn({
        grouped: recovery.grouped,
        canonical: recovery.canonical,
        printText,
      });
      assertOpCurrent(gen);

      const reenteredBytes = decodeRecoveryCode(reentered);
      try {
        if (!constantTimeEqual(reenteredBytes, recovery.bytes)) {
          throw new Error("re-entered recovery code does not match generated recovery code");
        }
        // Local test-open of BOTH recovery slot and passkey slot AND seed -> recipientPK.
        const testVmkRec = await unwrapVMK(vBytes, recSlot, reenteredBytes);
        let testSeedRec = null;
        try {
          assertOpCurrent(gen);
          testSeedRec = await unwrapSeedAndVerify(vBytes, seedSalt, wrappedSeed, testVmkRec, recipientPk);
          assertOpCurrent(gen);
          const okRec = constantTimeEqual(testVmkRec, vmk) && constantTimeEqual(testSeedRec, seed);
          if (!okRec) {
            throw new Error("recovery slot test-open verification failed");
          }
        } finally {
          wipeBytes(testVmkRec);
          if (testSeedRec) {
            wipeBytes(testSeedRec);
          }
        }
      } finally {
        wipeBytes(reenteredBytes);
      }

      const testVmkPk = await unwrapVMK(vBytes, pkSlot, prfOut32);
      let testSeedPk = null;
      try {
        assertOpCurrent(gen);
        testSeedPk = await unwrapSeedAndVerify(vBytes, seedSalt, wrappedSeed, testVmkPk, recipientPk);
        assertOpCurrent(gen);
        const okPk = constantTimeEqual(testVmkPk, vmk) && constantTimeEqual(testSeedPk, seed);
        if (!okPk) {
          throw new Error("passkey slot test-open verification failed");
        }
      } finally {
        wipeBytes(testVmkPk);
        if (testSeedPk) {
          wipeBytes(testSeedPk);
        }
      }

      // Wipe recovery bytes and display text immediately after local confirmation.
      wipeBytes(recovery.bytes);
      shell.setText("vault-recovery-display", "");
      shell.setText("vault-recovery-print-view", "");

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
      shell.setText("vault-recovery-print-view", "");
      throw err;
    }
  }

  async function createVault(opts) {
    const gen = currentGen();
    const manifest = await resolveManifest(opts, false);
    assertOpCurrent(gen);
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
      expectedGen: gen,
      buildPublicKey: (challengeBytes, rpId) =>
        buildSingleCredentialPRFOptions({
          challenge: challengeBytes,
          rpId,
          credentialId: credIdBytes,
          prfInput,
          transports: opts && opts.transports,
        }),
    });
    assertOpCurrent(gen);

    const prfOut = extractPRFFirst32(ceremony.assertion);
    shell.trackBuffer(prfOut);
    let built = null;
    try {
      const vaultId = randomBytes(ID_SIZE);
      built = await buildFreshEpochMaterial(
        gen,
        manifest,
        vaultId,
        1,
        ceremony.rawIdB64Url,
        prfInput,
        prfOut,
        opts && opts.confirmRecoveryCode,
      );
      assertOpCurrent(gen);

      const createBody = Object.assign({ permit_id: ceremony.permit.permit_id }, built.payload);
      const res = await shell.fetchVaultAPI("/vault/v1/create", "POST", createBody, gen);
      assertOpCurrent(gen);

      setUnlockedMaterial(
        gen,
        built.vmk,
        built.seed,
        built.vaultId,
        res.data.epoch,
        res.data.revision,
        built.recipientPk,
        [],
      );
      clearStaleCachedManifestForVault(built.payload.vault_id, res.data.epoch);
      shell.setText("vault-error", "");
      shell.setText("vault-status", "Vault created and unlocked");
      return res.data;
    } finally {
      wipeBytes(prfOut);
      if (built) {
        wipeBytes(built.vmk);
        wipeBytes(built.seed);
      }
    }
  }

  async function unlockWithPasskey(opts) {
    const gen = currentGen();
    const manifest = await resolveManifest(opts, false);
    const unlockBaselineAppliedSeq = manifestAppliedSeq;
    assertOpCurrent(gen);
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
      expectedGen: gen,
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
    assertOpCurrent(gen);

    let prfOut;
    try {
      prfOut = extractPRFFirst32(ceremony.assertion);
    } catch (err) {
      assertOpCurrent(gen);
      wipeUnlockedCryptoOnly();
      shell.setText("vault-error", err.message);
      shell.setText("vault-status", "Vault locked (WebAuthn PRF unavailable on this passkey/browser)");
      throw err;
    }

    shell.trackBuffer(prfOut);
    try {
      // Phase 2: retrieve matching wraps and grant bodies via verified same-origin CSRF-protected POST /vault/v1/unlock.
      const unlockRes = await shell.fetchVaultAPI(
        "/vault/v1/unlock",
        "POST",
        {
          permit_id: ceremony.permit.permit_id,
          action: "vault_unlock",
          expected_epoch: manifest.vault.epoch,
          expected_revision: manifest.vault.revision,
        },
        gen,
      );
      assertOpCurrent(gen);

      const unlockedData = unlockRes.data;
      if (
        !unlockedData ||
        unlockedData.vault_id !== manifest.vault.vault_id ||
        unlockedData.epoch !== manifest.vault.epoch ||
        unlockedData.revision !== manifest.vault.revision
      ) {
        throw new Error("unlocked vault metadata mismatch against bootstrap manifest");
      }

      const matchedSlot = (unlockedData.slots || []).find(
        (s) => s.kind === "passkey" && s.slot_id === ceremony.rawIdB64Url,
      );
      if (!matchedSlot) {
        throw new Error("verified passkey is not an enrolled slot in this vault");
      }
      const bootstrapSlot = passkeySlots.find((s) => s.slot_id === ceremony.rawIdB64Url);
      if (!bootstrapSlot || bootstrapSlot.prf_input !== matchedSlot.prf_input) {
        throw new Error("unlocked passkey slot prf_input mismatch");
      }

      const ctx = buildContextFromVault(manifest, unlockedData);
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
      let seed = null;
      let publishedRevision = Number(unlockedData.revision);
      try {
        assertOpCurrent(gen);
        seed = await unwrapSeedAndVerify(
          ctx.vBytes,
          decodeBase64URL(unlockedData.seed_salt),
          decodeBase64URL(unlockedData.wrapped_seed),
          vmk,
          ctx.recipientPk,
        );
        publishedRevision = publishUnlockedVault(
          gen,
          manifest,
          unlockBaselineAppliedSeq,
          vmk,
          seed,
          ctx,
          unlockedData,
        );
      } finally {
        wipeBytes(vmk);
        if (seed) {
          wipeBytes(seed);
        }
      }

      assertOpCurrent(gen);
      shell.setText("vault-error", "");
      shell.setText("vault-status", "Vault unlocked (epoch " + String(unlockedData.epoch) + ")");
      return {
        vaultId: unlockedData.vault_id,
        epoch: unlockedData.epoch,
        revision: publishedRevision,
        credentialId: ceremony.rawIdB64Url,
        permit: ceremony.permit,
        grants: cachedUnlockedGrants.slice(),
      };
    } finally {
      wipeBytes(prfOut);
    }
  }

  async function unlockWithRecoveryCode(opts) {
    const gen = currentGen();
    const manifest = await resolveManifest(opts, false);
    const unlockBaselineAppliedSeq = manifestAppliedSeq;
    assertOpCurrent(gen);
    if (!manifest || !manifest.has_vault || !manifest.vault) {
      throw new Error("no vault enrolled for this account");
    }
    const recoveryBytes = decodeRecoveryCode(opts && opts.recoveryCode);
    shell.trackBuffer(recoveryBytes);
    try {
      const ceremonyOpts = {
        epoch: manifest.vault.epoch,
        revision: manifest.vault.revision,
        expectedGen: gen,
      };
      if (opts && typeof opts.credentialId === "string" && opts.credentialId.length > 0) {
        ceremonyOpts.credentialId = opts.credentialId;
        ceremonyOpts.allowCredentials = [
          {
            type: "public-key",
            id: decodeBase64URL(opts.credentialId),
          },
        ];
      }

      const ceremony = await shell.runVerifiedCeremony("vault_recover", ceremonyOpts);
      assertOpCurrent(gen);

      const unlockRes = await shell.fetchVaultAPI(
        "/vault/v1/unlock",
        "POST",
        {
          permit_id: ceremony.permit.permit_id,
          action: "vault_recover",
          expected_epoch: manifest.vault.epoch,
          expected_revision: manifest.vault.revision,
        },
        gen,
      );
      assertOpCurrent(gen);

      const unlockedData = unlockRes.data;
      if (
        !unlockedData ||
        unlockedData.vault_id !== manifest.vault.vault_id ||
        unlockedData.epoch !== manifest.vault.epoch ||
        unlockedData.revision !== manifest.vault.revision
      ) {
        throw new Error("unlocked recovery vault metadata mismatch against bootstrap manifest");
      }

      const recSlot = (unlockedData.slots || []).find((s) => s.kind === "recovery");
      if (!recSlot) {
        throw new Error("no recovery slot returned for vault recovery");
      }

      const ctx = buildContextFromVault(manifest, unlockedData);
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
      let seed = null;
      let publishedRevision = Number(unlockedData.revision);
      try {
        assertOpCurrent(gen);
        seed = await unwrapSeedAndVerify(
          ctx.vBytes,
          decodeBase64URL(unlockedData.seed_salt),
          decodeBase64URL(unlockedData.wrapped_seed),
          vmk,
          ctx.recipientPk,
        );
        publishedRevision = publishUnlockedVault(
          gen,
          manifest,
          unlockBaselineAppliedSeq,
          vmk,
          seed,
          ctx,
          unlockedData,
        );
      } finally {
        wipeBytes(vmk);
        if (seed) {
          wipeBytes(seed);
        }
      }

      assertOpCurrent(gen);
      shell.setText("vault-error", "");
      shell.setText("vault-status", "Vault unlocked locally with recovery code");
      return {
        vaultId: unlockedData.vault_id,
        epoch: unlockedData.epoch,
        revision: publishedRevision,
        grants: cachedUnlockedGrants.slice(),
      };
    } finally {
      wipeBytes(recoveryBytes);
    }
  }

  async function addPasskeySlot(opts) {
    const gen = currentGen();
    const manifest = await resolveManifest(opts, false);
    assertOpCurrent(gen);
    if (!manifest || !manifest.has_vault || !manifest.vault) {
      throw new Error("no vault enrolled");
    }
    if (!unlockedVMK || !unlockedRecipientPk || unlockedEpoch !== manifest.vault.epoch) {
      throw new Error("vault must be unlocked (via passkey or recovery code) before adding a second passkey");
    }
    const newCredIdB64 = opts && opts.newCredentialId;
    if (typeof newCredIdB64 !== "string" || newCredIdB64.length === 0) {
      throw new Error("newCredentialId is required");
    }
    const newCredIdBytes = decodeBase64URL(newCredIdB64);
    const prfInput = randomBytes(PRF_INPUT_SIZE);
    const salt = randomBytes(SALT_SIZE);

    const buildOpts = (challengeBytes, rpId) =>
      buildSingleCredentialPRFOptions({
        challenge: challengeBytes,
        rpId,
        credentialId: newCredIdBytes,
        prfInput,
        transports: opts && opts.transports,
      });

    // Assertion #1: fresh UV + PRF for new credential #2 to wrap the live VMK.
    const ceremony1 = await shell.runVerifiedCeremony("vault_add_slot", {
      epoch: manifest.vault.epoch,
      revision: manifest.vault.revision,
      credentialId: newCredIdB64,
      expectedGen: gen,
      buildPublicKey: buildOpts,
    });
    assertOpCurrent(gen);
    if (ceremony1.rawIdB64Url !== newCredIdB64) {
      throw new Error("first passkey assertion returned unexpected credential id");
    }

    const prfOut1 = extractPRFFirst32(ceremony1.assertion);
    shell.trackBuffer(prfOut1);

    const ctx = buildContextFromVault(manifest, {
      vaultId: unlockedVaultId,
      epoch: manifest.vault.epoch,
      recipientPk: unlockedRecipientPk,
    });
    const newSlot = {
      kind: "passkey",
      slotId: newCredIdBytes,
      prfInput,
      salt,
      wrappedVMK: null,
    };

    try {
      newSlot.wrappedVMK = await wrapVMK(ctx.vBytes, newSlot, prfOut1, unlockedVMK);
      assertOpCurrent(gen);
    } finally {
      wipeBytes(prfOut1);
    }

    // Assertion #2 (RFC §2B-6 item 6): obtain a SECOND fresh verified WebAuthn assertion
    // for the SAME credential #2 and stable prfInput, reopen wrappedVMK with the second PRF output,
    // and verify constant-time equality with the live VMK BEFORE calling POST /vault/v1/slots/add!
    const ceremony2 = await shell.runVerifiedCeremony("vault_add_slot", {
      epoch: manifest.vault.epoch,
      revision: manifest.vault.revision,
      credentialId: newCredIdB64,
      expectedGen: gen,
      buildPublicKey: buildOpts,
    });
    assertOpCurrent(gen);
    if (ceremony2.rawIdB64Url !== newCredIdB64) {
      throw new Error("second passkey assertion returned unexpected credential id");
    }

    const prfOut2 = extractPRFFirst32(ceremony2.assertion);
    shell.trackBuffer(prfOut2);
    try {
      const reopenedVmk = await unwrapVMK(ctx.vBytes, newSlot, prfOut2);
      try {
        assertOpCurrent(gen);
        const matches = Boolean(unlockedVMK) && constantTimeEqual(reopenedVmk, unlockedVMK);
        if (!matches) {
          throw new Error("second passkey assertion did not reproduce the wrapped VMK");
        }
      } finally {
        wipeBytes(reopenedVmk);
      }

      const res = await shell.fetchVaultAPI(
        "/vault/v1/slots/add",
        "POST",
        {
          permit_id: ceremony2.permit.permit_id,
          vault_id: manifest.vault.vault_id,
          expected_epoch: manifest.vault.epoch,
          expected_revision: manifest.vault.revision,
          slot: {
            kind: "passkey",
            slot_id: ceremony2.rawIdB64Url,
            epoch: manifest.vault.epoch,
            prf_input: encodeBase64URL(prfInput),
            salt: encodeBase64URL(salt),
            wrapped_vmk: encodeBase64URL(newSlot.wrappedVMK),
          },
        },
        gen,
      );
      assertOpCurrent(gen);
      unlockedRevision = res.data.revision;
      shell.setText("vault-error", "");
      shell.setText("vault-status", "Added passkey slot (rev " + String(res.data.revision) + ")");
      return res.data;
    } finally {
      wipeBytes(prfOut2);
    }
  }

  async function removePasskeySlot(opts) {
    const gen = currentGen();
    const manifest = await resolveManifest(opts, false);
    assertOpCurrent(gen);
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
      expectedGen: gen,
    });
    assertOpCurrent(gen);

    const res = await shell.fetchVaultAPI(
      "/vault/v1/slots/" + slotIdB64,
      "DELETE",
      {
        permit_id: ceremony.permit.permit_id,
        vault_id: manifest.vault.vault_id,
        expected_epoch: manifest.vault.epoch,
        expected_revision: manifest.vault.revision,
        kind: (opts && opts.kind) || "passkey",
      },
      gen,
    );
    assertOpCurrent(gen);
    unlockedRevision = res.data.revision;
    shell.setText("vault-error", "");
    shell.setText("vault-status", "Removed passkey slot (rev " + String(res.data.revision) + ")");
    return res.data;
  }

  async function recoverVault(opts) {
    const gen = currentGen();
    const manifest = await resolveManifest(opts, false);
    assertOpCurrent(gen);
    if (!manifest || !manifest.has_vault || !manifest.vault) {
      throw new Error("no vault enrolled");
    }
    const replCredIdB64 = opts && opts.replacementCredentialId;
    if (typeof replCredIdB64 !== "string" || replCredIdB64.length === 0) {
      throw new Error("replacementCredentialId is required to complete recovery");
    }

    // Step 1: verified recovery unlock proves the 52-char recovery code opens the existing vault locally.
    await unlockWithRecoveryCode({
      manifest,
      recoveryCode: opts && opts.recoveryCode,
      credentialId: replCredIdB64,
    });
    assertOpCurrent(gen);

    // Step 2: require fresh UV + working 32B replacement PRF on active replacement ID credential.
    const replCredIdBytes = decodeBase64URL(replCredIdB64);
    const prfInput = randomBytes(PRF_INPUT_SIZE);

    const ceremony = await shell.runVerifiedCeremony("vault_recover", {
      epoch: manifest.vault.epoch,
      revision: manifest.vault.revision,
      credentialId: replCredIdB64,
      expectedGen: gen,
      buildPublicKey: (challengeBytes, rpId) =>
        buildSingleCredentialPRFOptions({
          challenge: challengeBytes,
          rpId,
          credentialId: replCredIdBytes,
          prfInput,
          transports: opts && opts.transports,
        }),
    });
    assertOpCurrent(gen);

    const prfOut = extractPRFFirst32(ceremony.assertion);
    shell.trackBuffer(prfOut);
    let built = null;
    try {
      const vaultId = decodeBase64URL(manifest.vault.vault_id);
      const nextEpoch = manifest.vault.epoch + 1;
      built = await buildFreshEpochMaterial(
        gen,
        manifest,
        vaultId,
        nextEpoch,
        ceremony.rawIdB64Url,
        prfInput,
        prfOut,
        opts && opts.confirmNewRecoveryCode,
      );
      assertOpCurrent(gen);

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
      const res = await shell.fetchVaultAPI("/vault/v1/reset", "POST", resetBody, gen);
      assertOpCurrent(gen);

      setUnlockedMaterial(
        gen,
        built.vmk,
        built.seed,
        built.vaultId,
        res.data.epoch,
        res.data.revision,
        built.recipientPk,
        [],
      );
      clearStaleCachedManifestForVault(built.payload.vault_id, res.data.epoch);
      shell.setText("vault-error", "");
      shell.setText("vault-status", "Vault recovered to epoch " + String(res.data.epoch));
      shell.setText("vault-guidance", PROVIDER_REAUTH_GUIDANCE);
      return res.data;
    } finally {
      wipeBytes(prfOut);
      if (built) {
        wipeBytes(built.vmk);
        wipeBytes(built.seed);
      }
    }
  }

  async function destructiveResetVault(opts) {
    const gen = currentGen();
    const manifest = await resolveManifest(opts, false);
    assertOpCurrent(gen);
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
      expectedGen: gen,
      buildPublicKey: (challengeBytes, rpId) =>
        buildSingleCredentialPRFOptions({
          challenge: challengeBytes,
          rpId,
          credentialId: replCredIdBytes,
          prfInput,
          transports: opts.transports,
        }),
    });
    assertOpCurrent(gen);

    const prfOut = extractPRFFirst32(ceremony.assertion);
    shell.trackBuffer(prfOut);
    let built = null;
    try {
      const vaultId = decodeBase64URL(manifest.vault.vault_id);
      const nextEpoch = manifest.vault.epoch + 1;
      built = await buildFreshEpochMaterial(
        gen,
        manifest,
        vaultId,
        nextEpoch,
        ceremony.rawIdB64Url,
        prfInput,
        prfOut,
        opts.confirmNewRecoveryCode,
      );
      assertOpCurrent(gen);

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
      const res = await shell.fetchVaultAPI("/vault/v1/reset", "POST", resetBody, gen);
      assertOpCurrent(gen);

      setUnlockedMaterial(
        gen,
        built.vmk,
        built.seed,
        built.vaultId,
        res.data.epoch,
        res.data.revision,
        built.recipientPk,
        [],
      );
      clearStaleCachedManifestForVault(built.payload.vault_id, res.data.epoch);
      shell.setText("vault-error", "");
      shell.setText("vault-status", "Vault reset to epoch " + String(res.data.epoch));
      shell.setText("vault-guidance", PROVIDER_REAUTH_GUIDANCE);
      return res.data;
    } finally {
      wipeBytes(prfOut);
      if (built) {
        wipeBytes(built.vmk);
        wipeBytes(built.seed);
      }
    }
  }

  async function startVaultGrant(opts) {
    const gen = currentGen();
    const manifest = await resolveManifest(opts, false);
    assertOpCurrent(gen);
    if (!manifest || !manifest.has_vault || !manifest.vault) {
      throw new Error("vault must exist before connecting a provider");
    }
    const ceremony = await shell.runVerifiedCeremony("vault_connect", {
      epoch: manifest.vault.epoch,
      revision: manifest.vault.revision,
      expectedGen: gen,
    });
    assertOpCurrent(gen);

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
    const res = await shell.fetchVaultAPI("/vault/v1/grants/start", "POST", body, gen);
    assertOpCurrent(gen);
    return res.data;
  }

  function resolveSelectedGrant(opts) {
    if (opts && opts.grant) {
      return opts.grant;
    }
    if (opts && typeof opts.grantId === "string" && opts.grantId.length > 0) {
      const found = cachedUnlockedGrants.find((g) => g && g.grant_id === opts.grantId);
      if (found) {
        return found;
      }
    }
    return null;
  }

  async function ackPendingGrant(opts) {
    const gen = currentGen();
    const manifest = await resolveManifest(opts, true);
    assertOpCurrent(gen);
    if (!manifest || !manifest.has_vault || !manifest.vault) {
      throw new Error("no vault enrolled");
    }
    if (!unlockedSeed || !unlockedRecipientPk || !unlockedVaultId || unlockedEpoch !== manifest.vault.epoch) {
      throw new Error("vault must be unlocked to verify and ACK pending grant");
    }
    const grant = resolveSelectedGrant(opts);
    if (!grant || !grant.blob || !grant.signer_id || !grant.receipt) {
      throw new Error("verified unlocked pending grant with blob and receipt is required");
    }
    const trustSet = resolveTrustSet(opts && opts.trustSet);

    // Shared pre-open verifier BEFORE opening W: receipt, binding/digests vs selected row, active context, fresh clock & pending deadline!
    const preNowSec = sampleNowSec(opts);
    const verified = verifySelectedGrantPreOpen({
      manifest,
      grant,
      trustSet,
      vaultId: unlockedVaultId,
      epoch: manifest.vault.epoch,
      recipientPk: unlockedRecipientPk,
      requirePending: true,
      requireCurrent: false,
      nowSec: preNowSec,
    });

    // Test-open W locally with unlocked vault seed ONLY AFTER pre-open verifier passes.
    const opened = await openGrantDEK(unlockedSeed, verified.blobBytes, unlockedRecipientPk);
    try {
      assertOpCurrent(gen);
    } finally {
      wipeBytes(opened.dek);
    }

    const ceremony = await shell.runVerifiedCeremony("vault_connect", {
      epoch: manifest.vault.epoch,
      revision: manifest.vault.revision,
      proposalDigest: verified.blobHashB64,
      expectedGen: gen,
    });
    assertOpCurrent(gen);

    // Re-sample fresh clock AFTER WebAuthn ceremony and enforce strictly exclusive pending & grant expiry!
    const postAuthNowSec = sampleNowSec(opts);
    verifySelectedGrantPreOpen({
      manifest,
      grant,
      trustSet,
      vaultId: unlockedVaultId,
      epoch: manifest.vault.epoch,
      recipientPk: unlockedRecipientPk,
      requirePending: true,
      requireCurrent: false,
      nowSec: postAuthNowSec,
    });

    const res = await shell.fetchVaultAPI(
      "/vault/v1/grants/ack",
      "POST",
      {
        permit_id: ceremony.permit.permit_id,
        grant_id: grant.grant_id,
        epoch: manifest.vault.epoch,
        expected_revision: manifest.vault.revision,
        generation: Number(grant.generation),
        blob_hash: verified.blobHashB64,
        binding_hash: verified.bindingHashB64,
      },
      gen,
    );
    assertOpCurrent(gen);

    // Update cached grant state locally if present.
    cachedUnlockedGrants = cachedUnlockedGrants.map((g) =>
      g && g.grant_id === grant.grant_id
        ? Object.assign({}, g, { state: res.data.state, revision: res.data.revision, pending_until: undefined })
        : g,
    );
    shell.setText("vault-error", "");
    shell.setText("vault-status", "Grant acknowledged (gen " + String(res.data.generation) + ")");
    return res.data;
  }

  async function executeInteractiveRead(opts) {
    const gen = currentGen();
    const manifest = await resolveManifest(opts, true);
    assertOpCurrent(gen);
    if (!manifest || !manifest.has_vault || !manifest.vault) {
      throw new Error("no vault enrolled");
    }
    if (!unlockedSeed || !unlockedRecipientPk || !unlockedVaultId || unlockedEpoch !== manifest.vault.epoch) {
      throw new Error("vault must be unlocked before interactive execution");
    }
    const grant = resolveSelectedGrant(opts);
    if (!grant || !grant.grant_id || !grant.blob || !grant.signer_id || !grant.receipt) {
      throw new Error("verified unlocked grant metadata is required");
    }
    const trustSet = resolveTrustSet(opts && opts.trustSet);

    // Shared pre-open verifier BEFORE requesting offer or opening W.
    const preNowSec = sampleNowSec(opts);
    const verified = verifySelectedGrantPreOpen({
      manifest,
      grant,
      trustSet,
      vaultId: unlockedVaultId,
      epoch: manifest.vault.epoch,
      recipientPk: unlockedRecipientPk,
      requirePending: false,
      requireCurrent: true,
      nowSec: preNowSec,
    });

    const requestJson =
      typeof opts.requestRaw === "string" ? opts.requestRaw : JSON.stringify(opts.request);
    const requestHash = sha256Digest(utf8Bytes(requestJson));
    const requestHashB64 = encodeBase64URL(requestHash);

    const deadline = typeof opts.deadline === "number" ? opts.deadline : preNowSec + 60;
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
      expectedGen: gen,
    });
    assertOpCurrent(gen);

    const offerRes = await shell.fetchVaultAPI(
      "/vault/v1/grants/" + grant.grant_id + "/offer",
      "POST",
      {
        permit_id: offerCeremony.permit.permit_id,
        expected_epoch: manifest.vault.epoch,
        expected_revision: manifest.vault.revision,
        proposal,
      },
      gen,
    );
    assertOpCurrent(gen);
    const offer = offerRes.data;

    // Sample a FRESH clock AFTER WebAuthn + server offer response and enforce strictly exclusive freshness!
    const postOfferNowSec = sampleNowSec(opts);
    verifySelectedGrantPreOpen({
      manifest,
      grant,
      trustSet,
      vaultId: unlockedVaultId,
      epoch: manifest.vault.epoch,
      recipientPk: unlockedRecipientPk,
      requirePending: false,
      requireCurrent: true,
      nowSec: postOfferNowSec,
    });

    if (
      !offer ||
      offer.grant_id !== grant.grant_id ||
      Number(offer.generation) !== Number(grant.generation)
    ) {
      throw new Error("guest offer grant_id or generation mismatch against selected grant");
    }
    if (typeof offer.offer_expiry !== "number" || postOfferNowSec >= offer.offer_expiry) {
      throw new Error("guest offer is expired or invalid");
    }
    if (postOfferNowSec >= proposal.deadline) {
      throw new Error("operation proposal deadline has expired");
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
      bindingBytes: verified.parsed.outerB,
      blobDigest: verified.parsed.blobDigest,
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

    const opened = await openGrantDEK(unlockedSeed, verified.blobBytes, unlockedRecipientPk);
    let guestFrame;
    try {
      assertOpCurrent(gen);
      guestFrame = await sealGuestUse(guestPub, opened.dek, transcriptBytes);
      assertOpCurrent(gen);
    } finally {
      wipeBytes(opened.dek);
    }

    const execCeremony = await shell.runVerifiedCeremony("vault_execute", {
      epoch: manifest.vault.epoch,
      revision: manifest.vault.revision,
      proposalDigest: requestHashB64,
      expectedGen: gen,
    });
    assertOpCurrent(gen);

    // Sample fresh clock again after second WebAuthn before submitting execute!
    const postExecNowSec = sampleNowSec(opts);
    if (
      postExecNowSec >= offer.offer_expiry ||
      postExecNowSec >= proposal.deadline ||
      BigInt(postExecNowSec) >= verified.parsed.binding.expiresAt
    ) {
      throw new Error("guest offer or grant expired before execute dispatch");
    }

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

    const execRes = await shell.fetchVaultAPI("/vault/v1/execute", "POST", execPayloadText, gen);
    assertOpCurrent(gen);

    if (
      execRes.data &&
      (execRes.data.rotated === true ||
        (Number.isSafeInteger(execRes.data.generation) && execRes.data.generation !== grant.generation))
    ) {
      cachedUnlockedGrants = cachedUnlockedGrants.filter((g) => !g || g.grant_id !== grant.grant_id);
    }

    const rendered =
      execRes.data && Array.isArray(execRes.data.content)
        ? execRes.data.content.map((c) => String((c && c.text) || "")).join("\n")
        : JSON.stringify(execRes.data);
    shell.setText("vault-error", "");
    shell.setText("vault-exec-output", rendered);
    return execRes.data;
  }

  async function deleteVaultGrant(opts) {
    const gen = currentGen();
    const manifest = await resolveManifest(opts, false);
    assertOpCurrent(gen);
    const grant = opts && opts.grant;
    if (!grant || !grant.grant_id) {
      throw new Error("grant is required");
    }
    const action = (opts && opts.action) || "vault_connect";
    const expectedEpoch = grant.epoch || (manifest.vault && manifest.vault.epoch) || 1;
    const expectedRevision = grant.revision || 0;
    const ceremony = await shell.runVerifiedCeremony(action, {
      epoch: expectedEpoch,
      revision: expectedRevision,
      expectedGen: gen,
    });
    assertOpCurrent(gen);

    await shell.fetchVaultAPI(
      "/vault/v1/grants/" + grant.grant_id,
      "DELETE",
      {
        permit_id: ceremony.permit.permit_id,
        action,
        expected_epoch: expectedEpoch,
        expected_generation: grant.generation || 0,
        expected_revision: expectedRevision,
      },
      gen,
    );
    assertOpCurrent(gen);

    cachedUnlockedGrants = cachedUnlockedGrants.filter((g) => !g || g.grant_id !== grant.grant_id);
    shell.setText("vault-error", "");
    shell.setText("vault-status", "Vault grant deleted");
    return true;
  }

  function parseReviewedTimestampSec(value, fieldName) {
    if (typeof value === "number" && Number.isSafeInteger(value) && value > 0) {
      return value;
    }
    if (typeof value === "string" && value.trim().length > 0) {
      const ms = Date.parse(value);
      if (Number.isFinite(ms) && ms > 0) {
        return Math.floor(ms / 1000);
      }
    }
    throw new Error("reviewed lease proposal is missing a valid " + fieldName);
  }

  function canonicalizeStringMap(raw, label) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      throw new Error(label + " must be a plain string map");
    }
    const keys = Object.keys(raw).sort();
    const out = Object.create(null);
    for (const k of keys) {
      if (typeof raw[k] !== "string") {
        throw new Error(label + " value for " + k + " must be a string");
      }
      out[k] = raw[k];
    }
    return { keys, map: out };
  }

  function sameCanonicalStringMap(aRaw, bRaw) {
    const a = canonicalizeStringMap(aRaw, "reviewed resource_constraints");
    const b = canonicalizeStringMap(bRaw, "offered resource_constraints");
    if (a.keys.length !== b.keys.length) {
      return false;
    }
    for (let i = 0; i < a.keys.length; i += 1) {
      const k = a.keys[i];
      if (k !== b.keys[i] || a.map[k] !== b.map[k]) {
        return false;
      }
    }
    return true;
  }

  function assertCanonicalOpsEqual(reviewedOpsRaw, offeredOpsRaw) {
    if (!Array.isArray(reviewedOpsRaw) || reviewedOpsRaw.length === 0) {
      throw new Error("reviewed lease proposal allowed_ops must be a non-empty array");
    }
    if (!Array.isArray(offeredOpsRaw) || offeredOpsRaw.length !== reviewedOpsRaw.length) {
      throw new Error("lease guest offer allowed_ops mismatch against reviewed proposal");
    }
    for (let i = 0; i < reviewedOpsRaw.length; i += 1) {
      const rOp = reviewedOpsRaw[i];
      const oOp = offeredOpsRaw[i];
      if (typeof rOp !== "string" || rOp.length === 0 || oOp !== rOp) {
        throw new Error("lease guest offer allowed_ops mismatch against reviewed proposal");
      }
      if (i > 0 && rOp <= reviewedOpsRaw[i - 1]) {
        throw new Error("lease proposal allowed_ops must be strictly sorted and unique");
      }
    }
  }

  async function lookupLeaseProposal(opts) {
    const gen = currentGen();
    const pairingRef = String((opts && opts.pairingRef) || "").trim();
    if (!pairingRef) {
      throw new Error("pairing_ref is required");
    }
    const res = await shell.fetchVaultAPI(
      "/leases/v1/proposals/lookup",
      "POST",
      { pairing_ref: pairingRef },
      gen,
    );
    assertOpCurrent(gen);
    return res.data;
  }

  const LOWER_HEX_64_RE = /^[0-9a-f]{64}$/;
  const MAX_WRITE_LEASE_BODY_BYTES = 65536;
  const WRITE_LEASE_CONSTRAINT_KEYS = [
    "account",
    "provider",
    "write_body_sha256",
    "write_op",
    "write_preview_sha256",
    "write_target_sha256",
  ];
  const GO_PATH_UNESCAPED = new Set(
    Array.from("$&+-.0123456789:=@ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz~").map((c) =>
      c.charCodeAt(0),
    ),
  );
  const GO_QUERY_UNESCAPED = new Set(
    Array.from("-.0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz~").map((c) =>
      c.charCodeAt(0),
    ),
  );
  const UPPER_HEX_DIGITS = "0123456789ABCDEF";
  const FORBIDDEN_PARAM_KEYS = new Set(["__proto__", "constructor", "prototype"]);

  function isLowerHex64(val) {
    return typeof val === "string" && LOWER_HEX_64_RE.test(val);
  }

  function bytesToLowerHex(bytes) {
    let out = "";
    for (let i = 0; i < bytes.length; i += 1) {
      out += bytes[i].toString(16).padStart(2, "0");
    }
    return out;
  }

  function hasControlChar(str) {
    for (let i = 0; i < str.length; i += 1) {
      const code = str.charCodeAt(i);
      if (code < 0x20 || code === 0x7f) {
        return true;
      }
    }
    return false;
  }

  function containsPercentEscape(str) {
    for (let i = 0; i + 2 < str.length; i += 1) {
      if (str[i] === "%") {
        const c1 = str.charCodeAt(i + 1);
        const c2 = str.charCodeAt(i + 2);
        const h1 = (c1 >= 48 && c1 <= 57) || (c1 >= 65 && c1 <= 70) || (c1 >= 97 && c1 <= 102);
        const h2 = (c2 >= 48 && c2 <= 57) || (c2 >= 65 && c2 <= 70) || (c2 >= 97 && c2 <= 102);
        if (h1 && h2) {
          return true;
        }
      }
    }
    return false;
  }

  function goPathEscape(str) {
    const bytes = utf8Bytes(str);
    let out = "";
    for (let i = 0; i < bytes.length; i += 1) {
      const b = bytes[i];
      if (GO_PATH_UNESCAPED.has(b)) {
        out += String.fromCharCode(b);
      } else {
        out += "%" + UPPER_HEX_DIGITS[(b >> 4) & 0x0f] + UPPER_HEX_DIGITS[b & 0x0f];
      }
    }
    return out;
  }

  function goQueryEscape(str) {
    const bytes = utf8Bytes(str);
    let out = "";
    for (let i = 0; i < bytes.length; i += 1) {
      const b = bytes[i];
      if (b === 0x20) {
        out += "+";
      } else if (GO_QUERY_UNESCAPED.has(b)) {
        out += String.fromCharCode(b);
      } else {
        out += "%" + UPPER_HEX_DIGITS[(b >> 4) & 0x0f] + UPPER_HEX_DIGITS[b & 0x0f];
      }
    }
    return out;
  }

  function validateWritePreviewParams(rawParams) {
    if (rawParams === undefined) {
      return Object.create(null);
    }
    if (rawParams === null || typeof rawParams !== "object" || Array.isArray(rawParams)) {
      throw new Error("write_preview params must be a plain object");
    }
    const proto = Object.getPrototypeOf(rawParams);
    if (
      (proto !== null && Object.getPrototypeOf(proto) !== null) ||
      Object.prototype.toString.call(rawParams) !== "[object Object]"
    ) {
      throw new Error("write_preview params must be a plain object");
    }
    const clean = Object.create(null);
    for (const key of Object.keys(rawParams)) {
      if (
        typeof key !== "string" ||
        key.length === 0 ||
        key !== key.trim() ||
        hasControlChar(key) ||
        FORBIDDEN_PARAM_KEYS.has(key)
      ) {
        throw new Error("write_preview params contains disallowed key");
      }
      const val = rawParams[key];
      if (typeof val !== "string" || val.trim().length === 0 || hasControlChar(val)) {
        throw new Error("write_preview params values must be non-empty strings without control characters");
      }
      clean[key] = val;
    }
    return clean;
  }

  function reconstructWriteTargetFromTemplate(urlTemplate, paramsMap) {
    if (
      typeof urlTemplate !== "string" ||
      !urlTemplate.startsWith("https://") ||
      urlTemplate !== urlTemplate.trim() ||
      hasControlChar(urlTemplate) ||
      urlTemplate.includes("?") ||
      urlTemplate.includes("#")
    ) {
      throw new Error("write_preview url_template must be a valid https URL template without query or fragment");
    }
    const templateRest = urlTemplate.slice("https://".length);
    if (
      templateRest.length === 0 ||
      templateRest.includes("://") ||
      /\s/.test(templateRest) ||
      templateRest.indexOf("/") <= 0
    ) {
      throw new Error("write_preview url_template has invalid host or path");
    }

    let expandedTemplate = "";
    const usedPathParams = new Set();
    let cursor = 0;
    while (cursor < templateRest.length) {
      const openIdx = templateRest.indexOf("{", cursor);
      const closeBeforeOpen = templateRest.indexOf("}", cursor);
      if (closeBeforeOpen !== -1 && (openIdx === -1 || closeBeforeOpen < openIdx)) {
        throw new Error("write_preview url_template has malformed closing brace");
      }
      if (openIdx === -1) {
        expandedTemplate += templateRest.slice(cursor);
        break;
      }
      expandedTemplate += templateRest.slice(cursor, openIdx);
      const closeIdx = templateRest.indexOf("}", openIdx + 1);
      if (closeIdx === -1) {
        throw new Error("write_preview url_template has unclosed placeholder");
      }
      const paramName = templateRest.slice(openIdx + 1, closeIdx);
      if (
        paramName.length === 0 ||
        paramName.includes("{") ||
        paramName.includes("}") ||
        paramName !== paramName.trim() ||
        hasControlChar(paramName) ||
        FORBIDDEN_PARAM_KEYS.has(paramName)
      ) {
        throw new Error("write_preview url_template has invalid placeholder name");
      }
      if (usedPathParams.has(paramName)) {
        throw new Error("write_preview url_template has duplicate placeholder");
      }
      if (!(paramName in paramsMap)) {
        throw new Error("write_preview params missing required path parameter: " + paramName);
      }
      const rawVal = paramsMap[paramName];
      if (
        rawVal.trim().length === 0 ||
        hasControlChar(rawVal) ||
        rawVal === "." ||
        rawVal === ".." ||
        /[\\/?#]/.test(rawVal) ||
        containsPercentEscape(rawVal)
      ) {
        throw new Error("write_preview path parameter has disallowed value: " + paramName);
      }
      usedPathParams.add(paramName);
      expandedTemplate += goPathEscape(rawVal);
      cursor = closeIdx + 1;
    }

    const queryKeys = Object.keys(paramsMap)
      .filter((k) => !usedPathParams.has(k))
      .sort();
    const encodedQuery = queryKeys
      .map((k) => goQueryEscape(k) + "=" + goQueryEscape(paramsMap[k]))
      .join("&");

    return expandedTemplate + (encodedQuery ? "?" + encodedQuery : "");
  }

  function validateReviewedWriteProposal(proposal, reviewedConstraints) {
    const hasWritePreview = proposal.write_preview !== undefined && proposal.write_preview !== null;
    const hasAnyWriteConstraint = reviewedConstraints.keys.some((k) => k.startsWith("write_"));
    if (hasWritePreview !== hasAnyWriteConstraint) {
      throw new Error(
        "write lease proposal mismatch between write_preview and write_* resource_constraints",
      );
    }
    if (!hasWritePreview) {
      return false;
    }

    const wp = proposal.write_preview;
    if (!wp || typeof wp !== "object" || Array.isArray(wp)) {
      throw new Error("reviewed lease proposal write_preview must be an object");
    }
    if (proposal.provider !== "google") {
      throw new Error("delegated write leases are permitted for google provider only");
    }
    if (Number(proposal.max_calls) !== 1) {
      throw new Error("delegated write leases require max_calls === 1");
    }
    if (
      !Array.isArray(proposal.allowed_ops) ||
      proposal.allowed_ops.length !== 1 ||
      typeof wp.op !== "string" ||
      wp.op.trim().length === 0 ||
      wp.op !== wp.op.trim() ||
      proposal.allowed_ops[0] !== wp.op
    ) {
      throw new Error("delegated write lease allowed_ops must match single write_preview.op");
    }
    if (
      reviewedConstraints.keys.length !== WRITE_LEASE_CONSTRAINT_KEYS.length ||
      WRITE_LEASE_CONSTRAINT_KEYS.some((k, idx) => reviewedConstraints.keys[idx] !== k)
    ) {
      throw new Error("delegated write lease resource_constraints must contain exact write binding keys only");
    }
    if (
      typeof wp.http_method !== "string" ||
      wp.http_method.trim().length === 0 ||
      wp.http_method !== wp.http_method.trim() ||
      typeof wp.target !== "string" ||
      wp.target.trim().length === 0 ||
      wp.target !== wp.target.trim() ||
      wp.target.includes("://")
    ) {
      throw new Error("write_preview has invalid http_method or target");
    }
    if (
      !isLowerHex64(wp.target_sha256) ||
      !isLowerHex64(wp.body_sha256) ||
      !isLowerHex64(wp.preview_sha256)
    ) {
      throw new Error("write_preview SHA-256 digests must be 64-char lowercase hex");
    }
    if (
      reviewedConstraints.map.write_op !== wp.op ||
      reviewedConstraints.map.write_target_sha256 !== wp.target_sha256 ||
      reviewedConstraints.map.write_body_sha256 !== wp.body_sha256 ||
      reviewedConstraints.map.write_preview_sha256 !== wp.preview_sha256
    ) {
      throw new Error("write_preview digests do not match reviewed write_* resource_constraints");
    }

    if (typeof wp.canonical_body !== "string" || wp.canonical_body.length === 0) {
      throw new Error("write_preview canonical_body must be a non-empty string");
    }
    const canonicalBodyBytes = utf8Bytes(wp.canonical_body);
    if (canonicalBodyBytes.length > MAX_WRITE_LEASE_BODY_BYTES) {
      throw new Error("write_preview canonical_body exceeds 64 KiB complete-review limit");
    }
    if (!Number.isSafeInteger(wp.body_bytes) || wp.body_bytes !== canonicalBodyBytes.length) {
      throw new Error("write_preview body_bytes does not match canonical_body UTF-8 byte length");
    }
    const computedBodyBytes = sha256Digest(canonicalBodyBytes);
    const computedBodyHex = bytesToLowerHex(computedBodyBytes);
    if (computedBodyHex !== wp.body_sha256 || computedBodyHex !== reviewedConstraints.map.write_body_sha256) {
      throw new Error("write_preview canonical_body does not match body_sha256 digest");
    }

    const fullURL = "https://" + wp.target;
    const computedTargetHex = bytesToLowerHex(
      sha256Digest(utf8Bytes(wp.http_method + " " + fullURL)),
    );
    if (
      computedTargetHex !== wp.target_sha256 ||
      computedTargetHex !== reviewedConstraints.map.write_target_sha256
    ) {
      throw new Error("write_preview target does not match target_sha256 digest");
    }

    const previewFramed = encodeFields(
      utf8Bytes("workit/lease-write-preview/v1"),
      utf8Bytes("google"),
      utf8Bytes(String(proposal.account || "").trim().toLowerCase()),
      utf8Bytes(wp.op),
      utf8Bytes(wp.http_method),
      utf8Bytes(fullURL),
      computedBodyBytes,
    );
    const computedPreviewHex = bytesToLowerHex(sha256Digest(previewFramed));
    if (
      computedPreviewHex !== wp.preview_sha256 ||
      computedPreviewHex !== reviewedConstraints.map.write_preview_sha256
    ) {
      throw new Error("write_preview metadata does not match preview_sha256 digest");
    }

    const paramsMap = validateWritePreviewParams(wp.params);
    const expectedTarget = reconstructWriteTargetFromTemplate(wp.url_template, paramsMap);
    if (expectedTarget !== wp.target) {
      throw new Error("write_preview url_template and params do not reconstruct target");
    }

    return true;
  }

  async function validateLeaseProposalPreview(proposal) {
    if (!proposal || typeof proposal !== "object" || Array.isArray(proposal)) {
      throw new Error("lease proposal must be an object");
    }
    const reviewedConstraints = canonicalizeStringMap(
      proposal.resource_constraints,
      "reviewed resource_constraints",
    );
    if (
      reviewedConstraints.map.provider !== proposal.provider ||
      String(reviewedConstraints.map.account || "").toLowerCase() !==
        String(proposal.account || "").toLowerCase()
    ) {
      throw new Error("reviewed lease proposal constraints do not match provider or account");
    }
    return validateReviewedWriteProposal(proposal, reviewedConstraints);
  }

  async function approveLeaseProposal(opts) {
    const gen = currentGen();
    const assertReviewCurrent =
      opts && typeof opts.assertReviewCurrent === "function" ? opts.assertReviewCurrent : null;
    const assertApprovalCurrent = () => {
      assertOpCurrent(gen);
      if (assertReviewCurrent) {
        assertReviewCurrent();
      }
    };
    assertApprovalCurrent();
    if (!unlockedSeed || !unlockedVaultId || !unlockedRecipientPk) {
      throw new Error("vault must be unlocked before approving a delegated lease");
    }
    const manifest = (opts && opts.manifest) || cachedManifest;
    const proposal = opts && opts.proposal;
    const grant = opts && opts.grant;
    if (!manifest || !manifest.vault || !proposal || !proposal.pairing_ref || !proposal.proposal_digest) {
      throw new Error("manifest and looked-up lease proposal are required");
    }
    if (typeof proposal.sid !== "string" || proposal.sid.trim().length === 0) {
      throw new Error("reviewed lease proposal is missing verifiable family binding (sid)");
    }
    const reviewedMaxExpiresAtSec = parseReviewedTimestampSec(proposal.max_expires_at, "max_expires_at");
    const reviewedProposalExpirySec = parseReviewedTimestampSec(proposal.expires_at, "expires_at");
    const reviewedConstraints = canonicalizeStringMap(
      proposal.resource_constraints,
      "reviewed resource_constraints",
    );
    if (
      reviewedConstraints.map.provider !== proposal.provider ||
      String(reviewedConstraints.map.account || "").toLowerCase() !== String(proposal.account || "").toLowerCase()
    ) {
      throw new Error("reviewed lease proposal constraints do not match provider or account");
    }
    const isWriteProposal = validateReviewedWriteProposal(proposal, reviewedConstraints);
    if (!grant || !grant.grant_id || !grant.blob) {
      throw new Error("matching unlocked vault grant is required");
    }
    if (
      grant.provider !== proposal.provider ||
      String(grant.account || "").toLowerCase() !== String(proposal.account || "").toLowerCase()
    ) {
      throw new Error("selected vault grant does not match lease proposal provider or account");
    }

    const trustSet = resolveTrustSet(opts && opts.trustSet);
    const preNowSec = sampleNowSec(opts);
    if (preNowSec >= reviewedProposalExpirySec || preNowSec >= reviewedMaxExpiresAtSec) {
      throw new Error("reviewed lease proposal has expired");
    }
    const verified = verifySelectedGrantPreOpen({
      manifest,
      grant,
      trustSet,
      vaultId: unlockedVaultId,
      epoch: manifest.vault.epoch,
      recipientPk: unlockedRecipientPk,
      requirePending: false,
      requireCurrent: true,
      nowSec: preNowSec,
    });

    const offerCeremony = await shell.runVerifiedCeremony("lease_approve", {
      epoch: manifest.vault.epoch,
      revision: manifest.vault.revision,
      proposalDigest: proposal.proposal_digest,
      expectedGen: gen,
    });
    assertApprovalCurrent();

    const offerRes = await shell.fetchVaultAPI(
      "/leases/v1/proposals/offer",
      "POST",
      {
        permit_id: offerCeremony.permit.permit_id,
        pairing_ref: proposal.pairing_ref,
        grant_id: grant.grant_id,
        expected_epoch: manifest.vault.epoch,
        expected_revision: manifest.vault.revision,
      },
      gen,
    );
    assertApprovalCurrent();
    const offer = offerRes.data;

    const postOfferNowSec = sampleNowSec(opts);
    verifySelectedGrantPreOpen({
      manifest,
      grant,
      trustSet,
      vaultId: unlockedVaultId,
      epoch: manifest.vault.epoch,
      recipientPk: unlockedRecipientPk,
      requirePending: false,
      requireCurrent: true,
      nowSec: postOfferNowSec,
    });

    if (
      !offer ||
      offer.grant_id !== grant.grant_id ||
      Number(offer.generation) !== Number(grant.generation) ||
      !offer.proposal ||
      offer.proposal.action !== "lease_approve" ||
      offer.proposal.client_id !== proposal.client_id ||
      offer.proposal.sid !== proposal.sid ||
      offer.proposal.request_hash !== proposal.proposal_digest ||
      Number(offer.proposal.max_calls) !== Number(proposal.max_calls)
    ) {
      throw new Error("lease guest offer does not match the reviewed immutable proposal");
    }
    assertCanonicalOpsEqual(proposal.allowed_ops, offer.proposal.allowed_ops);
    if (
      isWriteProposal &&
      (Number(offer.proposal.max_calls) !== 1 ||
        offer.proposal.allowed_ops.length !== 1 ||
        offer.proposal.allowed_ops[0] !== proposal.write_preview.op)
    ) {
      throw new Error("write lease guest offer violates single-write max_calls=1 or allowed_ops invariant");
    }
    if (!sameCanonicalStringMap(proposal.resource_constraints, offer.proposal.resource_constraints)) {
      throw new Error("lease guest offer resource_constraints mismatch against reviewed proposal");
    }
    if (
      typeof offer.offer_expiry !== "number" ||
      !Number.isSafeInteger(offer.offer_expiry) ||
      postOfferNowSec >= offer.offer_expiry
    ) {
      throw new Error("lease guest offer is expired or invalid");
    }
    if (
      typeof offer.proposal.deadline !== "number" ||
      !Number.isSafeInteger(offer.proposal.deadline) ||
      postOfferNowSec >= offer.proposal.deadline
    ) {
      throw new Error("lease proposal deadline has expired");
    }
    if (offer.proposal.deadline > reviewedMaxExpiresAtSec) {
      throw new Error("lease guest offer deadline exceeds reviewed max_expires_at bound");
    }
    if (offer.proposal.deadline > postOfferNowSec + 3600) {
      throw new Error("lease guest offer deadline exceeds 1-hour maximum ceiling");
    }
    if (BigInt(offer.proposal.deadline) > verified.parsed.binding.expiresAt) {
      throw new Error("lease guest offer deadline exceeds grant expiry");
    }
    if (offer.offer_expiry > offer.proposal.deadline || postOfferNowSec >= reviewedProposalExpirySec) {
      throw new Error("lease guest offer expiry exceeds reviewed proposal bounds");
    }

    const requestHashBytes = decodeBase64URL(proposal.proposal_digest);
    const guestPub = decodeBase64URL(offer.guest_public_key);
    const qBytes = marshalOperationProposal({
      action: "lease_approve",
      clientId: proposal.client_id,
      sid: proposal.sid,
      allowedOps: proposal.allowed_ops.slice(),
      resourceConstraints: reviewedConstraints.map,
      maxCalls: BigInt(proposal.max_calls),
      deadline: BigInt(offer.proposal.deadline),
      requestHash: requestHashBytes,
    });
    const transcriptBytes = marshalGuestOfferTranscript({
      bindingBytes: verified.parsed.outerB,
      blobDigest: verified.parsed.blobDigest,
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

    assertApprovalCurrent();
    const opened = await openGrantDEK(unlockedSeed, verified.blobBytes, unlockedRecipientPk);
    let guestFrame;
    try {
      assertApprovalCurrent();
      guestFrame = await sealGuestUse(guestPub, opened.dek, transcriptBytes);
      assertApprovalCurrent();
    } finally {
      wipeBytes(opened.dek);
    }

    const approveCeremony = await shell.runVerifiedCeremony("lease_approve", {
      epoch: manifest.vault.epoch,
      revision: manifest.vault.revision,
      proposalDigest: proposal.proposal_digest,
      expectedGen: gen,
    });
    assertApprovalCurrent();

    const postApproveNowSec = sampleNowSec(opts);
    if (
      postApproveNowSec >= offer.offer_expiry ||
      postApproveNowSec >= offer.proposal.deadline ||
      BigInt(postApproveNowSec) >= verified.parsed.binding.expiresAt
    ) {
      throw new Error("lease guest offer or grant expired before approval submission");
    }

    assertApprovalCurrent();
    const approveRes = await shell.fetchVaultAPI(
      "/leases/v1/approve",
      "POST",
      {
        permit_id: approveCeremony.permit.permit_id,
        pairing_ref: proposal.pairing_ref,
        expected_epoch: manifest.vault.epoch,
        expected_revision: manifest.vault.revision,
        offer_id: offer.offer_id,
        guest_frame: encodeBase64URL(guestFrame),
      },
      gen,
    );
    assertOpCurrent(gen);

    if (
      approveRes.data &&
      (approveRes.data.rotated === true ||
        (Number.isSafeInteger(approveRes.data.generation) && approveRes.data.generation !== grant.generation))
    ) {
      cachedUnlockedGrants = cachedUnlockedGrants.filter((g) => !g || g.grant_id !== grant.grant_id);
    }

    shell.setText("vault-error", "");
    shell.setText("vault-status", "Delegated lease approved and active in RAM");
    return approveRes.data;
  }

  async function listActiveLeases() {
    const gen = currentGen();
    const res = await shell.fetchVaultAPI("/leases/v1", "GET", undefined, gen);
    assertOpCurrent(gen);
    return res.data && Array.isArray(res.data.leases) ? res.data.leases : [];
  }

  async function revokeLease(leaseId) {
    const gen = currentGen();
    const trimmed = String(leaseId || "").trim();
    if (!trimmed) {
      throw new Error("lease_id is required");
    }
    await shell.fetchVaultAPI("/leases/v1/" + encodeURIComponent(trimmed), "DELETE", undefined, gen);
    assertOpCurrent(gen);
    shell.setText("vault-error", "");
    shell.setText("vault-status", "Delegated lease revoked immediately");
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
    lookupLeaseProposal,
    validateLeaseProposalPreview,
    approveLeaseProposal,
    listActiveLeases,
    revokeLease,
    getUnlockedGrants: () => cachedUnlockedGrants.slice(),
    getManifest: () => cachedManifest,
    lock: () => {
      wipeUnlockedMaterial();
      shell.lock();
    },
    getUnlockedState: () => ({
      unlocked: Boolean(unlockedVMK && unlockedSeed),
      epoch: unlockedEpoch,
      revision: unlockedRevision,
      hasManifest: Boolean(cachedManifest),
      grantCount: cachedUnlockedGrants.length,
    }),
  };
}
