import * as cryptoApi from "./crypto.mjs";
import * as wrapApi from "./wrap.mjs";
import * as prfApi from "./prf.mjs";
import * as shellApi from "./shell.js";
import * as trustApi from "./trust.mjs";
import * as unlockApi from "./unlock.mjs";

const vaultExports = Object.freeze({
  ...cryptoApi,
  ...wrapApi,
  ...prfApi,
  ...shellApi,
  ...trustApi,
  ...unlockApi,
});

// Expose module exports strictly for offline Node.js verification (never in browsers).
if (typeof module !== "undefined" && module && typeof module.exports === "object") {
  module.exports = vaultExports;
}

function setSelectOptions(doc, id, items, options) {
  const opts = options && typeof options === "object" ? options : {};
  const preserveMissingAsBlank = Boolean(opts.preserveMissingAsBlank);
  const keepBlank = Boolean(opts.keepBlank);
  const blankLabel = typeof opts.blankLabel === "string" && opts.blankLabel ? opts.blankLabel : "-- Select --";
  if (!doc || typeof doc.getElementById !== "function") {
    return { hasPrev: false, missingPrev: false, stayedBlank: false };
  }
  const el = doc.getElementById(id);
  if (!el) {
    return { hasPrev: false, missingPrev: false, stayedBlank: false };
  }
  const prevValue = typeof el.value === "string" ? el.value : "";
  const hasPrev = prevValue !== "" && items.some((item) => String(item.value) === prevValue);
  const missingPrev = preserveMissingAsBlank && prevValue !== "" && !hasPrev;
  const shouldStayBlank = preserveMissingAsBlank && items.length > 0 && (missingPrev || (keepBlank && prevValue === ""));
  if (typeof el.removeChild === "function") {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }
  if (typeof doc.createElement !== "function" || typeof el.appendChild !== "function") {
    if ("value" in el) {
      if (items.length === 0 || shouldStayBlank) {
        el.value = "";
      } else {
        el.value = hasPrev ? prevValue : String(items[0].value);
      }
    }
    return { hasPrev, missingPrev, stayedBlank: shouldStayBlank };
  }
  if (shouldStayBlank) {
    const blankOpt = doc.createElement("option");
    blankOpt.value = "";
    blankOpt.textContent = blankLabel;
    el.appendChild(blankOpt);
  }
  for (const item of items) {
    const opt = doc.createElement("option");
    opt.value = String(item.value);
    opt.textContent = String(item.label);
    el.appendChild(opt);
  }
  if (items.length > 0 && "value" in el) {
    el.value = shouldStayBlank ? "" : hasPrev ? prevValue : String(items[0].value);
  } else if ("value" in el) {
    el.value = "";
  }
  return { hasPrev, missingPrev, stayedBlank: shouldStayBlank };
}

const DEFAULT_READ_OP_BY_PROVIDER = Object.freeze({
  google: "gmail_search",
  m365: "m365_outlook_search",
});

function sameVaultVersion(a, b) {
  if (!a || !b) {
    return false;
  }
  return a.vaultId === b.vaultId && a.epoch === b.epoch && a.revision === b.revision;
}

function sameSlotTarget(a, b) {
  if (!a || !b) {
    return false;
  }
  return a.slot_id === b.slot_id && a.kind === b.kind && a.epoch === b.epoch;
}

function sameGrantTarget(a, b) {
  if (!a || !b) {
    return false;
  }
  return (
    a.grant_id === b.grant_id &&
    a.provider === b.provider &&
    a.account === b.account &&
    a.epoch === b.epoch &&
    a.generation === b.generation &&
    a.revision === b.revision &&
    a.state === b.state &&
    a.blob_hash === b.blob_hash &&
    a.binding_hash === b.binding_hash
  );
}

function readInputValue(doc, id) {
  if (!doc || typeof doc.getElementById !== "function") {
    return "";
  }
  const el = doc.getElementById(id);
  return el && typeof el.value === "string" ? el.value : "";
}

function setInputValue(doc, id, val) {
  if (!doc || typeof doc.getElementById !== "function") {
    return;
  }
  const el = doc.getElementById(id);
  if (el && "value" in el) {
    el.value = String(val);
  }
}

function isCheckboxChecked(doc, id) {
  if (!doc || typeof doc.getElementById !== "function") {
    return false;
  }
  const el = doc.getElementById(id);
  return Boolean(el && el.checked === true);
}

function setCheckboxChecked(doc, id, val) {
  if (!doc || typeof doc.getElementById !== "function") {
    return;
  }
  const el = doc.getElementById(id);
  if (el && "checked" in el) {
    el.checked = Boolean(val);
  }
}

function setSafeAuthorizeLink(doc, rawURL) {
  if (!doc || typeof doc.getElementById !== "function") {
    return;
  }
  const link = doc.getElementById("vault-authorize-link");
  if (!link) {
    return;
  }
  if (typeof rawURL !== "string" || rawURL.length === 0) {
    link.textContent = "";
    if (typeof link.removeAttribute === "function") {
      link.removeAttribute("href");
    } else if ("href" in link) {
      link.href = "";
    }
    return;
  }
  let safeHref = "";
  try {
    const base =
      typeof window !== "undefined" && window && window.location && window.location.origin
        ? window.location.origin
        : "https://workit.automagik.si";
    const parsed = new URL(rawURL, base);
    if (parsed.origin === base && parsed.pathname.startsWith("/connections/")) {
      safeHref = parsed.pathname + parsed.search;
    }
  } catch {
    safeHref = "";
  }
  if (!safeHref) {
    link.textContent = "Provider authorization URL ready";
    return;
  }
  if (typeof link.setAttribute === "function") {
    link.setAttribute("href", safeHref);
  } else if ("href" in link) {
    link.href = safeHref;
  }
  link.textContent = "Continue to provider authorization";
}

function bindEvent(doc, id, eventName, handler) {
  if (!doc || typeof doc.getElementById !== "function") {
    return;
  }
  const el = doc.getElementById(id);
  if (el && typeof el.addEventListener === "function") {
    el.addEventListener(eventName, handler);
  }
}

function bindClick(doc, id, handler) {
  bindEvent(doc, id, "click", handler);
}

export function bootstrapVaultBrowserUI(win, doc) {
  const shell = shellApi.createVaultShell({
    window: win,
    document: doc,
    fetch: win.fetch.bind(win),
    navigator: win.navigator,
    setTimeout: win.setTimeout.bind(win),
    clearTimeout: win.clearTimeout.bind(win),
  });
  // Provision build-time pinned guest verification trust set directly into the real client.
  const client = unlockApi.createVaultClient(shell, {
    pinnedTrustSet: trustApi.getPinnedGuestTrustSet(),
  });
  shell.installLifecycleGuards();

  let pendingRecoveryConfirm = null;
  let displayedVaultVersion = null;
  let displayedSlotsById = new Map();
  let displayedGrantsById = new Map();
  let displayedLeaseProposal = null;
  let displayedLeaseGrant = null;
  let leaseLookupSeq = 0;
  let activeLeasesSeq = 0;
  const blankedSelects = new Set();

  function cancelPendingRecoveryConfirm(reason) {
    if (pendingRecoveryConfirm) {
      const reject = pendingRecoveryConfirm.reject;
      pendingRecoveryConfirm = null;
      reject(new Error(reason || "recovery code confirmation cancelled"));
    }
  }

  shell.onClear(() => {
    leaseLookupSeq += 1;
    activeLeasesSeq += 1;
    displayedVaultVersion = null;
    displayedSlotsById = new Map();
    displayedGrantsById = new Map();
    displayedLeaseProposal = null;
    displayedLeaseGrant = null;
    setCheckboxChecked(doc, "vault-remove-slot-confirm", false);
    setCheckboxChecked(doc, "vault-delete-grant-confirm", false);
    setCheckboxChecked(doc, "vault-exec-approve-check", false);
    setCheckboxChecked(doc, "lease-approve-confirm", false);
    setInputValue(doc, "lease-pairing-ref-input", "");
    shell.setText("lease-proposal-summary", "");
    shell.setText("lease-active-list", "");
    setSelectOptions(doc, "lease-revoke-select", []);
    cancelPendingRecoveryConfirm("vault cleared during recovery confirmation");
  });

  function requestRecoveryConfirmation({ grouped, canonical, printText }) {
    cancelPendingRecoveryConfirm("superseded by new recovery confirmation");
    shell.setText("vault-recovery-display", grouped);
    shell.setText("vault-recovery-print-view", printText);
    shell.setText("vault-status", "Record your recovery code and re-enter it below to confirm.");
    shell.setText("vault-error", "");
    setInputValue(doc, "vault-recovery-confirm", "");

    const expectedCanonical = String(canonical || "").toUpperCase();
    return new Promise((resolve, reject) => {
      pendingRecoveryConfirm = {
        expectedCanonical,
        resolve,
        reject,
      };
    });
  }

  function reconcileManifestGrants(manifest) {
    const manifestGrants = manifest && Array.isArray(manifest.grants) ? manifest.grants : [];
    const unlockedById = new Map();
    for (const g of client.getUnlockedGrants()) {
      if (g && g.grant_id) {
        unlockedById.set(g.grant_id, g);
      }
    }
    return manifestGrants.map((summary) => {
      const cached = unlockedById.get(summary.grant_id);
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
        return Object.assign({}, summary, {
          blob: cached.blob,
          signer_id: cached.signer_id,
          receipt: cached.receipt,
        });
      }
      return Object.assign({}, summary);
    });
  }

  function renderManifestState(manifest) {
    if (!manifest) {
      return;
    }
    const prevVaultVersion = displayedVaultVersion;
    const prevSlotsById = displayedSlotsById;
    const prevGrantsById = displayedGrantsById;
    const prevSelectedSlotId = readInputValue(doc, "vault-remove-slot-select");
    const prevSelectedGrantId = readInputValue(doc, "vault-grant-select");
    const prevSelectedSlot = prevSelectedSlotId ? prevSlotsById.get(prevSelectedSlotId) || null : null;
    const prevSelectedGrant = prevSelectedGrantId ? prevGrantsById.get(prevSelectedGrantId) || null : null;

    const activeCreds = (manifest.credentials || []).filter((c) => c && c.active && c.credential_id);
    const credOptions = activeCreds.map((c, idx) => ({
      value: c.credential_id,
      label:
        "Passkey " +
        String(idx + 1) +
        " (" +
        String(c.credential_id).slice(0, 12) +
        (c.device_type ? ", " + String(c.device_type) : "") +
        ")",
    }));
    setSelectOptions(doc, "vault-create-cred-select", credOptions);
    setSelectOptions(doc, "vault-recovery-cred-select", credOptions);
    setSelectOptions(doc, "vault-reset-cred-select", credOptions);

    const enrolledSlots =
      manifest.has_vault && manifest.vault && Array.isArray(manifest.vault.slots)
        ? manifest.vault.slots
        : [];
    const nextVaultVersion =
      manifest.has_vault && manifest.vault
        ? {
            vaultId: manifest.vault.vault_id,
            epoch: manifest.vault.epoch,
            revision: manifest.vault.revision,
          }
        : null;
    const nextSlotsById = new Map();
    for (const s of enrolledSlots) {
      if (s && s.kind === "passkey" && s.slot_id) {
        nextSlotsById.set(s.slot_id, {
          slot_id: s.slot_id,
          kind: s.kind,
          epoch: s.epoch,
        });
      }
    }
    const nextSelectedSlot = prevSelectedSlotId ? nextSlotsById.get(prevSelectedSlotId) || null : null;
    if (
      !prevSelectedSlotId ||
      !sameVaultVersion(prevVaultVersion, nextVaultVersion) ||
      !sameSlotTarget(prevSelectedSlot, nextSelectedSlot)
    ) {
      setCheckboxChecked(doc, "vault-remove-slot-confirm", false);
    }
    if (!sameVaultVersion(prevVaultVersion, nextVaultVersion)) {
      setCheckboxChecked(doc, "lease-approve-confirm", false);
    }
    displayedVaultVersion = nextVaultVersion;
    displayedSlotsById = nextSlotsById;

    const enrolledPasskeyIds = new Set(
      enrolledSlots.filter((s) => s.kind === "passkey").map((s) => s.slot_id),
    );
    const addableCreds = credOptions.filter((opt) => !enrolledPasskeyIds.has(opt.value));
    setSelectOptions(doc, "vault-add-slot-select", addableCreds.length > 0 ? addableCreds : credOptions);

    const removableSlots = enrolledSlots
      .filter((s) => s.kind === "passkey")
      .map((s, idx) => ({
        value: s.slot_id,
        label: "Enrolled passkey " + String(idx + 1) + " (" + String(s.slot_id).slice(0, 12) + ")",
      }));
    const slotSelectResult = setSelectOptions(doc, "vault-remove-slot-select", removableSlots, {
      preserveMissingAsBlank: true,
      keepBlank: blankedSelects.has("vault-remove-slot-select"),
      blankLabel: "-- Select passkey slot --",
    });
    if (slotSelectResult && slotSelectResult.stayedBlank) {
      blankedSelects.add("vault-remove-slot-select");
    } else {
      blankedSelects.delete("vault-remove-slot-select");
    }

    if (manifest.has_vault && manifest.vault) {
      const pkCount = removableSlots.length;
      const recCount = enrolledSlots.filter((s) => s.kind === "recovery").length;
      shell.setText(
        "vault-slots-list",
        String(pkCount) + " passkey slot(s), " + String(recCount) + " recovery slot(s)",
      );
    } else {
      shell.setText("vault-slots-list", "No vault slots enrolled");
    }

    const displayGrants = reconcileManifestGrants(manifest);
    const nextGrantsById = new Map();
    for (const g of displayGrants) {
      if (g && g.grant_id) {
        nextGrantsById.set(g.grant_id, g);
      }
    }
    const nextSelectedGrant = prevSelectedGrantId ? nextGrantsById.get(prevSelectedGrantId) || null : null;
    const grantUnchanged = Boolean(prevSelectedGrantId) && sameGrantTarget(prevSelectedGrant, nextSelectedGrant);
    if (!grantUnchanged) {
      setCheckboxChecked(doc, "vault-delete-grant-confirm", false);
      setCheckboxChecked(doc, "vault-exec-approve-check", false);
    } else if (!sameVaultVersion(prevVaultVersion, nextVaultVersion)) {
      setCheckboxChecked(doc, "vault-exec-approve-check", false);
    }
    if (displayedLeaseProposal && displayedLeaseProposal.grant && displayedLeaseProposal.grant.grant_id) {
      const reviewedLeaseGrant = displayedLeaseGrant || displayedLeaseProposal.grant;
      const nextLeaseGrant = nextGrantsById.get(displayedLeaseProposal.grant.grant_id) || null;
      if (!nextLeaseGrant || !sameGrantTarget(reviewedLeaseGrant, nextLeaseGrant)) {
        setCheckboxChecked(doc, "lease-approve-confirm", false);
        displayedLeaseGrant = nextLeaseGrant ? Object.assign({}, nextLeaseGrant) : null;
      }
    }
    displayedGrantsById = nextGrantsById;

    if (displayGrants.length === 0) {
      shell.setText("vault-grants-list", "No vault grants enrolled");
      setSelectOptions(doc, "vault-grant-select", []);
      blankedSelects.delete("vault-grant-select");
    } else {
      const summaryLines = displayGrants.map(
        (g) =>
          String(g.provider) +
          " / " +
          String(g.account || "(pending)") +
          " [" +
          String(g.state) +
          ", gen " +
          String(g.generation) +
          ", rev " +
          String(g.revision) +
          "]",
      );
      shell.setText("vault-grants-list", summaryLines.join(" | "));
      const grantSelectResult = setSelectOptions(
        doc,
        "vault-grant-select",
        displayGrants.map((g) => ({
          value: g.grant_id,
          label:
            String(g.provider) +
            ": " +
            String(g.account || g.grant_id.slice(0, 10)) +
            " (" +
            String(g.state) +
            ", gen " +
            String(g.generation) +
            ", rev " +
            String(g.revision) +
            ")",
        })),
        {
          preserveMissingAsBlank: true,
          keepBlank: blankedSelects.has("vault-grant-select"),
          blankLabel: "-- Select vault grant --",
        },
      );
      if (grantSelectResult && grantSelectResult.stayedBlank) {
        blankedSelects.add("vault-grant-select");
      } else {
        blankedSelects.delete("vault-grant-select");
      }
    }
  }

  async function ensureSessionAndManifest() {
    const state = shell.getState();
    if (state.restoredFromBFCache) {
      throw new Error("restored page cannot perform vault operations");
    }
    if (state.locked || !state.hasCsrfToken) {
      const sess = await shell.loadSession();
      if (!sess || !sess.authenticated) {
        throw new Error("sign in with Automagik ID first");
      }
    }
    const manifest = await client.loadManifest();
    if (manifest) {
      renderManifestState(manifest);
      return manifest;
    }
    const current = client.getManifest();
    if (!current) {
      throw new Error("vault manifest refresh was superseded; retry");
    }
    return current;
  }

  function findGrantById(manifest, grantId) {
    if (!grantId) {
      return null;
    }
    const reconciled = reconcileManifestGrants(manifest || client.getManifest());
    return reconciled.find((g) => g && g.grant_id === grantId) || null;
  }

  function findSelectedGrant(manifest) {
    const grantId = readInputValue(doc, "vault-grant-select");
    return findGrantById(manifest, grantId);
  }

  function reportError(err, fallback) {
    shell.setText("vault-error", err && err.message ? err.message : fallback);
  }

  const wireUI = () => {
    const clearSlotRemovalConfirm = () => {
      setCheckboxChecked(doc, "vault-remove-slot-confirm", false);
      if (readInputValue(doc, "vault-remove-slot-select") !== "") {
        blankedSelects.delete("vault-remove-slot-select");
      }
    };
    bindEvent(doc, "vault-remove-slot-select", "change", clearSlotRemovalConfirm);
    bindEvent(doc, "vault-remove-slot-select", "input", clearSlotRemovalConfirm);

    const clearGrantApprovals = () => {
      setCheckboxChecked(doc, "vault-delete-grant-confirm", false);
      setCheckboxChecked(doc, "vault-exec-approve-check", false);
      if (readInputValue(doc, "vault-grant-select") !== "") {
        blankedSelects.delete("vault-grant-select");
      }
    };
    bindEvent(doc, "vault-grant-select", "change", clearGrantApprovals);
    bindEvent(doc, "vault-grant-select", "input", clearGrantApprovals);

    const clearReadApproval = () => {
      setCheckboxChecked(doc, "vault-exec-approve-check", false);
    };
    bindEvent(doc, "vault-exec-op-select", "change", clearReadApproval);
    bindEvent(doc, "vault-exec-op-select", "input", clearReadApproval);
    bindEvent(doc, "vault-exec-args-input", "input", clearReadApproval);
    bindEvent(doc, "vault-exec-args-input", "change", clearReadApproval);

    bindClick(doc, "vault-recovery-print-btn", () => {
      const printText = readInputValue(doc, "vault-recovery-print-view");
      const el = doc.getElementById("vault-recovery-print-view");
      const text = el && el.textContent ? el.textContent : printText;
      if (!text) {
        shell.setText("vault-error", "No recovery code is currently displayed to print.");
        return;
      }
      shell.setText(
        "vault-status",
        "Print requested (warning: OS print spooler and printer memory will process this recovery code).",
      );
      if (typeof win.print === "function") {
        win.print();
      }
    });

    bindClick(doc, "vault-recovery-confirm-btn", () => {
      if (!pendingRecoveryConfirm) {
        shell.setText("vault-error", "No recovery code confirmation is currently pending.");
        return;
      }
      const entered = readInputValue(doc, "vault-recovery-confirm");
      setInputValue(doc, "vault-recovery-confirm", "");
      const normalized = String(entered || "")
        .replace(/[\s-]+/g, "")
        .toUpperCase();
      if (normalized !== pendingRecoveryConfirm.expectedCanonical) {
        shell.setText(
          "vault-error",
          "Re-entered recovery code does not match. Commit blocked until the exact 52-char code is entered.",
        );
        return;
      }
      const resolve = pendingRecoveryConfirm.resolve;
      pendingRecoveryConfirm = null;
      shell.setText("vault-error", "");
      resolve(entered);
    });

    bindClick(doc, "vault-recovery-cancel-btn", () => {
      setInputValue(doc, "vault-recovery-confirm", "");
      cancelPendingRecoveryConfirm("recovery code confirmation cancelled by user");
      shell.setText("vault-status", "Recovery confirmation cancelled.");
    });

    bindClick(doc, "vault-create-btn", () => {
      void (async () => {
        const manifest = await ensureSessionAndManifest();
        const credentialId = readInputValue(doc, "vault-create-cred-select");
        const credMeta = (manifest.credentials || []).find((c) => c && c.credential_id === credentialId);
        await client.createVault({
          manifest,
          credentialId,
          transports: credMeta && credMeta.transports,
          confirmRecoveryCode: requestRecoveryConfirmation,
        });
        const updated = await client.loadManifest();
        if (updated) {
          renderManifestState(updated);
        }
      })().catch((err) => reportError(err, "Vault creation failed"));
    });

    bindClick(doc, "vault-unlock-btn", () => {
      void (async () => {
        const manifest = await ensureSessionAndManifest();
        await client.unlockWithPasskey({ manifest });
        if (client.getManifest() === manifest) {
          renderManifestState(manifest);
        }
      })().catch((err) => reportError(err, "Unlock failed"));
    });

    bindClick(doc, "vault-recovery-unlock-btn", () => {
      void (async () => {
        const code = readInputValue(doc, "vault-recovery-input");
        setInputValue(doc, "vault-recovery-input", "");
        const manifest = await ensureSessionAndManifest();
        const replacementCredentialId = readInputValue(doc, "vault-recovery-cred-select");
        const credMeta = (manifest.credentials || []).find(
          (c) => c && c.credential_id === replacementCredentialId,
        );
        await client.recoverVault({
          manifest,
          recoveryCode: code,
          replacementCredentialId,
          transports: credMeta && credMeta.transports,
          confirmNewRecoveryCode: requestRecoveryConfirmation,
        });
        const updated = await client.loadManifest();
        if (updated) {
          renderManifestState(updated);
        }
      })().catch((err) => reportError(err, "Recovery unlock and epoch renewal failed"));
    });

    bindClick(doc, "vault-add-slot-btn", () => {
      void (async () => {
        const manifest = await ensureSessionAndManifest();
        const newCredentialId = readInputValue(doc, "vault-add-slot-select");
        const credMeta = (manifest.credentials || []).find((c) => c && c.credential_id === newCredentialId);
        await client.addPasskeySlot({
          manifest,
          newCredentialId,
          transports: credMeta && credMeta.transports,
        });
        const updated = await client.loadManifest();
        if (updated) {
          renderManifestState(updated);
        }
      })().catch((err) => reportError(err, "Add passkey slot failed"));
    });

    bindClick(doc, "vault-remove-slot-btn", () => {
      void (async () => {
        if (!isCheckboxChecked(doc, "vault-remove-slot-confirm")) {
          throw new Error("check the confirmation box before removing a passkey slot");
        }
        const capturedSlotId = readInputValue(doc, "vault-remove-slot-select");
        const capturedVaultVersion = displayedVaultVersion ? Object.assign({}, displayedVaultVersion) : null;
        const capturedSlot = capturedSlotId ? displayedSlotsById.get(capturedSlotId) || null : null;
        if (!capturedSlotId || !capturedVaultVersion || !capturedSlot) {
          setCheckboxChecked(doc, "vault-remove-slot-confirm", false);
          await ensureSessionAndManifest();
          throw new Error("select an enrolled passkey slot and confirm removal again");
        }
        const manifest = await ensureSessionAndManifest();
        const freshVault = manifest && manifest.has_vault && manifest.vault ? manifest.vault : null;
        const freshSlot =
          freshVault && Array.isArray(freshVault.slots)
            ? freshVault.slots.find((s) => s && s.kind === "passkey" && s.slot_id === capturedSlotId) || null
            : null;
        if (
          !freshVault ||
          !freshSlot ||
          freshVault.vault_id !== capturedVaultVersion.vaultId ||
          freshVault.epoch !== capturedVaultVersion.epoch ||
          freshVault.revision !== capturedVaultVersion.revision ||
          freshSlot.epoch !== capturedSlot.epoch
        ) {
          setCheckboxChecked(doc, "vault-remove-slot-confirm", false);
          throw new Error(
            "selected passkey slot or vault version changed before removal; review the updated selection and confirm again",
          );
        }
        await client.removePasskeySlot({ manifest, slotId: capturedSlotId, kind: "passkey" });
        setCheckboxChecked(doc, "vault-remove-slot-confirm", false);
        const updated = await client.loadManifest();
        if (updated) {
          renderManifestState(updated);
        }
      })().catch((err) => reportError(err, "Remove passkey slot failed"));
    });

    bindClick(doc, "vault-reset-btn", () => {
      void (async () => {
        const checked = isCheckboxChecked(doc, "vault-reset-confirm-check");
        const typed = readInputValue(doc, "vault-reset-confirm-text").trim();
        if (!checked || typed !== "RESET") {
          throw new Error("check confirmation box and type RESET to authorize destructive vault reset");
        }
        const manifest = await ensureSessionAndManifest();
        const replacementCredentialId = readInputValue(doc, "vault-reset-cred-select");
        const credMeta = (manifest.credentials || []).find(
          (c) => c && c.credential_id === replacementCredentialId,
        );
        await client.destructiveResetVault({
          manifest,
          confirmDestructive: true,
          replacementCredentialId,
          transports: credMeta && credMeta.transports,
          confirmNewRecoveryCode: requestRecoveryConfirmation,
        });
        setCheckboxChecked(doc, "vault-reset-confirm-check", false);
        setInputValue(doc, "vault-reset-confirm-text", "");
        const updated = await client.loadManifest();
        if (updated) {
          renderManifestState(updated);
        }
      })().catch((err) => reportError(err, "Destructive vault reset failed"));
    });

    const handleConnect = (provider) => {
      void (async () => {
        const manifest = await ensureSessionAndManifest();
        const startOpts = {
          manifest,
          provider,
          readonly: true,
        };
        if (provider === "google") {
          startOpts.services = ["gmail", "calendar"];
        }
        const started = await client.startVaultGrant(startOpts);
        setSafeAuthorizeLink(doc, started && started.authorize_url ? started.authorize_url : "");
        shell.setText("vault-error", "");
        shell.setText(
          "vault-status",
          "Provider authorization started (" + String(provider) + "). Complete consent and return here to acknowledge.",
        );
      })().catch((err) => reportError(err, "Provider connect failed"));
    };

    bindClick(doc, "vault-connect-google-btn", () => handleConnect("google"));
    bindClick(doc, "vault-connect-m365-btn", () => handleConnect("m365"));

    bindClick(doc, "vault-ack-grant-btn", () => {
      void (async () => {
        const capturedGrantId = readInputValue(doc, "vault-grant-select");
        const manifest = await ensureSessionAndManifest();
        let grant = capturedGrantId ? findGrantById(manifest, capturedGrantId) : findSelectedGrant(manifest);
        if (!grant) {
          throw new Error("select a pending vault grant to acknowledge");
        }
        const targetGrantId = grant.grant_id;
        if (!grant.blob || !client.getUnlockedState().unlocked) {
          // Returning-tab flow: fetch verified grant bodies via passkey unlock if not yet unlocked.
          await client.unlockWithPasskey({ manifest });
          if (client.getManifest() === manifest) {
            renderManifestState(manifest);
          }
          grant = findGrantById(manifest, targetGrantId);
        }
        if (!grant) {
          throw new Error("select a pending vault grant to acknowledge");
        }
        const acked = await client.ackPendingGrant({ manifest, grant });
        if (acked && grant && grant.grant_id) {
          setCheckboxChecked(doc, "vault-delete-grant-confirm", false);
          setCheckboxChecked(doc, "vault-exec-approve-check", false);
          displayedGrantsById.set(
            grant.grant_id,
            Object.assign({}, grant, {
              state: acked.state,
              revision: acked.revision,
              pending_until: undefined,
            }),
          );
        }
        const updated = await client.loadManifest();
        if (updated) {
          renderManifestState(updated);
        }
      })().catch((err) => reportError(err, "Pending grant ACK failed"));
    });

    bindClick(doc, "vault-delete-grant-btn", () => {
      void (async () => {
        if (!isCheckboxChecked(doc, "vault-delete-grant-confirm")) {
          throw new Error("check the confirmation box before deleting a provider grant");
        }
        const capturedGrantId = readInputValue(doc, "vault-grant-select");
        const capturedGrant = capturedGrantId ? displayedGrantsById.get(capturedGrantId) || null : null;
        if (!capturedGrantId || !capturedGrant) {
          setCheckboxChecked(doc, "vault-delete-grant-confirm", false);
          await ensureSessionAndManifest();
          throw new Error("select a vault grant and confirm deletion again");
        }
        const manifest = await ensureSessionAndManifest();
        const freshGrant = findGrantById(manifest, capturedGrantId);
        if (!freshGrant || !sameGrantTarget(capturedGrant, freshGrant)) {
          setCheckboxChecked(doc, "vault-delete-grant-confirm", false);
          throw new Error(
            "selected vault grant changed or disappeared before deletion; review the updated grant and confirm again",
          );
        }
        await client.deleteVaultGrant({ manifest, grant: freshGrant, action: "vault_connect" });
        setCheckboxChecked(doc, "vault-delete-grant-confirm", false);
        const updated = await client.loadManifest();
        if (updated) {
          renderManifestState(updated);
        }
      })().catch((err) => reportError(err, "Grant deletion failed"));
    });

    bindClick(doc, "vault-exec-btn", () => {
      void (async () => {
        if (!isCheckboxChecked(doc, "vault-exec-approve-check")) {
          throw new Error("check the approval box to authorize this exact compiled read");
        }
        const capturedGrantId = readInputValue(doc, "vault-grant-select");
        const capturedGrant = capturedGrantId ? displayedGrantsById.get(capturedGrantId) || null : null;
        const capturedVaultVersion = displayedVaultVersion ? Object.assign({}, displayedVaultVersion) : null;
        const capturedToolName =
          readInputValue(doc, "vault-exec-op-select") ||
          (capturedGrant && DEFAULT_READ_OP_BY_PROVIDER[capturedGrant.provider]) ||
          DEFAULT_READ_OP_BY_PROVIDER.google;
        const capturedRawArgsInput = readInputValue(doc, "vault-exec-args-input").trim();
        let parsedArgs = {};
        if (capturedRawArgsInput.length > 0) {
          parsedArgs = JSON.parse(capturedRawArgsInput);
          if (!parsedArgs || typeof parsedArgs !== "object" || Array.isArray(parsedArgs)) {
            throw new Error("read arguments must be a JSON object");
          }
        }
        if (!capturedGrantId || !capturedGrant || !capturedVaultVersion) {
          setCheckboxChecked(doc, "vault-exec-approve-check", false);
          await ensureSessionAndManifest();
          throw new Error("select an active vault grant and approve the read operation again");
        }
        const manifest = await ensureSessionAndManifest();
        const freshVault = manifest && manifest.has_vault && manifest.vault ? manifest.vault : null;
        let grant = findGrantById(manifest, capturedGrantId);
        if (
          !freshVault ||
          freshVault.vault_id !== capturedVaultVersion.vaultId ||
          freshVault.epoch !== capturedVaultVersion.epoch ||
          freshVault.revision !== capturedVaultVersion.revision ||
          !grant ||
          !sameGrantTarget(capturedGrant, grant)
        ) {
          setCheckboxChecked(doc, "vault-exec-approve-check", false);
          throw new Error(
            "selected vault grant or vault version changed before execution; review and approve again",
          );
        }
        if (!grant.blob || !client.getUnlockedState().unlocked) {
          await client.unlockWithPasskey({ manifest });
          if (client.getManifest() === manifest) {
            renderManifestState(manifest);
          }
          grant = findGrantById(manifest, capturedGrantId);
          if (!grant || !grant.blob || !sameGrantTarget(capturedGrant, grant)) {
            setCheckboxChecked(doc, "vault-exec-approve-check", false);
            throw new Error("selected vault grant changed during unlock; review and approve again");
          }
        }
        if (!parsedArgs.account && grant.account) {
          parsedArgs.account = grant.account;
        }
        const requestRaw = JSON.stringify({ tool: capturedToolName, arguments: parsedArgs });
        await client.executeInteractiveRead({
          manifest,
          grant,
          allowedOps: [capturedToolName],
          resourceConstraints: {
            provider: grant.provider,
            account: grant.account,
            tool: capturedToolName,
          },
          requestRaw,
        });
        setCheckboxChecked(doc, "vault-exec-approve-check", false);
        const updated = await client.loadManifest();
        if (updated) {
          renderManifestState(updated);
        }
      })().catch((err) => reportError(err, "Interactive read execution failed"));
    });

    const formatLeaseProposalText = (p) => {
      if (!p) {
        return "";
      }
      const ops = Array.isArray(p.allowed_ops) ? p.allowed_ops.join(", ") : "";
      const categories = Array.isArray(p.data_categories) ? p.data_categories.join("; ") : "";
      const constraints =
        p.resource_constraints && typeof p.resource_constraints === "object"
          ? Object.keys(p.resource_constraints)
              .sort()
              .map((k) => String(k) + "=" + String(p.resource_constraints[k]))
              .join(", ")
          : "";
      const wp =
        p.write_preview && typeof p.write_preview === "object" && !Array.isArray(p.write_preview)
          ? p.write_preview
          : null;
      if (wp) {
        const paramsText =
          wp.params && typeof wp.params === "object" && !Array.isArray(wp.params)
            ? Object.keys(wp.params)
                .sort()
                .map((k) => String(k) + "=" + String(wp.params[k]))
                .join(", ") || "(none)"
            : "(none)";
        const disclosureText =
          p.disclosure_summary ||
          "Explicit one-write approval only. App op constraints may be narrower than provider OAuth permissions.";
        return [
          "Mode: EXPLICIT SINGLE GOOGLE WRITE APPROVAL (max 1 call)",
          "Recipient client ID: " + String(p.client_id || ""),
          "Broker family (sid): " + String(p.sid || ""),
          "Provider: " + String(p.provider || ""),
          "Account: " + String(p.account || ""),
          "Compiled Op ID: " + String(wp.op || ""),
          "HTTP Method: " + String(wp.http_method || ""),
          "Exact Target: " + String(wp.target || ""),
          "Parameters: " + paramsText,
          "Body Size: " + String(wp.body_bytes ?? 0) + " bytes",
          "Body SHA-256: " + String(wp.body_sha256 || ""),
          "Target SHA-256: " + String(wp.target_sha256 || ""),
          "Preview SHA-256: " + String(wp.preview_sha256 || ""),
          "Body (complete canonical JSON): " + String(wp.canonical_body || ""),
          "Allowed ops: " + ops,
          "Constraints: " + constraints,
          "Max duration: " + String(p.requested_duration_s || 0) + "s",
          "Max lease expiry: " + String(p.max_expires_at || ""),
          "Max calls: " + String(p.max_calls || 0),
          "Disclosure: " + String(disclosureText),
          "Proposal expires: " + String(p.expires_at || ""),
        ].join("\n");
      }
      return [
        "Recipient client ID: " + String(p.client_id || ""),
        "Broker family (sid): " + String(p.sid || ""),
        "Provider: " + String(p.provider || ""),
        "Account: " + String(p.account || ""),
        "Data categories readable: " + categories,
        "Allowed ops: " + ops,
        "Constraints: " + constraints,
        "Max duration: " + String(p.requested_duration_s || 0) + "s",
        "Max lease expiry: " + String(p.max_expires_at || ""),
        "Max calls: " + String(p.max_calls || 0),
        "Disclosure: " + String(p.disclosure_summary || ""),
        "Proposal expires: " + String(p.expires_at || ""),
      ].join("\n");
    };

    const renderActiveLeases = (leases) => {
      const items = Array.isArray(leases) ? leases : [];
      if (items.length === 0) {
        shell.setText("lease-active-list", "No active delegated leases.");
        setSelectOptions(doc, "lease-revoke-select", []);
        return;
      }
      shell.setText(
        "lease-active-list",
        "Active delegated leases: " +
          items
            .map(
              (l) =>
                String(l.client_id) +
                " -> " +
                String(l.provider) +
                ":" +
                String(l.account) +
                " (" +
                String(l.used_calls) +
                "/" +
                String(l.max_calls) +
                " calls, expires " +
                String(l.expires_at) +
                ")",
            )
            .join("; "),
      );
      setSelectOptions(
        doc,
        "lease-revoke-select",
        items.map((l) => ({
          value: l.lease_id,
          label:
            String(l.client_id) +
            " — " +
            String(l.provider) +
            ":" +
            String(l.account) +
            " (" +
            String(l.lease_id).slice(0, 8) +
            ")",
        })),
      );
    };

    const fetchAndRenderActiveLeases = async () => {
      const reqSeq = ++activeLeasesSeq;
      const leases = await client.listActiveLeases();
      if (reqSeq !== activeLeasesSeq) {
        return;
      }
      renderActiveLeases(leases);
    };

    const refreshActiveLeases = async () => {
      try {
        await fetchAndRenderActiveLeases();
      } catch {
        // Delegated leases may be disabled (404); leave list silent on bootstrap.
      }
    };

    const clearDisplayedLeaseProposal = () => {
      leaseLookupSeq += 1;
      displayedLeaseProposal = null;
      displayedLeaseGrant = null;
      setCheckboxChecked(doc, "lease-approve-confirm", false);
      shell.setText("lease-proposal-summary", "");
    };

    bindEvent(doc, "lease-pairing-ref-input", "input", clearDisplayedLeaseProposal);
    bindEvent(doc, "lease-pairing-ref-input", "change", clearDisplayedLeaseProposal);

    bindClick(doc, "lease-lookup-btn", () => {
      const reqSeq = ++leaseLookupSeq;
      displayedLeaseProposal = null;
      displayedLeaseGrant = null;
      setCheckboxChecked(doc, "lease-approve-confirm", false);
      shell.setText("lease-proposal-summary", "");
      void (async () => {
        const pairingRef = readInputValue(doc, "lease-pairing-ref-input").trim();
        const manifest = await ensureSessionAndManifest();
        if (reqSeq !== leaseLookupSeq) {
          return;
        }
        const proposal = await client.lookupLeaseProposal({ pairingRef });
        if (reqSeq !== leaseLookupSeq) {
          return;
        }
        const hasWriteField =
          (proposal && proposal.write_preview !== undefined && proposal.write_preview !== null) ||
          (proposal &&
            proposal.resource_constraints &&
            typeof proposal.resource_constraints === "object" &&
            Object.keys(proposal.resource_constraints).some((k) => k.startsWith("write_")));
        if (hasWriteField) {
          await client.validateLeaseProposalPreview(proposal);
          if (reqSeq !== leaseLookupSeq) {
            return;
          }
        }
        if (readInputValue(doc, "lease-pairing-ref-input").trim() !== pairingRef) {
          return;
        }
        const matchedGrant =
          proposal && proposal.grant && proposal.grant.grant_id
            ? findGrantById(manifest, proposal.grant.grant_id) || Object.assign({}, proposal.grant)
            : null;
        displayedLeaseProposal = proposal;
        displayedLeaseGrant = matchedGrant ? Object.assign({}, matchedGrant) : null;
        setCheckboxChecked(doc, "lease-approve-confirm", false);
        shell.setText("lease-proposal-summary", formatLeaseProposalText(proposal));
        shell.setText("vault-error", "");
        shell.setText("vault-status", "Review lease request details and check approval before activating.");
      })().catch((err) => {
        if (reqSeq !== leaseLookupSeq) {
          return;
        }
        displayedLeaseProposal = null;
        displayedLeaseGrant = null;
        setCheckboxChecked(doc, "lease-approve-confirm", false);
        shell.setText("lease-proposal-summary", "");
        reportError(err, "Lease request lookup failed");
      });
    });

    bindClick(doc, "lease-approve-btn", () => {
      void (async () => {
        if (!isCheckboxChecked(doc, "lease-approve-confirm")) {
          throw new Error("check the approval box after reviewing the delegated lease details");
        }
        const capturedLookupSeq = leaseLookupSeq;
        const capturedPairingRef = readInputValue(doc, "lease-pairing-ref-input").trim();
        const capturedProposal = displayedLeaseProposal ? Object.assign({}, displayedLeaseProposal) : null;
        const capturedGrant = displayedLeaseGrant
          ? Object.assign({}, displayedLeaseGrant)
          : capturedProposal && capturedProposal.grant
            ? Object.assign({}, capturedProposal.grant)
            : null;
        const capturedVaultVersion = displayedVaultVersion ? Object.assign({}, displayedVaultVersion) : null;
        if (
          !capturedProposal ||
          !capturedProposal.pairing_ref ||
          !capturedProposal.proposal_digest ||
          !capturedProposal.grant ||
          !capturedGrant ||
          !capturedVaultVersion ||
          capturedPairingRef !== capturedProposal.pairing_ref
        ) {
          setCheckboxChecked(doc, "lease-approve-confirm", false);
          throw new Error("look up a valid lease pairing reference before approving");
        }
        const matchesActiveLeaseReview = () =>
          leaseLookupSeq === capturedLookupSeq &&
          Boolean(displayedLeaseProposal) &&
          displayedLeaseProposal.pairing_ref === capturedProposal.pairing_ref &&
          displayedLeaseProposal.proposal_digest === capturedProposal.proposal_digest &&
          Boolean(displayedLeaseGrant) &&
          sameGrantTarget(capturedGrant, displayedLeaseGrant) &&
          sameVaultVersion(capturedVaultVersion, displayedVaultVersion) &&
          readInputValue(doc, "lease-pairing-ref-input").trim() === capturedPairingRef;
        const assertReviewTargetCurrent = () => {
          if (!matchesActiveLeaseReview() || !isCheckboxChecked(doc, "lease-approve-confirm")) {
            if (leaseLookupSeq === capturedLookupSeq) {
              setCheckboxChecked(doc, "lease-approve-confirm", false);
            }
            throw new Error("reviewed lease proposal or confirmation changed before approval; review and confirm again");
          }
        };
        const manifest = await ensureSessionAndManifest();
        assertReviewTargetCurrent();
        const freshVault = manifest && manifest.has_vault && manifest.vault ? manifest.vault : null;
        if (
          !freshVault ||
          freshVault.vault_id !== capturedVaultVersion.vaultId ||
          freshVault.epoch !== capturedVaultVersion.epoch ||
          freshVault.revision !== capturedVaultVersion.revision
        ) {
          if (leaseLookupSeq === capturedLookupSeq) {
            setCheckboxChecked(doc, "lease-approve-confirm", false);
          }
          throw new Error("vault state changed before lease approval; review and approve again");
        }
        let grant = findGrantById(manifest, capturedGrant.grant_id);
        if (!grant || !sameGrantTarget(capturedGrant, grant)) {
          if (leaseLookupSeq === capturedLookupSeq) {
            setCheckboxChecked(doc, "lease-approve-confirm", false);
          }
          throw new Error("reviewed vault grant changed before lease approval; review and confirm again");
        }
        if (!grant.blob || !client.getUnlockedState().unlocked) {
          await client.unlockWithPasskey({ manifest });
          if (client.getManifest() === manifest) {
            renderManifestState(manifest);
          }
          assertReviewTargetCurrent();
          grant = findGrantById(manifest, capturedGrant.grant_id);
        }
        if (!grant || !grant.blob || !sameGrantTarget(capturedGrant, grant)) {
          if (leaseLookupSeq === capturedLookupSeq) {
            setCheckboxChecked(doc, "lease-approve-confirm", false);
          }
          throw new Error("matching vault grant changed or is unavailable; unlock and review again");
        }
        assertReviewTargetCurrent();
        await client.approveLeaseProposal({
          manifest,
          proposal: capturedProposal,
          grant,
          assertReviewCurrent: assertReviewTargetCurrent,
        });
        if (matchesActiveLeaseReview()) {
          leaseLookupSeq += 1;
          displayedLeaseProposal = null;
          displayedLeaseGrant = null;
          setCheckboxChecked(doc, "lease-approve-confirm", false);
          setInputValue(doc, "lease-pairing-ref-input", "");
          shell.setText("lease-proposal-summary", "");
        }
        const updated = await client.loadManifest();
        if (updated) {
          renderManifestState(updated);
        }
        await refreshActiveLeases();
      })().catch((err) => reportError(err, "Delegated lease approval failed"));
    });

    bindClick(doc, "lease-refresh-btn", () => {
      void (async () => {
        await ensureSessionAndManifest();
        await fetchAndRenderActiveLeases();
      })().catch((err) => reportError(err, "Refresh active leases failed"));
    });

    bindClick(doc, "lease-revoke-btn", () => {
      void (async () => {
        const leaseId = readInputValue(doc, "lease-revoke-select").trim();
        if (!leaseId) {
          throw new Error("select an active delegated lease to revoke");
        }
        await ensureSessionAndManifest();
        await client.revokeLease(leaseId);
        await fetchAndRenderActiveLeases();
      })().catch((err) => reportError(err, "Lease revocation failed"));
    });

    void shell.loadSession().then((sess) => {
      if (sess && sess.authenticated) {
        return client
          .loadManifest()
          .then((manifest) => {
            if (manifest) {
              renderManifestState(manifest);
              if (manifest.delegated_leases_enabled === true) {
                return refreshActiveLeases().then(() => manifest);
              }
            }
            return manifest;
          })
          .catch(() => null);
      }
      return null;
    });
  };

  if (doc.readyState === "loading") {
    doc.addEventListener("DOMContentLoaded", wireUI, { once: true });
  } else {
    wireUI();
  }
}

if (typeof window !== "undefined" && typeof document !== "undefined") {
  bootstrapVaultBrowserUI(window, document);
}
