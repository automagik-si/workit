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

function setSelectOptions(doc, id, items) {
  if (!doc || typeof doc.getElementById !== "function") {
    return;
  }
  const el = doc.getElementById(id);
  if (!el) {
    return;
  }
  const prevValue = typeof el.value === "string" ? el.value : "";
  if (typeof el.removeChild === "function") {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }
  if (typeof doc.createElement !== "function" || typeof el.appendChild !== "function") {
    if (items.length > 0 && "value" in el) {
      el.value = items[0].value;
    }
    return;
  }
  let hasPrev = false;
  for (const item of items) {
    const opt = doc.createElement("option");
    opt.value = String(item.value);
    opt.textContent = String(item.label);
    el.appendChild(opt);
    if (String(item.value) === prevValue) {
      hasPrev = true;
    }
  }
  if (items.length > 0 && "value" in el) {
    el.value = hasPrev ? prevValue : String(items[0].value);
  }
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

function bindClick(doc, id, handler) {
  if (!doc || typeof doc.getElementById !== "function") {
    return;
  }
  const el = doc.getElementById(id);
  if (el && typeof el.addEventListener === "function") {
    el.addEventListener("click", handler);
  }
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

  function cancelPendingRecoveryConfirm(reason) {
    if (pendingRecoveryConfirm) {
      const reject = pendingRecoveryConfirm.reject;
      pendingRecoveryConfirm = null;
      reject(new Error(reason || "recovery code confirmation cancelled"));
    }
  }

  shell.onClear(() => {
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

  function renderManifestState(manifest) {
    if (!manifest) {
      return;
    }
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
    setSelectOptions(doc, "vault-remove-slot-select", removableSlots);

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

    const unlockedGrants = client.getUnlockedGrants();
    const manifestGrants = Array.isArray(manifest.grants) ? manifest.grants : [];
    const displayGrants = unlockedGrants.length > 0 ? unlockedGrants : manifestGrants;
    if (displayGrants.length === 0) {
      shell.setText("vault-grants-list", "No vault grants enrolled");
      setSelectOptions(doc, "vault-grant-select", []);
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
          "]",
      );
      shell.setText("vault-grants-list", summaryLines.join(" | "));
      setSelectOptions(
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
            ")",
        })),
      );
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
    renderManifestState(manifest);
    return manifest;
  }

  function findSelectedGrant(preferUnlocked) {
    const grantId = readInputValue(doc, "vault-grant-select");
    if (!grantId) {
      return null;
    }
    if (preferUnlocked) {
      const unlocked = client.getUnlockedGrants().find((g) => g && g.grant_id === grantId);
      if (unlocked) {
        return unlocked;
      }
    }
    const manifest = client.getManifest();
    const grants = manifest && Array.isArray(manifest.grants) ? manifest.grants : [];
    return grants.find((g) => g && g.grant_id === grantId) || null;
  }

  function reportError(err, fallback) {
    shell.setText("vault-error", err && err.message ? err.message : fallback);
  }

  const wireUI = () => {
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
        renderManifestState(updated);
      })().catch((err) => reportError(err, "Vault creation failed"));
    });

    bindClick(doc, "vault-unlock-btn", () => {
      void (async () => {
        const manifest = await ensureSessionAndManifest();
        await client.unlockWithPasskey({ manifest });
        renderManifestState(manifest);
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
        renderManifestState(updated);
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
        renderManifestState(updated);
      })().catch((err) => reportError(err, "Add passkey slot failed"));
    });

    bindClick(doc, "vault-remove-slot-btn", () => {
      void (async () => {
        if (!isCheckboxChecked(doc, "vault-remove-slot-confirm")) {
          throw new Error("check the confirmation box before removing a passkey slot");
        }
        const manifest = await ensureSessionAndManifest();
        const slotId = readInputValue(doc, "vault-remove-slot-select");
        await client.removePasskeySlot({ manifest, slotId, kind: "passkey" });
        setCheckboxChecked(doc, "vault-remove-slot-confirm", false);
        const updated = await client.loadManifest();
        renderManifestState(updated);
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
        renderManifestState(updated);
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
        const manifest = await ensureSessionAndManifest();
        let grant = findSelectedGrant(true);
        if (!grant || !grant.blob) {
          // Returning-tab flow: fetch verified grant bodies via passkey unlock if not yet unlocked.
          await client.unlockWithPasskey({ manifest });
          renderManifestState(manifest);
          grant = findSelectedGrant(true);
        }
        if (!grant) {
          throw new Error("select a pending vault grant to acknowledge");
        }
        await client.ackPendingGrant({ manifest, grant });
        const updated = await client.loadManifest();
        renderManifestState(updated);
      })().catch((err) => reportError(err, "Pending grant ACK failed"));
    });

    bindClick(doc, "vault-delete-grant-btn", () => {
      void (async () => {
        if (!isCheckboxChecked(doc, "vault-delete-grant-confirm")) {
          throw new Error("check the confirmation box before deleting a provider grant");
        }
        const manifest = await ensureSessionAndManifest();
        const grant = findSelectedGrant(true);
        if (!grant) {
          throw new Error("select a vault grant to delete");
        }
        await client.deleteVaultGrant({ manifest, grant, action: "vault_connect" });
        setCheckboxChecked(doc, "vault-delete-grant-confirm", false);
        const updated = await client.loadManifest();
        renderManifestState(updated);
      })().catch((err) => reportError(err, "Grant deletion failed"));
    });

    bindClick(doc, "vault-exec-btn", () => {
      void (async () => {
        if (!isCheckboxChecked(doc, "vault-exec-approve-check")) {
          throw new Error("check the approval box to authorize this exact compiled read");
        }
        const manifest = await ensureSessionAndManifest();
        let grant = findSelectedGrant(true);
        if (!grant || !grant.blob || !client.getUnlockedState().unlocked) {
          await client.unlockWithPasskey({ manifest });
          renderManifestState(manifest);
          grant = findSelectedGrant(true);
        }
        if (!grant) {
          throw new Error("select an active vault grant to execute");
        }
        const toolName = readInputValue(doc, "vault-exec-op-select") || "gmail_search";
        const rawArgsInput = readInputValue(doc, "vault-exec-args-input").trim();
        let parsedArgs = {};
        if (rawArgsInput.length > 0) {
          parsedArgs = JSON.parse(rawArgsInput);
          if (!parsedArgs || typeof parsedArgs !== "object" || Array.isArray(parsedArgs)) {
            throw new Error("read arguments must be a JSON object");
          }
        }
        if (!parsedArgs.account && grant.account) {
          parsedArgs.account = grant.account;
        }
        const requestRaw = JSON.stringify({ tool: toolName, arguments: parsedArgs });
        await client.executeInteractiveRead({
          manifest,
          grant,
          allowedOps: [toolName],
          resourceConstraints: {
            provider: grant.provider,
            account: grant.account,
            tool: toolName,
          },
          requestRaw,
        });
        setCheckboxChecked(doc, "vault-exec-approve-check", false);
        const updated = await client.loadManifest();
        renderManifestState(updated);
      })().catch((err) => reportError(err, "Interactive read execution failed"));
    });

    void shell.loadSession().then((sess) => {
      if (sess && sess.authenticated) {
        return client
          .loadManifest()
          .then((manifest) => {
            renderManifestState(manifest);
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
