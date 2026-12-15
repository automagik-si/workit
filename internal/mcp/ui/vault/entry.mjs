import * as cryptoApi from "./crypto.mjs";
import * as wrapApi from "./wrap.mjs";
import * as prfApi from "./prf.mjs";
import * as shellApi from "./shell.js";
import * as unlockApi from "./unlock.mjs";

const vaultExports = Object.freeze({
  ...cryptoApi,
  ...wrapApi,
  ...prfApi,
  ...shellApi,
  ...unlockApi,
});

// Expose module exports strictly for offline Node.js verification (never in browsers).
if (typeof module !== "undefined" && module && typeof module.exports === "object") {
  module.exports = vaultExports;
}

if (typeof window !== "undefined" && typeof document !== "undefined") {
  const shell = shellApi.createVaultShell({
    window,
    document,
    fetch: window.fetch.bind(window),
    navigator: window.navigator,
    setTimeout: window.setTimeout.bind(window),
    clearTimeout: window.clearTimeout.bind(window),
  });
  const client = unlockApi.createVaultClient(shell);
  shell.installLifecycleGuards();

  const wireUI = () => {
    const unlockBtn = document.getElementById("vault-unlock-btn");
    if (unlockBtn && typeof unlockBtn.addEventListener === "function") {
      unlockBtn.addEventListener("click", () => {
        void client.unlockWithPasskey().catch((err) => {
          shell.setText("vault-error", err && err.message ? err.message : "Unlock failed");
        });
      });
    }
    const recoverBtn = document.getElementById("vault-recovery-unlock-btn");
    if (recoverBtn && typeof recoverBtn.addEventListener === "function") {
      recoverBtn.addEventListener("click", () => {
        const input = document.getElementById("vault-recovery-input");
        const code = input && typeof input.value === "string" ? input.value : "";
        if (input && "value" in input) {
          input.value = "";
        }
        void client.unlockWithRecoveryCode({ recoveryCode: code }).catch((err) => {
          shell.setText("vault-error", err && err.message ? err.message : "Recovery unlock failed");
        });
      });
    }
    void shell.loadSession().then((sess) => {
      if (sess && sess.authenticated) {
        return client.loadManifest().catch(() => null);
      }
      return null;
    });
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", wireUI, { once: true });
  } else {
    wireUI();
  }
}
