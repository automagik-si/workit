// Versioned build-time pinned guest verification trust set (RFC v3 Phase 2B-6).
// Public Ed25519 verification roots only; manifest.guest_signers is descriptive and never trusted.
// Deployments override via WORKIT_VAULT_TRUST_SET_JSON at build time in build.mjs.

import { decodeBase64URL } from "./shell.js";

export const GUEST_TRUST_SET_VERSION = "v1";

// Local/interop verification root matching internal/grantseal/testdata/v1/vectors.json (vault_mode_broker_session).
const FALLBACK_TRUST_SET_CONFIG = Object.freeze({
  version: GUEST_TRUST_SET_VERSION,
  signers: Object.freeze([
    Object.freeze({
      id: "guest-v1-signer-01",
      pubBytes: Object.freeze([
        0x14, 0xc7, 0x0c, 0x7e, 0x0c, 0x4c, 0x77, 0x12,
        0x75, 0x6e, 0xbb, 0xdf, 0xd3, 0x33, 0x17, 0xbe,
        0x8f, 0xdf, 0x76, 0x35, 0x88, 0x24, 0xe6, 0x36,
        0x09, 0x89, 0x12, 0xce, 0xd8, 0x1c, 0x1f, 0xb1,
      ]),
    }),
  ]),
});

/* global __WORKIT_GUEST_TRUST_SET__ */
const BUILT_TRUST_SET_CONFIG =
  typeof __WORKIT_GUEST_TRUST_SET__ !== "undefined" && __WORKIT_GUEST_TRUST_SET__
    ? __WORKIT_GUEST_TRUST_SET__
    : FALLBACK_TRUST_SET_CONFIG;

function decodePinnedSignerPub(entry) {
  if (entry && Array.isArray(entry.pubBytes)) {
    const out = new Uint8Array(entry.pubBytes);
    if (out.length !== 32) {
      throw new Error("pinned guest verification public key must be 32 bytes");
    }
    return out;
  }
  if (entry && typeof entry.publicKeyB64Url === "string") {
    const out = decodeBase64URL(entry.publicKeyB64Url);
    if (out.length !== 32) {
      throw new Error("pinned guest verification public key must be 32 bytes");
    }
    return out;
  }
  throw new Error("invalid pinned guest trust set entry");
}

export function getPinnedGuestTrustSet() {
  const cfg = BUILT_TRUST_SET_CONFIG;
  if (!cfg || !Array.isArray(cfg.signers) || cfg.signers.length === 0) {
    throw new Error("build-time guest verification trust set is empty");
  }
  const map = new Map();
  for (const entry of cfg.signers) {
    if (!entry || typeof entry.id !== "string" || entry.id.length === 0) {
      throw new Error("pinned guest signer id must be non-empty");
    }
    map.set(entry.id, decodePinnedSignerPub(entry));
  }
  return map;
}

export const GUEST_TRUST_SET = getPinnedGuestTrustSet();
