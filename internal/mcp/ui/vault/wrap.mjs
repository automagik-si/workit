import {
  GCM_NONCE_SIZE,
  GCM_TAG_SIZE,
  ID_SIZE,
  PUBLIC_KEY_SIZE,
  SEED_SIZE,
  asciiBytes,
  concatBytes,
  constantTimeEqual,
  deriveXWingPublicKey,
  encodeFields,
  encodeUint64BE,
  randomBytes,
  sha256Digest,
  utf8Bytes,
  wipeBytes,
} from "./crypto.mjs";

export const VMK_SIZE = 32;
export const SALT_SIZE = 32;
export const PRF_INPUT_SIZE = 32;
export const WRAPPED_KEY_SIZE = GCM_NONCE_SIZE + VMK_SIZE + GCM_TAG_SIZE; // 60 bytes
export const RECOVERY_CODE_BYTES = 32;
export const RECOVERY_CODE_CHARS = 52;

const DOMAIN_VMK_WRAP_V1 = "workit/vmk-wrap/v1";
const DOMAIN_VAULT_SEED_V1 = "workit/vault-seed/v1";
const EMPTY_BYTES = new Uint8Array(0);
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function getSubtle() {
  const subtle = globalThis.crypto && globalThis.crypto.subtle;
  if (!subtle) {
    throw new Error("Web Crypto SubtleCrypto is unavailable");
  }
  return subtle;
}

export function buildVaultContextV(params) {
  if (!params || typeof params !== "object") {
    throw new TypeError("vault context parameters are required");
  }
  if (!(params.vaultId instanceof Uint8Array) || params.vaultId.length !== ID_SIZE) {
    throw new RangeError("vaultId must be 16 bytes");
  }
  if (!(params.vaultPublicKey instanceof Uint8Array) || params.vaultPublicKey.length !== PUBLIC_KEY_SIZE) {
    throw new RangeError("vaultPublicKey must be 1216 bytes");
  }
  const epochBig = typeof params.epoch === "bigint" ? params.epoch : BigInt(params.epoch);
  if (epochBig <= 0n) {
    throw new RangeError("vault epoch must be positive");
  }
  const pubDigest = sha256Digest(params.vaultPublicKey);
  return encodeFields(
    asciiBytes(params.environment),
    utf8Bytes(params.resourceURL),
    utf8Bytes(params.issuer),
    utf8Bytes(params.subject),
    asciiBytes(params.rpId),
    params.vaultId,
    encodeUint64BE(epochBig),
    pubDigest,
  );
}

export function buildVMKWrapContextX(vBytes, slot) {
  if (!(vBytes instanceof Uint8Array) || vBytes.length === 0) {
    throw new TypeError("vault context V is required");
  }
  if (!slot || (slot.kind !== "passkey" && slot.kind !== "recovery")) {
    throw new Error("slot kind must be passkey or recovery");
  }
  if (!(slot.slotId instanceof Uint8Array) || slot.slotId.length === 0) {
    throw new Error("slotId must be non-empty bytes");
  }
  if (!(slot.salt instanceof Uint8Array) || slot.salt.length !== SALT_SIZE) {
    throw new RangeError("salt must be 32 bytes");
  }
  let inputBytes = EMPTY_BYTES;
  if (slot.kind === "passkey") {
    if (!(slot.prfInput instanceof Uint8Array) || slot.prfInput.length !== PRF_INPUT_SIZE) {
      throw new RangeError("passkey slot requires 32-byte prfInput");
    }
    inputBytes = slot.prfInput;
  } else if (slot.prfInput && slot.prfInput.length > 0) {
    throw new Error("recovery slot must have empty prfInput");
  }
  return encodeFields(
    asciiBytes(DOMAIN_VMK_WRAP_V1),
    vBytes,
    asciiBytes(slot.kind),
    slot.slotId,
    inputBytes,
    slot.salt,
  );
}

export function buildVaultSeedContextY(vBytes, seedSalt32) {
  if (!(vBytes instanceof Uint8Array) || vBytes.length === 0) {
    throw new TypeError("vault context V is required");
  }
  if (!(seedSalt32 instanceof Uint8Array) || seedSalt32.length !== SALT_SIZE) {
    throw new RangeError("seedSalt must be 32 bytes");
  }
  return encodeFields(asciiBytes(DOMAIN_VAULT_SEED_V1), vBytes, seedSalt32);
}

async function deriveNonExtractableAES256GCMKey(ikm32, salt32, infoBytes, usages) {
  if (!(ikm32 instanceof Uint8Array) || ikm32.length !== 32) {
    throw new RangeError("HKDF IKM must be 32 bytes");
  }
  if (!(salt32 instanceof Uint8Array) || salt32.length !== SALT_SIZE) {
    throw new RangeError("HKDF salt must be 32 bytes");
  }
  const subtle = getSubtle();
  const baseKey = await subtle.importKey("raw", ikm32, "HKDF", false, ["deriveKey"]);
  return subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-384",
      salt: salt32,
      info: infoBytes,
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    usages,
  );
}

export async function wrapVMK(vBytes, slot, ikm32, vmk32) {
  if (!(vmk32 instanceof Uint8Array) || vmk32.length !== VMK_SIZE) {
    throw new RangeError("VMK must be 32 bytes");
  }
  const xBytes = buildVMKWrapContextX(vBytes, slot);
  const kek = await deriveNonExtractableAES256GCMKey(ikm32, slot.salt, xBytes, ["encrypt"]);
  const nonce = randomBytes(GCM_NONCE_SIZE);
  const subtle = getSubtle();
  const ctBuf = await subtle.encrypt(
    { name: "AES-GCM", iv: nonce, additionalData: xBytes, tagLength: 128 },
    kek,
    vmk32,
  );
  const ct = new Uint8Array(ctBuf);
  const wrapped = concatBytes(nonce, ct);
  if (wrapped.length !== WRAPPED_KEY_SIZE) {
    throw new Error("unexpected wrapped VMK length");
  }
  return wrapped;
}

export async function unwrapVMK(vBytes, slot, ikm32) {
  if (!slot || !(slot.wrappedVMK instanceof Uint8Array) || slot.wrappedVMK.length !== WRAPPED_KEY_SIZE) {
    throw new RangeError("wrappedVMK must be 60 bytes");
  }
  const xBytes = buildVMKWrapContextX(vBytes, slot);
  const kek = await deriveNonExtractableAES256GCMKey(ikm32, slot.salt, xBytes, ["decrypt"]);
  const nonce = slot.wrappedVMK.subarray(0, GCM_NONCE_SIZE);
  const ct = slot.wrappedVMK.subarray(GCM_NONCE_SIZE);
  const subtle = getSubtle();
  const ptBuf = await subtle.decrypt(
    { name: "AES-GCM", iv: nonce, additionalData: xBytes, tagLength: 128 },
    kek,
    ct,
  );
  const vmk = new Uint8Array(ptBuf);
  if (vmk.length !== VMK_SIZE) {
    wipeBytes(vmk);
    throw new Error("unexpected unwrapped VMK length");
  }
  return vmk;
}

export async function wrapSeed(vBytes, seedSalt32, vmk32, seed32) {
  if (!(seed32 instanceof Uint8Array) || seed32.length !== SEED_SIZE) {
    throw new RangeError("seed must be 32 bytes");
  }
  const yBytes = buildVaultSeedContextY(vBytes, seedSalt32);
  const skk = await deriveNonExtractableAES256GCMKey(vmk32, seedSalt32, yBytes, ["encrypt"]);
  const nonce = randomBytes(GCM_NONCE_SIZE);
  const subtle = getSubtle();
  const ctBuf = await subtle.encrypt(
    { name: "AES-GCM", iv: nonce, additionalData: yBytes, tagLength: 128 },
    skk,
    seed32,
  );
  const ct = new Uint8Array(ctBuf);
  const wrapped = concatBytes(nonce, ct);
  if (wrapped.length !== WRAPPED_KEY_SIZE) {
    throw new Error("unexpected wrapped seed length");
  }
  return wrapped;
}

export async function unwrapSeedAndVerify(vBytes, seedSalt32, wrappedSeed60, vmk32, expectedPublicKey1216) {
  if (!(wrappedSeed60 instanceof Uint8Array) || wrappedSeed60.length !== WRAPPED_KEY_SIZE) {
    throw new RangeError("wrappedSeed must be 60 bytes");
  }
  if (!(expectedPublicKey1216 instanceof Uint8Array) || expectedPublicKey1216.length !== PUBLIC_KEY_SIZE) {
    throw new RangeError("expectedPublicKey must be 1216 bytes");
  }
  const yBytes = buildVaultSeedContextY(vBytes, seedSalt32);
  const skk = await deriveNonExtractableAES256GCMKey(vmk32, seedSalt32, yBytes, ["decrypt"]);
  const nonce = wrappedSeed60.subarray(0, GCM_NONCE_SIZE);
  const ct = wrappedSeed60.subarray(GCM_NONCE_SIZE);
  const subtle = getSubtle();
  const ptBuf = await subtle.decrypt(
    { name: "AES-GCM", iv: nonce, additionalData: yBytes, tagLength: 128 },
    skk,
    ct,
  );
  const seed = new Uint8Array(ptBuf);
  if (seed.length !== SEED_SIZE) {
    wipeBytes(seed);
    throw new Error("unexpected unwrapped seed length");
  }
  const derivedPub = deriveXWingPublicKey(seed);
  const ok = constantTimeEqual(derivedPub, expectedPublicKey1216);
  wipeBytes(derivedPub);
  if (!ok) {
    wipeBytes(seed);
    throw new Error("unwrapped vault seed does not match enrolled recipient_pk");
  }
  return seed;
}

export function encodeRecoveryCode(bytes32) {
  if (!(bytes32 instanceof Uint8Array) || bytes32.length !== RECOVERY_CODE_BYTES) {
    throw new RangeError("recovery bytes must be 32 bytes");
  }
  let bits = 0;
  let value = 0;
  let out = "";
  for (let i = 0; i < bytes32.length; i += 1) {
    value = (value << 8) | bytes32[i];
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += BASE32_ALPHABET[(value >>> bits) & 0x1f];
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 0x1f];
  }
  if (out.length !== RECOVERY_CODE_CHARS) {
    throw new Error("unexpected recovery code length");
  }
  return out;
}

export function formatRecoveryCode(canonical52) {
  if (typeof canonical52 !== "string" || canonical52.length !== RECOVERY_CODE_CHARS) {
    throw new TypeError("expected 52-character canonical recovery code");
  }
  const groups = [];
  for (let i = 0; i < RECOVERY_CODE_CHARS; i += 4) {
    groups.push(canonical52.slice(i, i + 4));
  }
  return groups.join("-");
}

export function decodeRecoveryCode(input) {
  if (typeof input !== "string") {
    throw new TypeError("recovery code must be a string");
  }
  if (input.includes("=")) {
    throw new Error("recovery code must not contain padding");
  }
  const cleaned = input.replace(/[-\s]+/g, "");
  if (cleaned.length !== RECOVERY_CODE_CHARS) {
    throw new Error("recovery code must be exactly 52 RFC 4648 base32 characters");
  }
  if (!/^[A-Z2-7]+$/.test(cleaned)) {
    throw new Error("recovery code must use uppercase RFC 4648 base32 characters (A-Z, 2-7)");
  }

  let bits = 0;
  let value = 0;
  const out = new Uint8Array(RECOVERY_CODE_BYTES);
  let idx = 0;
  for (let i = 0; i < cleaned.length; i += 1) {
    const chVal = BASE32_ALPHABET.indexOf(cleaned[i]);
    if (chVal < 0) {
      wipeBytes(out);
      throw new Error("invalid base32 character");
    }
    value = (value << 5) | chVal;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      if (idx >= RECOVERY_CODE_BYTES) {
        wipeBytes(out);
        throw new Error("recovery code overflow");
      }
      out[idx] = (value >>> bits) & 0xff;
      idx += 1;
    }
  }
  if (idx !== RECOVERY_CODE_BYTES) {
    wipeBytes(out);
    throw new Error("recovery code decoded to unexpected byte length");
  }
  // Reject non-canonical non-zero trailing bits (last 4 bits of 52*5 = 260 bits).
  const trailingMask = (1 << bits) - 1;
  if ((value & trailingMask) !== 0) {
    wipeBytes(out);
    throw new Error("non-canonical trailing bits in recovery code");
  }
  if (encodeRecoveryCode(out) !== cleaned) {
    wipeBytes(out);
    throw new Error("non-canonical recovery code encoding");
  }
  return out;
}

export function generateRecoveryCode() {
  const bytes = randomBytes(RECOVERY_CODE_BYTES);
  const canonical = encodeRecoveryCode(bytes);
  return {
    bytes,
    canonical,
    grouped: formatRecoveryCode(canonical),
  };
}
