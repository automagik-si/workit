import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";

export const FRAME_VERSION_V1 = 0x01;
export const KEM_ID_MLKEM768_X25519 = 0x647a;
export const KDF_ID_HKDF_SHA384 = 0x0002;
export const AEAD_ID_AES256_GCM = 0x0002;

export const SEED_SIZE = 32;
export const PUBLIC_KEY_SIZE = 1216;
export const ENC_SIZE = 1120;
export const KEY_ID_SIZE = 16;
export const HEADER_SIZE = 23;
export const DEK_SIZE = 32;
export const GCM_NONCE_SIZE = 12;
export const GCM_TAG_SIZE = 16;
export const CIPHERTEXT_32_SIZE = DEK_SIZE + GCM_TAG_SIZE;
export const FRAME_32_SIZE = HEADER_SIZE + ENC_SIZE + CIPHERTEXT_32_SIZE;
export const DIGEST_SIZE = 32;
export const ID_SIZE = 16;
export const CHALLENGE_SIZE = 32;
export const SIGNATURE_SIZE = 64;
export const MAX_GRANT_PLAINTEXT_BYTES = 32 * 1024;
export const MAX_SEALED_GRANT_BLOB_BYTES = 48 * 1024;
export const MAX_SIGNER_ID_BYTES = 128;

export const PURPOSE_OWNER_DEK = "owner-dek";
export const PURPOSE_GUEST_USE = "guest-use";

const DOMAIN_HPKE_INFO_V1 = "workit/hpke/v1";
const DOMAIN_HPKE_AAD_V1 = "workit/hpke-aad/v1";
const DOMAIN_SEALED_V1 = "workit/sealed/v1";
const DOMAIN_RECEIPT_V1 = "workit/receipt/v1";
const DOMAIN_OFFER_V1 = "workit/offer/v1";

const HPKE_V1_PREFIX = asciiBytes("HPKE-v1");
const HPKE_SUITE_ID = new Uint8Array([
  0x48, 0x50, 0x4b, 0x45, // "HPKE"
  0x64, 0x7a,             // KEM 0x647a (MLKEM768-X25519)
  0x00, 0x02,             // KDF 0x0002 (HKDF-SHA384)
  0x00, 0x02,             // AEAD 0x0002 (AES-256-GCM)
]);
const HKDF_SHA384_NH = 48;
const ZERO_SALT_48 = new Uint8Array(HKDF_SHA384_NH);
const EMPTY_BYTES = new Uint8Array(0);
const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder("utf-8", { fatal: true });

function getSubtle() {
  const subtle = globalThis.crypto && globalThis.crypto.subtle;
  if (!subtle) {
    throw new Error("Web Crypto SubtleCrypto is unavailable");
  }
  return subtle;
}

export function randomBytes(len) {
  if (!Number.isInteger(len) || len <= 0) {
    throw new RangeError("randomBytes length must be a positive integer");
  }
  const c = globalThis.crypto;
  if (!c || typeof c.getRandomValues !== "function") {
    throw new Error("Web Crypto CSPRNG is unavailable");
  }
  const out = new Uint8Array(len);
  c.getRandomValues(out);
  return out;
}

export function asciiBytes(str) {
  if (typeof str !== "string") {
    throw new TypeError("expected ASCII string");
  }
  const out = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code > 0x7f) {
      throw new RangeError("non-ASCII character in label");
    }
    out[i] = code;
  }
  return out;
}

export function utf8Bytes(str) {
  if (typeof str !== "string") {
    throw new TypeError("expected UTF-8 string");
  }
  return TEXT_ENCODER.encode(str);
}

export function decodeStrictUTF8(bytes) {
  return TEXT_DECODER.decode(bytes);
}

export function concatBytes(...arrays) {
  let total = 0;
  for (const a of arrays) {
    if (!(a instanceof Uint8Array)) {
      throw new TypeError("concatBytes expects Uint8Array arguments");
    }
    total += a.length;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

export function constantTimeEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) {
    return false;
  }
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function isAllZero(bytes) {
  let acc = 0;
  for (let i = 0; i < bytes.length; i += 1) {
    acc |= bytes[i];
  }
  return acc === 0;
}

export function wipeBytes(buf) {
  if (buf instanceof Uint8Array) {
    buf.fill(0);
  }
}

export function sha256Digest(bytes) {
  return sha256(bytes);
}

export function encodeUint16BE(val) {
  if (!Number.isInteger(val) || val < 0 || val > 0xffff) {
    throw new RangeError("uint16 out of range");
  }
  const out = new Uint8Array(2);
  out[0] = (val >>> 8) & 0xff;
  out[1] = val & 0xff;
  return out;
}

export function encodeUint32BE(val) {
  if (!Number.isInteger(val) || val < 0 || val > 0xffffffff) {
    throw new RangeError("uint32 out of range");
  }
  const out = new Uint8Array(4);
  const view = new DataView(out.buffer);
  view.setUint32(0, val, false);
  return out;
}

export function encodeUint64BE(val) {
  const big = typeof val === "bigint" ? val : BigInt(val);
  if (big < 0n || big > 0xffffffffffffffffn) {
    throw new RangeError("uint64 out of range");
  }
  const out = new Uint8Array(8);
  const view = new DataView(out.buffer);
  view.setBigUint64(0, big, false);
  return out;
}

export function decodeUint64BE(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== 8) {
    throw new RangeError("uint64 field must be 8 bytes");
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, 8);
  return view.getBigUint64(0, false);
}

export function encodeFields(...fields) {
  let total = 0;
  for (const field of fields) {
    if (!(field instanceof Uint8Array)) {
      throw new TypeError("encodeFields expects Uint8Array fields");
    }
    if (field.length > 0xffffffff) {
      throw new RangeError("field exceeds uint32");
    }
    total += 4 + field.length;
  }
  const out = new Uint8Array(total);
  const view = new DataView(out.buffer);
  let offset = 0;
  for (const field of fields) {
    view.setUint32(offset, field.length, false);
    offset += 4;
    out.set(field, offset);
    offset += field.length;
  }
  return out;
}

export function decodeExactFields(data, count) {
  if (!(data instanceof Uint8Array)) {
    throw new TypeError("decodeExactFields expects Uint8Array");
  }
  if (!Number.isInteger(count) || count < 0) {
    throw new RangeError("invalid field count");
  }
  const fields = new Array(count);
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  let offset = 0;
  for (let i = 0; i < count; i += 1) {
    if (data.length - offset < 4) {
      throw new Error("truncated length prefix for field " + String(i));
    }
    const fieldLen = view.getUint32(offset, false);
    offset += 4;
    if (fieldLen > data.length - offset) {
      throw new Error("truncated data for field " + String(i));
    }
    fields[i] = data.subarray(offset, offset + fieldLen);
    offset += fieldLen;
  }
  if (offset !== data.length) {
    throw new Error("unexpected trailing bytes in canonical frame");
  }
  return fields;
}

function decodeVariableFields(data, maxBytes) {
  if (data.length > maxBytes) {
    throw new Error("variable field list exceeds maximum length");
  }
  if (data.length === 0) {
    return [];
  }
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const fields = [];
  let offset = 0;
  while (offset < data.length) {
    if (data.length - offset < 4) {
      throw new Error("truncated variable field length");
    }
    const fieldLen = view.getUint32(offset, false);
    offset += 4;
    if (fieldLen > data.length - offset) {
      throw new Error("truncated variable field data");
    }
    fields.push(data.subarray(offset, offset + fieldLen));
    offset += fieldLen;
  }
  return fields;
}

function compareLex(a, b) {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

export function encodeStringList(items) {
  if (!items || items.length === 0) {
    return EMPTY_BYTES;
  }
  const sorted = [...items];
  for (let i = 0; i < sorted.length; i += 1) {
    if (typeof sorted[i] !== "string" || sorted[i].length === 0) {
      throw new Error("string list element must be non-empty");
    }
    if (i > 0 && compareLex(sorted[i - 1], sorted[i]) >= 0) {
      throw new Error("string list must be strictly sorted and unique");
    }
  }
  return encodeFields(...sorted.map((s) => utf8Bytes(s)));
}

export function decodeStringList(data, allowEmpty) {
  const fields = decodeVariableFields(data, MAX_GRANT_PLAINTEXT_BYTES);
  if (fields.length === 0) {
    if (!allowEmpty) {
      throw new Error("required string list is empty");
    }
    return [];
  }
  const out = [];
  for (let i = 0; i < fields.length; i += 1) {
    const val = decodeStrictUTF8(fields[i]);
    if (val.length === 0) {
      throw new Error("empty string in list");
    }
    if (i > 0 && compareLex(out[i - 1], val) >= 0) {
      throw new Error("string list is not strictly sorted and unique");
    }
    out.push(val);
  }
  return out;
}

export function encodeResourceConstraints(constraints) {
  if (!constraints || typeof constraints !== "object") {
    return EMPTY_BYTES;
  }
  const keys = Object.keys(constraints).sort(compareLex);
  if (keys.length === 0) {
    return EMPTY_BYTES;
  }
  const pairs = keys.map((k) => {
    const v = constraints[k];
    if (typeof v !== "string" || v.length === 0) {
      throw new Error("constraint value must be non-empty string");
    }
    return encodeFields(asciiBytes(k), utf8Bytes(v));
  });
  return encodeFields(...pairs);
}

export function generateXWingKeyPair() {
  const seed = randomBytes(SEED_SIZE);
  const kp = ml_kem768_x25519.keygen(seed);
  return {
    seed,
    publicKey: new Uint8Array(kp.publicKey),
  };
}

export function deriveXWingPublicKey(seed32) {
  if (!(seed32 instanceof Uint8Array) || seed32.length !== SEED_SIZE) {
    throw new RangeError("X-Wing seed must be 32 bytes");
  }
  const kp = ml_kem768_x25519.keygen(seed32);
  return new Uint8Array(kp.publicKey);
}

export function verifyXWingPublicKey(seed32, expectedPub1216) {
  if (!(expectedPub1216 instanceof Uint8Array) || expectedPub1216.length !== PUBLIC_KEY_SIZE) {
    return false;
  }
  const derived = deriveXWingPublicKey(seed32);
  const ok = constantTimeEqual(derived, expectedPub1216);
  wipeBytes(derived);
  return ok;
}

export function buildFrameHeader(recipientPub1216) {
  if (!(recipientPub1216 instanceof Uint8Array) || recipientPub1216.length !== PUBLIC_KEY_SIZE) {
    throw new RangeError("recipient public key must be 1216 bytes");
  }
  const digest = sha256Digest(recipientPub1216);
  const header = new Uint8Array(HEADER_SIZE);
  header[0] = FRAME_VERSION_V1;
  header[1] = (KEM_ID_MLKEM768_X25519 >>> 8) & 0xff;
  header[2] = KEM_ID_MLKEM768_X25519 & 0xff;
  header[3] = (KDF_ID_HKDF_SHA384 >>> 8) & 0xff;
  header[4] = KDF_ID_HKDF_SHA384 & 0xff;
  header[5] = (AEAD_ID_AES256_GCM >>> 8) & 0xff;
  header[6] = AEAD_ID_AES256_GCM & 0xff;
  header.set(digest.subarray(0, KEY_ID_SIZE), 7);
  return header;
}

export function inspectFrameHeader(frame) {
  if (!(frame instanceof Uint8Array) || frame.length !== FRAME_32_SIZE) {
    throw new Error("invalid HPKE frame length");
  }
  const version = frame[0];
  if (version !== FRAME_VERSION_V1) {
    throw new Error("unsupported HPKE frame version");
  }
  const kemId = (frame[1] << 8) | frame[2];
  const kdfId = (frame[3] << 8) | frame[4];
  const aeadId = (frame[5] << 8) | frame[6];
  if (kemId !== KEM_ID_MLKEM768_X25519 || kdfId !== KDF_ID_HKDF_SHA384 || aeadId !== AEAD_ID_AES256_GCM) {
    throw new Error("unsupported HPKE ciphersuite");
  }
  return {
    version,
    kemId,
    kdfId,
    aeadId,
    keyId: frame.subarray(7, HEADER_SIZE),
  };
}

async function hmacSha384(keyBytes, data) {
  const subtle = getSubtle();
  const effectiveKey = keyBytes.length > 0 ? keyBytes : ZERO_SALT_48;
  const cryptoKey = await subtle.importKey(
    "raw",
    effectiveKey,
    { name: "HMAC", hash: "SHA-384" },
    false,
    ["sign"],
  );
  const sig = await subtle.sign("HMAC", cryptoKey, data);
  return new Uint8Array(sig);
}

async function hpkeLabeledExtract(salt, label, ikm) {
  const labeledIkm = concatBytes(HPKE_V1_PREFIX, HPKE_SUITE_ID, asciiBytes(label), ikm);
  try {
    return await hmacSha384(salt, labeledIkm);
  } finally {
    wipeBytes(labeledIkm);
  }
}

async function hpkeLabeledExpand(prk, label, info, length) {
  if (length <= 0 || length > 255 * HKDF_SHA384_NH) {
    throw new RangeError("invalid LabeledExpand length");
  }
  const labeledInfo = concatBytes(encodeUint16BE(length), HPKE_V1_PREFIX, HPKE_SUITE_ID, asciiBytes(label), info);
  const n = Math.ceil(length / HKDF_SHA384_NH);
  const okm = new Uint8Array(n * HKDF_SHA384_NH);
  let prev = EMPTY_BYTES;
  try {
    for (let i = 1; i <= n; i += 1) {
      const input = concatBytes(prev, labeledInfo, new Uint8Array([i]));
      const block = await hmacSha384(prk, input);
      wipeBytes(input);
      okm.set(block, (i - 1) * HKDF_SHA384_NH);
      if (prev.length > 0) {
        wipeBytes(prev);
      }
      prev = block;
    }
    return okm.slice(0, length);
  } finally {
    if (prev.length > 0) {
      wipeBytes(prev);
    }
    wipeBytes(okm);
    wipeBytes(labeledInfo);
  }
}

async function hpkeBaseKeySchedule(sharedBytes, info) {
  const pskIdHash = await hpkeLabeledExtract(EMPTY_BYTES, "psk_id_hash", EMPTY_BYTES);
  const infoHash = await hpkeLabeledExtract(EMPTY_BYTES, "info_hash", info);
  const ksContext = concatBytes(new Uint8Array([0x00]), pskIdHash, infoHash);
  const ksPrk = await hpkeLabeledExtract(sharedBytes, "secret", EMPTY_BYTES);
  let rawKey;
  let baseNonce;
  try {
    rawKey = await hpkeLabeledExpand(ksPrk, "key", ksContext, DEK_SIZE);
    baseNonce = await hpkeLabeledExpand(ksPrk, "base_nonce", ksContext, GCM_NONCE_SIZE);
    const subtle = getSubtle();
    const aesKey = await subtle.importKey(
      "raw",
      rawKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
    return { aesKey, baseNonce };
  } finally {
    wipeBytes(pskIdHash);
    wipeBytes(infoHash);
    wipeBytes(ksContext);
    wipeBytes(ksPrk);
    if (rawKey) {
      wipeBytes(rawKey);
    }
  }
}

export async function sealKey32(recipientPub1216, key32, purpose, contextBytes) {
  if (!(recipientPub1216 instanceof Uint8Array) || recipientPub1216.length !== PUBLIC_KEY_SIZE) {
    throw new RangeError("recipient public key must be 1216 bytes");
  }
  if (!(key32 instanceof Uint8Array) || key32.length !== DEK_SIZE) {
    throw new RangeError("key32 must be 32 bytes");
  }
  if (typeof purpose !== "string" || purpose.length === 0) {
    throw new TypeError("purpose is required");
  }
  if (!(contextBytes instanceof Uint8Array) || contextBytes.length === 0) {
    throw new TypeError("contextBytes is required");
  }

  const header = buildFrameHeader(recipientPub1216);
  const info = encodeFields(asciiBytes(DOMAIN_HPKE_INFO_V1), asciiBytes(purpose), header, contextBytes);
  const encap = ml_kem768_x25519.encapsulate(recipientPub1216);
  const enc = new Uint8Array(encap.cipherText);
  const sharedBytes = new Uint8Array(encap.sharedSecret);
  if (enc.length !== ENC_SIZE || sharedBytes.length !== 32 || isAllZero(sharedBytes)) {
    wipeBytes(sharedBytes);
    throw new Error("X-Wing encapsulation produced invalid output");
  }

  const aad = encodeFields(asciiBytes(DOMAIN_HPKE_AAD_V1), asciiBytes(purpose), header, enc, contextBytes);
  let baseNonce;
  try {
    const ks = await hpkeBaseKeySchedule(sharedBytes, info);
    baseNonce = ks.baseNonce;
    const subtle = getSubtle();
    const ctBuf = await subtle.encrypt(
      { name: "AES-GCM", iv: baseNonce, additionalData: aad, tagLength: 128 },
      ks.aesKey,
      key32,
    );
    const ct = new Uint8Array(ctBuf);
    if (ct.length !== CIPHERTEXT_32_SIZE) {
      throw new Error("unexpected HPKE ciphertext length");
    }
    return concatBytes(header, enc, ct);
  } finally {
    wipeBytes(sharedBytes);
    if (baseNonce) {
      wipeBytes(baseNonce);
    }
  }
}

export async function openKey32(seed32, frame, purpose, contextBytes) {
  if (!(seed32 instanceof Uint8Array) || seed32.length !== SEED_SIZE) {
    throw new RangeError("seed32 must be 32 bytes");
  }
  if (typeof purpose !== "string" || purpose.length === 0) {
    throw new TypeError("purpose is required");
  }
  if (!(contextBytes instanceof Uint8Array) || contextBytes.length === 0) {
    throw new TypeError("contextBytes is required");
  }

  const headerInfo = inspectFrameHeader(frame);
  const derivedPub = deriveXWingPublicKey(seed32);
  const expectedDigest = sha256Digest(derivedPub);
  wipeBytes(derivedPub);
  if (!constantTimeEqual(headerInfo.keyId, expectedDigest.subarray(0, KEY_ID_SIZE))) {
    throw new Error("recipient key id mismatch");
  }

  const rawHeader = frame.subarray(0, HEADER_SIZE);
  const enc = frame.subarray(HEADER_SIZE, HEADER_SIZE + ENC_SIZE);
  const ct = frame.subarray(HEADER_SIZE + ENC_SIZE);

  const info = encodeFields(asciiBytes(DOMAIN_HPKE_INFO_V1), asciiBytes(purpose), rawHeader, contextBytes);
  const aad = encodeFields(asciiBytes(DOMAIN_HPKE_AAD_V1), asciiBytes(purpose), rawHeader, enc, contextBytes);

  const sharedBytes = new Uint8Array(ml_kem768_x25519.decapsulate(enc, seed32));
  let baseNonce;
  try {
    if (sharedBytes.length !== 32 || isAllZero(sharedBytes)) {
      throw new Error("X-Wing decapsulation failed");
    }
    const ks = await hpkeBaseKeySchedule(sharedBytes, info);
    baseNonce = ks.baseNonce;
    const subtle = getSubtle();
    const ptBuf = await subtle.decrypt(
      { name: "AES-GCM", iv: baseNonce, additionalData: aad, tagLength: 128 },
      ks.aesKey,
      ct,
    );
    const pt = new Uint8Array(ptBuf);
    if (pt.length !== DEK_SIZE) {
      wipeBytes(pt);
      throw new Error("unexpected HPKE plaintext length");
    }
    return pt;
  } finally {
    wipeBytes(sharedBytes);
    if (baseNonce) {
      wipeBytes(baseNonce);
    }
  }
}

export function parseGrantBinding(data) {
  if (!(data instanceof Uint8Array) || data.length === 0 || data.length > MAX_GRANT_PLAINTEXT_BYTES) {
    throw new Error("invalid grant binding size");
  }
  const fields = decodeExactFields(data, 16);
  const environment = decodeStrictUTF8(fields[0]);
  const resourceURL = decodeStrictUTF8(fields[1]);
  const issuer = decodeStrictUTF8(fields[2]);
  const subject = decodeStrictUTF8(fields[3]);
  const mode = decodeStrictUTF8(fields[4]);
  const vaultId = fields[5].length > 0 ? new Uint8Array(fields[5]) : null;
  const epoch = decodeUint64BE(fields[6]);
  const grantId = new Uint8Array(fields[7]);
  const generation = decodeUint64BE(fields[8]);
  const provider = decodeStrictUTF8(fields[9]);
  const account = decodeStrictUTF8(fields[10]);
  const requestedScopes = decodeStringList(fields[11], false);
  const confirmedScopes = decodeStringList(fields[12], true);
  const ownerPublicKeyHash = new Uint8Array(fields[13]);
  const issuedAt = decodeUint64BE(fields[14]);
  const expiresAt = decodeUint64BE(fields[15]);

  if (mode === "client") {
    if (vaultId !== null || epoch !== 0n) {
      throw new Error("invalid client mode vault/epoch");
    }
  } else if (mode === "vault") {
    if (!vaultId || vaultId.length !== ID_SIZE || epoch <= 0n) {
      throw new Error("invalid vault mode vault_id/epoch");
    }
  } else {
    throw new Error("unsupported grant mode");
  }

  if (grantId.length !== ID_SIZE || generation <= 0n) {
    throw new Error("invalid grant_id or generation");
  }
  if (ownerPublicKeyHash.length !== DIGEST_SIZE || isAllZero(ownerPublicKeyHash)) {
    throw new Error("invalid owner_public_key_hash");
  }
  if (issuedAt <= 0n || expiresAt <= issuedAt) {
    throw new Error("invalid grant timestamps");
  }

  return {
    environment,
    resourceURL,
    issuer,
    subject,
    mode,
    vaultId,
    epoch,
    grantId,
    generation,
    provider,
    account,
    requestedScopes,
    confirmedScopes,
    ownerPublicKeyHash,
    issuedAt,
    expiresAt,
  };
}

export function marshalGrantBinding(binding) {
  return encodeFields(
    asciiBytes(binding.environment),
    utf8Bytes(binding.resourceURL),
    utf8Bytes(binding.issuer),
    utf8Bytes(binding.subject),
    asciiBytes(binding.mode),
    binding.vaultId ? binding.vaultId : EMPTY_BYTES,
    encodeUint64BE(binding.epoch),
    binding.grantId,
    encodeUint64BE(binding.generation),
    asciiBytes(binding.provider),
    utf8Bytes(binding.account),
    encodeStringList(binding.requestedScopes),
    encodeStringList(binding.confirmedScopes),
    binding.ownerPublicKeyHash,
    encodeUint64BE(binding.issuedAt),
    encodeUint64BE(binding.expiresAt),
  );
}

export function parseSealedBlob(blob) {
  if (!(blob instanceof Uint8Array) || blob.length === 0 || blob.length > MAX_SEALED_GRANT_BLOB_BYTES) {
    throw new Error("invalid sealed grant blob length");
  }
  const fields = decodeExactFields(blob, 4);
  if (decodeStrictUTF8(fields[0]) !== DOMAIN_SEALED_V1) {
    throw new Error("invalid sealed grant domain");
  }
  const outerB = fields[1];
  const binding = parseGrantBinding(outerB);
  const sealedData = fields[2];
  if (sealedData.length < GCM_NONCE_SIZE + GCM_TAG_SIZE) {
    throw new Error("truncated sealed data");
  }
  const wrappedDEK = fields[3];
  inspectFrameHeader(wrappedDEK);
  const blobDigest = sha256Digest(blob);
  const bindingDigest = sha256Digest(outerB);
  return {
    outerB,
    sealedData,
    wrappedDEK,
    binding,
    blobDigest,
    bindingDigest,
  };
}

export async function openGrantDEK(seed32, blob, expectedOwnerPub1216) {
  const parsed = parseSealedBlob(blob);
  const derivedPub = deriveXWingPublicKey(seed32);
  try {
    if (expectedOwnerPub1216) {
      if (!constantTimeEqual(derivedPub, expectedOwnerPub1216)) {
        throw new Error("derived X-Wing public key does not match enrolled vault recipient_pk");
      }
    }
    const pubDigest = sha256Digest(derivedPub);
    if (!constantTimeEqual(pubDigest, parsed.binding.ownerPublicKeyHash)) {
      throw new Error("owner public key digest mismatch against grant binding");
    }
  } finally {
    wipeBytes(derivedPub);
  }

  const dataDigest = sha256Digest(parsed.sealedData);
  const wrapContext = encodeFields(parsed.outerB, dataDigest);
  const dek = await openKey32(seed32, parsed.wrappedDEK, PURPOSE_OWNER_DEK, wrapContext);
  return {
    dek,
    binding: parsed.binding,
    blobDigest: parsed.blobDigest,
    bindingDigest: parsed.bindingDigest,
    outerB: parsed.outerB,
  };
}

export function marshalOperationProposal(q) {
  if (!q || typeof q !== "object") {
    throw new TypeError("operation proposal is required");
  }
  if (!(q.requestHash instanceof Uint8Array) || q.requestHash.length !== DIGEST_SIZE || isAllZero(q.requestHash)) {
    throw new Error("proposal requestHash must be non-zero 32 bytes");
  }
  return encodeFields(
    asciiBytes(q.action),
    utf8Bytes(q.clientId),
    utf8Bytes(q.sid || ""),
    encodeStringList(q.allowedOps),
    encodeResourceConstraints(q.resourceConstraints),
    encodeUint64BE(q.maxCalls),
    encodeUint64BE(q.deadline),
    q.requestHash,
  );
}

export function marshalGuestOfferTranscript(t) {
  const bindingBytes = t.bindingBytes instanceof Uint8Array ? t.bindingBytes : marshalGrantBinding(t.binding);
  const proposalBytes = t.proposalBytes instanceof Uint8Array ? t.proposalBytes : marshalOperationProposal(t.proposal);
  if (!(t.blobDigest instanceof Uint8Array) || t.blobDigest.length !== DIGEST_SIZE) {
    throw new Error("blobDigest must be 32 bytes");
  }
  if (!(t.bootId instanceof Uint8Array) || t.bootId.length !== ID_SIZE) {
    throw new Error("bootId must be 16 bytes");
  }
  if (!(t.challenge instanceof Uint8Array) || t.challenge.length !== CHALLENGE_SIZE) {
    throw new Error("challenge must be 32 bytes");
  }
  if (!(t.guestPublicKey instanceof Uint8Array) || t.guestPublicKey.length !== PUBLIC_KEY_SIZE) {
    throw new Error("guestPublicKey must be 1216 bytes");
  }
  return encodeFields(
    bindingBytes,
    t.blobDigest,
    proposalBytes,
    t.bootId,
    t.challenge,
    t.guestPublicKey,
    encodeUint64BE(t.offerExpiry),
  );
}

export async function sealGuestUse(guestPub1216, dek32, transcriptBytes) {
  return sealKey32(guestPub1216, dek32, PURPOSE_GUEST_USE, transcriptBytes);
}

function lookupTrustedPubKey(trustSet, signerIdBytes, sigBytes) {
  if (!(signerIdBytes instanceof Uint8Array) || signerIdBytes.length === 0 || signerIdBytes.length > MAX_SIGNER_ID_BYTES) {
    throw new Error("invalid signer_id length");
  }
  if (!(sigBytes instanceof Uint8Array) || sigBytes.length !== SIGNATURE_SIZE) {
    throw new Error("invalid Ed25519 signature length");
  }
  if (!trustSet || typeof trustSet !== "object") {
    throw new Error("trustSet is required");
  }
  const keyText = decodeStrictUTF8(signerIdBytes);
  let pub = null;
  if (typeof trustSet.get === "function") {
    pub = trustSet.get(keyText) || null;
  } else if (Object.prototype.hasOwnProperty.call(trustSet, keyText)) {
    pub = trustSet[keyText];
  }
  if (!(pub instanceof Uint8Array) || pub.length !== 32 || isAllZero(pub)) {
    throw new Error("unknown or invalid guest signer key");
  }
  return pub;
}

export function verifyReceipt(trustSet, signerIdBytes, signatureBytes, blobBytes) {
  if (!(blobBytes instanceof Uint8Array) || blobBytes.length === 0 || blobBytes.length > MAX_SEALED_GRANT_BLOB_BYTES) {
    throw new Error("invalid blob length for receipt");
  }
  const pub = lookupTrustedPubKey(trustSet, signerIdBytes, signatureBytes);
  const digest = sha256Digest(blobBytes);
  const msg = encodeFields(asciiBytes(DOMAIN_RECEIPT_V1), digest);
  if (!ed25519.verify(signatureBytes, msg, pub)) {
    throw new Error("guest receipt signature verification failed");
  }
  return true;
}

export function verifyOffer(trustSet, signerIdBytes, signatureBytes, transcriptBytes) {
  if (!(transcriptBytes instanceof Uint8Array) || transcriptBytes.length === 0 || transcriptBytes.length > MAX_SEALED_GRANT_BLOB_BYTES) {
    throw new Error("invalid transcript length for offer");
  }
  const pub = lookupTrustedPubKey(trustSet, signerIdBytes, signatureBytes);
  const msg = encodeFields(asciiBytes(DOMAIN_OFFER_V1), transcriptBytes);
  if (!ed25519.verify(signatureBytes, msg, pub)) {
    throw new Error("guest offer signature verification failed");
  }
  return true;
}
