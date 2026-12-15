import { PRF_INPUT_SIZE } from "./wrap.mjs";
import { wipeBytes } from "./crypto.mjs";

export const PRF_OUTPUT_SIZE = 32;

export class PRFUnsupportedError extends Error {
  constructor(message) {
    super(
      message ||
        "This passkey or browser did not return a 32-byte WebAuthn PRF output. Your vault remains locked with no silent downgrade. Try another enrolled passkey or device, use your 52-character recovery code, or connect using Tier 1A CLI client custody.",
    );
    this.name = "PRFUnsupportedError";
    this.code = "prf_unsupported";
  }
}

function toBytesCopy(input) {
  if (input instanceof Uint8Array) {
    return new Uint8Array(input);
  }
  if (input instanceof ArrayBuffer) {
    return new Uint8Array(input.slice(0));
  }
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer.slice(input.byteOffset, input.byteOffset + input.byteLength));
  }
  return null;
}

export function buildSingleCredentialPRFOptions(params) {
  if (!params || !(params.challenge instanceof Uint8Array) || params.challenge.length === 0) {
    throw new TypeError("challenge bytes are required");
  }
  if (typeof params.rpId !== "string" || params.rpId.length === 0) {
    throw new TypeError("rpId is required");
  }
  if (!(params.credentialId instanceof Uint8Array) || params.credentialId.length === 0) {
    throw new TypeError("credentialId bytes are required");
  }
  if (!(params.prfInput instanceof Uint8Array) || params.prfInput.length !== PRF_INPUT_SIZE) {
    throw new RangeError("prfInput must be 32 bytes");
  }

  const descriptor = {
    type: "public-key",
    id: params.credentialId,
  };
  if (Array.isArray(params.transports) && params.transports.length > 0) {
    descriptor.transports = params.transports.slice();
  }

  return {
    challenge: params.challenge,
    rpId: params.rpId,
    userVerification: "required",
    allowCredentials: [descriptor],
    extensions: {
      prf: {
        eval: {
          first: params.prfInput,
        },
      },
    },
  };
}

export function buildMultiCredentialPRFOptions(params) {
  if (!params || !(params.challenge instanceof Uint8Array) || params.challenge.length === 0) {
    throw new TypeError("challenge bytes are required");
  }
  if (typeof params.rpId !== "string" || params.rpId.length === 0) {
    throw new TypeError("rpId is required");
  }
  if (!Array.isArray(params.slots) || params.slots.length === 0) {
    throw new TypeError("at least one passkey slot is required");
  }

  const allowCredentials = [];
  const evalByCredential = Object.create(null);

  for (const slot of params.slots) {
    if (
      !slot ||
      typeof slot.credentialIdB64Url !== "string" ||
      slot.credentialIdB64Url.length === 0 ||
      !(slot.credentialId instanceof Uint8Array) ||
      slot.credentialId.length === 0 ||
      !(slot.prfInput instanceof Uint8Array) ||
      slot.prfInput.length !== PRF_INPUT_SIZE
    ) {
      throw new TypeError("invalid passkey slot for evalByCredential");
    }
    const descriptor = {
      type: "public-key",
      id: slot.credentialId,
    };
    if (Array.isArray(slot.transports) && slot.transports.length > 0) {
      descriptor.transports = slot.transports.slice();
    }
    allowCredentials.push(descriptor);
    evalByCredential[slot.credentialIdB64Url] = {
      first: slot.prfInput,
    };
  }

  return {
    challenge: params.challenge,
    rpId: params.rpId,
    userVerification: "required",
    allowCredentials,
    extensions: {
      prf: {
        evalByCredential,
      },
    },
  };
}

export function extractPRFFirst32(assertion) {
  if (!assertion || typeof assertion.getClientExtensionResults !== "function") {
    throw new PRFUnsupportedError();
  }
  let ext;
  try {
    ext = assertion.getClientExtensionResults();
  } catch {
    throw new PRFUnsupportedError();
  }
  const first = ext && ext.prf && ext.prf.results && ext.prf.results.first;
  if (!first) {
    throw new PRFUnsupportedError();
  }
  const copied = toBytesCopy(first);
  if (!copied || copied.length !== PRF_OUTPUT_SIZE) {
    if (copied) {
      wipeBytes(copied);
    }
    throw new PRFUnsupportedError(
      "WebAuthn PRF returned an invalid output length (expected 32 bytes). Your vault remains locked with no silent downgrade.",
    );
  }
  return copied;
}
