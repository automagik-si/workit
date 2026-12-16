// Code generated from internal/mcp/ui/vault/entry.mjs; DO NOT EDIT.
"use strict";
(() => {
  var __defProp = Object.defineProperty;
  var __export = (target, all) => {
    for (var name in all)
      __defProp(target, name, { get: all[name], enumerable: true });
  };

  // <define:__WORKIT_GUEST_TRUST_SET__>
  var define_WORKIT_GUEST_TRUST_SET_default = { version: "v1", signers: [{ id: "guest-v1-signer-01", pubBytes: [20, 199, 12, 126, 12, 76, 119, 18, 117, 110, 187, 223, 211, 51, 23, 190, 143, 223, 118, 53, 136, 36, 230, 54, 9, 137, 18, 206, 216, 28, 31, 177] }] };

  // crypto.mjs
  var crypto_exports = {};
  __export(crypto_exports, {
    AEAD_ID_AES256_GCM: () => AEAD_ID_AES256_GCM,
    CHALLENGE_SIZE: () => CHALLENGE_SIZE,
    CIPHERTEXT_32_SIZE: () => CIPHERTEXT_32_SIZE,
    DEK_SIZE: () => DEK_SIZE,
    DIGEST_SIZE: () => DIGEST_SIZE,
    ENC_SIZE: () => ENC_SIZE,
    FRAME_32_SIZE: () => FRAME_32_SIZE,
    FRAME_VERSION_V1: () => FRAME_VERSION_V1,
    GCM_NONCE_SIZE: () => GCM_NONCE_SIZE,
    GCM_TAG_SIZE: () => GCM_TAG_SIZE,
    HEADER_SIZE: () => HEADER_SIZE,
    ID_SIZE: () => ID_SIZE,
    KDF_ID_HKDF_SHA384: () => KDF_ID_HKDF_SHA384,
    KEM_ID_MLKEM768_X25519: () => KEM_ID_MLKEM768_X25519,
    KEY_ID_SIZE: () => KEY_ID_SIZE,
    MAX_GRANT_PLAINTEXT_BYTES: () => MAX_GRANT_PLAINTEXT_BYTES,
    MAX_SEALED_GRANT_BLOB_BYTES: () => MAX_SEALED_GRANT_BLOB_BYTES,
    MAX_SIGNER_ID_BYTES: () => MAX_SIGNER_ID_BYTES,
    PUBLIC_KEY_SIZE: () => PUBLIC_KEY_SIZE,
    PURPOSE_GUEST_USE: () => PURPOSE_GUEST_USE,
    PURPOSE_OWNER_DEK: () => PURPOSE_OWNER_DEK,
    SEED_SIZE: () => SEED_SIZE,
    SIGNATURE_SIZE: () => SIGNATURE_SIZE,
    asciiBytes: () => asciiBytes,
    buildFrameHeader: () => buildFrameHeader,
    concatBytes: () => concatBytes3,
    constantTimeEqual: () => constantTimeEqual,
    decodeExactFields: () => decodeExactFields,
    decodeStrictUTF8: () => decodeStrictUTF8,
    decodeStringList: () => decodeStringList,
    decodeUint64BE: () => decodeUint64BE,
    deriveXWingPublicKey: () => deriveXWingPublicKey,
    encodeFields: () => encodeFields,
    encodeResourceConstraints: () => encodeResourceConstraints,
    encodeStringList: () => encodeStringList,
    encodeUint16BE: () => encodeUint16BE,
    encodeUint32BE: () => encodeUint32BE,
    encodeUint64BE: () => encodeUint64BE,
    generateXWingKeyPair: () => generateXWingKeyPair,
    inspectFrameHeader: () => inspectFrameHeader,
    isAllZero: () => isAllZero,
    marshalGrantBinding: () => marshalGrantBinding,
    marshalGuestOfferTranscript: () => marshalGuestOfferTranscript,
    marshalOperationProposal: () => marshalOperationProposal,
    openGrantDEK: () => openGrantDEK,
    openKey32: () => openKey32,
    parseGrantBinding: () => parseGrantBinding,
    parseSealedBlob: () => parseSealedBlob,
    randomBytes: () => randomBytes4,
    sealGuestUse: () => sealGuestUse,
    sealKey32: () => sealKey32,
    sha256Digest: () => sha256Digest,
    utf8Bytes: () => utf8Bytes,
    verifyOffer: () => verifyOffer,
    verifyReceipt: () => verifyReceipt,
    verifyXWingPublicKey: () => verifyXWingPublicKey,
    wipeBytes: () => wipeBytes
  });

  // node_modules/@noble/hashes/utils.js
  function isBytes(a) {
    return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array" && "BYTES_PER_ELEMENT" in a && a.BYTES_PER_ELEMENT === 1;
  }
  var atitle = (title) => title ? `"${title}" ` : "";
  var hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
  function anumber(n, title = "") {
    if (typeof n !== "number")
      throw new TypeError(atitle(title) + "expected number, got " + typeof n);
    if (!Number.isSafeInteger(n) || n < 0)
      throw new RangeError(atitle(title) + "expected integer >= 0, got " + n);
    return n;
  }
  function _checkOutputLength(length, title = "outputLen") {
    anumber(length, title);
    if (length >= 2 ** 29)
      throw new RangeError(atitle(title) + "expected fewer than 2^29 bytes");
    return length;
  }
  function abool(value, title = "") {
    if (typeof value !== "boolean")
      throw new TypeError(atitle(title) + "expected boolean, got type=" + typeof value);
    return value;
  }
  function abytes(value, length, title = "") {
    if (isBytes(value) && (length === void 0 || value.length === length))
      return value;
    if (length !== void 0)
      anumber(length, "length");
    const bytes = isBytes(value);
    const ofLen = length !== void 0 ? ` of length ${length}` : "";
    const got = bytes ? `length=${value.length}` : `type=${typeof value}`;
    const message = atitle(title) + "expected Uint8Array" + ofLen + ", got " + got;
    if (!bytes)
      throw new TypeError(message);
    throw new RangeError(message);
  }
  var aobject = (value, label) => {
    if (value === null || typeof value !== "object" || Array.isArray(value) || Object.prototype.toString.call(value) !== "[object Object]")
      throw new TypeError(atitle(label === "object" ? "" : label) + "expected object, got type=" + typeof value);
  };
  var aopts = (value, label) => {
    aobject(value, label);
    if (ArrayBuffer.isView(value))
      throw new TypeError(`"${label}" expected object, got ArrayBuffer view`);
    if (hasOwn(value, "__proto__"))
      throw new TypeError(`"${label}.__proto__" is not allowed`);
  };
  function aexists(instance, checkFinished = true) {
    if (checkFinished !== true && checkFinished !== false)
      throw new TypeError('"checkFinished" expected boolean, got type=' + typeof checkFinished);
    if (instance.destroyed)
      throw new Error("hash was destroyed");
    if (checkFinished && instance.finished)
      throw new Error("digest() was already called");
  }
  function aoutput(out, instance) {
    abytes(out, void 0, "output");
    const min = instance.outputLen;
    if (!(out.length >= min)) {
      throw new RangeError('"output" expected length >= ' + min);
    }
  }
  function _i32(arr) {
    return new Int32Array(arr.buffer, arr.byteOffset, Math.floor(arr.byteLength / 4));
  }
  function clean(...arrays) {
    for (let i = 0; i < arrays.length; i++) {
      arrays[i].fill(0);
    }
  }
  function createView(arr) {
    return new DataView(arr.buffer, arr.byteOffset, arr.byteLength);
  }
  var isLE = /* @__PURE__ */ (() => new Uint8Array(new Uint32Array([287454020]).buffer)[0] === 68)();
  function byteSwap(word) {
    return word << 24 & 4278190080 | word << 8 & 16711680 | word >>> 8 & 65280 | word >>> 24 & 255;
  }
  function byteSwap32(arr) {
    for (let i = 0; i < arr.length; i++) {
      arr[i] = byteSwap(arr[i]);
    }
    return arr;
  }
  var swap32IfBE = isLE ? (u) => u : byteSwap32;
  var hasHexBuiltin = /* @__PURE__ */ (() => (
    // @ts-ignore
    typeof Uint8Array.from([]).toHex === "function" && typeof Uint8Array.fromHex === "function"
  ))();
  var hexes = /* @__PURE__ */ Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));
  function bytesToHex(bytes) {
    abytes(bytes);
    if (hasHexBuiltin)
      return bytes.toHex();
    const batch = [];
    let hex = "";
    for (const byte of bytes) {
      batch.push(hexes[byte]);
      if (batch.length === 4096) {
        hex += batch.join("");
        batch.length = 0;
      }
    }
    return hex + batch.join("");
  }
  function asciiToBase16(ch) {
    return ch >= 48 && ch <= 57 ? ch - 48 : ch >= 65 && ch <= 70 ? ch - (65 - 10) : ch >= 97 && ch <= 102 ? ch - (97 - 10) : void 0;
  }
  function hexToBytes(hex) {
    if (typeof hex !== "string")
      throw new TypeError("hex string expected, got " + typeof hex);
    if (hasHexBuiltin) {
      try {
        return Uint8Array.fromHex(hex);
      } catch (error) {
        if (error instanceof SyntaxError)
          throw new RangeError(error.message);
        throw error;
      }
    }
    const hl = hex.length;
    const al = hl / 2;
    if (hl % 2)
      throw new RangeError("hex string expected, got unpadded hex of length " + hl);
    const array = new Uint8Array(al);
    for (let ai = 0, hi = 0; ai < al; ai++, hi += 2) {
      const n1 = asciiToBase16(hex.charCodeAt(hi));
      const n2 = asciiToBase16(hex.charCodeAt(hi + 1));
      if (n1 === void 0 || n2 === void 0) {
        const char = hex[hi] + hex[hi + 1];
        throw new RangeError('hex string expected, got non-hex character "' + char + '" at index ' + hi);
      }
      array[ai] = n1 * 16 + n2;
    }
    return array;
  }
  function concatBytes(...arrays) {
    let sum = 0;
    for (let i = 0; i < arrays.length; i++) {
      const a = arrays[i];
      abytes(a);
      sum += a.length;
    }
    const res = new Uint8Array(sum);
    for (let i = 0, pad = 0; i < arrays.length; i++) {
      const a = arrays[i];
      res.set(a, pad);
      pad += a.length;
    }
    return res;
  }
  function checkOpts(defaults, opts, title = "opts", keys = []) {
    aopts(defaults, "defaults");
    if (opts !== void 0)
      aopts(opts, title);
    const merged = Object.assign(/* @__PURE__ */ Object.create(null), defaults, opts);
    if (opts === void 0)
      return merged;
    const proto = Object.getPrototypeOf(opts);
    if ((proto === Object.prototype || proto === null) && Object.getOwnPropertyNames(opts).length === Object.keys(opts).length)
      return merged;
    for (const k of keys.concat(Object.keys(defaults))) {
      if (hasOwn(opts, k)) {
        if (!Object.prototype.propertyIsEnumerable.call(opts, k))
          merged[k] = opts[k];
      } else if (k in opts) {
        for (let p = proto; p !== null; p = Object.getPrototypeOf(p)) {
          if (!hasOwn(p, k))
            continue;
          if (p === Object.prototype)
            break;
          throw new TypeError(`"${k}" option must be an own property`);
        }
      }
    }
    return merged;
  }
  function _hashOnce(hash, message) {
    try {
      _checkOutputLength(hash.outputLen);
      return hash.update(message).digest();
    } catch (error) {
      hash.destroy();
      throw error;
    }
  }
  function _digestOutput(hash) {
    let out;
    try {
      out = new Uint8Array(_checkOutputLength(hash.outputLen));
      hash.digestInto(out);
      return out;
    } catch (error) {
      if (out)
        clean(out);
      hash.destroy();
      throw error;
    }
  }
  function _wrapShortHash(stateful, maxLen, direct, onlyDefaultOpts = false) {
    const U8_PROTOTYPE = Uint8Array.prototype;
    const GET_PROTOTYPE = Object.getPrototypeOf;
    const IS_VIEW = ArrayBuffer.isView;
    const HAS_OWN = Object.prototype.hasOwnProperty;
    const GET_TAG = Object.getOwnPropertyDescriptor(GET_PROTOTYPE(U8_PROTOTYPE), Symbol.toStringTag).get;
    const oneShot = (msg, opts) => (
      // These intrinsic checks cannot invoke input-controlled code: Proxies fail isView before
      // getPrototypeOf, while subclasses, Buffer, cross-realm views, and forged metadata stay on the
      // stateful path. Passing all checks guarantees a plain Uint8Array, so abytes(msg) is skipped.
      onlyDefaultOpts && opts !== void 0 || !IS_VIEW(msg) || GET_PROTOTYPE(msg) !== U8_PROTOTYPE || GET_TAG.call(msg) !== "Uint8Array" || HAS_OWN.call(msg, "length") || HAS_OWN.call(msg, "buffer") || HAS_OWN.call(msg, "byteOffset") || HAS_OWN.call(msg, "byteLength") || msg.length > maxLen ? stateful(msg, opts) : direct(msg, msg.length)
    );
    return Object.freeze(Object.assign(oneShot, stateful));
  }
  function _initHasher(hashC, hashCons, info) {
    const tmp = hashCons(void 0);
    hashC.outputLen = tmp.outputLen;
    hashC.blockLen = tmp.blockLen;
    hashC.canXOF = tmp.canXOF;
    hashC.create = (opts) => hashCons(opts);
    if (info)
      Object.assign(hashC, info);
    return Object.freeze(hashC);
  }
  function _createHasher(hashCons, info) {
    const hashC = (msg, opts) => {
      const h = hashCons(opts);
      try {
        return h.update(msg).digest();
      } catch (error) {
        h.destroy();
        throw error;
      }
    };
    return _initHasher(hashC, hashCons, info);
  }
  function _createXOFHasher(hashCons, info) {
    const hashC = (msg, opts) => _hashOnce(hashCons(opts), msg);
    return _initHasher(hashC, hashCons, info);
  }
  function randomBytes(bytesLength = 32) {
    anumber(bytesLength, "bytesLength");
    const cr = typeof globalThis === "object" ? globalThis.crypto : null;
    if (typeof cr?.getRandomValues !== "function")
      throw new Error("crypto.getRandomValues must be defined");
    if (bytesLength > 65536)
      throw new RangeError(`"bytesLength" expected <= 65536, got ${bytesLength}`);
    return cr.getRandomValues(new Uint8Array(bytesLength));
  }
  var oidNist = (suffix) => ({
    // Current NIST hashAlgs suffixes used here fit in one DER subidentifier octet.
    // Larger suffix values would need base-128 OID encoding and a different length byte.
    oid: Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2, suffix])
  });

  // node_modules/@noble/curves/utils.js
  function aarray(item, title, inner = () => {
  }) {
    if (!Array.isArray(item))
      throw new TypeError(`"${title}" expected array, got type=${typeof item}`);
    for (let i = 0; i < item.length; i++)
      inner(item[i], `${title}[${i}]`);
    return item;
  }
  var abytes2 = (value, length, title) => abytes(value, length, title);
  var anumber2 = anumber;
  function aobject2(value, title = "object") {
    if (value === null || typeof value !== "object" || Array.isArray(value) || ArrayBuffer.isView(value) || Object.prototype.toString.call(value) !== "[object Object]")
      throw new TypeError(title === "object" ? "expected valid options object" : `"${title}" expected object, got type=${typeof value}`);
    return value;
  }
  var hasOwn2 = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
  function _getOwnOption(options, key) {
    const o = options;
    if (hasOwn2(o, key))
      return options[key];
    if (!(key in o))
      return void 0;
    for (let p = Object.getPrototypeOf(o); p !== null; p = Object.getPrototypeOf(p)) {
      if (!hasOwn2(p, key))
        continue;
      if (p === Object.prototype)
        return void 0;
      throw new TypeError(`param "${String(key)}" is invalid: expected own property`);
    }
    return void 0;
  }
  function afunction(value, title) {
    if (typeof value !== "function")
      throw new TypeError(`"${title}" is invalid: expected function, got ${typeof value}`);
    return value;
  }
  var bytesToHex2 = bytesToHex;
  var concatBytes2 = (...arrays) => concatBytes(...arrays);
  var hexToBytes2 = (hex) => hexToBytes(hex);
  var isBytes2 = isBytes;
  var randomBytes2 = (bytesLength) => randomBytes(bytesLength);
  var _0n = /* @__PURE__ */ BigInt(0);
  var _1n = /* @__PURE__ */ BigInt(1);
  var atitle2 = (title) => title ? `"${title}" ` : "";
  function abool2(value, title = "") {
    if (typeof value !== "boolean")
      throw new TypeError(atitle2(title) + "expected boolean, got type=" + typeof value);
    return value;
  }
  function abignumber(n) {
    if (typeof n === "bigint") {
      if (!isPosBig(n))
        throw new RangeError("positive bigint expected, got " + n);
    } else
      anumber2(n);
    return n;
  }
  function asafenumber(value, title = "") {
    if (typeof value !== "number") {
      const prefix = title && `"${title}" `;
      throw new TypeError(prefix + "expected number, got type=" + typeof value);
    }
    if (!Number.isSafeInteger(value)) {
      const prefix = title && `"${title}" `;
      throw new RangeError(prefix + "expected safe integer, got " + value);
    }
  }
  function hexToNumber(hex) {
    if (typeof hex !== "string")
      throw new TypeError("hex string expected, got " + typeof hex);
    return hex === "" ? _0n : BigInt("0x" + hex);
  }
  function bytesToNumberBE(bytes) {
    return hexToNumber(bytesToHex(bytes));
  }
  function bytesToNumberLE(bytes) {
    return hexToNumber(bytesToHex(copyBytes(abytes(bytes)).reverse()));
  }
  function numberToBytesBE(n, len) {
    anumber(len);
    if (len === 0)
      throw new Error("zero output length is invalid");
    n = abignumber(n);
    const expectedLen = len * 2;
    const hex = n.toString(16);
    if (hex.length > expectedLen)
      throw new RangeError("number is too large");
    return hexToBytes(hex.padStart(expectedLen, "0"));
  }
  function numberToBytesLE(n, len) {
    return numberToBytesBE(n, len).reverse();
  }
  function copyBytes(bytes) {
    return Uint8Array.from(abytes2(bytes));
  }
  function asciiToBytes(ascii) {
    if (typeof ascii !== "string")
      throw new TypeError("ascii string expected, got " + typeof ascii);
    return Uint8Array.from(ascii, (c, i) => {
      const charCode = c.charCodeAt(0);
      if (c.length !== 1 || charCode > 127) {
        throw new RangeError(`string contains non-ASCII character "${ascii[i]}" with code ${charCode} at position ${i}`);
      }
      return charCode;
    });
  }
  function isPosBig(n) {
    return typeof n === "bigint" && _0n <= n;
  }
  function inRange(n, min, max) {
    return isPosBig(n) && isPosBig(min) && isPosBig(max) && min <= n && n < max;
  }
  function aInRange(title, n, min, max) {
    if (!inRange(n, min, max))
      throw new RangeError("expected valid " + title + ": " + min + " <= n < " + max + ", got " + n);
  }
  function bitLen(n) {
    if (n < _0n)
      throw new Error("expected non-negative bigint, got " + n);
    return n === _0n ? 0 : n.toString(2).length;
  }
  var bitMask = (n) => {
    anumber2(n, "n");
    return (_1n << BigInt(n)) - _1n;
  };
  function validateObject(object, fields = {}, optFields = {}, title = "object") {
    aobject2(object, title);
    aobject2(fields, "fields");
    aobject2(optFields, "optFields");
    function checkField(fieldName, expectedType, isOpt) {
      const label = title === "object" ? `param "${String(fieldName)}"` : `"${title}.${String(fieldName)}"`;
      let val;
      if (!isOpt && expectedType === "function") {
        val = object[fieldName];
      } else {
        try {
          val = _getOwnOption(object, fieldName);
        } catch {
          throw new TypeError(`${label} is invalid: expected own property`);
        }
      }
      if (isOpt && val === void 0)
        return;
      const current = typeof val;
      if (current !== expectedType || val === null)
        throw new TypeError(`${label} is invalid: expected ${expectedType}, got ${current}`);
    }
    const iter = (f, isOpt) => Object.entries(f).forEach(([k, v]) => checkField(k, v, isOpt));
    iter(fields, false);
    iter(optFields, true);
  }

  // node_modules/@noble/curves/abstract/modular.js
  var _0n2 = /* @__PURE__ */ BigInt(0);
  var _1n2 = /* @__PURE__ */ BigInt(1);
  var _2n = /* @__PURE__ */ BigInt(2);
  var _3n = /* @__PURE__ */ BigInt(3);
  var _4n = /* @__PURE__ */ BigInt(4);
  var _5n = /* @__PURE__ */ BigInt(5);
  var _7n = /* @__PURE__ */ BigInt(7);
  var _8n = /* @__PURE__ */ BigInt(8);
  var _9n = /* @__PURE__ */ BigInt(9);
  var _15n = /* @__PURE__ */ BigInt(15);
  var _16n = /* @__PURE__ */ BigInt(16);
  var POW_WINDOWED_MIN = /* @__PURE__ */ BigInt("0x10000000000000000");
  function mod(a, b) {
    if (b <= _0n2)
      throw new Error("mod: expected positive modulus, got " + b);
    const result = a % b;
    return result >= _0n2 ? result : b + result;
  }
  function pow(num, power, modulo) {
    if (modulo <= _1n2)
      throw new Error("pow: expected modulus > 1, got " + modulo);
    if (typeof power !== "bigint")
      throw new TypeError("invalid exponent: expected bigint, got " + typeof power);
    if (power < _0n2)
      throw new Error("invalid exponent, negatives unsupported");
    if (power === _0n2)
      return _1n2;
    if (power === _1n2)
      return num;
    let d = num % modulo;
    if (d < _0n2)
      d += modulo;
    if (power < POW_WINDOWED_MIN) {
      let p2 = _1n2;
      while (power > _0n2) {
        if (power & _1n2)
          p2 = p2 * d % modulo;
        d = d * d % modulo;
        power >>= _1n2;
      }
      return p2;
    }
    const digits = [];
    while (power > _0n2) {
      digits.push(Number(power & _15n));
      power >>= _4n;
    }
    const table = new Array(16);
    table[0] = _1n2;
    table[1] = d;
    for (let i = 2; i < 16; i++)
      table[i] = table[i - 1] * d % modulo;
    let p = table[digits[digits.length - 1]];
    for (let w = digits.length - 2; w >= 0; w--) {
      p = p * p % modulo;
      p = p * p % modulo;
      p = p * p % modulo;
      p = p * p % modulo;
      const digit = digits[w];
      if (digit !== 0)
        p = p * table[digit] % modulo;
    }
    return p;
  }
  function pow2(x, power, modulo) {
    if (modulo <= _1n2)
      throw new Error("pow2: expected modulus > 1, got " + modulo);
    if (power < _0n2)
      throw new Error("pow2: expected non-negative exponent, got " + power);
    let res = x;
    while (power-- > _0n2) {
      res *= res;
      res %= modulo;
    }
    return res;
  }
  function invert(number, modulo) {
    if (number === _0n2)
      throw new Error("invert: expected non-zero number");
    if (modulo <= _1n2)
      throw new Error("invert: expected modulus > 1, got " + modulo);
    let a = mod(number, modulo);
    let b = modulo;
    let x = _0n2, u = _1n2;
    while (a !== _0n2) {
      const q = b / a;
      const r = b - a * q;
      const m = x - u * q;
      b = a, a = r, x = u, u = m;
    }
    const gcd = b;
    if (gcd !== _1n2)
      throw new Error("invert: does not exist");
    return mod(x, modulo);
  }
  function assertIsSquare(Fp2, root, n) {
    const F2 = Fp2;
    if (!F2.eql(F2.sqr(root), n))
      throw new Error("Cannot find square root");
  }
  function aoddModulus(order, fnName) {
    if ((order & _1n2) === _0n2)
      throw new Error(fnName + ": expected odd modulus, got " + order);
  }
  function sqrt3mod4(Fp2, n) {
    const F2 = Fp2;
    const p1div4 = (F2.ORDER + _1n2) / _4n;
    const root = F2.pow(n, p1div4);
    assertIsSquare(F2, root, n);
    return root;
  }
  function sqrt5mod8(Fp2, n) {
    const F2 = Fp2;
    const p5div8 = (F2.ORDER - _5n) / _8n;
    const n2 = F2.mul(n, _2n);
    const v = F2.pow(n2, p5div8);
    const nv = F2.mul(n, v);
    const i = F2.mul(F2.mul(nv, _2n), v);
    const root = F2.mul(nv, F2.sub(i, F2.ONE));
    assertIsSquare(F2, root, n);
    return root;
  }
  function sqrt9mod16(P) {
    const Fp_ = Field(P);
    const tn = tonelliShanks(P);
    const c1 = tn(Fp_, Fp_.neg(Fp_.ONE));
    const c2 = tn(Fp_, c1);
    const c3 = tn(Fp_, Fp_.neg(c1));
    const c4 = (P + _7n) / _16n;
    return ((Fp2, n) => {
      const F2 = Fp2;
      let tv1 = F2.pow(n, c4);
      let tv2 = F2.mul(tv1, c1);
      const tv3 = F2.mul(tv1, c2);
      const tv4 = F2.mul(tv1, c3);
      const e1 = F2.eql(F2.sqr(tv2), n);
      const e2 = F2.eql(F2.sqr(tv3), n);
      tv1 = F2.cmov(tv1, tv2, e1);
      tv2 = F2.cmov(tv4, tv3, e2);
      const e3 = F2.eql(F2.sqr(tv2), n);
      const root = F2.cmov(tv1, tv2, e3);
      assertIsSquare(F2, root, n);
      return root;
    });
  }
  function tonelliShanks(P) {
    if (P < _3n)
      throw new Error("sqrt is not defined for small field");
    aoddModulus(P, "tonelliShanks");
    let Q2 = P - _1n2;
    let S = 0;
    while (Q2 % _2n === _0n2) {
      Q2 /= _2n;
      S++;
    }
    let Z = _2n;
    const _Fp = Field(P);
    while (FpLegendre(_Fp, Z) === 1) {
      if (Z++ > 1e3)
        throw new Error("Cannot find square root: probably non-prime P");
    }
    if (S === 1)
      return sqrt3mod4;
    let cc = _Fp.pow(Z, Q2);
    const Q1div2 = (Q2 + _1n2) / _2n;
    return function tonelliSlow(Fp2, n) {
      const F2 = Fp2;
      if (F2.is0(n))
        return n;
      if (FpLegendre(F2, n) !== 1)
        throw new Error("Cannot find square root");
      let M = S;
      let c = F2.mul(F2.ONE, cc);
      let t = F2.pow(n, Q2);
      let R = F2.pow(n, Q1div2);
      while (!F2.eql(t, F2.ONE)) {
        if (F2.is0(t))
          throw new Error("Cannot find square root: probably non-prime P");
        let i = 1;
        let t_tmp = F2.sqr(t);
        while (!F2.eql(t_tmp, F2.ONE)) {
          i++;
          t_tmp = F2.sqr(t_tmp);
          if (i === M)
            throw new Error("Cannot find square root");
        }
        const exponent = _1n2 << BigInt(M - i - 1);
        const b = F2.pow(c, exponent);
        M = i;
        c = F2.sqr(b);
        t = F2.mul(t, c);
        R = F2.mul(R, b);
      }
      return R;
    };
  }
  function FpSqrt(P) {
    aoddModulus(P, "Fp.sqrt");
    if (P % _4n === _3n)
      return sqrt3mod4;
    if (P % _8n === _5n)
      return sqrt5mod8;
    if (P % _16n === _9n)
      return sqrt9mod16(P);
    return tonelliShanks(P);
  }
  var isNegativeLE = (num, modulo) => (mod(num, modulo) & _1n2) === _1n2;
  var FIELD_FIELDS = [
    "create",
    "isValid",
    "is0",
    "neg",
    "inv",
    "sqrt",
    "sqr",
    "eql",
    "add",
    "sub",
    "mul",
    "pow",
    "div",
    "addN",
    "subN",
    "mulN",
    "sqrN"
  ];
  function validateField(field) {
    aobject2(field, "field");
    if (typeof field.ORDER !== "bigint")
      throw new TypeError('param "ORDER" is invalid: expected bigint, got ' + typeof field.ORDER);
    asafenumber(field.BYTES, "BYTES");
    asafenumber(field.BITS, "BITS");
    for (const name of FIELD_FIELDS)
      afunction(field[name], "field." + name);
    if (field.BYTES < 1 || field.BITS < 1)
      throw new Error("invalid field: expected BYTES/BITS > 0");
    if (field.ORDER <= _1n2)
      throw new Error("invalid field: expected ORDER > 1, got " + field.ORDER);
    return field;
  }
  function FpInvertBatch(Fp2, nums, passZero = false) {
    validateField(Fp2);
    aarray(nums, "nums");
    abool2(passZero, "passZero");
    const F2 = Fp2;
    const inverted = new Array(nums.length).fill(passZero ? F2.ZERO : void 0);
    const multipliedAcc = nums.reduce((acc, num, i) => {
      if (F2.is0(num))
        return acc;
      inverted[i] = acc;
      return F2.mul(acc, num);
    }, F2.ONE);
    const invertedAcc = F2.inv(multipliedAcc);
    nums.reduceRight((acc, num, i) => {
      if (F2.is0(num))
        return acc;
      inverted[i] = F2.mul(acc, inverted[i]);
      return F2.mul(acc, num);
    }, invertedAcc);
    return inverted;
  }
  function FpLegendre(Fp2, n) {
    validateField(Fp2);
    const F2 = Fp2;
    aoddModulus(F2.ORDER, "FpLegendre");
    const p1mod2 = (F2.ORDER - _1n2) / _2n;
    const powered = F2.pow(n, p1mod2);
    const yes = F2.eql(powered, F2.ONE);
    const zero = F2.eql(powered, F2.ZERO);
    const no = F2.eql(powered, F2.neg(F2.ONE));
    if (!yes && !zero && !no)
      throw new Error("invalid Legendre symbol result");
    return yes ? 1 : zero ? 0 : -1;
  }
  function nLength(n, nBitLength) {
    if (nBitLength !== void 0)
      anumber2(nBitLength);
    if (n <= _0n2)
      throw new Error("invalid n length: expected positive n, got " + n);
    if (nBitLength !== void 0 && nBitLength < 1)
      throw new Error("invalid n length: expected positive bit length, got " + nBitLength);
    const bits = bitLen(n);
    if (nBitLength !== void 0 && nBitLength < bits)
      throw new Error(`invalid n length: expected nBitLength (${nBitLength}) >= bitLen(n) (${bits})`);
    const _nBitLength = nBitLength !== void 0 ? nBitLength : bits;
    const nByteLength = Math.ceil(_nBitLength / 8);
    return { nBitLength: _nBitLength, nByteLength };
  }
  var FIELD_SQRT = /* @__PURE__ */ new WeakMap();
  var _Field = class {
    ORDER;
    BITS;
    BYTES;
    isLE;
    ZERO = _0n2;
    ONE = _1n2;
    _lengths;
    _mod;
    constructor(ORDER, opts = {}) {
      if (ORDER <= _1n2)
        throw new Error("invalid field: expected ORDER > 1, got " + ORDER);
      let _nbitLength = void 0;
      this.isLE = false;
      validateObject(opts, {}, {
        BITS: "number",
        sqrt: "function",
        isLE: "boolean",
        allowedLengths: "object",
        modFromBytes: "boolean"
      });
      const BITS = _getOwnOption(opts, "BITS");
      const sqrt = _getOwnOption(opts, "sqrt");
      const isLE2 = _getOwnOption(opts, "isLE");
      const allowedLengths = _getOwnOption(opts, "allowedLengths");
      const modFromBytes = _getOwnOption(opts, "modFromBytes");
      if (typeof BITS === "number")
        _nbitLength = BITS;
      if (typeof sqrt === "function")
        Object.defineProperty(this, "sqrt", { value: sqrt, enumerable: true });
      if (typeof isLE2 === "boolean")
        this.isLE = isLE2;
      if (allowedLengths)
        this._lengths = Object.freeze(allowedLengths.slice());
      if (typeof modFromBytes === "boolean")
        this._mod = modFromBytes;
      const { nBitLength, nByteLength } = nLength(ORDER, _nbitLength);
      if (nByteLength > 2048)
        throw new Error("invalid field: expected ORDER of <= 2048 bytes");
      this.ORDER = ORDER;
      this.BITS = nBitLength;
      this.BYTES = nByteLength;
      Object.freeze(this);
    }
    create(num) {
      return mod(num, this.ORDER);
    }
    isValid(num) {
      if (typeof num !== "bigint")
        throw new TypeError("invalid field element: expected bigint, got " + typeof num);
      return _0n2 <= num && num < this.ORDER;
    }
    is0(num) {
      return num === _0n2;
    }
    // is valid and invertible
    isValidNot0(num) {
      return !this.is0(num) && this.isValid(num);
    }
    isOdd(num) {
      return (num & _1n2) === _1n2;
    }
    neg(num) {
      return mod(-num, this.ORDER);
    }
    eql(lhs, rhs) {
      return lhs === rhs;
    }
    sqr(num) {
      return mod(num * num, this.ORDER);
    }
    add(lhs, rhs) {
      return mod(lhs + rhs, this.ORDER);
    }
    sub(lhs, rhs) {
      return mod(lhs - rhs, this.ORDER);
    }
    mul(lhs, rhs) {
      return mod(lhs * rhs, this.ORDER);
    }
    pow(num, power) {
      return pow(num, power, this.ORDER);
    }
    div(lhs, rhs) {
      return mod(lhs * invert(rhs, this.ORDER), this.ORDER);
    }
    // Same as above, but doesn't normalize
    sqrN(num) {
      return num * num;
    }
    addN(lhs, rhs) {
      return lhs + rhs;
    }
    subN(lhs, rhs) {
      return lhs - rhs;
    }
    mulN(lhs, rhs) {
      return lhs * rhs;
    }
    inv(num) {
      return invert(num, this.ORDER);
    }
    sqrt(num) {
      let sqrt = FIELD_SQRT.get(this);
      if (!sqrt)
        FIELD_SQRT.set(this, sqrt = FpSqrt(this.ORDER));
      return sqrt(this, num);
    }
    toBytes(num) {
      return this.isLE ? numberToBytesLE(num, this.BYTES) : numberToBytesBE(num, this.BYTES);
    }
    fromBytes(bytes, skipValidation = false) {
      abytes2(bytes);
      abool2(skipValidation, "skipValidation");
      const { _lengths: allowedLengths, BYTES, isLE: isLE2, ORDER, _mod: modFromBytes } = this;
      if (allowedLengths) {
        if (bytes.length < 1 || !allowedLengths.includes(bytes.length) || bytes.length > BYTES) {
          throw new Error("Field.fromBytes: expected " + allowedLengths + " bytes, got " + bytes.length);
        }
        const padded = new Uint8Array(BYTES);
        padded.set(bytes, isLE2 ? 0 : padded.length - bytes.length);
        bytes = padded;
      }
      if (bytes.length !== BYTES)
        throw new Error("Field.fromBytes: expected " + BYTES + " bytes, got " + bytes.length);
      let scalar = isLE2 ? bytesToNumberLE(bytes) : bytesToNumberBE(bytes);
      if (modFromBytes)
        scalar = mod(scalar, ORDER);
      if (!skipValidation) {
        if (!this.isValid(scalar))
          throw new Error("invalid field element: outside of range 0..ORDER");
      }
      return scalar;
    }
    // TODO: we don't need it here, move out to separate fn
    invertBatch(lst) {
      return FpInvertBatch(this, lst, true);
    }
    // We can't move this out because Fp6, Fp12 implement it
    // and it's unclear what to return in there.
    cmov(a, b, condition) {
      abool2(condition, "condition");
      return condition ? b : a;
    }
  };
  function Field(ORDER, opts = {}) {
    Object.freeze(_Field.prototype);
    return new _Field(ORDER, opts);
  }

  // node_modules/@noble/curves/abstract/curve.js
  var _0n3 = /* @__PURE__ */ BigInt(0);
  var _1n3 = /* @__PURE__ */ BigInt(1);
  var _4n2 = /* @__PURE__ */ BigInt(4);
  var BLIND_BYTES = 16;
  var BLIND_BITS = 128;
  var FW_WINDOW = 5;
  var TABLE_BYTES_MAX = /* @__PURE__ */ (() => 2 ** 31)();
  function validatePointCons(Point) {
    const pc = Point;
    if (typeof pc !== "function")
      throw new TypeError('"Point" expected constructor, got type=' + typeof Point);
    afunction(pc.fromAffine, "Point.fromAffine");
    afunction(pc.fromBytes, "Point.fromBytes");
    afunction(pc.fromHex, "Point.fromHex");
    aobject2(pc.BASE, "Point.BASE");
    aobject2(pc.ZERO, "Point.ZERO");
    validateField(pc.Fp);
    validateField(pc.Fn);
  }
  function normalizeZ(c, points) {
    validatePointCons(c);
    validateMSMPoints(points, c);
    const invertedZs = FpInvertBatch(c.Fp, points.map((p) => p.Z));
    return points.map((p, i) => c.fromAffine(p.toAffine(invertedZs[i])));
  }
  function validateW(W, bits, min = 1) {
    anumber2(W, "windowSize");
    if (W < min || W > bits)
      throw new RangeError("invalid window size, expected [" + min + ".." + bits + "], got W=" + W);
  }
  function validateTableBytes(numPoints, fpBytes) {
    const bytes = numPoints * (4 * fpBytes + 128);
    if (bytes > TABLE_BYTES_MAX)
      throw new RangeError("invalid window size: table would need ~" + Math.ceil(bytes / 2 ** 20) + " MiB, max " + TABLE_BYTES_MAX / 2 ** 20 + " MiB");
  }
  function probeRandomBytes(randomBytes5, length) {
    if (randomBytes5 === void 0)
      return void 0;
    afunction(randomBytes5, "randomBytes");
    try {
      const probe = randomBytes5(length);
      if (!isBytes2(probe) || probe.length !== length)
        return void 0;
    } catch {
      return void 0;
    }
    return randomBytes5;
  }
  function validateMSMPoints(points, c) {
    aarray(points, "points");
    points.forEach((p, i) => {
      if (!(p instanceof c))
        throw new Error("invalid point at index " + i);
    });
  }
  function validateMSMScalars(scalars, field, maxScalar) {
    if (!Array.isArray(scalars))
      throw new Error("array of scalars expected");
    scalars.forEach((s, i) => {
      const ok = maxScalar === void 0 ? field.isValid(s) : isPosBig(s) && s < maxScalar;
      if (!ok)
        throw new Error("invalid scalar at index " + i);
    });
  }
  var pointWindowSizes = /* @__PURE__ */ new WeakMap();
  function getWindowSize(P) {
    return pointWindowSizes.get(P) || 1;
  }
  function oddMultiples(p, size) {
    const dbl = p.double();
    const t = [p];
    for (let j = 1; j < size; j++)
      t.push(t[j - 1].add(dbl));
    return t;
  }
  function wnafDigits(n, W) {
    const size = 2 ** W;
    const half = size / 2;
    const mask = BigInt(size - 1);
    const d = [];
    while (n > _0n3) {
      let w = 0;
      if (n & _1n3) {
        w = Number(n & mask);
        if (w >= half)
          w -= size;
        n -= BigInt(w);
      }
      d.push(w);
      n >>= _1n3;
    }
    return d;
  }
  function signedWindowDigits(n, W, windows) {
    const size = 2 ** W;
    const half = size / 2;
    const mask = BigInt(size - 1);
    const shiftBy = BigInt(W);
    const d = [];
    for (let w = 0; w < windows; w++) {
      let v = Number(n & mask);
      n >>= shiftBy;
      if (v > half) {
        v -= size;
        n += _1n3;
      }
      d.push(v);
    }
    if (n !== _0n3)
      throw new Error("invalid wnaf");
    return d;
  }
  function wnafWalk(zero, tables, digits) {
    let max = 0;
    for (const d of digits)
      max = Math.max(max, d.length);
    let acc = zero;
    for (let bit = max - 1; bit >= 0; bit--) {
      if (bit !== max - 1)
        acc = acc.double();
      for (let i = 0; i < digits.length; i++) {
        const w = digits[i][bit];
        if (w) {
          const item = tables[i][Math.abs(w) - 1 >> 1];
          acc = acc.add(w < 0 ? item.negate() : item);
        }
      }
    }
    return acc;
  }
  var ScalarMultiplier = class {
    Point;
    BASE;
    ZERO;
    randomBytes;
    wnafPrecomputes = /* @__PURE__ */ new WeakMap();
    baseCanBeBlinded;
    bits;
    // Parametrized with a given Point class (not individual point)
    constructor(Point, randomBytes5) {
      validatePointCons(Point);
      this.randomBytes = probeRandomBytes(randomBytes5, BLIND_BYTES);
      this.Point = Point;
      this.BASE = Point.BASE;
      this.ZERO = Point.ZERO;
      this.bits = Point.Fn.BITS;
    }
    /**
     * Creates a signed fixed-window wNAF precomputation table: for every window w, the
     * multiples `[1..2^(W−1)]⋅2^(w⋅W)⋅P`, flattened. All doublings are baked into the table,
     * so cached multiplication is additions-only. `windows = ceil(bits/W) + 1`: the extra
     * window absorbs the final carry of signed-digit recoding.
     * For a 256-bit curve and W=6, the table is 44⋅32 = 1408 points.
     * @param point - Point instance
     * @param W - window size
     * @param bits - scalar bitlength the table must cover
     */
    buildWnafTable(point, W, bits) {
      const windows = Math.ceil(bits / W) + 1;
      const half = 2 ** (W - 1);
      const comp = [];
      let base = point;
      for (let w = 0; w < windows; w++) {
        let acc = base;
        for (let i = 0; i < half; i++) {
          comp.push(acc);
          acc = acc.add(base);
        }
        base = comp[comp.length - 1].double();
      }
      return { W, bits, windows, comp };
    }
    /**
     * Implements ec multiplication using precomputed signed fixed-window wNAF tables.
     * Constant-time: fixed window count with one table addition per window — zero digits feed
     * the fake accumulator — and no doublings; the lookup scans the whole window slice.
     * Scalar bounds are validated by the public entry points ({@link ScalarMultiplier.mulCT},
     * {@link ScalarMultiplier.mulCTBlinded}, {@link ScalarMultiplier.mulUnsafe});
     * signedWindowDigits throws if `n` exceeds the table.
     * @returns real and fake (for const-time) points
     */
    wnafCachedCT(precomputes, n) {
      const { W, windows, comp } = precomputes;
      const half = 2 ** (W - 1);
      const digits = signedWindowDigits(n, W, windows);
      let p = this.ZERO;
      let f = this.BASE;
      for (let w = 0; w < windows; w++) {
        const digit = digits[w];
        const start = w * half;
        const idx = Math.abs(digit) - 1;
        let sel = comp[start];
        for (let i = 1; i < half; i++)
          sel = i === idx ? comp[start + i] : sel;
        const neg = sel.negate();
        if (digit === 0)
          f = f.add(comp[start]);
        else
          p = p.add(digit < 0 ? neg : sel);
      }
      return { p, f };
    }
    // Cache key is point identity plus (W, bits); at most two entries exist per point (public-width
    // `Fn.BITS` and blinded `Fn.BITS + BLIND_BITS`). Callers must not reuse the same point with
    // incompatible `transform(...)` layouts and expect a separate cache entry.
    getWnafPrecomputes(W, point, bits, transform) {
      let entries = this.wnafPrecomputes.get(point);
      let comp = entries?.find((entry) => entry.W === W && entry.bits === bits);
      if (!comp) {
        comp = this.buildWnafTable(point, W, bits);
        if (typeof transform === "function")
          comp = { ...comp, comp: transform(comp.comp) };
        if (!entries) {
          entries = [];
          this.wnafPrecomputes.set(point, entries);
        }
        entries.push(comp);
      }
      return comp;
    }
    assertPoint(point) {
      if (!(point instanceof this.Point))
        throw new TypeError('"point" expected Point instance, got type=' + typeof point);
    }
    // Shared prologue of the constant-time entry points. Rejects scalar 0: in key/signature-style
    // callers a zero scalar means broken upstream plumbing, and concrete Points already reject it.
    // Uses inRange instead of Fn.isValidNot0: validateField() only certifies the arithmetic subset.
    validateMulInput(point, scalar) {
      this.assertPoint(point);
      if (!inRange(scalar, _1n3, this.Point.Fn.ORDER))
        throw new Error("invalid scalar");
    }
    // Constant-time dispatch shared by mulCT / mulCTBlinded. Un-precomputed points (W===1, e.g.
    // ECDH peer keys) skip building a throwaway cached table in favor of a small fixed-window
    // multiply. `n` must be < 2^bits.
    runCT(point, n, bits, transform) {
      const W = getWindowSize(point);
      if (W === 1)
        return this.fixedWindowCT(point, n, bits);
      return this.wnafCachedCT(this.getWnafPrecomputes(W, point, bits, transform), n);
    }
    mulCT(point, scalar, transform) {
      this.validateMulInput(point, scalar);
      return this.runCT(point, scalar, this.bits, transform);
    }
    mulCTBlinded(point, scalar, transform) {
      this.validateMulInput(point, scalar);
      if (this.randomBytes === void 0)
        throw new Error("randomBytes is required for scalar blinding");
      const bits = this.Point.Fn.BITS + BLIND_BITS;
      const blind = this.randomBytes(BLIND_BYTES);
      if (!isBytes2(blind) || blind.length !== BLIND_BYTES)
        throw new Error("randomBytes returned invalid byte array");
      blind[0] = blind[0] & 63 | 128;
      const n = scalar + bytesToNumberBE(blind) * this.Point.Fn.ORDER;
      return this.runCT(point, n, bits, transform);
    }
    /**
     * Constant-time multiplication `n*point` for an un-precomputed point, via a small fixed window.
     * A cached wNAF table only pays off when reused; a flat 2^FW_WINDOW table (`size-1` adds) is
     * far cheaper to build for a single use. The point-operation sequence is independent of `n`:
     * build the table, then per window exactly FW_WINDOW doublings, a data-oblivious scan over
     * every table entry, and one addition (adds the identity when the window digit is 0 — never
     * skipped).
     *
     * `n` must be `< 2^bits`. Assumes complete addition (adding the identity costs the same as any
     * add), which holds for the Weierstrass/Edwards point types used here. The table is left in
     * projective form (no normalizeZ): normalizing this small a table costs more than the
     * mixed-add savings it would buy for a single multiply.
     * @returns real point `p`; `f` duplicates it only to match {@link wnafCachedCT}'s return shape
     * (this path needs no fake accumulator — its op-count is already scalar-independent).
     */
    fixedWindowCT(point, n, bits) {
      const W = FW_WINDOW;
      const size = 1 << W;
      const mask = bitMask(W);
      const table = new Array(size);
      table[0] = this.ZERO;
      for (let i = 1; i < size; i++)
        table[i] = table[i - 1].add(point);
      const windows = Math.ceil(bits / W);
      let acc = this.ZERO;
      for (let window2 = windows - 1; window2 >= 0; window2--) {
        if (window2 !== windows - 1)
          for (let d = 0; d < W; d++)
            acc = acc.double();
        const digit = Number(n >> BigInt(window2 * W) & mask);
        let sel = table[0];
        for (let i = 1; i < size; i++)
          sel = i === digit ? table[i] : sel;
        acc = acc.add(sel);
      }
      return { p: acc, f: acc };
    }
    shouldBlind(point, cofactor) {
      if (this.randomBytes === void 0)
        return false;
      if (cofactor === _1n3)
        return true;
      if (point !== this.BASE)
        return false;
      if (this.baseCanBeBlinded === void 0)
        this.baseCanBeBlinded = this.mulUnsafe(this.BASE, this.Point.Fn.ORDER).is0();
      return this.baseCanBeBlinded;
    }
    mulSecret(point, scalar, cofactor, transform) {
      return this.shouldBlind(point, cofactor) ? this.mulCTBlinded(point, scalar, transform) : this.mulCT(point, scalar, transform);
    }
    mulUnsafe(point, scalar, transform) {
      this.assertPoint(point);
      if (!isPosBig(scalar))
        throw new Error("invalid scalar");
      const W = getWindowSize(point);
      if (W === 1 || scalar >= this.Point.Fn.ORDER)
        return mulAddUnsafe(this.Point, [point], [scalar], true);
      const precomputes = this.getWnafPrecomputes(W, point, this.bits, transform);
      return this.wnafCachedCT(precomputes, scalar).p;
    }
    // Remembers the window size used for precomputed wNAF multiplication of the given point
    // and drops any previously built tables. Usually only the base point is precomputed.
    // W=1 resets the point to the un-precomputed (table-less) paths.
    // W is additionally capped so tables stay under ~2 GiB ({@link TABLE_BYTES_MAX}).
    setWindowSize(point, W) {
      this.assertPoint(point);
      validateW(W, this.bits);
      const windows = Math.ceil((this.bits + BLIND_BITS) / W) + 1;
      validateTableBytes(windows * 2 ** (W - 1), this.Point.Fp.BYTES);
      pointWindowSizes.set(point, W);
      this.wnafPrecomputes.delete(point);
    }
    // True when a window size is set: tables themselves are built lazily on first multiply.
    hasWindowSize(point) {
      return getWindowSize(point) !== 1;
    }
  };
  function mulAddUnsafe(c, points, scalars, allowOversized = false) {
    validatePointCons(c);
    validateMSMPoints(points, c);
    abool2(allowOversized, "allowOversized");
    validateMSMScalars(scalars, c.Fn, allowOversized ? c.Fn.ORDER ** _4n2 : void 0);
    if (points.length !== scalars.length)
      throw new Error("arrays of points and scalars must have equal length");
    const tables = points.map((p) => oddMultiples(p, 4));
    const digits = scalars.map((n) => wnafDigits(n, 4));
    return wnafWalk(c.ZERO, tables, digits);
  }
  function createField(order, field, isLE2) {
    if (field) {
      if (field.ORDER !== order)
        throw new Error("Field.ORDER must match order: Fp == p, Fn == n");
      validateField(field);
      return field;
    } else {
      return Field(order, { isLE: isLE2 });
    }
  }
  function createCurveFields(type, CURVE, curveOpts = {}, FpFnLE) {
    if (type !== "weierstrass" && type !== "edwards")
      throw new Error('expected curve type "weierstrass" or "edwards"');
    if (FpFnLE === void 0)
      FpFnLE = type === "edwards";
    if (!CURVE || typeof CURVE !== "object")
      throw new Error(`expected valid ${type} CURVE object`);
    validateObject(curveOpts);
    const _b = type === "weierstrass" ? "b" : "d";
    const own = {};
    for (const p of ["p", "n", "h", "Gx", "Gy", "a", _b]) {
      const val = _getOwnOption(CURVE, p);
      if (val !== void 0)
        own[p] = val;
    }
    for (const p of ["p", "n", "h"]) {
      const val = own[p];
      if (!(isPosBig(val) && val !== _0n3))
        throw new Error(`CURVE.${p} must be positive bigint`);
    }
    const Fp2 = createField(own.p, _getOwnOption(curveOpts, "Fp"), FpFnLE);
    const Fn = createField(own.n, _getOwnOption(curveOpts, "Fn"), FpFnLE);
    for (const p of ["Gx", "Gy", "a", _b]) {
      if (!Fp2.isValid(own[p]))
        throw new Error(`CURVE.${p} must be valid field element of CURVE.Fp`);
    }
    CURVE = Object.freeze({ ...CURVE, ...own });
    return { CURVE, Fp: Fp2, Fn };
  }
  function createKeygen(randomSecretKey, getPublicKey) {
    return function keygen(seed) {
      const secretKey = randomSecretKey(seed);
      return { secretKey, publicKey: getPublicKey(secretKey) };
    };
  }

  // node_modules/@noble/curves/abstract/edwards.js
  var _0n4 = /* @__PURE__ */ BigInt(0);
  var _1n4 = /* @__PURE__ */ BigInt(1);
  var _2n2 = /* @__PURE__ */ BigInt(2);
  var _4n3 = /* @__PURE__ */ BigInt(4);
  var _8n2 = /* @__PURE__ */ BigInt(8);
  function isEdValidXY(Fp2, CURVE, x, y) {
    const x2 = Fp2.sqr(x);
    const y2 = Fp2.sqr(y);
    const left = Fp2.add(Fp2.mul(CURVE.a, x2), y2);
    const right = Fp2.add(Fp2.ONE, Fp2.mul(CURVE.d, Fp2.mul(x2, y2)));
    return Fp2.eql(left, right);
  }
  function edwards(params, extraOpts = {}) {
    validateObject(extraOpts, {}, { FpFnLE: "boolean" }, "extraOpts");
    const opts = extraOpts;
    const validated = createCurveFields("edwards", params, opts, _getOwnOption(opts, "FpFnLE"));
    const { Fp: Fp2, Fn } = validated;
    let CURVE = validated.CURVE;
    const { h: cofactor } = CURVE;
    if (FpLegendre(Fp2, CURVE.a) !== 1)
      throw new Error("edwards: CURVE.a must be a square in Fp for complete addition formulas");
    if (FpLegendre(Fp2, CURVE.d) !== -1)
      throw new Error("edwards: CURVE.d must be a non-square in Fp for complete addition formulas");
    validateObject(opts, {}, { uvRatio: "function", randomBytes: "function" });
    const randomBytes5 = _getOwnOption(opts, "randomBytes") ?? randomBytes2;
    const uvRatioOpt = _getOwnOption(opts, "uvRatio");
    const MASK = _2n2 << BigInt(Fp2.BYTES * 8) - _1n4;
    if (!Fp2.isLE)
      throw new RangeError("edwards: Fp must be little-endian");
    if (Fp2.ORDER >= MASK >> _1n4)
      throw new RangeError("edwards: Fp needs a spare top bit for the sign of x, use wider Fp");
    function isOdd(n) {
      if (!Fp2.isOdd)
        throw new Error("Field does not have .isOdd()");
      return Fp2.isOdd(n);
    }
    const uvRatio2 = uvRatioOpt === void 0 ? (u, v) => {
      try {
        return { isValid: true, value: Fp2.sqrt(Fp2.div(u, v)) };
      } catch (e) {
        return { isValid: false, value: _0n4 };
      }
    } : uvRatioOpt;
    if (!isEdValidXY(Fp2, CURVE, CURVE.Gx, CURVE.Gy))
      throw new Error("bad curve params: generator point");
    const mulA = Fp2.eql(CURVE.a, Fp2.neg(Fp2.ONE)) ? (x) => Fp2.neg(x) : Fp2.eql(CURVE.a, Fp2.ONE) ? (x) => x : (x) => Fp2.mul(CURVE.a, x);
    function acoord(title, n, banZero = false) {
      const min = banZero ? _1n4 : _0n4;
      aInRange("coordinate " + title, n, min, Fp2.ORDER);
      return n;
    }
    function aedpoint(other) {
      if (!(other instanceof Point))
        throw new Error("EdwardsPoint expected");
    }
    class Point {
      static BASE = new Point(CURVE.Gx, CURVE.Gy, Fp2.ONE, Fp2.mul(CURVE.Gx, CURVE.Gy));
      static ZERO = new Point(Fp2.ZERO, Fp2.ONE, Fp2.ONE, Fp2.ZERO);
      static Fp = Fp2;
      static Fn = Fn;
      X;
      Y;
      Z;
      T;
      constructor(X, Y, Z, T) {
        this.X = acoord("x", X);
        this.Y = acoord("y", Y);
        this.Z = acoord("z", Z, true);
        this.T = acoord("t", T);
        Object.freeze(this);
      }
      static CURVE() {
        return CURVE;
      }
      /**
       * Create one extended Edwards point from affine coordinates.
       * Does NOT validate that the point is on-curve or torsion-free.
       * Use `.assertValidity()` on adversarial inputs.
       */
      static fromAffine(p) {
        if (p instanceof Point)
          throw new Error("extended point not allowed");
        const { x, y } = p || {};
        acoord("x", x);
        acoord("y", y);
        return new Point(x, y, Fp2.ONE, Fp2.mul(x, y));
      }
      // Uses algo from RFC8032 5.1.3.
      static fromBytes(bytes, zip215 = false) {
        const len = Fp2.BYTES;
        const { a, d } = CURVE;
        bytes = copyBytes(abytes2(bytes, len, "point"));
        abool2(zip215, "zip215");
        const normed = copyBytes(bytes);
        const lastByte = bytes[len - 1];
        normed[len - 1] = lastByte & ~128;
        const y = bytesToNumberLE(normed);
        const max = zip215 ? MASK : Fp2.ORDER;
        aInRange("point.y", y, _0n4, max);
        const y2 = Fp2.sqr(y);
        const u = Fp2.sub(y2, Fp2.ONE);
        const v = Fp2.sub(Fp2.mulN(d, y2), a);
        let { isValid, value: x } = uvRatio2(u, v);
        if (!isValid)
          throw new RangeError("bad point: invalid y coordinate");
        const isXOdd = isOdd(x);
        const isLastByteOdd = (lastByte & 128) !== 0;
        if (!zip215 && Fp2.is0(x) && isLastByteOdd)
          throw new RangeError("bad point: x=0 and x_0=1");
        if (isLastByteOdd !== isXOdd)
          x = Fp2.neg(x);
        return Point.fromAffine({ x, y: zip215 ? Fp2.create(y) : y });
      }
      static fromHex(hex, zip215 = false) {
        return Point.fromBytes(hexToBytes2(hex), zip215);
      }
      get x() {
        return this.toAffine().x;
      }
      get y() {
        return this.toAffine().y;
      }
      precompute(windowSize = 6, isLazy = true) {
        abool2(isLazy, "isLazy");
        wnaf.setWindowSize(this, windowSize);
        if (!isLazy)
          this.multiply(_2n2);
        return this;
      }
      // Useful in fromAffine() - not for fromBytes(), which always created valid points.
      assertValidity() {
        const p = this;
        const { a, d } = CURVE;
        if (p.is0())
          throw new RangeError("bad point: ZERO");
        const { X, Y, Z, T } = p;
        const X2 = Fp2.sqr(X);
        const Y2 = Fp2.sqr(Y);
        const Z2 = Fp2.sqr(Z);
        const Z4 = Fp2.sqr(Z2);
        const aX2 = Fp2.mul(X2, a);
        const left = Fp2.mul(Fp2.add(aX2, Y2), Z2);
        const right = Fp2.add(Z4, Fp2.mul(d, Fp2.mul(X2, Y2)));
        if (!Fp2.eql(left, right))
          throw new RangeError("bad point: equation left != right (1)");
        const XY = Fp2.mul(X, Y);
        const ZT = Fp2.mul(Z, T);
        if (!Fp2.eql(XY, ZT))
          throw new RangeError("bad point: equation left != right (2)");
      }
      // Compare one point to another.
      equals(other) {
        aedpoint(other);
        const { X: X1, Y: Y1, Z: Z1 } = this;
        const { X: X2, Y: Y2, Z: Z2 } = other;
        const X1Z2 = Fp2.mul(X1, Z2);
        const X2Z1 = Fp2.mul(X2, Z1);
        const Y1Z2 = Fp2.mul(Y1, Z2);
        const Y2Z1 = Fp2.mul(Y2, Z1);
        return Fp2.eql(X1Z2, X2Z1) && Fp2.eql(Y1Z2, Y2Z1);
      }
      is0() {
        return this.equals(Point.ZERO);
      }
      negate() {
        return new Point(Fp2.neg(this.X), this.Y, this.Z, Fp2.neg(this.T));
      }
      // Fast algo for doubling Extended Point.
      // https://hyperelliptic.org/EFD/g1p/auto-twisted-extended.html#doubling-dbl-2008-hwcd
      // Cost: 4M + 4S + 1*a + 6add + 1*2.
      double() {
        const { X: X1, Y: Y1, Z: Z1 } = this;
        const A = Fp2.sqr(X1);
        const B = Fp2.sqr(Y1);
        const C = Fp2.mul(Fp2.sqr(Z1), _2n2);
        const D = mulA(A);
        const x1y1 = Fp2.addN(X1, Y1);
        const E = Fp2.sub(Fp2.subN(Fp2.sqr(x1y1), A), B);
        const G = Fp2.addN(D, B);
        const F2 = Fp2.subN(G, C);
        const H = Fp2.subN(D, B);
        const X3 = Fp2.mul(E, F2);
        const Y3 = Fp2.mul(G, H);
        const T3 = Fp2.mul(E, H);
        const Z3 = Fp2.mul(F2, G);
        return new Point(X3, Y3, Z3, T3);
      }
      // Fast algo for adding 2 Extended Points.
      // https://hyperelliptic.org/EFD/g1p/auto-twisted-extended.html#addition-add-2008-hwcd
      // Cost: 9M + 1*a + 1*d + 7add.
      add(other) {
        aedpoint(other);
        const { d } = CURVE;
        const { X: X1, Y: Y1, Z: Z1, T: T1 } = this;
        const { X: X2, Y: Y2, Z: Z2, T: T2 } = other;
        const A = Fp2.mul(X1, X2);
        const B = Fp2.mul(Y1, Y2);
        const C = Fp2.mul(Fp2.mulN(T1, d), T2);
        const D = Fp2.mul(Z1, Z2);
        const E = Fp2.sub(Fp2.subN(Fp2.mulN(Fp2.addN(X1, Y1), Fp2.addN(X2, Y2)), A), B);
        const F2 = Fp2.subN(D, C);
        const G = Fp2.addN(D, C);
        const H = Fp2.sub(B, mulA(A));
        const X3 = Fp2.mul(E, F2);
        const Y3 = Fp2.mul(G, H);
        const T3 = Fp2.mul(E, H);
        const Z3 = Fp2.mul(F2, G);
        return new Point(X3, Y3, Z3, T3);
      }
      subtract(other) {
        aedpoint(other);
        return this.add(other.negate());
      }
      // Constant-time multiplication.
      multiply(scalar) {
        if (!Fn.isValidNot0(scalar))
          throw new RangeError("invalid scalar: expected 1 <= sc < curve.n");
        const { p, f } = wnaf.mulSecret(this, scalar, cofactor, normalize);
        return normalize([p, f])[0];
      }
      // Non-constant-time multiplication. Uses double-and-add algorithm.
      // It's faster, but should only be used when you don't care about
      // an exposed private key e.g. sig verification.
      // Keeps the same subgroup-scalar contract: 0 is allowed for public-scalar callers, but
      // n and larger values are rejected instead of being reduced mod n to the identity point.
      multiplyUnsafe(scalar) {
        if (!Fn.isValid(scalar))
          throw new RangeError("invalid scalar: expected 0 <= sc < curve.n");
        if (scalar === _0n4)
          return Point.ZERO;
        if (this.is0() || scalar === _1n4)
          return this;
        return wnaf.mulUnsafe(this, scalar, normalize);
      }
      // Checks if point is of small order.
      // If you add something to small order point, you will have "dirty"
      // point with torsion component.
      // Clears cofactor and checks if the result is 0.
      isSmallOrder() {
        return this.clearCofactor().is0();
      }
      // Multiplies point by curve order and checks if the result is 0.
      // Returns `false` is the point is dirty.
      isTorsionFree() {
        return wnaf.mulUnsafe(this, CURVE.n).is0();
      }
      // Converts Extended point to default (x, y) coordinates.
      // Can accept precomputed Z^-1 - for example, from invertBatch.
      toAffine(invertedZ) {
        const p = this;
        let iz = invertedZ;
        if (iz != null && typeof iz !== "bigint")
          throw new TypeError('"invertedZ" expected bigint, got type=' + typeof iz);
        const { X, Y, Z } = p;
        const is0 = p.is0();
        if (iz == null)
          iz = is0 ? Fp2.create(_8n2) : Fp2.inv(Z);
        const x = Fp2.mul(X, iz);
        const y = Fp2.mul(Y, iz);
        const zz = Fp2.mul(Z, iz);
        if (is0)
          return { x: Fp2.ZERO, y: Fp2.ONE };
        if (!Fp2.eql(zz, Fp2.ONE))
          throw new Error("invZ was invalid");
        return { x, y };
      }
      clearCofactor() {
        if (cofactor === _1n4)
          return this;
        if (cofactor === _2n2)
          return this.double();
        if (cofactor === _4n3)
          return this.double().double();
        if (cofactor === _8n2)
          return this.double().double().double();
        return this.multiplyUnsafe(cofactor);
      }
      toBytes() {
        const { x, y } = this.toAffine();
        const bytes = Fp2.toBytes(y);
        bytes[bytes.length - 1] |= isOdd(x) ? 128 : 0;
        return bytes;
      }
      toHex() {
        return bytesToHex2(this.toBytes());
      }
      toString() {
        return `<Point ${this.is0() ? "ZERO" : this.toHex()}>`;
      }
    }
    const normalize = (points) => normalizeZ(Point, points);
    const wnaf = new ScalarMultiplier(Point, randomBytes5);
    if (wnaf.bits >= 6)
      Point.BASE.precompute(6);
    Object.freeze(Point.prototype);
    Object.freeze(Point);
    return Point;
  }
  function eddsa(Point, cHash, eddsaOpts = {}) {
    validatePointCons(Point);
    if (typeof cHash !== "function")
      throw new Error('"hash" function param is required');
    const hash = cHash;
    const opts = eddsaOpts;
    validateObject(opts, {}, {
      adjustScalarBytes: "function",
      randomBytes: "function",
      domain: "function",
      prehash: "function",
      zip215: "boolean",
      mapToCurve: "function",
      toMontgomery: "function",
      toMontgomerySecret: "function"
    });
    const prehash = _getOwnOption(opts, "prehash");
    const { BASE, Fp: Fp2, Fn } = Point;
    if (!Fn.isLE)
      throw new RangeError("eddsa: Fn must be little-endian");
    const outputLen = hash.outputLen;
    const expectedLen = 2 * Fp2.BYTES;
    if (outputLen !== void 0) {
      asafenumber(outputLen, "hash.outputLen");
      if (outputLen !== expectedLen)
        throw new Error(`hash.outputLen must be ${expectedLen}, got ${outputLen}`);
    }
    const randomBytes5 = _getOwnOption(opts, "randomBytes") ?? randomBytes2;
    const toMontgomery2 = _getOwnOption(opts, "toMontgomery");
    const toMontgomerySecret2 = _getOwnOption(opts, "toMontgomerySecret");
    const adjustScalarBytesOpt = _getOwnOption(opts, "adjustScalarBytes");
    const adjustScalarBytes2 = adjustScalarBytesOpt === void 0 ? (bytes) => bytes : adjustScalarBytesOpt;
    const domainOpt = _getOwnOption(opts, "domain");
    const domain = domainOpt === void 0 ? (data, ctx, phflag) => {
      abool2(phflag, "phflag");
      if (ctx.length || phflag)
        throw new Error("Contexts/pre-hash are not supported");
      return data;
    } : domainOpt;
    function modN_LE(hash2) {
      return Fn.create(bytesToNumberLE(hash2));
    }
    function getPrivateScalar(key) {
      const len = lengths.secretKey;
      abytes2(key, lengths.secretKey, "secretKey");
      const hashed = abytes2(hash(key), 2 * len, "hashedSecretKey");
      const head = adjustScalarBytes2(hashed.slice(0, len));
      const prefix = hashed.slice(len, 2 * len);
      const scalar = modN_LE(head);
      return { head, prefix, scalar };
    }
    function getExtendedPublicKey(secretKey) {
      const { head, prefix, scalar } = getPrivateScalar(secretKey);
      const point = BASE.multiply(scalar);
      const pointBytes = point.toBytes();
      return { head, prefix, scalar, point, pointBytes };
    }
    function getPublicKey(secretKey) {
      return getExtendedPublicKey(secretKey).pointBytes;
    }
    function hashDomainToScalar(context = Uint8Array.of(), ...msgs) {
      const msg = concatBytes2(...msgs);
      return modN_LE(hash(domain(msg, abytes2(context, void 0, "context"), !!prehash)));
    }
    function sign(msg, secretKey, options = {}) {
      validateObject(options, {}, {}, "options");
      msg = copyBytes(abytes2(msg, void 0, "message"));
      let context = _getOwnOption(options, "context");
      if (context !== void 0)
        context = copyBytes(abytes2(context, void 0, "context"));
      if (prehash)
        msg = prehash(msg);
      const { prefix, scalar, pointBytes } = getExtendedPublicKey(secretKey);
      const r = hashDomainToScalar(context, prefix, msg);
      const R = BASE.multiply(r).toBytes();
      const k = hashDomainToScalar(context, R, pointBytes, msg);
      const s = Fn.create(r + k * scalar);
      if (!Fn.isValid(s))
        throw new Error("sign failed: invalid s");
      const rs = concatBytes2(R, Fn.toBytes(s));
      return abytes2(rs, lengths.signature, "result");
    }
    const verifyOpts = {
      zip215: _getOwnOption(opts, "zip215")
    };
    function verify(sig, msg, publicKey, options = verifyOpts) {
      validateObject(options);
      const context = _getOwnOption(options, "context");
      const zip215Option = _getOwnOption(options, "zip215");
      const zip215 = zip215Option === void 0 ? !!verifyOpts.zip215 : zip215Option;
      const len = lengths.signature;
      sig = copyBytes(abytes2(sig, len, "signature"));
      msg = abytes2(msg, void 0, "message");
      publicKey = copyBytes(abytes2(publicKey, lengths.publicKey, "publicKey"));
      if (zip215 !== void 0)
        abool2(zip215, "zip215");
      domain(Uint8Array.of(), context === void 0 ? Uint8Array.of() : abytes2(context, void 0, "context"), !!prehash);
      if (prehash)
        msg = prehash(msg);
      const mid = len / 2;
      const r = sig.subarray(0, mid);
      const s = bytesToNumberLE(sig.subarray(mid, len));
      let A, R, SB;
      try {
        A = Point.fromBytes(publicKey, zip215);
        R = Point.fromBytes(r, zip215);
        SB = BASE.multiplyUnsafe(s);
      } catch (error) {
        return false;
      }
      if (!zip215 && A.isSmallOrder())
        return false;
      const k = hashDomainToScalar(context, r, publicKey, msg);
      const RkA = R.add(A.multiplyUnsafe(k));
      return RkA.subtract(SB).clearCofactor().is0();
    }
    const _size = Fp2.BYTES;
    const lengths = {
      secretKey: _size,
      publicKey: _size,
      signature: 2 * _size,
      seed: _size
    };
    function randomSecretKey(seed) {
      seed = seed === void 0 ? randomBytes5(lengths.seed) : seed;
      return abytes2(seed, lengths.seed, "seed");
    }
    function isValidSecretKey(key) {
      return isBytes2(key) && key.length === lengths.secretKey;
    }
    function isValidPublicKey(key, zip215) {
      if (zip215 !== void 0)
        abool2(zip215, "zip215");
      try {
        return !!Point.fromBytes(key, zip215 === void 0 ? verifyOpts.zip215 : zip215);
      } catch (error) {
        return false;
      }
    }
    const utils = {
      getExtendedPublicKey,
      randomSecretKey,
      isValidSecretKey,
      isValidPublicKey,
      /** Converts an Edwards public key to a companion Montgomery public key. */
      toMontgomery(publicKey) {
        if (toMontgomery2 === void 0)
          throw new Error("Montgomery conversion is not supported for this curve");
        return toMontgomery2(Point.fromBytes(publicKey));
      },
      toMontgomerySecret(secretKey) {
        if (toMontgomerySecret2 === void 0)
          throw new Error("Montgomery conversion is not supported for this curve");
        return toMontgomerySecret2(secretKey);
      }
    };
    Object.freeze(lengths);
    Object.freeze(utils);
    return Object.freeze({
      keygen: createKeygen(randomSecretKey, getPublicKey),
      getPublicKey,
      sign,
      verify,
      utils,
      Point,
      lengths
    });
  }

  // node_modules/@noble/curves/abstract/montgomery.js
  var _0n5 = /* @__PURE__ */ BigInt(0);
  var _1n5 = /* @__PURE__ */ BigInt(1);
  var _2n3 = /* @__PURE__ */ BigInt(2);
  function cmask(P, swap) {
    return P + swap - (swap >> _1n5 << _1n5);
  }
  function cswap(P) {
    const offset = BigInt(6) * P;
    return (mask, x_2, x_3) => {
      const sum = x_2 + x_3;
      const d = offset + x_3 - x_2;
      const a = (d * mask + x_2) % P;
      return { x_2: a, x_3: sum - a };
    };
  }
  function validateOpts(curve) {
    validateObject(curve, {
      P: "bigint",
      type: "string",
      adjustScalarBytes: "function",
      powPminus2: "function"
    }, {
      randomBytes: "function",
      scalarMultBase: "function"
    });
    const c = curve;
    return Object.freeze({
      ...c,
      P: c.P,
      type: c.type,
      adjustScalarBytes: c.adjustScalarBytes,
      powPminus2: c.powPminus2,
      randomBytes: _getOwnOption(c, "randomBytes"),
      scalarMultBase: _getOwnOption(c, "scalarMultBase")
    });
  }
  function montgomery(curveDef) {
    const CURVE = validateOpts(curveDef);
    const { P, type, adjustScalarBytes: adjustScalarBytes2, powPminus2, randomBytes: rand } = CURVE;
    const mulBaseHook = CURVE.scalarMultBase;
    const is25519 = type === "x25519";
    if (!is25519 && type !== "x448")
      throw new Error("invalid type");
    const randomBytes_ = rand === void 0 ? randomBytes2 : rand;
    const montgomeryBits = is25519 ? 255 : 448;
    const swap = cswap(P);
    const fieldLen = is25519 ? 32 : 56;
    const Gu = is25519 ? BigInt(9) : BigInt(5);
    const a24 = is25519 ? BigInt(121665) : BigInt(39081);
    const minScalar = is25519 ? _2n3 ** BigInt(254) : _2n3 ** BigInt(447);
    const maxAdded = is25519 ? BigInt(8) * (_2n3 ** BigInt(251) - _1n5) : BigInt(4) * (_2n3 ** BigInt(445) - _1n5);
    const maxScalar = minScalar + maxAdded + _1n5;
    const modP = (n) => mod(n, P);
    const GuBytes = encodeU(Gu);
    function encodeU(u) {
      return numberToBytesLE(modP(u), fieldLen);
    }
    function decodeU(u) {
      const _u = copyBytes(abytes2(u, fieldLen, "uCoordinate"));
      if (is25519)
        _u[31] &= 127;
      return modP(bytesToNumberLE(_u));
    }
    function decodeScalar(scalar) {
      return bytesToNumberLE(adjustScalarBytes2(copyBytes(abytes2(scalar, fieldLen, "scalar"))));
    }
    const lowOrderU = new Set(is25519 ? [
      _0n5,
      _1n5,
      P - _1n5,
      BigInt("325606250916557431795983626356110631294008115727848805560023387167927233504"),
      BigInt("39382357235489614581723060781553021112529911719440698176882885853963445705823")
    ] : [_0n5, _1n5, P - _1n5]);
    function scalarMult(scalar, u) {
      const pointU = decodeU(u);
      if (lowOrderU.has(pointU))
        throw new Error("invalid private or public key received");
      const pu = montgomeryLadder(pointU, decodeScalar(scalar));
      if (pu === _0n5)
        throw new Error("invalid private or public key received");
      return encodeU(pu);
    }
    function scalarMultBase(scalar) {
      if (mulBaseHook === void 0)
        return scalarMult(scalar, GuBytes);
      const k = decodeScalar(scalar);
      aInRange("scalar", k, minScalar, maxScalar);
      const pu = modP(mulBaseHook(k));
      if (pu === _0n5)
        throw new Error("invalid private or public key received");
      return encodeU(pu);
    }
    const getPublicKey = scalarMultBase;
    const getSharedSecret = scalarMult;
    function montgomeryLadder(u, scalar) {
      aInRange("u", u, _0n5, P);
      aInRange("scalar", scalar, minScalar, maxScalar);
      const k = scalar;
      const x_1 = P + u;
      let x_2 = _1n5;
      let z_2 = _0n5;
      let x_3 = u;
      let z_3 = _1n5;
      const kx = k ^ k >> _1n5;
      for (let t = BigInt(montgomeryBits - 1); t >= _0n5; t--) {
        const mask2 = cmask(P, kx >> t);
        ({ x_2, x_3 } = swap(mask2, x_2, x_3));
        ({ x_2: z_2, x_3: z_3 } = swap(mask2, z_2, z_3));
        const A = x_2 + z_2;
        const AA = modP(A * A);
        const B = x_2 - z_2;
        const BB = modP(B * B);
        const E = AA - BB;
        const C = x_3 + z_3;
        const D = x_3 - z_3;
        const DA = modP(D * A);
        const CB = modP(C * B);
        const dacb = DA + CB;
        const da_cb = DA - CB;
        x_3 = modP(dacb * dacb);
        z_3 = modP(x_1 * modP(da_cb * da_cb));
        x_2 = modP(AA * BB);
        z_2 = modP(E * (AA + modP(a24 * E)));
      }
      const mask = cmask(P, k);
      ({ x_2, x_3 } = swap(mask, x_2, x_3));
      ({ x_2: z_2, x_3: z_3 } = swap(mask, z_2, z_3));
      const z2 = powPminus2(z_2);
      return modP(x_2 * z2);
    }
    const lengths = {
      secretKey: fieldLen,
      publicKey: fieldLen,
      seed: fieldLen
    };
    const randomSecretKey = (seed) => {
      seed = seed === void 0 ? randomBytes_(fieldLen) : seed;
      abytes2(seed, lengths.seed, "seed");
      return seed;
    };
    const utils = { randomSecretKey };
    Object.freeze(lengths);
    Object.freeze(utils);
    return Object.freeze({
      keygen: createKeygen(randomSecretKey, getPublicKey),
      getSharedSecret,
      getPublicKey,
      scalarMult,
      scalarMultBase,
      utils,
      GuBytes: GuBytes.slice(),
      lengths
    });
  }

  // node_modules/@noble/hashes/_u64.js
  var fromNumH = (n) => n / 2 ** 32 | 0;
  var fromNumL = (n) => n >>> 0;
  function setU64FromNum(view, byteOffset, n, isLE2) {
    const h = fromNumH(n);
    const l = fromNumL(n);
    view.setUint32(byteOffset, isLE2 ? l : h, isLE2);
    view.setUint32(byteOffset + 4, isLE2 ? h : l, isLE2);
  }

  // node_modules/@noble/hashes/_md.js
  var HashMD = class {
    blockLen;
    outputLen;
    canXOF = false;
    padOffset;
    isLE;
    // For partial updates less than block size
    buffer;
    view;
    finished = false;
    length = 0;
    pos = 0;
    destroyed = false;
    constructor(blockLen, outputLen, padOffset, isLE2) {
      anumber(blockLen, "blockLen");
      anumber(outputLen, "outputLen");
      anumber(padOffset, "padOffset");
      abool(isLE2, "isLE");
      this.blockLen = blockLen;
      this.outputLen = outputLen;
      this.padOffset = padOffset;
      this.isLE = isLE2;
      this.buffer = new Uint8Array(blockLen);
      this.view = createView(this.buffer);
    }
    update(data) {
      aexists(this);
      abytes(data);
      const { view, buffer, blockLen } = this;
      const len = data.length;
      let processed = false;
      for (let pos = 0; pos < len; ) {
        const take = Math.min(blockLen - this.pos, len - pos);
        if (take === blockLen) {
          if (len - pos < 2 * blockLen && data.byteLength - pos >= blockLen) {
            buffer.set(len === blockLen ? data : data.subarray(pos, pos + blockLen));
            this.process(view, 0);
            buffer.fill(0);
            pos += blockLen;
            processed = true;
            continue;
          }
          const dataView = createView(data);
          for (; blockLen <= len - pos; pos += blockLen)
            this.process(dataView, pos);
          processed = true;
          continue;
        }
        buffer.set(pos === 0 && take === len ? data : data.subarray(pos, pos + take), this.pos);
        this.pos += take;
        pos += take;
        if (this.pos === blockLen) {
          this.process(view, 0);
          this.pos = 0;
          processed = true;
        }
      }
      this.length += data.length;
      if (processed)
        this.roundClean();
      return this;
    }
    digestInto(out) {
      aexists(this);
      aoutput(out, this);
      this.finished = true;
      const { buffer, view, blockLen, isLE: isLE2 } = this;
      let { pos } = this;
      buffer[pos++] = 128;
      buffer.fill(0, pos);
      if (this.padOffset > blockLen - pos) {
        this.process(view, 0);
        buffer.fill(0);
      }
      setU64FromNum(view, blockLen - 8, this.length * 8, isLE2);
      this.process(view, 0);
      this.roundClean();
      const len = this.outputLen;
      const outLen = len / 4;
      const state = this.get();
      if (len % 4 || outLen > state.length)
        throw new Error("invalid outputLen");
      for (let i = 0, p = 0; i < outLen; i++, p += 4) {
        const w = state[i];
        if (isLE2) {
          out[p] = w;
          out[p + 1] = w >>> 8;
          out[p + 2] = w >>> 16;
          out[p + 3] = w >>> 24;
        } else {
          out[p] = w >>> 24;
          out[p + 1] = w >>> 16;
          out[p + 2] = w >>> 8;
          out[p + 3] = w;
        }
      }
    }
    digest() {
      const { buffer, outputLen } = this;
      this.digestInto(buffer);
      const res = buffer.slice(0, outputLen);
      this.destroy();
      return res;
    }
    _cloneIntoMeta(to) {
      const { buffer, length, finished, destroyed, pos } = this;
      to.destroyed = destroyed;
      to.finished = finished;
      to.length = length;
      to.pos = pos;
      if (pos)
        to.buffer.set(buffer);
      return to;
    }
    clone() {
      return this._cloneInto();
    }
  };
  function _primeRoots(out, fn, check) {
    let h = 0;
    for (let p = 2, i = 0; i < out.length; p++) {
      let d = 2;
      while (p % d)
        d++;
      if (d === p) {
        const w = fn(p) % 1 * 2 ** 32 | 0;
        out[i++] = w;
        h = (h << 5) - h + w | 0;
      }
    }
    if (h !== check)
      throw new Error("invalid SHA2 constants");
    return out;
  }
  var SHA256_IV = /* @__PURE__ */ _primeRoots(
    /* @__PURE__ */ new Uint32Array(8),
    Math.sqrt,
    -1516613119
  );
  var SHA512_IV = /* @__PURE__ */ Uint32Array.from([
    1779033703,
    4089235720,
    3144134277,
    2227873595,
    1013904242,
    4271175723,
    2773480762,
    1595750129,
    1359893119,
    2917565137,
    2600822924,
    725511199,
    528734635,
    4215389547,
    1541459225,
    327033209
  ]);

  // node_modules/@noble/hashes/sha2.js
  var SHA256_K = /* @__PURE__ */ _primeRoots(
    /* @__PURE__ */ new Int32Array(64),
    Math.cbrt,
    -366505483
  );
  var SHA256_W = /* @__PURE__ */ new Int32Array(/* @__PURE__ */ new ArrayBuffer(64));
  var sha256OneShotBusy = false;
  function setBig32(out, pos, word) {
    out[pos] = word >>> 24;
    out[pos + 1] = word >>> 16;
    out[pos + 2] = word >>> 8;
    out[pos + 3] = word;
  }
  var SHA256_S = /* @__PURE__ */ new Int32Array(8);
  function sha256Compress(S, W) {
    let A = S[0], B = S[1], C = S[2], D = S[3], E = S[4], F2 = S[5], G = S[6], H = S[7];
    let T1 = 0, T2 = 0;
    for (let i = 0; i < 64; i += 2) {
      const j = i & 15;
      let w0 = W[j];
      if (i >= 16) {
        const W15 = W[j + 1 & 15], W2 = W[j + 14 & 15];
        w0 = (w0 + ((W15 >>> 7 | W15 << 25) ^ (W15 >>> 18 | W15 << 14) ^ W15 >>> 3) | 0) + (W[j + 9 & 15] + ((W2 >>> 17 | W2 << 15) ^ (W2 >>> 19 | W2 << 13) ^ W2 >>> 10) | 0) | 0;
        W[j] = w0;
      }
      T1 = ((H + SHA256_K[i] | 0) + w0 | 0) + (G ^ E & (F2 ^ G)) | 0;
      T1 = T1 + ((E >>> 6 | E << 26) ^ (E >>> 11 | E << 21) ^ (E >>> 25 | E << 7)) | 0;
      T2 = ((A >>> 2 | A << 30) ^ (A >>> 13 | A << 19) ^ (A >>> 22 | A << 10)) + (A & B ^ C & (A ^ B)) | 0;
      H = G;
      G = F2;
      F2 = E;
      E = D + T1 | 0;
      D = C;
      C = B;
      B = A;
      A = T1 + T2 | 0;
      const j1 = i + 1 & 15;
      let w1 = W[j1];
      if (i >= 16) {
        const W15 = W[j1 + 1 & 15], W2 = W[j1 + 14 & 15];
        w1 = (w1 + ((W15 >>> 7 | W15 << 25) ^ (W15 >>> 18 | W15 << 14) ^ W15 >>> 3) | 0) + (W[j1 + 9 & 15] + ((W2 >>> 17 | W2 << 15) ^ (W2 >>> 19 | W2 << 13) ^ W2 >>> 10) | 0) | 0;
        W[j1] = w1;
      }
      T1 = ((H + SHA256_K[i + 1] | 0) + w1 | 0) + (G ^ E & (F2 ^ G)) | 0;
      T1 = T1 + ((E >>> 6 | E << 26) ^ (E >>> 11 | E << 21) ^ (E >>> 25 | E << 7)) | 0;
      T2 = ((A >>> 2 | A << 30) ^ (A >>> 13 | A << 19) ^ (A >>> 22 | A << 10)) + (A & B ^ C & (A ^ B)) | 0;
      H = G;
      G = F2;
      F2 = E;
      E = D + T1 | 0;
      D = C;
      C = B;
      B = A;
      A = T1 + T2 | 0;
    }
    S[0] = A + S[0] | 0;
    S[1] = B + S[1] | 0;
    S[2] = C + S[2] | 0;
    S[3] = D + S[3] | 0;
    S[4] = E + S[4] | 0;
    S[5] = F2 + S[5] | 0;
    S[6] = G + S[6] | 0;
    S[7] = H + S[7] | 0;
  }
  function sha256OneShotCore(input, len, IV, outputLen, W, S) {
    S.set(IV);
    for (let start = 0; ; start += 64) {
      const blockLen = Math.min(64, Math.max(0, len - start));
      let pos = 0;
      for (; pos + 4 <= blockLen; pos += 4) {
        const offset = start + pos;
        W[pos >>> 2] = input[offset] << 24 | input[offset + 1] << 16 | input[offset + 2] << 8 | input[offset + 3];
      }
      for (let i = pos >>> 2; i < 16; i++)
        W[i] = 0;
      let word = 0;
      let shift = 24;
      for (; pos < blockLen; pos++, shift -= 8)
        word |= input[start + pos] << shift;
      if (len >= start && blockLen < 64)
        W[pos >>> 2] = word | 128 << shift;
      const last = len - start < 56;
      if (last)
        W[15] = len * 8;
      sha256Compress(S, W);
      if (last)
        break;
    }
    const out = new Uint8Array(outputLen);
    for (let pos = 0; pos < outputLen; pos += 4)
      setBig32(out, pos, S[pos >>> 2]);
    return out;
  }
  function sha256HashOneShot(input, len, IV, outputLen) {
    const shared = !sha256OneShotBusy;
    const W = shared ? SHA256_W : new Int32Array(16);
    const S = shared ? SHA256_S : new Int32Array(8);
    if (shared)
      sha256OneShotBusy = true;
    try {
      return sha256OneShotCore(input, len, IV, outputLen, W, S);
    } finally {
      for (let i = 0; i < 16; i++)
        W[i] = 0;
      for (let i = 0; i < 8; i++)
        S[i] = 0;
      if (shared)
        sha256OneShotBusy = false;
    }
  }
  function sha256Wrap(stateful, IV) {
    const outputLen = stateful.outputLen;
    return _wrapShortHash(stateful, 119, (input, len) => sha256HashOneShot(input, len, IV, outputLen));
  }
  var SHA2_32B = class extends HashMD {
    // Chaining value in one Int32Array(8), updated in place by the shared sha256Compress().
    S;
    constructor(outputLen, IV) {
      super(64, outputLen, 8, false);
      const S = new Int32Array(8);
      S.set(IV);
      this.S = S;
    }
    get() {
      return this.S;
    }
    _cloneInto(to) {
      (to ||= new this.constructor()).S.set(this.S);
      return this._cloneIntoMeta(to);
    }
    process(view, offset) {
      for (let i = 0; i < 16; i++, offset += 4)
        SHA256_W[i] = view.getInt32(offset, false);
      sha256Compress(this.S, SHA256_W);
    }
    roundClean() {
      for (let i = 0; i < 16; i++)
        SHA256_W[i] = 0;
    }
    destroy() {
      this.destroyed = true;
      this.buffer.fill(0);
      for (let i = 0; i < 8; i++)
        this.S[i] = 0;
    }
  };
  var _SHA256 = class extends SHA2_32B {
    constructor() {
      super(32, SHA256_IV);
    }
  };
  var SHA512_K = /* @__PURE__ */ (() => {
    const K = new Uint32Array(160);
    const big = BigInt;
    const _2n5 = big(2);
    const _3n3 = big(3);
    const _2_32n = big(2 ** 32);
    for (let p = 2, i = 0; i < 160; p++) {
      let d = 2;
      while (p % d)
        d++;
      if (d < p)
        continue;
      const n = big(p) << big(192);
      let y = big(Math.ceil(Math.cbrt(p) * 2 ** 40)) << big(24);
      let x;
      do {
        x = y;
        y = (_2n5 * x + n / (x * x)) / _3n3;
      } while (y < x);
      K[i++] = Number(x / _2_32n);
      K[i++] = Number(x % _2_32n);
    }
    return K;
  })();
  var SHA512_W_H = /* @__PURE__ */ new Uint32Array(16);
  var SHA512_W_L = /* @__PURE__ */ new Uint32Array(16);
  var SHA512_S = /* @__PURE__ */ new Int32Array(16);
  var sha512OneShotBusy = false;
  function sha512Compress(S, Wh, Wl) {
    let Ah = S[0] | 0;
    let Al = S[1] | 0;
    let Bh = S[2] | 0;
    let Bl = S[3] | 0;
    let Ch = S[4] | 0;
    let Cl = S[5] | 0;
    let Dh = S[6] | 0;
    let Dl = S[7] | 0;
    let Eh = S[8] | 0;
    let El = S[9] | 0;
    let Fh = S[10] | 0;
    let Fl = S[11] | 0;
    let Gh = S[12] | 0;
    let Gl = S[13] | 0;
    let Hh = S[14] | 0;
    let Hl = S[15] | 0;
    for (let i = 0; i < 80; i++) {
      const j = i & 15;
      if (i >= 16) {
        const xh = Wh[j + 1 & 15];
        const xl = Wl[j + 1 & 15];
        const yh = Wh[j + 14 & 15];
        const yl = Wl[j + 14 & 15];
        const s0h = xh >>> 1 ^ xl << 31 ^ xh >>> 8 ^ xl << 24 ^ xh >>> 7;
        const s0l = xh << 31 ^ xl >>> 1 ^ xh << 24 ^ xl >>> 8 ^ xh << 25 ^ xl >>> 7;
        const s1h = yh >>> 19 ^ yl << 13 ^ yh << 3 ^ yl >>> 29 ^ yh >>> 6;
        const s1l = yh << 13 ^ yl >>> 19 ^ yh >>> 29 ^ yl << 3 ^ yh << 26 ^ yl >>> 6;
        const lo = Wl[j + 9 & 15] + Wl[j] + (s0l >>> 0) + (s1l >>> 0);
        Wh[j] = Wh[j + 9 & 15] + Wh[j] + s0h + s1h + (lo / 2 ** 32 | 0);
        Wl[j] = lo;
      }
      const S1h = Eh >>> 14 ^ El << 18 ^ Eh >>> 18 ^ El << 14 ^ Eh << 23 ^ El >>> 9;
      const S1l = Eh << 18 ^ El >>> 14 ^ Eh << 14 ^ El >>> 18 ^ Eh >>> 9 ^ El << 23;
      const t1l = (Hl >>> 0) + SHA512_K[2 * i + 1] + Wl[j] + ((Gl ^ El & (Fl ^ Gl)) >>> 0) + (S1l >>> 0);
      const T1h = Hh + SHA512_K[2 * i] + Wh[j] + (Gh ^ Eh & (Fh ^ Gh)) + S1h;
      const S0h = Ah >>> 28 ^ Al << 4 ^ Ah << 30 ^ Al >>> 2 ^ Ah << 25 ^ Al >>> 7;
      const S0l = Ah << 4 ^ Al >>> 28 ^ Ah >>> 2 ^ Al << 30 ^ Ah >>> 7 ^ Al << 25;
      const MAJh = Ah & Bh ^ Ch & (Ah ^ Bh);
      const MAJl = Al & Bl ^ Cl & (Al ^ Bl);
      Hh = Gh;
      Hl = Gl;
      Gh = Fh;
      Gl = Fl;
      Fh = Eh;
      Fl = El;
      const el = (Dl >>> 0) + t1l;
      Eh = Dh + T1h + (el / 2 ** 32 | 0) | 0;
      El = el | 0;
      Dh = Ch;
      Dl = Cl;
      Ch = Bh;
      Cl = Bl;
      Bh = Ah;
      Bl = Al;
      const al = t1l + (S0l >>> 0) + (MAJl >>> 0);
      Ah = T1h + S0h + MAJh + (al / 2 ** 32 | 0) | 0;
      Al = al | 0;
    }
    let l = (S[1] >>> 0) + (Al >>> 0);
    S[0] += Ah + (l / 2 ** 32 | 0);
    S[1] = l;
    l = (S[3] >>> 0) + (Bl >>> 0);
    S[2] += Bh + (l / 2 ** 32 | 0);
    S[3] = l;
    l = (S[5] >>> 0) + (Cl >>> 0);
    S[4] += Ch + (l / 2 ** 32 | 0);
    S[5] = l;
    l = (S[7] >>> 0) + (Dl >>> 0);
    S[6] += Dh + (l / 2 ** 32 | 0);
    S[7] = l;
    l = (S[9] >>> 0) + (El >>> 0);
    S[8] += Eh + (l / 2 ** 32 | 0);
    S[9] = l;
    l = (S[11] >>> 0) + (Fl >>> 0);
    S[10] += Fh + (l / 2 ** 32 | 0);
    S[11] = l;
    l = (S[13] >>> 0) + (Gl >>> 0);
    S[12] += Gh + (l / 2 ** 32 | 0);
    S[13] = l;
    l = (S[15] >>> 0) + (Hl >>> 0);
    S[14] += Hh + (l / 2 ** 32 | 0);
    S[15] = l;
  }
  function sha512PaddedWord(input, len, pos) {
    if (pos + 4 <= len)
      return input[pos] << 24 | input[pos + 1] << 16 | input[pos + 2] << 8 | input[pos + 3];
    let word = 0;
    for (let k = 0; k < 4 && pos + k <= len; k++)
      word |= (pos + k < len ? input[pos + k] : 128) << 24 - 8 * k;
    return word;
  }
  function sha512OneShotCore(input, len, IV, outputLen, S, Wh, Wl) {
    S.set(IV);
    const end = len < 112 ? 128 : 256;
    for (let block = 0; block < end; block += 128) {
      for (let i = 0; i < 16; i++) {
        Wh[i] = sha512PaddedWord(input, len, block + i * 8);
        Wl[i] = sha512PaddedWord(input, len, block + i * 8 + 4);
      }
      if (block + 128 === end)
        Wl[15] = len * 8;
      sha512Compress(S, Wh, Wl);
    }
    const out = new Uint8Array(outputLen);
    for (let pos = 0; pos < outputLen; pos += 4)
      setBig32(out, pos, S[pos >>> 2]);
    return out;
  }
  function sha512HashOneShot(input, len, IV, outputLen) {
    const shared = !sha512OneShotBusy;
    const S = shared ? SHA512_S : new Int32Array(16);
    const Wh = shared ? SHA512_W_H : new Uint32Array(16);
    const Wl = shared ? SHA512_W_L : new Uint32Array(16);
    if (shared)
      sha512OneShotBusy = true;
    try {
      return sha512OneShotCore(input, len, IV, outputLen, S, Wh, Wl);
    } finally {
      clean(S, Wh, Wl);
      if (shared)
        sha512OneShotBusy = false;
    }
  }
  function sha512Wrap(stateful, IV) {
    const outputLen = stateful.outputLen;
    return _wrapShortHash(stateful, 239, (input, len) => sha512HashOneShot(input, len, IV, outputLen));
  }
  var SHA2_64B = class extends HashMD {
    // Chaining value as sixteen high/low u32 halves: Ah, Al, Bh, Bl, ..., Hh, Hl. The shared
    // compressor updates it in place, so `process()` copies no state in or out. Int32Array matches
    // the compressor's other callers (one element type at every call site).
    S;
    constructor(outputLen, IV) {
      super(128, outputLen, 16, false);
      this.S = new Int32Array(IV);
    }
    get() {
      return this.S;
    }
    _cloneInto(to) {
      (to ||= new this.constructor()).S.set(this.S);
      return this._cloneIntoMeta(to);
    }
    process(view, offset) {
      for (let i = 0; i < 16; i++, offset += 8) {
        SHA512_W_H[i] = view.getUint32(offset);
        SHA512_W_L[i] = view.getUint32(offset + 4);
      }
      sha512Compress(this.S, SHA512_W_H, SHA512_W_L);
    }
    roundClean() {
      clean(SHA512_W_H, SHA512_W_L);
    }
    destroy() {
      this.destroyed = true;
      clean(this.buffer, this.S);
    }
  };
  var _SHA512 = class extends SHA2_64B {
    constructor() {
      super(64, SHA512_IV);
    }
  };
  var sha256 = /* @__PURE__ */ sha256Wrap(
    /* @__PURE__ */ _createHasher(() => new _SHA256(), /* @__PURE__ */ oidNist(1)),
    SHA256_IV
  );
  var sha512 = /* @__PURE__ */ sha512Wrap(
    /* @__PURE__ */ _createHasher(() => new _SHA512(), /* @__PURE__ */ oidNist(3)),
    SHA512_IV
  );

  // node_modules/@noble/curves/ed25519.js
  var _0n6 = /* @__PURE__ */ BigInt(0);
  var _1n6 = /* @__PURE__ */ BigInt(1);
  var _2n4 = /* @__PURE__ */ BigInt(2);
  var _3n2 = /* @__PURE__ */ BigInt(3);
  var _5n2 = /* @__PURE__ */ BigInt(5);
  var _8n3 = /* @__PURE__ */ BigInt(8);
  var ed25519_CURVE_p = /* @__PURE__ */ BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed");
  var ed25519_CURVE = /* @__PURE__ */ (() => ({
    p: ed25519_CURVE_p,
    n: BigInt("0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed"),
    h: _8n3,
    a: BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffec"),
    d: BigInt("0x52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3"),
    Gx: BigInt("0x216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a"),
    Gy: BigInt("0x6666666666666666666666666666666666666666666666666666666666666658")
  }))();
  function ed25519_pow_2_252_3(x) {
    const _10n = BigInt(10), _20n = BigInt(20), _40n = BigInt(40), _80n = BigInt(80);
    const P = ed25519_CURVE_p;
    const x2 = x * x % P;
    const b2 = x2 * x % P;
    const b4 = pow2(b2, _2n4, P) * b2 % P;
    const b5 = pow2(b4, _1n6, P) * x % P;
    const b10 = pow2(b5, _5n2, P) * b5 % P;
    const b20 = pow2(b10, _10n, P) * b10 % P;
    const b40 = pow2(b20, _20n, P) * b20 % P;
    const b80 = pow2(b40, _40n, P) * b40 % P;
    const b160 = pow2(b80, _80n, P) * b80 % P;
    const b240 = pow2(b160, _80n, P) * b80 % P;
    const b250 = pow2(b240, _10n, P) * b10 % P;
    const pow_p_5_8 = pow2(b250, _2n4, P) * x % P;
    return { pow_p_5_8, b2 };
  }
  function adjustScalarBytes(bytes) {
    bytes[0] &= 248;
    bytes[31] &= 127;
    bytes[31] |= 64;
    return bytes;
  }
  var ED25519_SQRT_M1 = /* @__PURE__ */ BigInt("19681161376707505956807079304988542015446066515923890162744021073123829784752");
  function uvRatio(u, v) {
    const P = ed25519_CURVE_p;
    const v3 = mod(v * v * v, P);
    const v7 = mod(v3 * v3 * v, P);
    const pow3 = ed25519_pow_2_252_3(u * v7).pow_p_5_8;
    let x = mod(u * v3 * pow3, P);
    const vx2 = mod(v * x * x, P);
    const root1 = x;
    const root2 = mod(x * ED25519_SQRT_M1, P);
    const useRoot1 = vx2 === u;
    const useRoot2 = vx2 === mod(-u, P);
    const noRoot = vx2 === mod(-u * ED25519_SQRT_M1, P);
    if (useRoot1)
      x = root1;
    if (useRoot2 || noRoot)
      x = root2;
    if (isNegativeLE(x, P))
      x = mod(-x, P);
    return { isValid: useRoot1 || useRoot2, value: x };
  }
  var ed25519_Point = /* @__PURE__ */ edwards(ed25519_CURVE, { uvRatio });
  var Fp = /* @__PURE__ */ (() => ed25519_Point.Fp)();
  function toMontgomery(point) {
    const { y } = point;
    return Fp.toBytes(Fp.div(_1n6 + y, _1n6 - y));
  }
  function toMontgomerySecret(secretKey) {
    const size = ed25519_Point.Fp.BYTES;
    abytes(secretKey, size);
    return adjustScalarBytes(sha512(secretKey.subarray(0, size))).slice(0, size);
  }
  function ed(opts) {
    return eddsa(ed25519_Point, sha512, Object.assign({ adjustScalarBytes, toMontgomery, toMontgomerySecret, zip215: true }, opts));
  }
  var ed25519 = /* @__PURE__ */ ed({});
  var x25519 = /* @__PURE__ */ (() => {
    const P = ed25519_CURVE_p;
    const powPminus2 = (x) => {
      const { pow_p_5_8, b2 } = ed25519_pow_2_252_3(x);
      return mod(pow2(pow_p_5_8, _3n2, P) * b2, P);
    };
    return montgomery({
      P,
      type: "x25519",
      powPminus2,
      adjustScalarBytes,
      // ~3x faster fixed-base: [k]B on the birationally-equivalent Edwards curve using cached
      // base tables, mapped back via u = (1+y)/(1-y) = (Z+Y)/(Z-Y) with one Fermat inversion.
      // Same construction as libsodium's crypto_scalarmult_curve25519_base.
      scalarMultBase: (k) => {
        const kn = mod(k, ed25519_Point.Fn.ORDER);
        if (kn === _0n6)
          return _0n6;
        const p = ed25519_Point.BASE.multiply(kn);
        return mod((p.Z + p.Y) * powPminus2(mod(p.Z - p.Y, P)), P);
      }
    });
  })();

  // node_modules/@noble/hashes/sha3.js
  var SHA3_IOTA = /* @__PURE__ */ (() => {
    const t = new Int32Array(48);
    for (let round = 0, R = 1; round < 24; round++) {
      for (let j = 0; j < 7; j++) {
        R = (R << 1 ^ (R >> 7) * 113) & 255;
        if (R & 2) {
          if (j === 0)
            t[round] ^= 1;
          else
            t[round + 24] ^= 1 << (1 << j - 1) - 1;
        }
      }
    }
    return t;
  })();
  var SHA3_SCRATCH = /* @__PURE__ */ new Int32Array(50);
  var rotl = (x, s) => x << s | x >>> 32 - s;
  function keccakP1600BI(s, rounds) {
    const t = SHA3_SCRATCH;
    let v;
    let c0, c1, c2, c3, c4;
    let c5, c6, c7, c8, c9;
    let d0, d1, d2, d3, d4;
    let d5, d6, d7, d8, d9;
    let e0, e1, e2, e3, e4;
    c0 = s[0] ^ s[10] ^ s[20] ^ s[30] ^ s[40];
    c1 = s[1] ^ s[11] ^ s[21] ^ s[31] ^ s[41];
    c2 = s[2] ^ s[12] ^ s[22] ^ s[32] ^ s[42];
    c3 = s[3] ^ s[13] ^ s[23] ^ s[33] ^ s[43];
    c4 = s[4] ^ s[14] ^ s[24] ^ s[34] ^ s[44];
    c5 = s[5] ^ s[15] ^ s[25] ^ s[35] ^ s[45];
    c6 = s[6] ^ s[16] ^ s[26] ^ s[36] ^ s[46];
    c7 = s[7] ^ s[17] ^ s[27] ^ s[37] ^ s[47];
    c8 = s[8] ^ s[18] ^ s[28] ^ s[38] ^ s[48];
    c9 = s[9] ^ s[19] ^ s[29] ^ s[39] ^ s[49];
    const start = 24 - rounds;
    for (let round = start & ~1; round < 24; round++) {
      if (round < start)
        t.set(s);
      else {
        const a = s, b = t;
        d0 = rotl(c3, 1) ^ c8;
        d1 = c2 ^ c9;
        d2 = rotl(c5, 1) ^ c0;
        d3 = c4 ^ c1;
        d4 = rotl(c7, 1) ^ c2;
        d5 = c6 ^ c3;
        d6 = rotl(c9, 1) ^ c4;
        d7 = c8 ^ c5;
        d8 = rotl(c1, 1) ^ c6;
        d9 = c0 ^ c7;
        e0 = a[0] ^ d0;
        e1 = rotl(a[12] ^ d2, 22);
        e2 = rotl(a[25] ^ d5, 22);
        e3 = rotl(a[37] ^ d7, 11);
        e4 = rotl(a[48] ^ d8, 7);
        v = e0 ^ e1 & e2 ^ SHA3_IOTA[round];
        b[0] = v;
        c0 = v;
        v = e1 ^ ~e2 & e3;
        b[2] = v;
        c2 = v;
        v = ~e2 ^ (e3 | e4);
        b[4] = v;
        c4 = v;
        v = e3 ^ e4 & e0;
        b[6] = v;
        c6 = v;
        v = e4 ^ (e0 | e1);
        b[8] = v;
        c8 = v;
        e0 = rotl(a[6] ^ d6, 14);
        e1 = rotl(a[18] ^ d8, 10);
        e2 = rotl(a[21] ^ d1, 2);
        e3 = rotl(a[33] ^ d3, 23);
        e4 = rotl(a[45] ^ d5, 31);
        v = e0 ^ e1 & e2;
        b[10] = v;
        c0 ^= v;
        v = e1 ^ (e2 | e3);
        b[12] = v;
        c2 ^= v;
        v = e2 ^ (~e3 | e4);
        b[14] = v;
        c4 ^= v;
        v = e3 ^ e4 & e0;
        b[16] = v;
        c6 ^= v;
        v = e4 ^ (e0 | e1);
        b[18] = v;
        c8 ^= v;
        e0 = rotl(a[3] ^ d3, 1);
        e1 = rotl(a[14] ^ d4, 3);
        e2 = rotl(a[27] ^ d7, 13);
        e3 = rotl(a[38] ^ d8, 4);
        e4 = rotl(a[40] ^ d0, 9);
        v = e0 ^ e1 & e2;
        b[20] = v;
        c0 ^= v;
        v = e1 ^ (e2 | e3);
        b[22] = v;
        c2 ^= v;
        v = e2 ^ e3 & e4;
        b[24] = v;
        c4 ^= v;
        v = e3 ^ (e4 | ~e0);
        b[26] = v;
        c6 ^= v;
        v = e4 ^ (e0 | e1);
        b[28] = v;
        c8 ^= v;
        e0 = rotl(a[9] ^ d9, 14);
        e1 = rotl(a[10] ^ d0, 18);
        e2 = rotl(a[22] ^ d2, 5);
        e3 = rotl(a[35] ^ d5, 8);
        e4 = rotl(a[46] ^ d6, 28);
        v = e0 ^ (e1 | e2);
        b[30] = v;
        c0 ^= v;
        v = e1 ^ e2 & ~e3;
        b[32] = v;
        c2 ^= v;
        v = e2 ^ e3 & e4;
        b[34] = v;
        c4 ^= v;
        v = e3 ^ (e4 | e0);
        b[36] = v;
        c6 ^= v;
        v = e4 ^ e0 & e1;
        b[38] = v;
        c8 ^= v;
        e0 = rotl(a[4] ^ d4, 31);
        e1 = rotl(a[17] ^ d7, 28);
        e2 = rotl(a[29] ^ d9, 20);
        e3 = rotl(a[31] ^ d1, 21);
        e4 = rotl(a[42] ^ d2, 1);
        v = e0 ^ e1 & e2;
        b[40] = v;
        c0 ^= v;
        v = e1 ^ (e2 | ~e3);
        b[42] = v;
        c2 ^= v;
        v = e2 ^ (e3 | e4);
        b[44] = v;
        c4 ^= v;
        v = e3 ^ e4 & e0;
        b[46] = v;
        c6 ^= v;
        v = e4 ^ (e0 | e1);
        b[48] = v;
        c8 ^= v;
        e0 = a[1] ^ d1;
        e1 = rotl(a[13] ^ d3, 22);
        e2 = rotl(a[24] ^ d4, 21);
        e3 = rotl(a[36] ^ d6, 10);
        e4 = rotl(a[49] ^ d9, 7);
        v = e0 ^ e1 & e2 ^ SHA3_IOTA[round + 24];
        b[1] = v;
        c1 = v;
        v = e1 ^ ~e2 & e3;
        b[3] = v;
        c3 = v;
        v = ~e2 ^ (e3 | e4);
        b[5] = v;
        c5 = v;
        v = e3 ^ e4 & e0;
        b[7] = v;
        c7 = v;
        v = e4 ^ (e0 | e1);
        b[9] = v;
        c9 = v;
        e0 = rotl(a[7] ^ d7, 14);
        e1 = rotl(a[19] ^ d9, 10);
        e2 = rotl(a[20] ^ d0, 1);
        e3 = rotl(a[32] ^ d2, 22);
        e4 = rotl(a[44] ^ d4, 30);
        v = e0 ^ e1 & e2;
        b[11] = v;
        c1 ^= v;
        v = e1 ^ (e2 | e3);
        b[13] = v;
        c3 ^= v;
        v = e2 ^ (~e3 | e4);
        b[15] = v;
        c5 ^= v;
        v = e3 ^ e4 & e0;
        b[17] = v;
        c7 ^= v;
        v = e4 ^ (e0 | e1);
        b[19] = v;
        c9 ^= v;
        e0 = a[2] ^ d2;
        e1 = rotl(a[15] ^ d5, 3);
        e2 = rotl(a[26] ^ d6, 12);
        e3 = rotl(a[39] ^ d9, 4);
        e4 = rotl(a[41] ^ d1, 9);
        v = e0 ^ e1 & e2;
        b[21] = v;
        c1 ^= v;
        v = e1 ^ (e2 | e3);
        b[23] = v;
        c3 ^= v;
        v = e2 ^ e3 & e4;
        b[25] = v;
        c5 ^= v;
        v = e3 ^ (e4 | ~e0);
        b[27] = v;
        c7 ^= v;
        v = e4 ^ (e0 | e1);
        b[29] = v;
        c9 ^= v;
        e0 = rotl(a[8] ^ d8, 13);
        e1 = rotl(a[11] ^ d1, 18);
        e2 = rotl(a[23] ^ d3, 5);
        e3 = rotl(a[34] ^ d4, 7);
        e4 = rotl(a[47] ^ d7, 28);
        v = e0 ^ (e1 | e2);
        b[31] = v;
        c1 ^= v;
        v = e1 ^ e2 & ~e3;
        b[33] = v;
        c3 ^= v;
        v = e2 ^ e3 & e4;
        b[35] = v;
        c5 ^= v;
        v = e3 ^ (e4 | e0);
        b[37] = v;
        c7 ^= v;
        v = e4 ^ e0 & e1;
        b[39] = v;
        c9 ^= v;
        e0 = rotl(a[5] ^ d5, 31);
        e1 = rotl(a[16] ^ d6, 27);
        e2 = rotl(a[28] ^ d8, 19);
        e3 = rotl(a[30] ^ d0, 20);
        e4 = rotl(a[43] ^ d3, 1);
        v = e0 ^ e1 & e2;
        b[41] = v;
        c1 ^= v;
        v = e1 ^ (e2 | ~e3);
        b[43] = v;
        c3 ^= v;
        v = e2 ^ (e3 | e4);
        b[45] = v;
        c5 ^= v;
        v = e3 ^ e4 & e0;
        b[47] = v;
        c7 ^= v;
        v = e4 ^ (e0 | e1);
        b[49] = v;
        c9 ^= v;
      }
      round++;
      {
        const a = t, b = s;
        d0 = rotl(c3, 1) ^ c8;
        d1 = c2 ^ c9;
        d2 = rotl(c5, 1) ^ c0;
        d3 = c4 ^ c1;
        d4 = rotl(c7, 1) ^ c2;
        d5 = c6 ^ c3;
        d6 = rotl(c9, 1) ^ c4;
        d7 = c8 ^ c5;
        d8 = rotl(c1, 1) ^ c6;
        d9 = c0 ^ c7;
        e0 = a[0] ^ d0;
        e1 = rotl(a[12] ^ d2, 22);
        e2 = rotl(a[25] ^ d5, 22);
        e3 = rotl(a[37] ^ d7, 11);
        e4 = rotl(a[48] ^ d8, 7);
        v = e0 ^ e1 & e2 ^ SHA3_IOTA[round];
        b[0] = v;
        c0 = v;
        v = e1 ^ ~e2 & e3;
        b[2] = v;
        c2 = v;
        v = ~e2 ^ (e3 | e4);
        b[4] = v;
        c4 = v;
        v = e3 ^ e4 & e0;
        b[6] = v;
        c6 = v;
        v = e4 ^ (e0 | e1);
        b[8] = v;
        c8 = v;
        e0 = rotl(a[6] ^ d6, 14);
        e1 = rotl(a[18] ^ d8, 10);
        e2 = rotl(a[21] ^ d1, 2);
        e3 = rotl(a[33] ^ d3, 23);
        e4 = rotl(a[45] ^ d5, 31);
        v = e0 ^ e1 & e2;
        b[10] = v;
        c0 ^= v;
        v = e1 ^ (e2 | e3);
        b[12] = v;
        c2 ^= v;
        v = e2 ^ (~e3 | e4);
        b[14] = v;
        c4 ^= v;
        v = e3 ^ e4 & e0;
        b[16] = v;
        c6 ^= v;
        v = e4 ^ (e0 | e1);
        b[18] = v;
        c8 ^= v;
        e0 = rotl(a[3] ^ d3, 1);
        e1 = rotl(a[14] ^ d4, 3);
        e2 = rotl(a[27] ^ d7, 13);
        e3 = rotl(a[38] ^ d8, 4);
        e4 = rotl(a[40] ^ d0, 9);
        v = e0 ^ e1 & e2;
        b[20] = v;
        c0 ^= v;
        v = e1 ^ (e2 | e3);
        b[22] = v;
        c2 ^= v;
        v = e2 ^ e3 & e4;
        b[24] = v;
        c4 ^= v;
        v = e3 ^ (e4 | ~e0);
        b[26] = v;
        c6 ^= v;
        v = e4 ^ (e0 | e1);
        b[28] = v;
        c8 ^= v;
        e0 = rotl(a[9] ^ d9, 14);
        e1 = rotl(a[10] ^ d0, 18);
        e2 = rotl(a[22] ^ d2, 5);
        e3 = rotl(a[35] ^ d5, 8);
        e4 = rotl(a[46] ^ d6, 28);
        v = e0 ^ (e1 | e2);
        b[30] = v;
        c0 ^= v;
        v = e1 ^ e2 & ~e3;
        b[32] = v;
        c2 ^= v;
        v = e2 ^ e3 & e4;
        b[34] = v;
        c4 ^= v;
        v = e3 ^ (e4 | e0);
        b[36] = v;
        c6 ^= v;
        v = e4 ^ e0 & e1;
        b[38] = v;
        c8 ^= v;
        e0 = rotl(a[4] ^ d4, 31);
        e1 = rotl(a[17] ^ d7, 28);
        e2 = rotl(a[29] ^ d9, 20);
        e3 = rotl(a[31] ^ d1, 21);
        e4 = rotl(a[42] ^ d2, 1);
        v = e0 ^ e1 & e2;
        b[40] = v;
        c0 ^= v;
        v = e1 ^ (e2 | ~e3);
        b[42] = v;
        c2 ^= v;
        v = e2 ^ (e3 | e4);
        b[44] = v;
        c4 ^= v;
        v = e3 ^ e4 & e0;
        b[46] = v;
        c6 ^= v;
        v = e4 ^ (e0 | e1);
        b[48] = v;
        c8 ^= v;
        e0 = a[1] ^ d1;
        e1 = rotl(a[13] ^ d3, 22);
        e2 = rotl(a[24] ^ d4, 21);
        e3 = rotl(a[36] ^ d6, 10);
        e4 = rotl(a[49] ^ d9, 7);
        v = e0 ^ e1 & e2 ^ SHA3_IOTA[round + 24];
        b[1] = v;
        c1 = v;
        v = e1 ^ ~e2 & e3;
        b[3] = v;
        c3 = v;
        v = ~e2 ^ (e3 | e4);
        b[5] = v;
        c5 = v;
        v = e3 ^ e4 & e0;
        b[7] = v;
        c7 = v;
        v = e4 ^ (e0 | e1);
        b[9] = v;
        c9 = v;
        e0 = rotl(a[7] ^ d7, 14);
        e1 = rotl(a[19] ^ d9, 10);
        e2 = rotl(a[20] ^ d0, 1);
        e3 = rotl(a[32] ^ d2, 22);
        e4 = rotl(a[44] ^ d4, 30);
        v = e0 ^ e1 & e2;
        b[11] = v;
        c1 ^= v;
        v = e1 ^ (e2 | e3);
        b[13] = v;
        c3 ^= v;
        v = e2 ^ (~e3 | e4);
        b[15] = v;
        c5 ^= v;
        v = e3 ^ e4 & e0;
        b[17] = v;
        c7 ^= v;
        v = e4 ^ (e0 | e1);
        b[19] = v;
        c9 ^= v;
        e0 = a[2] ^ d2;
        e1 = rotl(a[15] ^ d5, 3);
        e2 = rotl(a[26] ^ d6, 12);
        e3 = rotl(a[39] ^ d9, 4);
        e4 = rotl(a[41] ^ d1, 9);
        v = e0 ^ e1 & e2;
        b[21] = v;
        c1 ^= v;
        v = e1 ^ (e2 | e3);
        b[23] = v;
        c3 ^= v;
        v = e2 ^ e3 & e4;
        b[25] = v;
        c5 ^= v;
        v = e3 ^ (e4 | ~e0);
        b[27] = v;
        c7 ^= v;
        v = e4 ^ (e0 | e1);
        b[29] = v;
        c9 ^= v;
        e0 = rotl(a[8] ^ d8, 13);
        e1 = rotl(a[11] ^ d1, 18);
        e2 = rotl(a[23] ^ d3, 5);
        e3 = rotl(a[34] ^ d4, 7);
        e4 = rotl(a[47] ^ d7, 28);
        v = e0 ^ (e1 | e2);
        b[31] = v;
        c1 ^= v;
        v = e1 ^ e2 & ~e3;
        b[33] = v;
        c3 ^= v;
        v = e2 ^ e3 & e4;
        b[35] = v;
        c5 ^= v;
        v = e3 ^ (e4 | e0);
        b[37] = v;
        c7 ^= v;
        v = e4 ^ e0 & e1;
        b[39] = v;
        c9 ^= v;
        e0 = rotl(a[5] ^ d5, 31);
        e1 = rotl(a[16] ^ d6, 27);
        e2 = rotl(a[28] ^ d8, 19);
        e3 = rotl(a[30] ^ d0, 20);
        e4 = rotl(a[43] ^ d3, 1);
        v = e0 ^ e1 & e2;
        b[41] = v;
        c1 ^= v;
        v = e1 ^ (e2 | ~e3);
        b[43] = v;
        c3 ^= v;
        v = e2 ^ (e3 | e4);
        b[45] = v;
        c5 ^= v;
        v = e3 ^ e4 & e0;
        b[47] = v;
        c7 ^= v;
        v = e4 ^ (e0 | e1);
        b[49] = v;
        c9 ^= v;
      }
    }
  }
  function unshuffle32(x) {
    let t = (x ^ x >>> 1) & 572662306;
    x ^= t ^ t << 1;
    t = (x ^ x >>> 2) & 202116108;
    x ^= t ^ t << 2;
    t = (x ^ x >>> 4) & 15728880;
    x ^= t ^ t << 4;
    t = (x ^ x >>> 8) & 65280;
    return x ^ t ^ t << 8;
  }
  function shuffle32(x) {
    let t = (x ^ x >>> 8) & 65280;
    x ^= t ^ t << 8;
    t = (x ^ x >>> 4) & 15728880;
    x ^= t ^ t << 4;
    t = (x ^ x >>> 2) & 202116108;
    x ^= t ^ t << 2;
    t = (x ^ x >>> 1) & 572662306;
    return x ^ t ^ t << 1;
  }
  function toBI(s, words) {
    for (let i = 0; i < words; i += 2) {
      const lo = unshuffle32(s[i]);
      const hi = unshuffle32(s[i + 1]);
      s[i] = lo & 65535 | hi << 16;
      s[i + 1] = lo >>> 16 | hi & 4294901760;
    }
  }
  function fromBI(s, words) {
    for (let i = 0; i < words; i += 2) {
      const ev = s[i];
      const od = s[i + 1];
      s[i] = shuffle32(ev & 65535 | od << 16);
      s[i + 1] = shuffle32(ev >>> 16 | od & 4294901760);
    }
  }
  function flipLC(s) {
    s[2] = ~s[2];
    s[3] = ~s[3];
    s[14] = ~s[14];
    s[15] = ~s[15];
    s[16] = ~s[16];
    s[17] = ~s[17];
    s[28] = ~s[28];
    s[29] = ~s[29];
    s[34] = ~s[34];
    s[35] = ~s[35];
    s[44] = ~s[44];
    s[45] = ~s[45];
  }
  function wipeScratch() {
    for (let i = 0; i < 50; i++)
      SHA3_SCRATCH[i] = 0;
  }
  function keccakP1600(s, rounds) {
    toBI(s, 50);
    flipLC(s);
    keccakP1600BI(s, rounds);
    flipLC(s);
    fromBI(s, 50);
    wipeScratch();
  }
  function absorbBlocksBI(s, data, offset, blocks, rateWords, rounds) {
    toBI(s, 50);
    flipLC(s);
    for (let b = 0; b < blocks; b++, offset += rateWords) {
      for (let i = 0; i < rateWords; i += 2) {
        const lo = unshuffle32(data[offset + i]);
        const hi = unshuffle32(data[offset + i + 1]);
        s[i] ^= lo & 65535 | hi << 16;
        s[i + 1] ^= lo >>> 16 | hi & 4294901760;
      }
      keccakP1600BI(s, rounds);
    }
    flipLC(s);
    fromBI(s, 50);
    wipeScratch();
  }
  var setBytes = Uint8Array.prototype.set;
  var checkRounds = (rounds) => {
    anumber(rounds, "rounds");
    if (rounds < 1 || rounds > 24)
      throw new Error('"rounds" expected integer 1..24');
  };
  function keccakP(s, rounds = 24) {
    if (!(s instanceof Uint32Array))
      throw new TypeError('"s" expected Uint32Array(50), got type=' + typeof s);
    if (s.length !== 50)
      throw new RangeError('"s" expected Uint32Array(50), got length=' + s.length);
    checkRounds(rounds);
    keccakP1600(_i32(s), rounds);
  }
  var Keccak = class _Keccak {
    state;
    pos = 0;
    posOut = 0;
    finished = false;
    state32;
    // Int32Array view of `stateI32Src` (normally `state32`) that the permutation runs on.
    stateI32;
    stateI32Src;
    destroyed = false;
    blockLen;
    suffix;
    outputLen;
    canXOF;
    enableXOF = false;
    rounds;
    // NOTE: we accept arguments in bytes instead of bits here.
    constructor(blockLen, suffix, outputLen, enableXOF = false, rounds = 24) {
      anumber(blockLen, "blockLen");
      anumber(suffix, "suffix");
      anumber(rounds, "rounds");
      abool(enableXOF, "enableXOF");
      this.blockLen = blockLen;
      this.suffix = suffix;
      this.outputLen = outputLen;
      this.enableXOF = enableXOF;
      this.canXOF = enableXOF;
      this.rounds = rounds;
      anumber(outputLen, "outputLen");
      if (!(0 < blockLen && blockLen < 200))
        throw new Error('"blockLen" must be 1..199');
      const buffer = new ArrayBuffer(200);
      this.state = new Uint8Array(buffer);
      this.state32 = this.stateI32Src = new Uint32Array(buffer);
      this.stateI32 = new Int32Array(buffer);
    }
    clone() {
      return this._cloneInto();
    }
    keccak() {
      const { state32, rounds } = this;
      if (this.stateI32Src !== state32) {
        this.stateI32 = _i32(state32);
        this.stateI32Src = state32;
      }
      checkRounds(rounds);
      swap32IfBE(state32);
      keccakP1600(this.stateI32, rounds);
      swap32IfBE(state32);
      this.posOut = 0;
      this.pos = 0;
    }
    update(data) {
      aexists(this);
      abytes(data);
      const { blockLen, state, state32 } = this;
      const len = data.length;
      const canUseI32 = blockLen % 4 === 0 && data.byteOffset % 4 === 0;
      const blockLen32 = blockLen >>> 2;
      const dataI32 = canUseI32 && len >= blockLen ? _i32(data) : void 0;
      const canBatchBI = isLE && blockLen % 8 === 0 && this.keccak === _Keccak.prototype.keccak;
      for (let pos = 0; pos < len; ) {
        if (dataI32 !== void 0 && this.pos === 0 && pos % 4 === 0 && len - pos >= blockLen) {
          if (this.stateI32Src !== state32) {
            this.stateI32 = _i32(state32);
            this.stateI32Src = state32;
          }
          const stateI32 = this.stateI32;
          const blocks = Math.floor((len - pos) / blockLen);
          if (canBatchBI && blocks >= 2) {
            checkRounds(this.rounds);
            absorbBlocksBI(stateI32, dataI32, pos / 4, blocks, blockLen32, this.rounds);
            pos += blocks * blockLen;
            this.posOut = 0;
            continue;
          }
          for (let i = 0, o = pos / 4; i < blockLen32; i++)
            stateI32[i] ^= dataI32[o + i];
          pos += blockLen;
          this.pos = blockLen;
          this.keccak();
          continue;
        }
        const take = Math.min(blockLen - this.pos, len - pos);
        for (let i = 0; i < take; i++)
          state[this.pos++] ^= data[pos++];
        if (this.pos === blockLen)
          this.keccak();
      }
      return this;
    }
    finish() {
      if (this.finished)
        return;
      this.finished = true;
      const { state, suffix, pos, blockLen } = this;
      state[pos] ^= suffix;
      if ((suffix & 128) !== 0 && pos === blockLen - 1)
        this.keccak();
      state[blockLen - 1] ^= 128;
      this.keccak();
    }
    writeInto(out, length) {
      aexists(this, false);
      abytes(out);
      this.finish();
      const bufferOut = this.state;
      const { blockLen } = this;
      for (let pos = 0, len = length ?? out.length; pos < len; ) {
        if (this.posOut >= blockLen)
          this.keccak();
        const take = Math.min(blockLen - this.posOut, len - pos);
        setBytes.call(out, bufferOut.subarray(this.posOut, this.posOut + take), pos);
        this.posOut += take;
        pos += take;
      }
      return out;
    }
    xofInto(out) {
      if (!this.enableXOF)
        throw new Error("XOF is not enabled");
      return this.writeInto(out);
    }
    xof(bytes) {
      return this.xofInto(new Uint8Array(_checkOutputLength(bytes, "bytes")));
    }
    digestInto(out) {
      aoutput(out, this);
      if (this.finished)
        throw new Error("digest() was already called");
      this.writeInto(out, this.outputLen);
      this.destroy();
    }
    digest() {
      aexists(this);
      return _digestOutput(this);
    }
    destroy() {
      this.destroyed = true;
      this.state.fill(0);
    }
    _cloneInto(to) {
      const { blockLen, suffix, outputLen, rounds, enableXOF } = this;
      to ||= new _Keccak(blockLen, suffix, outputLen, enableXOF, rounds);
      to.blockLen = blockLen;
      to.state32.set(this.state32);
      to.pos = this.pos;
      to.posOut = this.posOut;
      to.finished = this.finished;
      to.rounds = rounds;
      to.suffix = suffix;
      to.outputLen = outputLen;
      to.enableXOF = enableXOF;
      to.canXOF = this.canXOF;
      to.destroyed = this.destroyed;
      return to;
    }
  };
  function keccakOneShotCore(input, len, suffix, blockLen, outputLen, state, state32, stateI32) {
    for (let i = 0; i < len; i++)
      state[i] = input[i];
    state[len] ^= suffix;
    const inWords = (len >>> 3) + 1 << 1;
    const lastInTail = len >= blockLen - 8;
    if (lastInTail)
      state[blockLen - 1] ^= 128;
    swap32IfBE(state32);
    toBI(stateI32, inWords);
    if (!lastInTail)
      stateI32[(blockLen >>> 2) - 1] = -2147483648;
    flipLC(stateI32);
    keccakP1600BI(stateI32, 24);
    flipLC(stateI32);
    fromBI(stateI32, outputLen + 7 >>> 3 << 1);
    swap32IfBE(state32);
    wipeScratch();
    const out = new Uint8Array(outputLen);
    for (let i = 0; i < outputLen; i++)
      out[i] = state[i];
    return out;
  }
  var KeccakFixed = class _KeccakFixed {
    state;
    pos = 0;
    posOut = 0;
    finished = false;
    state32;
    stateI32;
    destroyed = false;
    blockLen;
    suffix;
    outputLen;
    canXOF = false;
    constructor(blockLen, suffix, outputLen) {
      this.blockLen = blockLen;
      this.suffix = suffix;
      this.outputLen = outputLen;
      const buffer = new ArrayBuffer(200);
      this.state = new Uint8Array(buffer);
      this.state32 = new Uint32Array(buffer);
      this.stateI32 = new Int32Array(buffer);
    }
    clone() {
      return this._cloneInto();
    }
    keccak() {
      const { state32 } = this;
      swap32IfBE(state32);
      keccakP1600(this.stateI32, 24);
      swap32IfBE(state32);
      this.posOut = 0;
      this.pos = 0;
    }
    update(data) {
      aexists(this);
      abytes(data);
      const { blockLen, state, stateI32 } = this;
      const len = data.length;
      const blockLen32 = blockLen >>> 2;
      const dataI32 = data.byteOffset % 4 === 0 && len >= blockLen ? _i32(data) : void 0;
      for (let pos = 0; pos < len; ) {
        if (dataI32 !== void 0 && this.pos === 0 && pos % 4 === 0 && len - pos >= blockLen) {
          const blocks = Math.floor((len - pos) / blockLen);
          if (isLE && blocks >= 2) {
            absorbBlocksBI(stateI32, dataI32, pos / 4, blocks, blockLen32, 24);
            pos += blocks * blockLen;
            this.posOut = 0;
            continue;
          }
          for (let i = 0, o = pos / 4; i < blockLen32; i++)
            stateI32[i] ^= dataI32[o + i];
          pos += blockLen;
          this.keccak();
          continue;
        }
        const take = Math.min(blockLen - this.pos, len - pos);
        for (let i = 0; i < take; i++)
          state[this.pos++] ^= data[pos++];
        if (this.pos === blockLen)
          this.keccak();
      }
      return this;
    }
    digestInto(out) {
      aexists(this);
      aoutput(out, this);
      this.finished = true;
      const { state, suffix, pos, blockLen, outputLen } = this;
      state[pos] ^= suffix;
      state[blockLen - 1] ^= 128;
      this.keccak();
      for (let i = 0; i < outputLen; i++)
        out[i] = state[i];
      this.destroy();
    }
    digest() {
      aexists(this);
      const out = new Uint8Array(this.outputLen);
      this.digestInto(out);
      return out;
    }
    destroy() {
      this.destroyed = true;
      this.state.fill(0);
    }
    _cloneInto(to) {
      const { blockLen, suffix, outputLen } = this;
      to ||= new _KeccakFixed(blockLen, suffix, outputLen);
      to.blockLen = blockLen;
      to.state32.set(this.state32);
      to.pos = this.pos;
      to.posOut = this.posOut;
      to.finished = this.finished;
      to.suffix = suffix;
      to.outputLen = outputLen;
      to.destroyed = this.destroyed;
      return to;
    }
  };
  var genKeccak = (suffix, blockLen, outputLen, info) => {
    const stateful = _createHasher(() => new KeccakFixed(blockLen, suffix, outputLen), info);
    const buf = new ArrayBuffer(200);
    const sharedState = new Uint8Array(buf);
    const sharedState32 = new Uint32Array(buf);
    const sharedStateI32 = new Int32Array(buf);
    let busy = false;
    const hashOneShot = (input, len) => {
      const shared = !busy;
      const b = shared ? buf : new ArrayBuffer(200);
      const state = shared ? sharedState : new Uint8Array(b);
      const state32 = shared ? sharedState32 : new Uint32Array(b);
      const stateI32 = shared ? sharedStateI32 : new Int32Array(b);
      if (shared)
        busy = true;
      try {
        return keccakOneShotCore(input, len, suffix, blockLen, outputLen, state, state32, stateI32);
      } finally {
        for (let i = 0; i < 50; i++)
          stateI32[i] = 0;
        if (shared)
          busy = false;
      }
    };
    return _wrapShortHash(stateful, blockLen - 1, hashOneShot);
  };
  var sha3_256 = /* @__PURE__ */ genKeccak(
    6,
    136,
    32,
    /* @__PURE__ */ oidNist(8)
  );
  var genShake = (suffix, blockLen, outputLen, info = {}) => _createXOFHasher((opts = {}) => {
    opts = checkOpts({}, opts, "opts", ["dkLen"]);
    return new Keccak(blockLen, suffix, opts.dkLen === void 0 ? outputLen : opts.dkLen, true);
  }, info);
  var shake256 = /* @__PURE__ */ genShake(31, 136, 32, /* @__PURE__ */ oidNist(12));

  // node_modules/@noble/post-quantum/utils.js
  var abytesDoc = abytes;
  var randomBytes3 = randomBytes;
  function aobject3(value, title = "object") {
    if (value === null || typeof value !== "object" || Array.isArray(value) || Object.prototype.toString.call(value) !== "[object Object]")
      throw new TypeError(title === "object" ? "expected valid options object" : `"${title}" expected object, got type=${typeof value}`);
    return value;
  }
  function equalBytes(a, b) {
    a = abytes(a);
    b = abytes(b);
    if (a.length !== b.length)
      return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++)
      diff |= a[i] ^ b[i];
    return diff === 0;
  }
  function copyBytes2(bytes) {
    return new Uint8Array(abytes(bytes));
  }
  function splitCoder(label, ...lengths) {
    const getLength = (c) => typeof c === "number" ? c : c.bytesLen;
    for (let i = 0; i < lengths.length; i++)
      anumber(getLength(lengths[i]), `lengths[${i}]`);
    const bytesLen = lengths.reduce((sum, a) => sum + getLength(a), 0);
    return {
      bytesLen,
      encode: (bufs) => {
        const res = new Uint8Array(bytesLen);
        for (let i = 0, pos = 0; i < lengths.length; i++) {
          const c = lengths[i];
          const l = getLength(c);
          const b = typeof c === "number" ? bufs[i] : c.encode(bufs[i]);
          abytes(b, l, label);
          res.set(b, pos);
          if (typeof c !== "number")
            b.fill(0);
          pos += l;
        }
        return res;
      },
      decode: (buf) => {
        abytes(buf, bytesLen, label);
        const res = [];
        for (const c of lengths) {
          const l = getLength(c);
          const b = buf.subarray(0, l);
          res.push(typeof c === "number" ? b : c.decode(b));
          buf = buf.subarray(l);
        }
        return res;
      }
    };
  }
  function cleanBytes(...list) {
    for (const t of list) {
      if (Array.isArray(t))
        for (const b of t)
          b.fill(0);
      else
        t.fill(0);
    }
  }

  // node_modules/@noble/post-quantum/ml-kem.js
  var N = 256;
  var Q = 3329;
  var Q_HALF = 1664;
  var F = 3303;
  var ROOT_OF_UNITY = 17;
  var QINV = -3327;
  var F_MONT = 512;
  var PARAMS = /* @__PURE__ */ (() => Object.freeze({
    512: Object.freeze({ N, Q, K: 2, ETA1: 3, ETA2: 2, du: 10, dv: 4, RBGstrength: 128 }),
    768: Object.freeze({ N, Q, K: 3, ETA1: 2, ETA2: 2, du: 10, dv: 4, RBGstrength: 192 }),
    1024: Object.freeze({ N, Q, K: 4, ETA1: 2, ETA2: 2, du: 11, dv: 5, RBGstrength: 256 })
  }))();
  var NTT_TABLES = /* @__PURE__ */ (() => {
    const cmodQ = (x) => {
      const r = (x % Q + Q) % Q;
      return r > Q_HALF ? r - Q : r;
    };
    const pows = new Uint16Array(128);
    let p = 1;
    for (let i = 0; i < 128; i++) {
      pows[i] = p;
      p = p * ROOT_OF_UNITY % Q;
    }
    const zetasMont = new Int16Array(128);
    let z1 = 0;
    for (let i = 0; i < 128; i++) {
      let brv = 0;
      for (let b = 0, x = i; b < 7; b++, x >>= 1)
        brv = brv << 1 | x & 1;
      const z = pows[brv];
      if (i === 1)
        z1 = z;
      zetasMont[i] = cmodQ(z * 65536);
    }
    const gammasMont = new Int16Array(128);
    for (let i = 0; i < 128; i++) {
      const zm = zetasMont[64 + (i >> 1)];
      gammasMont[i] = i & 1 ? -zm : zm;
    }
    const z1fMont = cmodQ(z1 * F * 65536);
    return { zetasMont, gammasMont, z1fMont };
  })();
  function nttForward(a, off) {
    const { zetasMont } = NTT_TABLES;
    let k = 0;
    for (let len = 128; len >= 8; len >>= 2) {
      const half = len >> 1, step = len << 1;
      for (let start = 0; start < N; start += step) {
        const z0 = zetasMont[++k], k1 = k << 1;
        const z1 = zetasMont[k1], z2 = zetasMont[k1 + 1];
        for (let j = off + start, end = off + start + half; j < end; j++) {
          const j1 = j + half, j2 = j + len, j3 = j2 + half;
          const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
          const p2 = Math.imul(x2, z0);
          const t2 = p2 - Math.imul(Math.imul(p2, QINV) << 16 >> 16, Q) >> 16;
          const p3 = Math.imul(x3, z0);
          const t3 = p3 - Math.imul(Math.imul(p3, QINV) << 16 >> 16, Q) >> 16;
          const y0 = x0 + t2 | 0, y2 = x0 - t2 | 0, y1 = x1 + t3 | 0, y3 = x1 - t3 | 0;
          const q1 = Math.imul(y1, z1);
          const u1 = q1 - Math.imul(Math.imul(q1, QINV) << 16 >> 16, Q) >> 16;
          const q3 = Math.imul(y3, z2);
          const u3 = q3 - Math.imul(Math.imul(q3, QINV) << 16 >> 16, Q) >> 16;
          a[j] = y0 + u1 | 0;
          a[j1] = y0 - u1 | 0;
          a[j2] = y2 + u3 | 0;
          a[j3] = y2 - u3 | 0;
        }
      }
      k += N / len;
    }
    for (let start = 0; start < N; start += 4) {
      const z = zetasMont[++k], j = off + start;
      const x0 = a[j], x2 = a[j + 2], p0 = Math.imul(x2, z);
      const t0 = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
      a[j] = x0 + t0 | 0;
      a[j + 2] = x0 - t0 | 0;
      const x1 = a[j + 1], x3 = a[j + 3], p1 = Math.imul(x3, z);
      const t1 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
      a[j + 1] = x1 + t1 | 0;
      a[j + 3] = x1 - t1 | 0;
    }
  }
  function nttInverse(a, off) {
    const { zetasMont, z1fMont } = NTT_TABLES;
    let k = 127;
    for (let start = 0; start < N; start += 4) {
      const z = zetasMont[k--], j = off + start;
      const x0 = a[j], x2 = a[j + 2], d0 = x2 - x0 | 0, p0 = Math.imul(d0, z);
      a[j] = x0 + x2 | 0;
      a[j + 2] = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
      const x1 = a[j + 1], x3 = a[j + 3], d1 = x3 - x1 | 0, p1 = Math.imul(d1, z);
      a[j + 1] = x1 + x3 | 0;
      a[j + 3] = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
    }
    for (let len = 4; len <= 16; len <<= 2) {
      const dbl = len << 1, step = len << 2;
      for (let start = 0, kp = 128 / len - 1; start < N; start += step, kp--) {
        const kR = kp << 1, kL = kR + 1;
        const zL2 = zetasMont[kL], zR2 = zetasMont[kR], zP = zetasMont[kp];
        for (let j = off + start, end = off + start + len; j < end; j++) {
          const j1 = j + len, j2 = j + dbl, j3 = j2 + len;
          const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
          const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0, p0 = Math.imul(d0, zL2);
          const y1 = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
          const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0, p1 = Math.imul(d1, zR2);
          const y3 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
          a[j] = y0 + y2 | 0;
          const d2 = y2 - y0 | 0, p2 = Math.imul(d2, zP);
          a[j2] = p2 - Math.imul(Math.imul(p2, QINV) << 16 >> 16, Q) >> 16;
          a[j1] = y1 + y3 | 0;
          const d3 = y3 - y1 | 0, p3 = Math.imul(d3, zP);
          a[j3] = p3 - Math.imul(Math.imul(p3, QINV) << 16 >> 16, Q) >> 16;
        }
      }
    }
    const zL = zetasMont[3], zR = zetasMont[2];
    for (let j = off, end = off + 64; j < end; j++) {
      const j1 = j + 64, j2 = j + 128, j3 = j + 192;
      const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
      const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0, p0 = Math.imul(d0, zL);
      const y1 = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
      const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0, p1 = Math.imul(d1, zR);
      const y3 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
      const s0 = y0 + y2 | 0, pS0 = Math.imul(s0, F_MONT);
      a[j] = pS0 - Math.imul(Math.imul(pS0, QINV) << 16 >> 16, Q) >> 16;
      const d2 = y2 - y0 | 0, pD2 = Math.imul(d2, z1fMont);
      a[j2] = pD2 - Math.imul(Math.imul(pD2, QINV) << 16 >> 16, Q) >> 16;
      const s1 = y1 + y3 | 0, pS1 = Math.imul(s1, F_MONT);
      a[j1] = pS1 - Math.imul(Math.imul(pS1, QINV) << 16 >> 16, Q) >> 16;
      const d3 = y3 - y1 | 0, pD3 = Math.imul(d3, z1fMont);
      a[j3] = pD3 - Math.imul(Math.imul(pD3, QINV) << 16 >> 16, Q) >> 16;
    }
  }
  function pack12(out, outOff, p, pOff) {
    for (let i = 0; i < 128; i++) {
      const j = pOff + (i << 1), o = outOff + i * 3;
      const t0 = p[j], t1 = p[j + 1];
      out[o] = t0;
      out[o + 1] = t0 >> 8 | t1 << 4;
      out[o + 2] = t1 >> 4;
    }
  }
  function unpack12(out, outOff, src, srcOff) {
    for (let i = 0; i < 128; i++) {
      const j = outOff + (i << 1), o = srcOff + i * 3;
      const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];
      const d0 = (b0 | (b1 & 15) << 8) - Q, d1 = (b1 >> 4 | b2 << 4) - Q;
      out[j] = d0 + (d0 >> 31 & Q);
      out[j + 1] = d1 + (d1 >> 31 & Q);
    }
  }
  function unpack12Checked(out, outOff, src, srcOff, fn) {
    for (let i = 0; i < 128; i++) {
      const j = outOff + (i << 1), o = srcOff + i * 3;
      const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];
      const t0 = b0 | (b1 & 15) << 8, t1 = b1 >> 4 | b2 << 4;
      if (t0 >= Q || t1 >= Q)
        throw new Error(`ML-KEM.${fn}: wrong publicKey modulus`);
      out[j] = t0;
      out[j + 1] = t1;
    }
  }
  function compressPack1(out, outOff, p) {
    for (let i = 0; i < 32; i++) {
      const j = i << 3, o = outOff + i;
      const t0 = (p[j] - 833 ^ p[j] - 2497) >>> 31, t1 = (p[j + 1] - 833 ^ p[j + 1] - 2497) >>> 31, t2 = (p[j + 2] - 833 ^ p[j + 2] - 2497) >>> 31, t3 = (p[j + 3] - 833 ^ p[j + 3] - 2497) >>> 31, t4 = (p[j + 4] - 833 ^ p[j + 4] - 2497) >>> 31, t5 = (p[j + 5] - 833 ^ p[j + 5] - 2497) >>> 31, t6 = (p[j + 6] - 833 ^ p[j + 6] - 2497) >>> 31, t7 = (p[j + 7] - 833 ^ p[j + 7] - 2497) >>> 31;
      out[o] = t0 | t1 << 1 | t2 << 2 | t3 << 3 | t4 << 4 | t5 << 5 | t6 << 6 | t7 << 7;
    }
  }
  function unpackDecompress1(out, src, srcOff) {
    for (let i = 0; i < 32; i++) {
      const j = i << 3, o = srcOff + i;
      const b0 = src[o];
      out[j] = -(b0 & 1) & 1665;
      out[j + 1] = -(b0 >> 1 & 1) & 1665;
      out[j + 2] = -(b0 >> 2 & 1) & 1665;
      out[j + 3] = -(b0 >> 3 & 1) & 1665;
      out[j + 4] = -(b0 >> 4 & 1) & 1665;
      out[j + 5] = -(b0 >> 5 & 1) & 1665;
      out[j + 6] = -(b0 >> 6 & 1) & 1665;
      out[j + 7] = -(b0 >> 7) & 1665;
    }
  }
  function compressPack4(out, outOff, p) {
    for (let i = 0; i < 128; i++) {
      const j = i << 1, o = outOff + i;
      const t0 = Math.imul(p[j], 1260) + 131068 >>> 18 & 15, t1 = Math.imul(p[j + 1], 1260) + 131068 >>> 18 & 15;
      out[o] = t0 | t1 << 4;
    }
  }
  function unpackDecompress4(out, src, srcOff) {
    for (let i = 0; i < 128; i++) {
      const j = i << 1, o = srcOff + i;
      const b0 = src[o];
      out[j] = Math.imul(b0 & 15, Q) + 8 >>> 4;
      out[j + 1] = Math.imul(b0 >> 4, Q) + 8 >>> 4;
    }
  }
  function compress10(x) {
    const u = (x << 10) + 1664, q = Math.imul(u >> 7, 20158) >> 19;
    return q + (3328 - (u - Math.imul(q, Q)) >>> 31) & 1023;
  }
  function compressPack10(out, outOff, p) {
    for (let i = 0; i < 64; i++) {
      const j = i << 2, o = outOff + i * 5;
      const t0 = compress10(p[j]), t1 = compress10(p[j + 1]), t2 = compress10(p[j + 2]), t3 = compress10(p[j + 3]);
      out[o] = t0;
      out[o + 1] = t0 >> 8 | t1 << 2;
      out[o + 2] = t1 >> 6 | t2 << 4;
      out[o + 3] = t2 >> 4 | t3 << 6;
      out[o + 4] = t3 >> 2;
    }
  }
  function unpackDecompress10(out, src, srcOff) {
    for (let i = 0; i < 64; i++) {
      const j = i << 2, o = srcOff + i * 5;
      const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
      out[j] = Math.imul(b0 | (b1 & 3) << 8, Q) + 512 >>> 10;
      out[j + 1] = Math.imul(b1 >> 2 | (b2 & 15) << 6, Q) + 512 >>> 10;
      out[j + 2] = Math.imul(b2 >> 4 | (b3 & 63) << 4, Q) + 512 >>> 10;
      out[j + 3] = Math.imul(b3 >> 6 | b4 << 2, Q) + 512 >>> 10;
    }
  }
  function barrettCanon(v) {
    const q = Math.imul(v, 20159) + 33554432 >> 26;
    const r = v - Math.imul(q, Q) | 0;
    return r + (r >> 31 & Q) | 0;
  }
  function barrettLarge(v) {
    const q1 = Math.imul(v >> 14, 20159) + 2048 >> 12;
    const r1 = v - Math.imul(q1, Q) | 0;
    const q2 = Math.imul(r1, 20159) + 33554432 >> 26;
    return r1 - Math.imul(q2, Q) | 0;
  }
  function canonModQ(v) {
    const r = barrettLarge(v);
    return r + (r >> 31 & Q) | 0;
  }
  function baseMulAccum(acc, a, aOff, b, bOff) {
    const { gammasMont } = NTT_TABLES;
    for (let i = 0; i < 128; i++) {
      const i2 = i << 1;
      const a0 = a[aOff + i2];
      const a1 = a[aOff + i2 + 1];
      const b0 = b[bOff + i2];
      const b1 = b[bOff + i2 + 1];
      const p1 = Math.imul(a1, b1);
      const t1 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
      acc[i2] = acc[i2] + Math.imul(a0, b0) + Math.imul(t1, gammasMont[i]) | 0;
      acc[i2 + 1] = acc[i2 + 1] + Math.imul(a0, b1) + Math.imul(a1, b0) | 0;
    }
  }
  function precomputeBaseMulG(vec, outG, K) {
    const { gammasMont } = NTT_TABLES;
    for (let j = 0; j < K; j++) {
      const vOff = j * N;
      const gOff = j * 128;
      for (let i = 0; i < 128; i++) {
        const p = Math.imul(vec[vOff + (i << 1) + 1], gammasMont[i]);
        outG[gOff + i] = p - Math.imul(Math.imul(p, QINV) << 16 >> 16, Q) >> 16;
      }
    }
  }
  function baseMulAccumG(acc, a, b, bOff, bG, bGOff) {
    for (let i = 0; i < 128; i++) {
      const i2 = i << 1;
      const a0 = a[i2];
      const a1 = a[i2 + 1];
      const b0 = b[bOff + i2];
      const b1 = b[bOff + i2 + 1];
      acc[i2] = acc[i2] + Math.imul(a0, b0) + Math.imul(a1, bG[bGOff + i]) | 0;
      acc[i2 + 1] = acc[i2 + 1] + Math.imul(a0, b1) + Math.imul(a1, b0) | 0;
    }
  }
  function baseMulDotG(out, a, aBase, b, bG, K) {
    for (let i = 0; i < 128; i++) {
      const i2 = i << 1;
      let c0 = 0;
      let c1 = 0;
      for (let j = 0; j < K; j++) {
        const aj = aBase + j * N + i2;
        const bj = j * N + i2;
        const a0 = a[aj];
        const a1 = a[aj + 1];
        const b0 = b[bj];
        const b1 = b[bj + 1];
        c0 = c0 + Math.imul(a0, b0) + Math.imul(a1, bG[j * 128 + i]) | 0;
        c1 = c1 + Math.imul(a0, b1) + Math.imul(a1, b0) | 0;
      }
      out[i2] = barrettLarge(c0);
      out[i2 + 1] = barrettLarge(c1);
    }
  }
  function reducePolyForINTT(acc) {
    for (let i = 0; i < N; i++)
      acc[i] = barrettLarge(acc[i]);
  }
  function newSponge() {
    const b = new Uint8Array(200);
    return { b, w: new Uint32Array(b.buffer) };
  }
  function permute(s) {
    swap32IfBE(s.w);
    keccakP(s.w);
    swap32IfBE(s.w);
  }
  function hashG33(s, seed, k, out) {
    const { b } = s;
    b.fill(0);
    b.set(seed, 0);
    b[32] = k;
    b[33] = 6;
    b[71] = 128;
    permute(s);
    out.set(b.subarray(0, 64));
  }
  function hashG64(s, m, h, out) {
    const { b } = s;
    b.fill(0);
    b.set(m, 0);
    b.set(h, 32);
    b[64] = 6;
    b[71] = 128;
    permute(s);
    out.set(b.subarray(0, 64));
  }
  function sampleNTT(s, out, off, rho, x, y) {
    const { b } = s;
    b.fill(0);
    b.set(rho, 0);
    b[32] = x;
    b[33] = y;
    b[34] = 31;
    b[167] = 128;
    let j = 0;
    while (j < N) {
      permute(s);
      let i = 0;
      for (; i < 168 && j < N - 1; i += 3) {
        const b0 = b[i];
        const b1 = b[i + 1];
        const b2 = b[i + 2];
        const d1 = b0 | (b1 & 15) << 8;
        const d2 = b1 >> 4 | b2 << 4;
        out[off + j] = d1;
        j += d1 - Q >>> 31;
        out[off + j] = d2;
        j += d2 - Q >>> 31;
      }
      for (; i < 168 && j < N; i += 3) {
        const b0 = b[i];
        const b1 = b[i + 1];
        const b2 = b[i + 2];
        const d1 = b0 | (b1 & 15) << 8;
        if (d1 < Q) {
          out[off + j++] = d1;
          break;
        }
        const d2 = b1 >> 4 | b2 << 4;
        if (d2 < Q)
          out[off + j++] = d2;
      }
    }
  }
  function cbd2(out, off, buf) {
    for (let i = 0; i < 32; i++) {
      const o = i << 2, j = off + (i << 3);
      const t = buf[o] | buf[o + 1] << 8 | buf[o + 2] << 16 | buf[o + 3] << 24;
      const d = (t & 1431655765) + (t >>> 1 & 1431655765);
      out[j] = (d & 3) - (d >>> 2 & 3);
      out[j + 1] = (d >>> 4 & 3) - (d >>> 6 & 3);
      out[j + 2] = (d >>> 8 & 3) - (d >>> 10 & 3);
      out[j + 3] = (d >>> 12 & 3) - (d >>> 14 & 3);
      out[j + 4] = (d >>> 16 & 3) - (d >>> 18 & 3);
      out[j + 5] = (d >>> 20 & 3) - (d >>> 22 & 3);
      out[j + 6] = (d >>> 24 & 3) - (d >>> 26 & 3);
      out[j + 7] = (d >>> 28 & 3) - (d >>> 30 & 3);
    }
  }
  function sampleCBD2(s, out, off, seed, nonce) {
    const { b } = s;
    b.fill(0);
    b.set(seed, 0);
    b[32] = nonce;
    b[33] = 31;
    b[135] = 128;
    permute(s);
    cbd2(out, off, b);
  }
  function selectKey(cipherText, cipherText2, Khat, Kbar) {
    let diff = 0;
    for (let i = 0; i < cipherText.length; i++)
      diff |= cipherText[i] ^ cipherText2[i];
    const mask = diff - 1 >> 31 & 255;
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i++)
      out[i] = Kbar[i] ^ mask & (Khat[i] ^ Kbar[i]);
    return out;
  }
  function createKyber(params, coders) {
    const { K, ETA1, du, dv } = params;
    const { cPackU, uDecompU, cPackV, uDecompV, cbd1 } = coders;
    const dkPkeLen = 384 * K;
    const pkLen = dkPkeLen + 32;
    const skLen = 2 * dkPkeLen + 96;
    const duBytes = 32 * du;
    const dvBytes = 32 * dv;
    const ctLen = K * duBytes + dvBytes;
    const msgLen = 32;
    const seedLen = 64;
    const encryptCore = (tHat, A, rho, msg, seed, sponge) => {
      const rHat = new Int32Array(K * N);
      const rHatG = new Int32Array(K * 128);
      const tmp = new Int32Array(N);
      const polyE = new Int32Array(N);
      const polyA = A === null ? new Int32Array(N) : null;
      const buf192 = ETA1 === 3 ? new Uint8Array(192) : void 0;
      try {
        for (let i = 0; i < K; i++) {
          cbd1(sponge, rHat, i * N, seed, i, buf192);
          nttForward(rHat, i * N);
        }
        precomputeBaseMulG(rHat, rHatG, K);
        const cipherText = new Uint8Array(ctLen);
        for (let i = 0; i < K; i++) {
          if (A !== null) {
            baseMulDotG(tmp, A, i * K * N, rHat, rHatG, K);
          } else {
            tmp.fill(0);
            for (let j = 0; j < K; j++) {
              sampleNTT(sponge, polyA, 0, rho, i, j);
              baseMulAccumG(tmp, polyA, rHat, j * N, rHatG, j * 128);
            }
            reducePolyForINTT(tmp);
          }
          nttInverse(tmp, 0);
          sampleCBD2(sponge, polyE, 0, seed, K + i);
          for (let m = 0; m < N; m++)
            tmp[m] = barrettCanon(tmp[m] + polyE[m] | 0);
          cPackU(cipherText, i * duBytes, tmp);
        }
        baseMulDotG(tmp, tHat, 0, rHat, rHatG, K);
        nttInverse(tmp, 0);
        sampleCBD2(sponge, polyE, 0, seed, 2 * K);
        for (let m = 0; m < N; m++)
          tmp[m] = tmp[m] + polyE[m] | 0;
        unpackDecompress1(polyE, msg, 0);
        for (let m = 0; m < N; m++)
          tmp[m] = barrettCanon(tmp[m] + polyE[m] | 0);
        cPackV(cipherText, K * duBytes, tmp);
        return cipherText;
      } finally {
        rHat.fill(0);
        rHatG.fill(0);
        tmp.fill(0);
        polyE.fill(0);
        if (polyA !== null)
          polyA.fill(0);
        if (buf192 !== void 0)
          buf192.fill(0);
      }
    };
    const decryptCore = (cipherText, privateKey) => {
      const tmp = new Int32Array(N);
      const polyU = new Int32Array(N);
      const polyS = new Int32Array(N);
      try {
        for (let i = 0; i < K; i++) {
          uDecompU(polyU, cipherText, i * duBytes);
          nttForward(polyU, 0);
          unpack12(polyS, 0, privateKey, i * 384);
          baseMulAccum(tmp, polyS, 0, polyU, 0);
        }
        reducePolyForINTT(tmp);
        nttInverse(tmp, 0);
        uDecompV(polyU, cipherText, K * duBytes);
        for (let m = 0; m < N; m++)
          polyU[m] = barrettCanon(polyU[m] - tmp[m] | 0);
        const msg = new Uint8Array(msgLen);
        compressPack1(msg, 0, polyU);
        return msg;
      } finally {
        tmp.fill(0);
        polyU.fill(0);
        polyS.fill(0);
      }
    };
    const kemLengths = Object.freeze({
      secretKey: skLen,
      publicKey: pkLen,
      cipherText: ctLen,
      seed: seedLen,
      msg: msgLen,
      msgRand: msgLen
    });
    return Object.freeze({
      info: Object.freeze({ type: "ml-kem" }),
      lengths: kemLengths,
      keygen: (seed) => {
        const ownSeed = seed === void 0;
        const s = ownSeed ? randomBytes3(seedLen) : seed;
        const sponge = newSponge();
        const seedHash = new Uint8Array(64);
        const sHat = new Int32Array(K * N);
        const sHatG = new Int32Array(K * 128);
        const polyE = new Int32Array(N);
        const polyA = new Int32Array(N);
        const acc = new Int32Array(N);
        const buf192 = ETA1 === 3 ? new Uint8Array(192) : void 0;
        let publicKeyHash;
        try {
          abytesDoc(s, seedLen, "seed");
          hashG33(sponge, s.subarray(0, 32), K, seedHash);
          const rho = seedHash.subarray(0, 32);
          const sigma = seedHash.subarray(32, 64);
          const publicKey = new Uint8Array(pkLen);
          const secretKey = new Uint8Array(skLen);
          for (let i = 0; i < K; i++) {
            cbd1(sponge, sHat, i * N, sigma, i, buf192);
            nttForward(sHat, i * N);
            const base = i * N;
            for (let m = 0; m < N; m++)
              sHat[base + m] = barrettCanon(sHat[base + m]);
            pack12(secretKey, i * 384, sHat, base);
          }
          precomputeBaseMulG(sHat, sHatG, K);
          for (let i = 0; i < K; i++) {
            cbd1(sponge, polyE, 0, sigma, K + i, buf192);
            nttForward(polyE, 0);
            acc.fill(0);
            for (let j = 0; j < K; j++) {
              sampleNTT(sponge, polyA, 0, rho, j, i);
              baseMulAccumG(acc, polyA, sHat, j * N, sHatG, j * 128);
            }
            for (let m = 0; m < N; m++)
              acc[m] = canonModQ(acc[m] + polyE[m] | 0);
            pack12(publicKey, i * 384, acc, 0);
          }
          publicKey.set(rho, dkPkeLen);
          publicKeyHash = sha3_256(publicKey);
          secretKey.set(publicKey, dkPkeLen);
          secretKey.set(publicKeyHash, dkPkeLen + pkLen);
          secretKey.set(s.subarray(32, 64), skLen - 32);
          return { publicKey, secretKey };
        } finally {
          sponge.b.fill(0);
          seedHash.fill(0);
          sHat.fill(0);
          sHatG.fill(0);
          polyE.fill(0);
          polyA.fill(0);
          acc.fill(0);
          if (buf192 !== void 0)
            buf192.fill(0);
          if (publicKeyHash !== void 0)
            publicKeyHash.fill(0);
          if (ownSeed)
            s.fill(0);
        }
      },
      getPublicKey: (secretKey) => {
        abytesDoc(secretKey, skLen, "secretKey");
        return Uint8Array.from(secretKey.subarray(dkPkeLen, dkPkeLen + pkLen));
      },
      encapsulate: (publicKey, msg) => {
        const ownMsg = msg === void 0;
        const m = ownMsg ? randomBytes3(msgLen) : msg;
        const sponge = newSponge();
        const kr = new Uint8Array(64);
        const tHat = new Int32Array(K * N);
        try {
          publicKey = copyBytes2(abytesDoc(publicKey, pkLen, "publicKey"));
          abytesDoc(m, msgLen, "message");
          for (let i = 0; i < K; i++)
            unpack12Checked(tHat, i * N, publicKey, i * 384, "encapsulate");
          hashG64(sponge, m, sha3_256(publicKey), kr);
          const cipherText = encryptCore(tHat, null, publicKey.subarray(dkPkeLen), m, kr.subarray(32, 64), sponge);
          return {
            cipherText,
            sharedSecret: copyBytes2(kr.subarray(0, 32))
          };
        } finally {
          sponge.b.fill(0);
          kr.fill(0);
          tHat.fill(0);
          if (ownMsg)
            m.fill(0);
        }
      },
      decapsulate: (cipherText, secretKey) => {
        abytesDoc(secretKey, skLen, "secretKey");
        cipherText = copyBytes2(abytesDoc(cipherText, ctLen, "cipherText"));
        const ek = secretKey.subarray(dkPkeLen, dkPkeLen + pkLen);
        const storedHash = secretKey.subarray(dkPkeLen + pkLen, skLen - 32);
        if (!equalBytes(sha3_256(ek), storedHash))
          throw new Error("invalid secretKey: hash check failed");
        const z = secretKey.subarray(skLen - 32, skLen);
        const sponge = newSponge();
        const kr = new Uint8Array(64);
        const tHat = new Int32Array(K * N);
        let msg;
        let cipherText2;
        let Kbar;
        try {
          msg = decryptCore(cipherText, secretKey);
          hashG64(sponge, msg, storedHash, kr);
          for (let i = 0; i < K; i++)
            unpack12(tHat, i * N, ek, i * 384);
          cipherText2 = encryptCore(tHat, null, ek.subarray(dkPkeLen), msg, kr.subarray(32, 64), sponge);
          Kbar = shake256.create({ dkLen: 32 }).update(z).update(cipherText).digest();
          return selectKey(cipherText, cipherText2, kr.subarray(0, 32), Kbar);
        } finally {
          sponge.b.fill(0);
          kr.fill(0);
          tHat.fill(0);
          if (msg !== void 0)
            msg.fill(0);
          if (cipherText2 !== void 0)
            cipherText2.fill(0);
          if (Kbar !== void 0)
            Kbar.fill(0);
        }
      },
      /**
       * Experimental prototype: pre-expand a public key so repeated encapsulate/decapsulate
       * against the same key skip re-validation, H(ek), t̂ decoding and the K² SampleNTT
       * XOF expansions of Â. Only public data is cached; see {@link KEMPrepared}.
       */
      prepare: (publicKey) => {
        abytesDoc(publicKey, pkLen, "publicKey");
        const ek = copyBytes2(publicKey);
        const tHat = new Int32Array(K * N);
        for (let i = 0; i < K; i++)
          unpack12Checked(tHat, i * N, ek, i * 384, "prepare");
        const publicKeyHash = sha3_256(ek);
        const A = new Int32Array(K * K * N);
        const rho = ek.subarray(dkPkeLen);
        const prepSponge = newSponge();
        try {
          for (let i = 0; i < K; i++)
            for (let j = 0; j < K; j++)
              sampleNTT(prepSponge, A, (i * K + j) * N, rho, i, j);
        } finally {
          prepSponge.b.fill(0);
        }
        let cleaned = false;
        return Object.freeze({
          publicKey: ek,
          encapsulate: (msg) => {
            if (cleaned)
              throw new Error("ML-KEM.encapsulate: prepared key used after clean()");
            const ownMsg = msg === void 0;
            const m = ownMsg ? randomBytes3(msgLen) : msg;
            const sponge = newSponge();
            const kr = new Uint8Array(64);
            try {
              abytesDoc(m, msgLen, "message");
              hashG64(sponge, m, publicKeyHash, kr);
              const cipherText = encryptCore(tHat, A, null, m, kr.subarray(32, 64), sponge);
              return {
                cipherText,
                sharedSecret: copyBytes2(kr.subarray(0, 32))
              };
            } finally {
              sponge.b.fill(0);
              kr.fill(0);
              if (ownMsg)
                m.fill(0);
            }
          },
          decapsulate: (cipherText, secretKey) => {
            if (cleaned)
              throw new Error("ML-KEM.decapsulate: prepared key used after clean()");
            abytesDoc(secretKey, skLen, "secretKey");
            cipherText = copyBytes2(abytesDoc(cipherText, ctLen, "cipherText"));
            const ekEmbedded = secretKey.subarray(dkPkeLen, dkPkeLen + pkLen);
            const storedHash = secretKey.subarray(dkPkeLen + pkLen, skLen - 32);
            if (!equalBytes(ekEmbedded, ek) || !equalBytes(storedHash, publicKeyHash))
              throw new Error("ML-KEM.decapsulate: secretKey does not match prepared publicKey");
            const z = secretKey.subarray(skLen - 32, skLen);
            const sponge = newSponge();
            const kr = new Uint8Array(64);
            let msg;
            let cipherText2;
            let Kbar;
            try {
              msg = decryptCore(cipherText, secretKey);
              hashG64(sponge, msg, publicKeyHash, kr);
              cipherText2 = encryptCore(tHat, A, null, msg, kr.subarray(32, 64), sponge);
              Kbar = shake256.create({ dkLen: 32 }).update(z).update(cipherText).digest();
              return selectKey(cipherText, cipherText2, kr.subarray(0, 32), Kbar);
            } finally {
              sponge.b.fill(0);
              kr.fill(0);
              if (msg !== void 0)
                msg.fill(0);
              if (cipherText2 !== void 0)
                cipherText2.fill(0);
              if (Kbar !== void 0)
                Kbar.fill(0);
            }
          },
          clean: () => {
            if (!cleaned) {
              tHat.fill(0);
              A.fill(0);
              cleaned = true;
            }
          }
        });
      }
    });
  }
  var ml_kem768 = /* @__PURE__ */ (() => createKyber(PARAMS[768], {
    cPackU: compressPack10,
    uDecompU: unpackDecompress10,
    cPackV: compressPack4,
    uDecompV: unpackDecompress4,
    cbd1: sampleCBD2
  }))();

  // node_modules/@noble/post-quantum/hybrid.js
  var validateKEM = (kem, title) => {
    const k = aobject3(kem, title);
    aobject3(k.lengths, `${title}.lengths`);
    afunction(k.keygen, `${title}.keygen`);
    afunction(k.getPublicKey, `${title}.getPublicKey`);
    afunction(k.encapsulate, `${title}.encapsulate`);
    afunction(k.decapsulate, `${title}.decapsulate`);
    return k;
  };
  function ecKeygen(curve, allowZeroKey = false) {
    const c = aobject3(curve, "curve");
    aobject3(c.lengths, "curve.lengths");
    afunction(c.keygen, "curve.keygen");
    afunction(c.getPublicKey, "curve.getPublicKey");
    abool2(allowZeroKey, "allowZeroKey");
    const lengths = curve.lengths;
    let keygen = curve.keygen;
    if (allowZeroKey) {
      if (!("getSharedSecret" in curve && "sign" in curve && "verify" in curve))
        throw new Error("allowZeroKey requires a Weierstrass curve");
      const wCurve = curve;
      const Fn = wCurve.Point.Fn;
      keygen = (seed = randomBytes3(lengths.seed)) => {
        abytes(seed, lengths.seed, "seed");
        const seedScalar = Fn.isLE ? bytesToNumberLE(seed) : bytesToNumberBE(seed);
        const secretKey = Fn.toBytes(Fn.create(seedScalar));
        return {
          secretKey,
          publicKey: curve.getPublicKey(secretKey)
        };
      };
    }
    return {
      lengths: { secretKey: lengths.secretKey, publicKey: lengths.publicKey, seed: lengths.seed },
      keygen: (seed) => {
        const keys = keygen(seed);
        const aliasesSeed = seed !== void 0 && keys.secretKey.buffer === seed.buffer;
        return {
          secretKey: aliasesSeed ? copyBytes2(keys.secretKey) : keys.secretKey,
          publicKey: keys.publicKey
        };
      },
      getPublicKey: (secretKey) => curve.getPublicKey(secretKey)
    };
  }
  function _ecdhKem(curve, allowZeroKey = false) {
    const kg = ecKeygen(curve, allowZeroKey);
    if (!curve.getSharedSecret)
      throw new Error("wrong curve");
    const hasPrefix = Object.prototype.hasOwnProperty.call(curve.lengths, "publicKeyHasPrefix") && curve.lengths.publicKeyHasPrefix === true;
    const decapsulate = (cipherText, secretKey) => {
      const res = curve.getSharedSecret(secretKey, cipherText);
      return hasPrefix ? res.subarray(1) : res;
    };
    return {
      lengths: { ...kg.lengths, msg: kg.lengths.seed, cipherText: kg.lengths.publicKey },
      keygen: kg.keygen,
      getPublicKey: kg.getPublicKey,
      encapsulate(publicKey, rand = randomBytes3(curve.lengths.seed)) {
        const seed = copyBytes2(rand);
        let ek = void 0;
        try {
          ek = kg.keygen(seed).secretKey;
          const sharedSecret = decapsulate(publicKey, ek);
          const cipherText = curve.getPublicKey(ek);
          return { sharedSecret, cipherText };
        } finally {
          cleanBytes(seed);
          if (ek)
            cleanBytes(ek);
        }
      },
      decapsulate
    };
  }
  function positiveLength(value, title) {
    const length = anumber(value, title);
    if (length === 0)
      throw new RangeError(`"${title}" expected integer greater than 0, got 0`);
    return length;
  }
  function splitLengths(lst, name) {
    const coder = splitCoder(name, ...lst.map((i) => {
      if (typeof i.lengths[name] !== "number")
        throw new Error("wrong length: " + name);
      return positiveLength(i.lengths[name], name);
    }));
    positiveLength(coder.bytesLen, name);
    return coder;
  }
  function expandSeedXof(xof) {
    return (seed, seedLen) => xof(seed, {
      dkLen: anumber(seedLen, "seedLen")
    });
  }
  function combineKeys(realSeedLen, expandSeed_, ...ck_) {
    const expandSeed = expandSeed_;
    const ck = ck_;
    const seedCoder = splitLengths(ck, "seed");
    const pkCoder = splitLengths(ck, "publicKey");
    const rootSeedLen = positiveLength(realSeedLen === void 0 ? seedCoder.bytesLen : realSeedLen, "realSeedLen");
    function expandDecapsulationKey(seed) {
      abytes(seed, rootSeedLen);
      const expandedRaw = expandSeed(seed, seedCoder.bytesLen);
      const expandedSeed = expandedRaw.buffer === seed.buffer ? copyBytes2(expandedRaw) : expandedRaw;
      const expanded = [];
      const keySecret = [];
      const secretKey = [];
      const publicKey = [];
      let ok = false;
      try {
        for (const part of seedCoder.decode(expandedSeed))
          expanded.push(copyBytes2(part));
        for (let i = 0; i < ck.length; i++) {
          const keys = ck[i].keygen(expanded[i]);
          keySecret.push(keys.secretKey);
          secretKey.push(copyBytes2(keys.secretKey));
          publicKey.push(keys.publicKey);
        }
        ok = true;
        return { secretKey, publicKey };
      } finally {
        cleanBytes(expandedSeed, expanded, keySecret);
        if (!ok)
          cleanBytes(secretKey);
      }
    }
    const keygen = (seed) => {
      const root = seed === void 0 ? randomBytes3(rootSeedLen) : copyBytes2(seed);
      let res;
      try {
        const { publicKey: pk, secretKey } = expandDecapsulationKey(root);
        try {
          res = {
            secretKey: root,
            publicKey: pkCoder.encode(pk)
          };
        } finally {
          cleanBytes(pk, secretKey);
        }
        return res;
      } finally {
        if (!res)
          cleanBytes(root);
      }
    };
    return {
      info: { lengths: { seed: rootSeedLen, publicKey: pkCoder.bytesLen, secretKey: rootSeedLen } },
      // Composite secret keys are root seeds, so public-key derivation reruns key expansion from
      // that seed instead of decoding a packed child-secret-key structure.
      getPublicKey: (secretKey) => {
        abytes(secretKey, rootSeedLen, "secretKey");
        const keys = keygen(secretKey);
        cleanBytes(keys.secretKey);
        return keys.publicKey;
      },
      keygen,
      expandDecapsulationKey,
      realSeedLen: rootSeedLen
    };
  }
  function combineKEMS(realSeedLen, realMsgLen, expandSeed, combiner, ...kems) {
    if (realSeedLen !== void 0)
      positiveLength(realSeedLen, "realSeedLen");
    if (realMsgLen !== void 0)
      positiveLength(realMsgLen, "realMsgLen");
    if (typeof expandSeed !== "function")
      throw new TypeError('"expandSeed" expected function, got type=' + typeof expandSeed);
    if (typeof combiner !== "function")
      throw new TypeError('"combiner" expected function, got type=' + typeof combiner);
    const rawCombiner = combiner;
    const rawKems = kems;
    if (rawKems.length === 0)
      throw new RangeError("combineKEMS requires at least one KEM");
    for (let i = 0; i < rawKems.length; i++)
      validateKEM(rawKems[i], `kems[${i}]`);
    const keys = combineKeys(realSeedLen, expandSeed, ...rawKems);
    const ctCoder = splitLengths(rawKems, "cipherText");
    const pkCoder = splitLengths(rawKems, "publicKey");
    const msgCoder = splitLengths(rawKems, "msg");
    const sharedSecretLen = positiveLength(realMsgLen === void 0 ? msgCoder.bytesLen : realMsgLen, "realMsgLen");
    const lengths = Object.freeze({
      ...keys.info.lengths,
      msg: sharedSecretLen,
      msgRand: msgCoder.bytesLen,
      cipherText: ctCoder.bytesLen
    });
    const combine = (publicKeys, cipherTexts, sharedSecrets) => {
      const combined = rawCombiner(publicKeys, cipherTexts, sharedSecrets);
      try {
        return copyBytes2(abytes(combined, sharedSecretLen, "sharedSecret"));
      } catch (error) {
        if (isBytes(combined)) {
          const overlaps = (value) => combined.buffer === value.buffer && combined.byteOffset < value.byteOffset + value.byteLength && value.byteOffset < combined.byteOffset + combined.byteLength;
          const aliasesPublicInput = publicKeys.some(overlaps) || cipherTexts.some(overlaps);
          if (!aliasesPublicInput)
            cleanBytes(combined);
        }
        throw error;
      }
    };
    return Object.freeze({
      lengths,
      getPublicKey: keys.getPublicKey,
      keygen: keys.keygen,
      encapsulate(pk, randomness = randomBytes3(msgCoder.bytesLen)) {
        const pks = pkCoder.decode(pk);
        const rand = msgCoder.decode(randomness);
        const sharedSecret = [];
        const cipherText = [];
        try {
          for (let i = 0; i < rawKems.length; i++) {
            const enc = rawKems[i].encapsulate(pks[i], rand[i]);
            sharedSecret.push(enc.sharedSecret);
            cipherText.push(enc.cipherText);
          }
          const encodedCipherText = ctCoder.encode(cipherText);
          return {
            // Detach the combiner result before cleanup: a caller-provided combiner may alias one of
            // the child sharedSecret buffers, and those child buffers are zeroized immediately below.
            sharedSecret: combine(pks, cipherText, sharedSecret),
            cipherText: encodedCipherText
          };
        } finally {
          cleanBytes(sharedSecret, cipherText);
        }
      },
      decapsulate(ct, seed) {
        const cts = ctCoder.decode(ct);
        const { publicKey, secretKey } = keys.expandDecapsulationKey(seed);
        const sharedSecret = [];
        try {
          for (let i = 0; i < rawKems.length; i++)
            sharedSecret.push(rawKems[i].decapsulate(cts[i], secretKey[i]));
          return combine(publicKey, cts, sharedSecret);
        } finally {
          cleanBytes(secretKey, sharedSecret);
        }
      }
    });
  }
  var x25519kem = /* @__PURE__ */ _ecdhKem(x25519);
  var ml_kem768_x25519 = /* @__PURE__ */ (() => combineKEMS(
    32,
    32,
    expandSeedXof(shake256),
    // Awesome label, so much escaping hell in a single line.
    (pk, ct, ss) => sha3_256(concatBytes2(ss[0], ss[1], ct[1], pk[1], asciiToBytes("\\.//^\\"))),
    ml_kem768,
    x25519kem
  ))();

  // crypto.mjs
  var FRAME_VERSION_V1 = 1;
  var KEM_ID_MLKEM768_X25519 = 25722;
  var KDF_ID_HKDF_SHA384 = 2;
  var AEAD_ID_AES256_GCM = 2;
  var SEED_SIZE = 32;
  var PUBLIC_KEY_SIZE = 1216;
  var ENC_SIZE = 1120;
  var KEY_ID_SIZE = 16;
  var HEADER_SIZE = 23;
  var DEK_SIZE = 32;
  var GCM_NONCE_SIZE = 12;
  var GCM_TAG_SIZE = 16;
  var CIPHERTEXT_32_SIZE = DEK_SIZE + GCM_TAG_SIZE;
  var FRAME_32_SIZE = HEADER_SIZE + ENC_SIZE + CIPHERTEXT_32_SIZE;
  var DIGEST_SIZE = 32;
  var ID_SIZE = 16;
  var CHALLENGE_SIZE = 32;
  var SIGNATURE_SIZE = 64;
  var MAX_GRANT_PLAINTEXT_BYTES = 32 * 1024;
  var MAX_SEALED_GRANT_BLOB_BYTES = 48 * 1024;
  var MAX_SIGNER_ID_BYTES = 128;
  var PURPOSE_OWNER_DEK = "owner-dek";
  var PURPOSE_GUEST_USE = "guest-use";
  var DOMAIN_HPKE_INFO_V1 = "workit/hpke/v1";
  var DOMAIN_HPKE_AAD_V1 = "workit/hpke-aad/v1";
  var DOMAIN_SEALED_V1 = "workit/sealed/v1";
  var DOMAIN_RECEIPT_V1 = "workit/receipt/v1";
  var DOMAIN_OFFER_V1 = "workit/offer/v1";
  var HPKE_V1_PREFIX = asciiBytes("HPKE-v1");
  var HPKE_SUITE_ID = new Uint8Array([
    72,
    80,
    75,
    69,
    // "HPKE"
    100,
    122,
    // KEM 0x647a (MLKEM768-X25519)
    0,
    2,
    // KDF 0x0002 (HKDF-SHA384)
    0,
    2
    // AEAD 0x0002 (AES-256-GCM)
  ]);
  var HKDF_SHA384_NH = 48;
  var ZERO_SALT_48 = new Uint8Array(HKDF_SHA384_NH);
  var EMPTY_BYTES = new Uint8Array(0);
  var TEXT_ENCODER = new TextEncoder();
  var TEXT_DECODER = new TextDecoder("utf-8", { fatal: true });
  function getSubtle() {
    const subtle = globalThis.crypto && globalThis.crypto.subtle;
    if (!subtle) {
      throw new Error("Web Crypto SubtleCrypto is unavailable");
    }
    return subtle;
  }
  function randomBytes4(len) {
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
  function asciiBytes(str) {
    if (typeof str !== "string") {
      throw new TypeError("expected ASCII string");
    }
    const out = new Uint8Array(str.length);
    for (let i = 0; i < str.length; i += 1) {
      const code = str.charCodeAt(i);
      if (code > 127) {
        throw new RangeError("non-ASCII character in label");
      }
      out[i] = code;
    }
    return out;
  }
  function utf8Bytes(str) {
    if (typeof str !== "string") {
      throw new TypeError("expected UTF-8 string");
    }
    return TEXT_ENCODER.encode(str);
  }
  function decodeStrictUTF8(bytes) {
    return TEXT_DECODER.decode(bytes);
  }
  function concatBytes3(...arrays) {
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
  function constantTimeEqual(a, b) {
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
  function isAllZero(bytes) {
    let acc = 0;
    for (let i = 0; i < bytes.length; i += 1) {
      acc |= bytes[i];
    }
    return acc === 0;
  }
  function wipeBytes(buf) {
    if (buf instanceof Uint8Array) {
      buf.fill(0);
    }
  }
  function sha256Digest(bytes) {
    return sha256(bytes);
  }
  function encodeUint16BE(val) {
    if (!Number.isInteger(val) || val < 0 || val > 65535) {
      throw new RangeError("uint16 out of range");
    }
    const out = new Uint8Array(2);
    out[0] = val >>> 8 & 255;
    out[1] = val & 255;
    return out;
  }
  function encodeUint32BE(val) {
    if (!Number.isInteger(val) || val < 0 || val > 4294967295) {
      throw new RangeError("uint32 out of range");
    }
    const out = new Uint8Array(4);
    const view = new DataView(out.buffer);
    view.setUint32(0, val, false);
    return out;
  }
  function encodeUint64BE(val) {
    const big = typeof val === "bigint" ? val : BigInt(val);
    if (big < 0n || big > 0xffffffffffffffffn) {
      throw new RangeError("uint64 out of range");
    }
    const out = new Uint8Array(8);
    const view = new DataView(out.buffer);
    view.setBigUint64(0, big, false);
    return out;
  }
  function decodeUint64BE(bytes) {
    if (!(bytes instanceof Uint8Array) || bytes.length !== 8) {
      throw new RangeError("uint64 field must be 8 bytes");
    }
    const view = new DataView(bytes.buffer, bytes.byteOffset, 8);
    return view.getBigUint64(0, false);
  }
  function encodeFields(...fields) {
    let total = 0;
    for (const field of fields) {
      if (!(field instanceof Uint8Array)) {
        throw new TypeError("encodeFields expects Uint8Array fields");
      }
      if (field.length > 4294967295) {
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
  function decodeExactFields(data, count) {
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
  function encodeStringList(items) {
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
  function decodeStringList(data, allowEmpty) {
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
  function encodeResourceConstraints(constraints) {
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
  function generateXWingKeyPair() {
    const seed = randomBytes4(SEED_SIZE);
    const kp = ml_kem768_x25519.keygen(seed);
    return {
      seed,
      publicKey: new Uint8Array(kp.publicKey)
    };
  }
  function deriveXWingPublicKey(seed32) {
    if (!(seed32 instanceof Uint8Array) || seed32.length !== SEED_SIZE) {
      throw new RangeError("X-Wing seed must be 32 bytes");
    }
    const kp = ml_kem768_x25519.keygen(seed32);
    return new Uint8Array(kp.publicKey);
  }
  function verifyXWingPublicKey(seed32, expectedPub1216) {
    if (!(expectedPub1216 instanceof Uint8Array) || expectedPub1216.length !== PUBLIC_KEY_SIZE) {
      return false;
    }
    const derived = deriveXWingPublicKey(seed32);
    const ok = constantTimeEqual(derived, expectedPub1216);
    wipeBytes(derived);
    return ok;
  }
  function buildFrameHeader(recipientPub1216) {
    if (!(recipientPub1216 instanceof Uint8Array) || recipientPub1216.length !== PUBLIC_KEY_SIZE) {
      throw new RangeError("recipient public key must be 1216 bytes");
    }
    const digest = sha256Digest(recipientPub1216);
    const header = new Uint8Array(HEADER_SIZE);
    header[0] = FRAME_VERSION_V1;
    header[1] = KEM_ID_MLKEM768_X25519 >>> 8 & 255;
    header[2] = KEM_ID_MLKEM768_X25519 & 255;
    header[3] = KDF_ID_HKDF_SHA384 >>> 8 & 255;
    header[4] = KDF_ID_HKDF_SHA384 & 255;
    header[5] = AEAD_ID_AES256_GCM >>> 8 & 255;
    header[6] = AEAD_ID_AES256_GCM & 255;
    header.set(digest.subarray(0, KEY_ID_SIZE), 7);
    return header;
  }
  function inspectFrameHeader(frame) {
    if (!(frame instanceof Uint8Array) || frame.length !== FRAME_32_SIZE) {
      throw new Error("invalid HPKE frame length");
    }
    const version = frame[0];
    if (version !== FRAME_VERSION_V1) {
      throw new Error("unsupported HPKE frame version");
    }
    const kemId = frame[1] << 8 | frame[2];
    const kdfId = frame[3] << 8 | frame[4];
    const aeadId = frame[5] << 8 | frame[6];
    if (kemId !== KEM_ID_MLKEM768_X25519 || kdfId !== KDF_ID_HKDF_SHA384 || aeadId !== AEAD_ID_AES256_GCM) {
      throw new Error("unsupported HPKE ciphersuite");
    }
    return {
      version,
      kemId,
      kdfId,
      aeadId,
      keyId: frame.subarray(7, HEADER_SIZE)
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
      ["sign"]
    );
    const sig = await subtle.sign("HMAC", cryptoKey, data);
    return new Uint8Array(sig);
  }
  async function hpkeLabeledExtract(salt, label, ikm) {
    const labeledIkm = concatBytes3(HPKE_V1_PREFIX, HPKE_SUITE_ID, asciiBytes(label), ikm);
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
    const labeledInfo = concatBytes3(encodeUint16BE(length), HPKE_V1_PREFIX, HPKE_SUITE_ID, asciiBytes(label), info);
    const n = Math.ceil(length / HKDF_SHA384_NH);
    const okm = new Uint8Array(n * HKDF_SHA384_NH);
    let prev = EMPTY_BYTES;
    try {
      for (let i = 1; i <= n; i += 1) {
        const input = concatBytes3(prev, labeledInfo, new Uint8Array([i]));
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
    const ksContext = concatBytes3(new Uint8Array([0]), pskIdHash, infoHash);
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
        ["encrypt", "decrypt"]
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
  async function sealKey32(recipientPub1216, key32, purpose, contextBytes) {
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
        key32
      );
      const ct = new Uint8Array(ctBuf);
      if (ct.length !== CIPHERTEXT_32_SIZE) {
        throw new Error("unexpected HPKE ciphertext length");
      }
      return concatBytes3(header, enc, ct);
    } finally {
      wipeBytes(sharedBytes);
      if (baseNonce) {
        wipeBytes(baseNonce);
      }
    }
  }
  async function openKey32(seed32, frame, purpose, contextBytes) {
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
        ct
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
  function parseGrantBinding(data) {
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
      expiresAt
    };
  }
  function marshalGrantBinding(binding) {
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
      encodeUint64BE(binding.expiresAt)
    );
  }
  function parseSealedBlob(blob) {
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
      bindingDigest
    };
  }
  async function openGrantDEK(seed32, blob, expectedOwnerPub1216) {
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
      outerB: parsed.outerB
    };
  }
  function marshalOperationProposal(q) {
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
      q.requestHash
    );
  }
  function marshalGuestOfferTranscript(t) {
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
      encodeUint64BE(t.offerExpiry)
    );
  }
  async function sealGuestUse(guestPub1216, dek32, transcriptBytes) {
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
  function verifyReceipt(trustSet, signerIdBytes, signatureBytes, blobBytes) {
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
  function verifyOffer(trustSet, signerIdBytes, signatureBytes, transcriptBytes) {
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

  // wrap.mjs
  var wrap_exports = {};
  __export(wrap_exports, {
    PRF_INPUT_SIZE: () => PRF_INPUT_SIZE,
    RECOVERY_CODE_BYTES: () => RECOVERY_CODE_BYTES,
    RECOVERY_CODE_CHARS: () => RECOVERY_CODE_CHARS,
    SALT_SIZE: () => SALT_SIZE,
    VMK_SIZE: () => VMK_SIZE,
    WRAPPED_KEY_SIZE: () => WRAPPED_KEY_SIZE,
    buildVMKWrapContextX: () => buildVMKWrapContextX,
    buildVaultContextV: () => buildVaultContextV,
    buildVaultSeedContextY: () => buildVaultSeedContextY,
    decodeRecoveryCode: () => decodeRecoveryCode,
    encodeRecoveryCode: () => encodeRecoveryCode,
    formatRecoveryCode: () => formatRecoveryCode,
    generateRecoveryCode: () => generateRecoveryCode,
    unwrapSeedAndVerify: () => unwrapSeedAndVerify,
    unwrapVMK: () => unwrapVMK,
    wrapSeed: () => wrapSeed,
    wrapVMK: () => wrapVMK
  });
  var VMK_SIZE = 32;
  var SALT_SIZE = 32;
  var PRF_INPUT_SIZE = 32;
  var WRAPPED_KEY_SIZE = GCM_NONCE_SIZE + VMK_SIZE + GCM_TAG_SIZE;
  var RECOVERY_CODE_BYTES = 32;
  var RECOVERY_CODE_CHARS = 52;
  var DOMAIN_VMK_WRAP_V1 = "workit/vmk-wrap/v1";
  var DOMAIN_VAULT_SEED_V1 = "workit/vault-seed/v1";
  var EMPTY_BYTES2 = new Uint8Array(0);
  var BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  function getSubtle2() {
    const subtle = globalThis.crypto && globalThis.crypto.subtle;
    if (!subtle) {
      throw new Error("Web Crypto SubtleCrypto is unavailable");
    }
    return subtle;
  }
  function buildVaultContextV(params) {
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
      pubDigest
    );
  }
  function buildVMKWrapContextX(vBytes, slot) {
    if (!(vBytes instanceof Uint8Array) || vBytes.length === 0) {
      throw new TypeError("vault context V is required");
    }
    if (!slot || slot.kind !== "passkey" && slot.kind !== "recovery") {
      throw new Error("slot kind must be passkey or recovery");
    }
    if (!(slot.slotId instanceof Uint8Array) || slot.slotId.length === 0) {
      throw new Error("slotId must be non-empty bytes");
    }
    if (!(slot.salt instanceof Uint8Array) || slot.salt.length !== SALT_SIZE) {
      throw new RangeError("salt must be 32 bytes");
    }
    let inputBytes = EMPTY_BYTES2;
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
      slot.salt
    );
  }
  function buildVaultSeedContextY(vBytes, seedSalt32) {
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
    const subtle = getSubtle2();
    const baseKey = await subtle.importKey("raw", ikm32, "HKDF", false, ["deriveKey"]);
    return subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-384",
        salt: salt32,
        info: infoBytes
      },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      usages
    );
  }
  async function wrapVMK(vBytes, slot, ikm32, vmk32) {
    if (!(vmk32 instanceof Uint8Array) || vmk32.length !== VMK_SIZE) {
      throw new RangeError("VMK must be 32 bytes");
    }
    const xBytes = buildVMKWrapContextX(vBytes, slot);
    const kek = await deriveNonExtractableAES256GCMKey(ikm32, slot.salt, xBytes, ["encrypt"]);
    const nonce = randomBytes4(GCM_NONCE_SIZE);
    const subtle = getSubtle2();
    const ctBuf = await subtle.encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: xBytes, tagLength: 128 },
      kek,
      vmk32
    );
    const ct = new Uint8Array(ctBuf);
    const wrapped = concatBytes3(nonce, ct);
    if (wrapped.length !== WRAPPED_KEY_SIZE) {
      throw new Error("unexpected wrapped VMK length");
    }
    return wrapped;
  }
  async function unwrapVMK(vBytes, slot, ikm32) {
    if (!slot || !(slot.wrappedVMK instanceof Uint8Array) || slot.wrappedVMK.length !== WRAPPED_KEY_SIZE) {
      throw new RangeError("wrappedVMK must be 60 bytes");
    }
    const xBytes = buildVMKWrapContextX(vBytes, slot);
    const kek = await deriveNonExtractableAES256GCMKey(ikm32, slot.salt, xBytes, ["decrypt"]);
    const nonce = slot.wrappedVMK.subarray(0, GCM_NONCE_SIZE);
    const ct = slot.wrappedVMK.subarray(GCM_NONCE_SIZE);
    const subtle = getSubtle2();
    const ptBuf = await subtle.decrypt(
      { name: "AES-GCM", iv: nonce, additionalData: xBytes, tagLength: 128 },
      kek,
      ct
    );
    const vmk = new Uint8Array(ptBuf);
    if (vmk.length !== VMK_SIZE) {
      wipeBytes(vmk);
      throw new Error("unexpected unwrapped VMK length");
    }
    return vmk;
  }
  async function wrapSeed(vBytes, seedSalt32, vmk32, seed32) {
    if (!(seed32 instanceof Uint8Array) || seed32.length !== SEED_SIZE) {
      throw new RangeError("seed must be 32 bytes");
    }
    const yBytes = buildVaultSeedContextY(vBytes, seedSalt32);
    const skk = await deriveNonExtractableAES256GCMKey(vmk32, seedSalt32, yBytes, ["encrypt"]);
    const nonce = randomBytes4(GCM_NONCE_SIZE);
    const subtle = getSubtle2();
    const ctBuf = await subtle.encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: yBytes, tagLength: 128 },
      skk,
      seed32
    );
    const ct = new Uint8Array(ctBuf);
    const wrapped = concatBytes3(nonce, ct);
    if (wrapped.length !== WRAPPED_KEY_SIZE) {
      throw new Error("unexpected wrapped seed length");
    }
    return wrapped;
  }
  async function unwrapSeedAndVerify(vBytes, seedSalt32, wrappedSeed60, vmk32, expectedPublicKey1216) {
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
    const subtle = getSubtle2();
    const ptBuf = await subtle.decrypt(
      { name: "AES-GCM", iv: nonce, additionalData: yBytes, tagLength: 128 },
      skk,
      ct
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
  function encodeRecoveryCode(bytes32) {
    if (!(bytes32 instanceof Uint8Array) || bytes32.length !== RECOVERY_CODE_BYTES) {
      throw new RangeError("recovery bytes must be 32 bytes");
    }
    let bits = 0;
    let value = 0;
    let out = "";
    for (let i = 0; i < bytes32.length; i += 1) {
      value = value << 8 | bytes32[i];
      bits += 8;
      while (bits >= 5) {
        bits -= 5;
        out += BASE32_ALPHABET[value >>> bits & 31];
      }
    }
    if (bits > 0) {
      out += BASE32_ALPHABET[value << 5 - bits & 31];
    }
    if (out.length !== RECOVERY_CODE_CHARS) {
      throw new Error("unexpected recovery code length");
    }
    return out;
  }
  function formatRecoveryCode(canonical52) {
    if (typeof canonical52 !== "string" || canonical52.length !== RECOVERY_CODE_CHARS) {
      throw new TypeError("expected 52-character canonical recovery code");
    }
    const groups = [];
    for (let i = 0; i < RECOVERY_CODE_CHARS; i += 4) {
      groups.push(canonical52.slice(i, i + 4));
    }
    return groups.join("-");
  }
  function decodeRecoveryCode(input) {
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
      value = value << 5 | chVal;
      bits += 5;
      if (bits >= 8) {
        bits -= 8;
        if (idx >= RECOVERY_CODE_BYTES) {
          wipeBytes(out);
          throw new Error("recovery code overflow");
        }
        out[idx] = value >>> bits & 255;
        idx += 1;
      }
    }
    if (idx !== RECOVERY_CODE_BYTES) {
      wipeBytes(out);
      throw new Error("recovery code decoded to unexpected byte length");
    }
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
  function generateRecoveryCode() {
    const bytes = randomBytes4(RECOVERY_CODE_BYTES);
    const canonical = encodeRecoveryCode(bytes);
    return {
      bytes,
      canonical,
      grouped: formatRecoveryCode(canonical)
    };
  }

  // prf.mjs
  var prf_exports = {};
  __export(prf_exports, {
    PRFUnsupportedError: () => PRFUnsupportedError,
    PRF_OUTPUT_SIZE: () => PRF_OUTPUT_SIZE,
    buildMultiCredentialPRFOptions: () => buildMultiCredentialPRFOptions,
    buildSingleCredentialPRFOptions: () => buildSingleCredentialPRFOptions,
    extractPRFFirst32: () => extractPRFFirst32
  });
  var PRF_OUTPUT_SIZE = 32;
  var PRFUnsupportedError = class extends Error {
    constructor(message) {
      super(
        message || "This passkey or browser did not return a 32-byte WebAuthn PRF output. Your vault remains locked with no silent downgrade. Try another enrolled passkey or device, use your 52-character recovery code, or connect using Tier 1A CLI client custody."
      );
      this.name = "PRFUnsupportedError";
      this.code = "prf_unsupported";
    }
  };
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
  function buildSingleCredentialPRFOptions(params) {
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
      id: params.credentialId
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
            first: params.prfInput
          }
        }
      }
    };
  }
  function buildMultiCredentialPRFOptions(params) {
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
    const evalByCredential = /* @__PURE__ */ Object.create(null);
    for (const slot of params.slots) {
      if (!slot || typeof slot.credentialIdB64Url !== "string" || slot.credentialIdB64Url.length === 0 || !(slot.credentialId instanceof Uint8Array) || slot.credentialId.length === 0 || !(slot.prfInput instanceof Uint8Array) || slot.prfInput.length !== PRF_INPUT_SIZE) {
        throw new TypeError("invalid passkey slot for evalByCredential");
      }
      const descriptor = {
        type: "public-key",
        id: slot.credentialId
      };
      if (Array.isArray(slot.transports) && slot.transports.length > 0) {
        descriptor.transports = slot.transports.slice();
      }
      allowCredentials.push(descriptor);
      evalByCredential[slot.credentialIdB64Url] = {
        first: slot.prfInput
      };
    }
    return {
      challenge: params.challenge,
      rpId: params.rpId,
      userVerification: "required",
      allowCredentials,
      extensions: {
        prf: {
          evalByCredential
        }
      }
    };
  }
  function extractPRFFirst32(assertion) {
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
        "WebAuthn PRF returned an invalid output length (expected 32 bytes). Your vault remains locked with no silent downgrade."
      );
    }
    return copied;
  }

  // shell.js
  var shell_exports = {};
  __export(shell_exports, {
    IDLE_TIMEOUT_MS: () => IDLE_TIMEOUT_MS,
    buildVerifyPayload: () => buildVerifyPayload,
    createVaultShell: () => createVaultShell,
    decodeBase64URL: () => decodeBase64URL,
    encodeBase64URL: () => encodeBase64URL
  });
  var IDLE_TIMEOUT_MS = 12e4;
  var ALLOWED_VERIFY_KEYS = Object.freeze([
    "challenge_id",
    "raw_id",
    "client_data_json",
    "authenticator_data",
    "signature",
    "user_handle"
  ]);
  var SENSITIVE_TEXT_ELEMENT_IDS = Object.freeze([
    "vault-subject",
    "vault-meta",
    "vault-permit",
    "vault-recovery-display",
    "vault-recovery-print-view",
    "vault-grants-list",
    "vault-slots-list",
    "vault-exec-output",
    "vault-guidance",
    "vault-error",
    "lease-proposal-summary",
    "lease-active-list"
  ]);
  var SENSITIVE_INPUT_IDS = Object.freeze([
    "vault-recovery-input",
    "vault-recovery-confirm",
    "vault-reset-confirm-text",
    "vault-exec-args-input",
    "lease-pairing-ref-input"
  ]);
  var SENSITIVE_CHECKBOX_IDS = Object.freeze([
    "vault-remove-slot-confirm",
    "vault-reset-confirm-check",
    "vault-delete-grant-confirm",
    "vault-exec-approve-check",
    "lease-approve-confirm"
  ]);
  var SENSITIVE_SELECT_IDS = Object.freeze([
    "vault-create-cred-select",
    "vault-recovery-cred-select",
    "vault-add-slot-select",
    "vault-remove-slot-select",
    "vault-reset-cred-select",
    "vault-grant-select",
    "lease-revoke-select"
  ]);
  function toUint8Array(input) {
    if (input instanceof Uint8Array) {
      return input;
    }
    if (input instanceof ArrayBuffer) {
      return new Uint8Array(input);
    }
    if (ArrayBuffer.isView(input)) {
      return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    }
    throw new TypeError("expected ArrayBuffer or Uint8Array");
  }
  function encodeBase64URL(input) {
    const bytes = toUint8Array(input);
    let binary = "";
    for (let i = 0; i < bytes.length; i += 1) {
      binary += String.fromCharCode(bytes[i]);
    }
    let std;
    if (typeof btoa === "function") {
      std = btoa(binary);
    } else if (typeof Buffer !== "undefined") {
      std = Buffer.from(bytes).toString("base64");
    } else {
      throw new Error("base64 encoder unavailable");
    }
    return std.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }
  function decodeBase64URL(encoded) {
    if (typeof encoded !== "string" || encoded.length === 0) {
      throw new TypeError("base64url input must be a non-empty string");
    }
    if (!/^[A-Za-z0-9_-]+$/.test(encoded)) {
      throw new TypeError("non-canonical base64url input");
    }
    const padLen = (4 - encoded.length % 4) % 4;
    const std = encoded.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
    let out;
    if (typeof atob === "function") {
      const bin = atob(std);
      out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i += 1) {
        out[i] = bin.charCodeAt(i);
      }
    } else if (typeof Buffer !== "undefined") {
      const buf = Buffer.from(std, "base64");
      out = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    } else {
      throw new Error("base64 decoder unavailable");
    }
    if (encodeBase64URL(out) !== encoded) {
      throw new TypeError("non-canonical base64url encoding");
    }
    return out;
  }
  function buildVerifyPayload(challengeId, assertion) {
    if (typeof challengeId !== "string" || challengeId.length === 0) {
      throw new TypeError("challenge_id is required");
    }
    if (!assertion || typeof assertion !== "object" || !assertion.response) {
      throw new TypeError("valid WebAuthn assertion is required");
    }
    const resp = assertion.response;
    const payload = /* @__PURE__ */ Object.create(null);
    payload.challenge_id = challengeId;
    payload.raw_id = encodeBase64URL(assertion.rawId);
    payload.client_data_json = encodeBase64URL(resp.clientDataJSON);
    payload.authenticator_data = encodeBase64URL(resp.authenticatorData);
    payload.signature = encodeBase64URL(resp.signature);
    if (resp.userHandle !== null && resp.userHandle !== void 0) {
      const handleBytes = toUint8Array(resp.userHandle);
      if (handleBytes.length > 0) {
        payload.user_handle = encodeBase64URL(handleBytes);
      }
    }
    for (const key of Object.keys(payload)) {
      if (!ALLOWED_VERIFY_KEYS.includes(key)) {
        throw new Error("unexpected verify payload key: " + key);
      }
    }
    return payload;
  }
  function createVaultShell(env) {
    const doc = env.document;
    const win = env.window;
    const fetchFn = env.fetch;
    const nav = env.navigator;
    const setTimer = env.setTimeout || setTimeout;
    const clearTimer = env.clearTimeout || clearTimeout;
    let csrfToken = null;
    let sessionSubject = "";
    let rpId = "automagik.si";
    let activePermit = null;
    let locked = false;
    let restoredFromBFCache = false;
    let idleTimerId = null;
    let opGeneration = 0;
    const activeControllers = /* @__PURE__ */ new Set();
    const trackedBuffers = [];
    const clearListeners = /* @__PURE__ */ new Set();
    function beginAbortableOp() {
      if (typeof AbortController !== "function") {
        return { signal: void 0, finish() {
        } };
      }
      const controller = new AbortController();
      activeControllers.add(controller);
      return {
        signal: controller.signal,
        finish() {
          activeControllers.delete(controller);
        }
      };
    }
    function abortActiveOps() {
      for (const controller of activeControllers) {
        try {
          controller.abort();
        } catch {
        }
      }
      activeControllers.clear();
    }
    function setText(id, text) {
      if (!doc || typeof doc.getElementById !== "function") {
        return;
      }
      const el = doc.getElementById(id);
      if (el) {
        el.textContent = String(text);
      }
    }
    function clearInputValue(id) {
      if (!doc || typeof doc.getElementById !== "function") {
        return;
      }
      const el = doc.getElementById(id);
      if (el && "value" in el) {
        el.value = "";
      }
    }
    function clearCheckbox(id) {
      if (!doc || typeof doc.getElementById !== "function") {
        return;
      }
      const el = doc.getElementById(id);
      if (el && "checked" in el) {
        el.checked = false;
      }
    }
    function clearSelect(id) {
      if (!doc || typeof doc.getElementById !== "function") {
        return;
      }
      const el = doc.getElementById(id);
      if (el && typeof el.removeChild === "function") {
        while (el.firstChild) {
          el.removeChild(el.firstChild);
        }
      }
      if (el && "value" in el) {
        el.value = "";
      }
    }
    function clearLink(id) {
      if (!doc || typeof doc.getElementById !== "function") {
        return;
      }
      const el = doc.getElementById(id);
      if (!el) {
        return;
      }
      el.textContent = "";
      if (typeof el.removeAttribute === "function") {
        el.removeAttribute("href");
      } else if ("href" in el) {
        el.href = "";
      }
    }
    function getGeneration() {
      return opGeneration;
    }
    function assertGeneration(expectedGen) {
      if (expectedGen !== opGeneration || restoredFromBFCache || locked) {
        throw new Error("vault operation cancelled after state clear");
      }
    }
    function trackBuffer(buf) {
      if (buf instanceof Uint8Array) {
        trackedBuffers.push(buf);
      }
      return buf;
    }
    function wipeBuffers() {
      while (trackedBuffers.length > 0) {
        const buf = trackedBuffers.pop();
        if (buf instanceof Uint8Array) {
          buf.fill(0);
        }
      }
    }
    function stopIdleTimer() {
      if (idleTimerId !== null) {
        clearTimer(idleTimerId);
        idleTimerId = null;
      }
    }
    function resetIdleTimer() {
      stopIdleTimer();
      if (locked || restoredFromBFCache || !csrfToken) {
        return;
      }
      idleTimerId = setTimer(() => {
        clearSensitiveState("idle");
      }, IDLE_TIMEOUT_MS);
    }
    function onClear(fn) {
      if (typeof fn === "function") {
        clearListeners.add(fn);
      }
    }
    function clearSensitiveState(reason) {
      opGeneration += 1;
      abortActiveOps();
      stopIdleTimer();
      wipeBuffers();
      csrfToken = null;
      sessionSubject = "";
      activePermit = null;
      locked = true;
      for (const fn of clearListeners) {
        try {
          fn(reason);
        } catch {
        }
      }
      for (const id of SENSITIVE_TEXT_ELEMENT_IDS) {
        setText(id, "");
      }
      for (const id of SENSITIVE_INPUT_IDS) {
        clearInputValue(id);
      }
      for (const id of SENSITIVE_CHECKBOX_IDS) {
        clearCheckbox(id);
      }
      for (const id of SENSITIVE_SELECT_IDS) {
        clearSelect(id);
      }
      clearLink("vault-authorize-link");
      if (reason === "bfcache-restored") {
        setText("vault-status", "Page restored from cache. Reload and sign in again.");
      } else if (reason === "idle") {
        setText("vault-status", "Vault locked after inactivity.");
      } else if (reason === "pagehide" || reason === "hidden") {
        setText("vault-status", "Vault state cleared.");
      } else if (reason === "logout-pending") {
        setText("vault-status", "Signing out...");
      } else {
        setText("vault-status", "Vault locked.");
      }
    }
    function sameOriginFetchOptions(method, extraHeaders, body, signal) {
      const headers = Object.assign({ Accept: "application/json" }, extraHeaders || {});
      const opts = {
        method,
        credentials: "same-origin",
        mode: "same-origin",
        cache: "no-store",
        referrer: "",
        referrerPolicy: "same-origin",
        headers
      };
      if (body !== void 0) {
        opts.body = body;
      }
      if (signal !== void 0) {
        opts.signal = signal;
      }
      return opts;
    }
    async function fetchVaultAPI(path, method, jsonBody, expectedGen) {
      if (restoredFromBFCache) {
        throw new Error("restored page cannot perform vault operations");
      }
      if (locked || !csrfToken) {
        throw new Error("vault session is locked or unauthenticated");
      }
      const gen = typeof expectedGen === "number" ? expectedGen : opGeneration;
      assertGeneration(gen);
      resetIdleTimer();
      const tokenForOp = csrfToken;
      const ensureCurrent = () => {
        assertGeneration(gen);
      };
      const headers = {};
      let body;
      if (method !== "GET" && method !== "HEAD") {
        headers["X-Workit-Vault-CSRF"] = tokenForOp;
      }
      if (jsonBody !== void 0) {
        headers["Content-Type"] = "application/json";
        body = typeof jsonBody === "string" ? jsonBody : JSON.stringify(jsonBody);
      }
      const op = beginAbortableOp();
      let resp;
      try {
        resp = await fetchFn(path, sameOriginFetchOptions(method, headers, body, op.signal));
      } finally {
        op.finish();
      }
      ensureCurrent();
      if (resp.status === 204) {
        resetIdleTimer();
        return { status: 204, data: null };
      }
      let data = null;
      try {
        data = await resp.json();
      } catch {
        data = null;
      }
      ensureCurrent();
      if (!resp.ok) {
        const msg = data && (data.error_description || data.error) || "HTTP " + String(resp.status);
        const err = new Error(String(msg));
        err.status = resp.status;
        err.code = data && data.error ? String(data.error) : "request_failed";
        throw err;
      }
      resetIdleTimer();
      return { status: resp.status, data };
    }
    async function loadSession() {
      if (restoredFromBFCache) {
        clearSensitiveState("bfcache-restored");
        return null;
      }
      const gen = opGeneration;
      const op = beginAbortableOp();
      let resp;
      try {
        resp = await fetchFn("/vault/v1/session", sameOriginFetchOptions("GET", null, void 0, op.signal));
      } catch (err) {
        op.finish();
        if (gen !== opGeneration || restoredFromBFCache) {
          return null;
        }
        throw err;
      }
      op.finish();
      if (gen !== opGeneration || restoredFromBFCache) {
        return null;
      }
      if (!resp.ok) {
        clearSensitiveState("unauthenticated");
        setText("vault-status", "Sign in with Automagik ID to access your browser vault.");
        return null;
      }
      let data;
      try {
        data = await resp.json();
      } catch (err) {
        if (gen !== opGeneration || restoredFromBFCache) {
          return null;
        }
        throw err;
      }
      if (gen !== opGeneration || restoredFromBFCache) {
        return null;
      }
      if (!data || data.authenticated !== true || typeof data.csrf_token !== "string" || !data.csrf_token) {
        clearSensitiveState("invalid-session");
        return null;
      }
      locked = false;
      csrfToken = data.csrf_token;
      sessionSubject = typeof data.subject === "string" ? data.subject : "";
      rpId = typeof data.rp_id === "string" && data.rp_id ? data.rp_id : "automagik.si";
      setText("vault-subject", sessionSubject);
      setText(
        "vault-meta",
        data.has_vault ? "Vault epoch " + String(data.vault_epoch) + " (rev " + String(data.vault_revision) + ")" : "No vault enrolled yet"
      );
      setText("vault-status", "Authenticated");
      resetIdleTimer();
      return data;
    }
    async function runVerifiedCeremony(action, options) {
      if (restoredFromBFCache) {
        throw new Error("restored page cannot perform vault operations");
      }
      if (locked || !csrfToken) {
        throw new Error("vault session is locked or unauthenticated");
      }
      if (!nav || !nav.credentials || typeof nav.credentials.get !== "function") {
        throw new Error("WebAuthn credentials API unavailable");
      }
      const opts = options || {};
      const gen = typeof opts.expectedGen === "number" ? opts.expectedGen : opGeneration;
      assertGeneration(gen);
      resetIdleTimer();
      const tokenForOp = csrfToken;
      const ensureCurrent = () => {
        assertGeneration(gen);
      };
      const chReq = { action };
      if (typeof opts.epoch === "number") {
        chReq.epoch = opts.epoch;
      }
      if (typeof opts.revision === "number") {
        chReq.revision = opts.revision;
      }
      if (typeof opts.proposalDigest === "string" && opts.proposalDigest) {
        chReq.proposal_digest = opts.proposalDigest;
      }
      if (typeof opts.credentialId === "string" && opts.credentialId) {
        chReq.credential_id = opts.credentialId;
      }
      const chOp = beginAbortableOp();
      let chResp;
      try {
        chResp = await fetchFn(
          "/vault/v1/challenge",
          sameOriginFetchOptions(
            "POST",
            {
              "Content-Type": "application/json",
              "X-Workit-Vault-CSRF": tokenForOp
            },
            JSON.stringify(chReq),
            chOp.signal
          )
        );
      } finally {
        chOp.finish();
      }
      ensureCurrent();
      if (!chResp.ok) {
        throw new Error("challenge request failed: " + String(chResp.status));
      }
      const chData = await chResp.json();
      ensureCurrent();
      const challengeBytes = trackBuffer(decodeBase64URL(chData.challenge));
      let publicKey;
      if (typeof opts.buildPublicKey === "function") {
        publicKey = opts.buildPublicKey(
          challengeBytes,
          typeof chData.rp_id === "string" && chData.rp_id ? chData.rp_id : rpId
        );
      } else {
        publicKey = {
          challenge: challengeBytes,
          rpId: typeof chData.rp_id === "string" && chData.rp_id ? chData.rp_id : rpId,
          userVerification: "required"
        };
        if (opts.allowCredentials) {
          publicKey.allowCredentials = opts.allowCredentials;
        }
        if (opts.prfFirstInput instanceof Uint8Array) {
          publicKey.extensions = { prf: { eval: { first: opts.prfFirstInput } } };
        } else if (opts.prfEvalByCredential) {
          publicKey.extensions = { prf: { evalByCredential: opts.prfEvalByCredential } };
        }
      }
      const credOp = beginAbortableOp();
      let assertion;
      try {
        const credReq = { publicKey };
        if (credOp.signal !== void 0) {
          credReq.signal = credOp.signal;
        }
        assertion = await nav.credentials.get(credReq);
      } finally {
        credOp.finish();
      }
      ensureCurrent();
      const verifyBody = buildVerifyPayload(chData.challenge_id, assertion);
      const verOp = beginAbortableOp();
      let verResp;
      try {
        verResp = await fetchFn(
          "/vault/v1/verify",
          sameOriginFetchOptions(
            "POST",
            {
              "Content-Type": "application/json",
              "X-Workit-Vault-CSRF": tokenForOp
            },
            JSON.stringify(verifyBody),
            verOp.signal
          )
        );
      } finally {
        verOp.finish();
      }
      ensureCurrent();
      if (!verResp.ok) {
        throw new Error("verify request failed: " + String(verResp.status));
      }
      const permit = await verResp.json();
      ensureCurrent();
      activePermit = permit;
      setText("vault-permit", "Verified action: " + String(permit.action || action));
      resetIdleTimer();
      return { permit, assertion, rawIdB64Url: verifyBody.raw_id };
    }
    async function verifyAction(action, options) {
      const res = await runVerifiedCeremony(action, options);
      return res.permit;
    }
    async function logout() {
      let token = csrfToken;
      clearSensitiveState("logout-pending");
      const gen = opGeneration;
      if (!token) {
        const sessOp = beginAbortableOp();
        let sessResp;
        try {
          sessResp = await fetchFn("/vault/v1/session", sameOriginFetchOptions("GET", null, void 0, sessOp.signal));
        } catch {
          sessOp.finish();
          if (gen !== opGeneration) {
            return false;
          }
          setText("vault-status", "Local vault cleared, but sign out failed. Check connection and retry.");
          return false;
        }
        sessOp.finish();
        if (gen !== opGeneration) {
          return false;
        }
        if (sessResp.status === 401) {
          setText("vault-status", "Signed out.");
          return true;
        }
        if (!sessResp.ok) {
          setText("vault-status", "Local vault cleared, but sign out failed (HTTP " + String(sessResp.status) + "). Please retry.");
          return false;
        }
        let sessData;
        try {
          sessData = await sessResp.json();
        } catch {
          if (gen !== opGeneration) {
            return false;
          }
          setText("vault-status", "Local vault cleared, but sign out failed. Please retry.");
          return false;
        }
        if (gen !== opGeneration) {
          return false;
        }
        if (!sessData || sessData.authenticated !== true || typeof sessData.csrf_token !== "string" || !sessData.csrf_token) {
          setText("vault-status", "Local vault cleared, but sign out could not be confirmed. Please retry.");
          return false;
        }
        token = sessData.csrf_token;
      }
      const outOp = beginAbortableOp();
      let outResp;
      try {
        outResp = await fetchFn(
          "/vault/auth/logout",
          sameOriginFetchOptions("POST", { "X-Workit-Vault-CSRF": token }, void 0, outOp.signal)
        );
      } catch {
        outOp.finish();
        if (gen !== opGeneration) {
          return false;
        }
        setText("vault-status", "Local vault cleared, but server sign out failed. Check connection and retry.");
        return false;
      } finally {
        token = null;
      }
      outOp.finish();
      if (gen !== opGeneration) {
        return false;
      }
      if (outResp.status === 200 || outResp.status === 204 || outResp.status === 401) {
        setText("vault-status", "Signed out.");
        return true;
      }
      setText("vault-status", "Local vault cleared, but server sign out failed (HTTP " + String(outResp.status) + "). Please retry.");
      return false;
    }
    function installLifecycleGuards() {
      if (win && typeof win.addEventListener === "function") {
        win.addEventListener("pagehide", () => {
          clearSensitiveState("pagehide");
        });
        win.addEventListener("pageshow", (event) => {
          if (event && event.persisted === true) {
            restoredFromBFCache = true;
            clearSensitiveState("bfcache-restored");
          }
        });
      }
      if (doc && typeof doc.addEventListener === "function") {
        doc.addEventListener("visibilitychange", () => {
          if (doc.visibilityState === "hidden") {
            clearSensitiveState("hidden");
          }
        });
        for (const evtName of ["pointerdown", "keydown"]) {
          doc.addEventListener(evtName, () => {
            resetIdleTimer();
          });
        }
      }
      if (doc && typeof doc.getElementById === "function") {
        const lockBtn = doc.getElementById("vault-lock-btn");
        if (lockBtn && typeof lockBtn.addEventListener === "function") {
          lockBtn.addEventListener("click", () => {
            clearSensitiveState("locked");
          });
        }
        const logoutBtn = doc.getElementById("vault-logout-btn");
        if (logoutBtn && typeof logoutBtn.addEventListener === "function") {
          logoutBtn.addEventListener("click", () => {
            void logout();
          });
        }
      }
    }
    return {
      loadSession,
      verifyAction,
      runVerifiedCeremony,
      fetchVaultAPI,
      logout,
      lock: () => clearSensitiveState("locked"),
      trackBuffer,
      clearSensitiveState,
      onClear,
      setText,
      getGeneration,
      assertGeneration,
      installLifecycleGuards,
      getState: () => ({
        locked,
        restoredFromBFCache,
        hasCsrfToken: Boolean(csrfToken),
        hasActivePermit: Boolean(activePermit),
        trackedBufferCount: trackedBuffers.length,
        generation: opGeneration
      })
    };
  }

  // trust.mjs
  var trust_exports = {};
  __export(trust_exports, {
    GUEST_TRUST_SET: () => GUEST_TRUST_SET,
    GUEST_TRUST_SET_VERSION: () => GUEST_TRUST_SET_VERSION,
    getPinnedGuestTrustSet: () => getPinnedGuestTrustSet
  });
  var GUEST_TRUST_SET_VERSION = "v1";
  var FALLBACK_TRUST_SET_CONFIG = Object.freeze({
    version: GUEST_TRUST_SET_VERSION,
    signers: Object.freeze([
      Object.freeze({
        id: "guest-v1-signer-01",
        pubBytes: Object.freeze([
          20,
          199,
          12,
          126,
          12,
          76,
          119,
          18,
          117,
          110,
          187,
          223,
          211,
          51,
          23,
          190,
          143,
          223,
          118,
          53,
          136,
          36,
          230,
          54,
          9,
          137,
          18,
          206,
          216,
          28,
          31,
          177
        ])
      })
    ])
  });
  var BUILT_TRUST_SET_CONFIG = typeof define_WORKIT_GUEST_TRUST_SET_default !== "undefined" && define_WORKIT_GUEST_TRUST_SET_default ? define_WORKIT_GUEST_TRUST_SET_default : FALLBACK_TRUST_SET_CONFIG;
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
  function getPinnedGuestTrustSet() {
    const cfg = BUILT_TRUST_SET_CONFIG;
    if (!cfg || !Array.isArray(cfg.signers) || cfg.signers.length === 0) {
      throw new Error("build-time guest verification trust set is empty");
    }
    const map = /* @__PURE__ */ new Map();
    for (const entry of cfg.signers) {
      if (!entry || typeof entry.id !== "string" || entry.id.length === 0) {
        throw new Error("pinned guest signer id must be non-empty");
      }
      map.set(entry.id, decodePinnedSignerPub(entry));
    }
    return map;
  }
  var GUEST_TRUST_SET = getPinnedGuestTrustSet();

  // unlock.mjs
  var unlock_exports = {};
  __export(unlock_exports, {
    PROVIDER_REAUTH_GUIDANCE: () => PROVIDER_REAUTH_GUIDANCE,
    VAULT_EXECUTE_CLIENT_ID: () => VAULT_EXECUTE_CLIENT_ID,
    buildRecoveryPrintViewText: () => buildRecoveryPrintViewText,
    createVaultClient: () => createVaultClient,
    verifySelectedGrantPreOpen: () => verifySelectedGrantPreOpen
  });
  var VAULT_EXECUTE_CLIENT_ID = "workit-vault-ui";
  var PROVIDER_REAUTH_GUIDANCE = "Vault epoch changed. Existing provider grants were retired — revoke old upstream tokens at Google/Microsoft if compromised, then reconnect each provider below.";
  function buildRecoveryPrintViewText(groupedRecoveryCode, subject) {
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
      "- Workit never stores a copy or hash of this recovery code and cannot recover it for you."
    ].join("\n");
  }
  function normalizeTrustSet(trustSetInput) {
    const out = /* @__PURE__ */ new Map();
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
        return Math.floor(ms / 1e3);
      }
    }
    return null;
  }
  function buildContextFromVault(manifest, vaultInfo) {
    if (!manifest || !vaultInfo) {
      throw new Error("vault manifest and unlocked vault material are required");
    }
    const vaultId = vaultInfo.vaultId instanceof Uint8Array ? vaultInfo.vaultId : decodeBase64URL(vaultInfo.vault_id);
    const recipientPk = vaultInfo.recipientPk instanceof Uint8Array ? vaultInfo.recipientPk : decodeBase64URL(vaultInfo.recipient_pk);
    return {
      vBytes: buildVaultContextV({
        environment: manifest.environment,
        resourceURL: manifest.resource_url,
        issuer: manifest.issuer,
        subject: manifest.subject,
        rpId: manifest.rp_id,
        vaultId,
        epoch: BigInt(vaultInfo.epoch),
        vaultPublicKey: recipientPk
      }),
      vaultId,
      recipientPk
    };
  }
  function verifySelectedGrantPreOpen({
    manifest,
    grant,
    trustSet,
    vaultId,
    epoch,
    recipientPk,
    requirePending,
    requireCurrent,
    nowSec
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
    if (parsedGrantIdB64 !== grant.grant_id || b.generation !== BigInt(grant.generation) || blobHashB64 !== grant.blob_hash || bindingHashB64 !== grant.binding_hash || b.provider !== grant.provider || b.account !== grant.account || b.epoch !== BigInt(grant.epoch) || grant.epoch !== epoch) {
      throw new Error("selected grant record does not match verified sealed blob binding or digests");
    }
    const expectedPubHash = sha256Digest(recipientPk);
    if (b.environment !== manifest.environment || b.resourceURL !== manifest.resource_url || b.issuer !== manifest.issuer || b.subject !== manifest.subject || b.mode !== "vault" || !constantTimeEqual(b.vaultId, vaultId) || b.epoch !== BigInt(epoch) || !constantTimeEqual(b.ownerPublicKeyHash, expectedPubHash)) {
      throw new Error("grant binding mismatch against active vault context or recipient key");
    }
    if (BigInt(nowSec) >= b.expiresAt) {
      throw new Error("grant binding is expired");
    }
    if (grant.expires_at !== void 0 && grant.expires_at !== null) {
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
      bindingHashB64
    };
  }
  function createVaultClient(shell, config) {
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
    const pinnedTrustSet = cfg.pinnedTrustSet !== void 0 ? normalizeTrustSet(cfg.pinnedTrustSet) : getPinnedGuestTrustSet();
    const defaultNowSec = typeof cfg.nowSec === "function" ? cfg.nowSec : () => Math.floor(Date.now() / 1e3);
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
      if (cachedManifest && (!cachedManifest.has_vault || !cachedManifest.vault || cachedManifest.vault.vault_id !== vaultIdB64 || Number(cachedManifest.vault.epoch) !== Number(epoch))) {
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
        const compatible = Boolean(liveManifest && liveManifest.has_vault && liveManifest.vault) && liveManifest.vault.vault_id === unlockedData.vault_id && liveManifest.vault.epoch === unlockedData.epoch && Number(liveManifest.vault.revision) >= Number(unlockedData.revision);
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
          unlockedData.grants || []
        );
        reconcileUnlockedGrantsWithManifest(liveManifest);
        return Number(liveManifest.vault.revision);
      }
      if (liveManifest && liveManifest !== manifest) {
        const sameEpoch = Boolean(liveManifest.has_vault && liveManifest.vault) && liveManifest.vault.vault_id === unlockedData.vault_id && liveManifest.vault.epoch === unlockedData.epoch;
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
            unlockedData.grants || []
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
        unlockedData.grants || []
      );
      if (!cachedManifest || cachedManifest === manifest) {
        cachedManifest = manifest;
      }
      reconcileUnlockedGrantsWithManifest(cachedManifest);
      return Number(unlockedData.revision);
    }
    function resolveTrustSet(explicitTrustSet) {
      if (explicitTrustSet !== void 0) {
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
      const existingById = /* @__PURE__ */ new Map();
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
        if (cached && cached.blob && cached.signer_id && cached.receipt && cached.epoch === summary.epoch && cached.generation === summary.generation && cached.provider === summary.provider && cached.account === summary.account && cached.blob_hash === summary.blob_hash && cached.binding_hash === summary.binding_hash) {
          nextUnlocked.push(
            Object.assign({}, summary, {
              blob: cached.blob,
              signer_id: cached.signer_id,
              receipt: cached.receipt
            })
          );
        }
      }
      cachedUnlockedGrants = nextUnlocked;
    }
    async function loadManifest() {
      const gen = currentGen();
      const reqSeq = ++manifestRequestSeq;
      const res = await shell.fetchVaultAPI("/vault/v1/manifest", "GET", void 0, gen);
      assertOpCurrent(gen);
      if (reqSeq !== manifestRequestSeq || reqSeq < manifestAppliedSeq) {
        return null;
      }
      manifestAppliedSeq = reqSeq;
      cachedManifest = res.data;
      reconcileUnlockedGrantsWithManifest(cachedManifest);
      if (cachedManifest && cachedManifest.has_vault && cachedManifest.vault && unlockedEpoch > 0 && cachedManifest.vault.epoch === unlockedEpoch) {
        unlockedRevision = Number(cachedManifest.vault.revision || 0);
      }
      if (cachedManifest && cachedManifest.has_vault && cachedManifest.vault) {
        shell.setText(
          "vault-meta",
          "Vault epoch " + String(cachedManifest.vault.epoch) + " (rev " + String(cachedManifest.vault.revision) + ")"
        );
        const grantCount = Array.isArray(cachedManifest.grants) ? cachedManifest.grants.length : 0;
        shell.setText(
          "vault-grants-list",
          grantCount > 0 ? String(grantCount) + " vault grant(s) enrolled" : "No vault grants enrolled"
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
    async function buildFreshEpochMaterial(gen, manifest, vaultId, epoch, passkeyCredIdB64, prfInput32, prfOut32, confirmRecoveryFn) {
      assertOpCurrent(gen);
      const credIdBytes = decodeBase64URL(passkeyCredIdB64);
      const vmk = shell.trackBuffer(randomBytes4(VMK_SIZE));
      const kp = generateXWingKeyPair();
      const seed = shell.trackBuffer(kp.seed);
      const recipientPk = kp.publicKey;
      const seedSalt = randomBytes4(SALT_SIZE);
      const pkSalt = randomBytes4(SALT_SIZE);
      const recSalt = randomBytes4(SALT_SIZE);
      const recSlotId = randomBytes4(ID_SIZE);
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
          vaultPublicKey: recipientPk
        });
        const pkSlot = {
          kind: "passkey",
          slotId: credIdBytes,
          prfInput: prfInput32,
          salt: pkSalt,
          wrappedVMK: null
        };
        pkSlot.wrappedVMK = await wrapVMK(vBytes, pkSlot, prfOut32, vmk);
        assertOpCurrent(gen);
        const recSlot = {
          kind: "recovery",
          slotId: recSlotId,
          prfInput: null,
          salt: recSalt,
          wrappedVMK: null
        };
        recSlot.wrappedVMK = await wrapVMK(vBytes, recSlot, recovery.bytes, vmk);
        assertOpCurrent(gen);
        const wrappedSeed = await wrapSeed(vBytes, seedSalt, vmk, seed);
        assertOpCurrent(gen);
        const printText = buildRecoveryPrintViewText(recovery.grouped, manifest.subject);
        shell.setText("vault-recovery-display", recovery.grouped);
        shell.setText("vault-recovery-print-view", printText);
        if (typeof confirmRecoveryFn !== "function") {
          throw new Error("explicit recovery code re-entry confirmation is required before committing");
        }
        const reentered = await confirmRecoveryFn({
          grouped: recovery.grouped,
          canonical: recovery.canonical,
          printText
        });
        assertOpCurrent(gen);
        const reenteredBytes = decodeRecoveryCode(reentered);
        try {
          if (!constantTimeEqual(reenteredBytes, recovery.bytes)) {
            throw new Error("re-entered recovery code does not match generated recovery code");
          }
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
              wrapped_vmk: encodeBase64URL(pkSlot.wrappedVMK)
            },
            recovery_slot: {
              slot_id: encodeBase64URL(recSlotId),
              salt: encodeBase64URL(recSalt),
              wrapped_vmk: encodeBase64URL(recSlot.wrappedVMK)
            }
          }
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
      const prfInput = randomBytes4(PRF_INPUT_SIZE);
      const ceremony = await shell.runVerifiedCeremony("vault_create", {
        epoch: 0,
        revision: 0,
        credentialId: credIdB64,
        expectedGen: gen,
        buildPublicKey: (challengeBytes, rpId) => buildSingleCredentialPRFOptions({
          challenge: challengeBytes,
          rpId,
          credentialId: credIdBytes,
          prfInput,
          transports: opts && opts.transports
        })
      });
      assertOpCurrent(gen);
      const prfOut = extractPRFFirst32(ceremony.assertion);
      shell.trackBuffer(prfOut);
      let built = null;
      try {
        const vaultId = randomBytes4(ID_SIZE);
        built = await buildFreshEpochMaterial(
          gen,
          manifest,
          vaultId,
          1,
          ceremony.rawIdB64Url,
          prfInput,
          prfOut,
          opts && opts.confirmRecoveryCode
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
          []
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
      const activeCredMap = /* @__PURE__ */ new Map();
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
        expectedGen: gen
      };
      if (selectedSlots.length === 1) {
        const single = selectedSlots[0];
        const credMeta = activeCredMap.get(single.slot_id);
        ceremonyOpts.credentialId = single.slot_id;
        ceremonyOpts.buildPublicKey = (challengeBytes, rpId) => buildSingleCredentialPRFOptions({
          challenge: challengeBytes,
          rpId,
          credentialId: decodeBase64URL(single.slot_id),
          prfInput: decodeBase64URL(single.prf_input),
          transports: credMeta && credMeta.transports
        });
      } else {
        const multiSlots = selectedSlots.map((sl) => {
          const credMeta = activeCredMap.get(sl.slot_id);
          return {
            credentialIdB64Url: sl.slot_id,
            credentialId: decodeBase64URL(sl.slot_id),
            prfInput: decodeBase64URL(sl.prf_input),
            transports: credMeta && credMeta.transports
          };
        });
        ceremonyOpts.buildPublicKey = (challengeBytes, rpId) => buildMultiCredentialPRFOptions({
          challenge: challengeBytes,
          rpId,
          slots: multiSlots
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
        const unlockRes = await shell.fetchVaultAPI(
          "/vault/v1/unlock",
          "POST",
          {
            permit_id: ceremony.permit.permit_id,
            action: "vault_unlock",
            expected_epoch: manifest.vault.epoch,
            expected_revision: manifest.vault.revision
          },
          gen
        );
        assertOpCurrent(gen);
        const unlockedData = unlockRes.data;
        if (!unlockedData || unlockedData.vault_id !== manifest.vault.vault_id || unlockedData.epoch !== manifest.vault.epoch || unlockedData.revision !== manifest.vault.revision) {
          throw new Error("unlocked vault metadata mismatch against bootstrap manifest");
        }
        const matchedSlot = (unlockedData.slots || []).find(
          (s) => s.kind === "passkey" && s.slot_id === ceremony.rawIdB64Url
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
            wrappedVMK: decodeBase64URL(matchedSlot.wrapped_vmk)
          },
          prfOut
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
            ctx.recipientPk
          );
          publishedRevision = publishUnlockedVault(
            gen,
            manifest,
            unlockBaselineAppliedSeq,
            vmk,
            seed,
            ctx,
            unlockedData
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
          grants: cachedUnlockedGrants.slice()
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
          expectedGen: gen
        };
        if (opts && typeof opts.credentialId === "string" && opts.credentialId.length > 0) {
          ceremonyOpts.credentialId = opts.credentialId;
          ceremonyOpts.allowCredentials = [
            {
              type: "public-key",
              id: decodeBase64URL(opts.credentialId)
            }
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
            expected_revision: manifest.vault.revision
          },
          gen
        );
        assertOpCurrent(gen);
        const unlockedData = unlockRes.data;
        if (!unlockedData || unlockedData.vault_id !== manifest.vault.vault_id || unlockedData.epoch !== manifest.vault.epoch || unlockedData.revision !== manifest.vault.revision) {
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
            wrappedVMK: decodeBase64URL(recSlot.wrapped_vmk)
          },
          recoveryBytes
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
            ctx.recipientPk
          );
          publishedRevision = publishUnlockedVault(
            gen,
            manifest,
            unlockBaselineAppliedSeq,
            vmk,
            seed,
            ctx,
            unlockedData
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
          grants: cachedUnlockedGrants.slice()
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
      const prfInput = randomBytes4(PRF_INPUT_SIZE);
      const salt = randomBytes4(SALT_SIZE);
      const buildOpts = (challengeBytes, rpId) => buildSingleCredentialPRFOptions({
        challenge: challengeBytes,
        rpId,
        credentialId: newCredIdBytes,
        prfInput,
        transports: opts && opts.transports
      });
      const ceremony1 = await shell.runVerifiedCeremony("vault_add_slot", {
        epoch: manifest.vault.epoch,
        revision: manifest.vault.revision,
        credentialId: newCredIdB64,
        expectedGen: gen,
        buildPublicKey: buildOpts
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
        recipientPk: unlockedRecipientPk
      });
      const newSlot = {
        kind: "passkey",
        slotId: newCredIdBytes,
        prfInput,
        salt,
        wrappedVMK: null
      };
      try {
        newSlot.wrappedVMK = await wrapVMK(ctx.vBytes, newSlot, prfOut1, unlockedVMK);
        assertOpCurrent(gen);
      } finally {
        wipeBytes(prfOut1);
      }
      const ceremony2 = await shell.runVerifiedCeremony("vault_add_slot", {
        epoch: manifest.vault.epoch,
        revision: manifest.vault.revision,
        credentialId: newCredIdB64,
        expectedGen: gen,
        buildPublicKey: buildOpts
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
              wrapped_vmk: encodeBase64URL(newSlot.wrappedVMK)
            }
          },
          gen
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
        expectedGen: gen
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
          kind: opts && opts.kind || "passkey"
        },
        gen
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
      await unlockWithRecoveryCode({
        manifest,
        recoveryCode: opts && opts.recoveryCode,
        credentialId: replCredIdB64
      });
      assertOpCurrent(gen);
      const replCredIdBytes = decodeBase64URL(replCredIdB64);
      const prfInput = randomBytes4(PRF_INPUT_SIZE);
      const ceremony = await shell.runVerifiedCeremony("vault_recover", {
        epoch: manifest.vault.epoch,
        revision: manifest.vault.revision,
        credentialId: replCredIdB64,
        expectedGen: gen,
        buildPublicKey: (challengeBytes, rpId) => buildSingleCredentialPRFOptions({
          challenge: challengeBytes,
          rpId,
          credentialId: replCredIdBytes,
          prfInput,
          transports: opts && opts.transports
        })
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
          opts && opts.confirmNewRecoveryCode
        );
        assertOpCurrent(gen);
        const resetBody = Object.assign(
          {
            permit_id: ceremony.permit.permit_id,
            action: "vault_recover",
            confirm_destructive: false,
            expected_epoch: manifest.vault.epoch,
            expected_revision: manifest.vault.revision
          },
          built.payload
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
          []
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
      const prfInput = randomBytes4(PRF_INPUT_SIZE);
      const ceremony = await shell.runVerifiedCeremony("vault_reset", {
        epoch: manifest.vault.epoch,
        revision: manifest.vault.revision,
        credentialId: replCredIdB64,
        expectedGen: gen,
        buildPublicKey: (challengeBytes, rpId) => buildSingleCredentialPRFOptions({
          challenge: challengeBytes,
          rpId,
          credentialId: replCredIdBytes,
          prfInput,
          transports: opts.transports
        })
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
          opts.confirmNewRecoveryCode
        );
        assertOpCurrent(gen);
        const resetBody = Object.assign(
          {
            permit_id: ceremony.permit.permit_id,
            action: "vault_reset",
            confirm_destructive: true,
            expected_epoch: manifest.vault.epoch,
            expected_revision: manifest.vault.revision
          },
          built.payload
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
          []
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
        expectedGen: gen
      });
      assertOpCurrent(gen);
      const body = {
        permit_id: ceremony.permit.permit_id,
        provider: opts.provider,
        expected_epoch: manifest.vault.epoch,
        expected_revision: manifest.vault.revision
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
        nowSec: preNowSec
      });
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
        expectedGen: gen
      });
      assertOpCurrent(gen);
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
        nowSec: postAuthNowSec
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
          binding_hash: verified.bindingHashB64
        },
        gen
      );
      assertOpCurrent(gen);
      cachedUnlockedGrants = cachedUnlockedGrants.map(
        (g) => g && g.grant_id === grant.grant_id ? Object.assign({}, g, { state: res.data.state, revision: res.data.revision, pending_until: void 0 }) : g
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
        nowSec: preNowSec
      });
      const requestJson = typeof opts.requestRaw === "string" ? opts.requestRaw : JSON.stringify(opts.request);
      const requestHash = sha256Digest(utf8Bytes(requestJson));
      const requestHashB64 = encodeBase64URL(requestHash);
      const deadline = typeof opts.deadline === "number" ? opts.deadline : preNowSec + 60;
      const proposal = {
        action: "mcp_read",
        client_id: VAULT_EXECUTE_CLIENT_ID,
        sid: "",
        allowed_ops: opts.allowedOps,
        resource_constraints: opts.resourceConstraints || void 0,
        max_calls: 1,
        deadline,
        request_hash: requestHashB64
      };
      const offerCeremony = await shell.runVerifiedCeremony("vault_execute", {
        epoch: manifest.vault.epoch,
        revision: manifest.vault.revision,
        proposalDigest: requestHashB64,
        expectedGen: gen
      });
      assertOpCurrent(gen);
      const offerRes = await shell.fetchVaultAPI(
        "/vault/v1/grants/" + grant.grant_id + "/offer",
        "POST",
        {
          permit_id: offerCeremony.permit.permit_id,
          expected_epoch: manifest.vault.epoch,
          expected_revision: manifest.vault.revision,
          proposal
        },
        gen
      );
      assertOpCurrent(gen);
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
        nowSec: postOfferNowSec
      });
      if (!offer || offer.grant_id !== grant.grant_id || Number(offer.generation) !== Number(grant.generation)) {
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
        requestHash
      });
      const transcriptBytes = marshalGuestOfferTranscript({
        bindingBytes: verified.parsed.outerB,
        blobDigest: verified.parsed.blobDigest,
        proposalBytes: qBytes,
        bootId: decodeBase64URL(offer.boot_id),
        challenge: decodeBase64URL(offer.challenge),
        guestPublicKey: guestPub,
        offerExpiry: BigInt(offer.offer_expiry)
      });
      verifyOffer(
        trustSet,
        decodeBase64URL(offer.signer_id),
        decodeBase64URL(offer.offer_signature),
        transcriptBytes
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
        expectedGen: gen
      });
      assertOpCurrent(gen);
      const postExecNowSec = sampleNowSec(opts);
      if (postExecNowSec >= offer.offer_expiry || postExecNowSec >= proposal.deadline || BigInt(postExecNowSec) >= verified.parsed.binding.expiresAt) {
        throw new Error("guest offer or grant expired before execute dispatch");
      }
      const execPayloadText = '{"permit_id":' + JSON.stringify(execCeremony.permit.permit_id) + ',"expected_epoch":' + String(manifest.vault.epoch) + ',"expected_revision":' + String(manifest.vault.revision) + ',"offer_id":' + JSON.stringify(offer.offer_id) + ',"guest_frame":' + JSON.stringify(encodeBase64URL(guestFrame)) + ',"request":' + requestJson + "}";
      const execRes = await shell.fetchVaultAPI("/vault/v1/execute", "POST", execPayloadText, gen);
      assertOpCurrent(gen);
      if (execRes.data && (execRes.data.rotated === true || Number.isSafeInteger(execRes.data.generation) && execRes.data.generation !== grant.generation)) {
        cachedUnlockedGrants = cachedUnlockedGrants.filter((g) => !g || g.grant_id !== grant.grant_id);
      }
      const rendered = execRes.data && Array.isArray(execRes.data.content) ? execRes.data.content.map((c) => String(c && c.text || "")).join("\n") : JSON.stringify(execRes.data);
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
      const action = opts && opts.action || "vault_connect";
      const expectedEpoch = grant.epoch || manifest.vault && manifest.vault.epoch || 1;
      const expectedRevision = grant.revision || 0;
      const ceremony = await shell.runVerifiedCeremony(action, {
        epoch: expectedEpoch,
        revision: expectedRevision,
        expectedGen: gen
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
          expected_revision: expectedRevision
        },
        gen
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
          return Math.floor(ms / 1e3);
        }
      }
      throw new Error("reviewed lease proposal is missing a valid " + fieldName);
    }
    function canonicalizeStringMap(raw, label) {
      if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
        throw new Error(label + " must be a plain string map");
      }
      const keys = Object.keys(raw).sort();
      const out = /* @__PURE__ */ Object.create(null);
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
      const pairingRef = String(opts && opts.pairingRef || "").trim();
      if (!pairingRef) {
        throw new Error("pairing_ref is required");
      }
      const res = await shell.fetchVaultAPI(
        "/leases/v1/proposals/lookup",
        "POST",
        { pairing_ref: pairingRef },
        gen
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
      "write_target_sha256"
    ];
    const GO_PATH_UNESCAPED = new Set(
      Array.from("$&+-.0123456789:=@ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz~").map(
        (c) => c.charCodeAt(0)
      )
    );
    const GO_QUERY_UNESCAPED = new Set(
      Array.from("-.0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz~").map(
        (c) => c.charCodeAt(0)
      )
    );
    const UPPER_HEX_DIGITS = "0123456789ABCDEF";
    const FORBIDDEN_PARAM_KEYS = /* @__PURE__ */ new Set(["__proto__", "constructor", "prototype"]);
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
        if (code < 32 || code === 127) {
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
          const h1 = c1 >= 48 && c1 <= 57 || c1 >= 65 && c1 <= 70 || c1 >= 97 && c1 <= 102;
          const h2 = c2 >= 48 && c2 <= 57 || c2 >= 65 && c2 <= 70 || c2 >= 97 && c2 <= 102;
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
          out += "%" + UPPER_HEX_DIGITS[b >> 4 & 15] + UPPER_HEX_DIGITS[b & 15];
        }
      }
      return out;
    }
    function goQueryEscape(str) {
      const bytes = utf8Bytes(str);
      let out = "";
      for (let i = 0; i < bytes.length; i += 1) {
        const b = bytes[i];
        if (b === 32) {
          out += "+";
        } else if (GO_QUERY_UNESCAPED.has(b)) {
          out += String.fromCharCode(b);
        } else {
          out += "%" + UPPER_HEX_DIGITS[b >> 4 & 15] + UPPER_HEX_DIGITS[b & 15];
        }
      }
      return out;
    }
    function validateWritePreviewParams(rawParams) {
      if (rawParams === void 0) {
        return /* @__PURE__ */ Object.create(null);
      }
      if (rawParams === null || typeof rawParams !== "object" || Array.isArray(rawParams)) {
        throw new Error("write_preview params must be a plain object");
      }
      const proto = Object.getPrototypeOf(rawParams);
      if (proto !== null && Object.getPrototypeOf(proto) !== null || Object.prototype.toString.call(rawParams) !== "[object Object]") {
        throw new Error("write_preview params must be a plain object");
      }
      const clean2 = /* @__PURE__ */ Object.create(null);
      for (const key of Object.keys(rawParams)) {
        if (typeof key !== "string" || key.length === 0 || key !== key.trim() || hasControlChar(key) || FORBIDDEN_PARAM_KEYS.has(key)) {
          throw new Error("write_preview params contains disallowed key");
        }
        const val = rawParams[key];
        if (typeof val !== "string" || val.trim().length === 0 || hasControlChar(val)) {
          throw new Error("write_preview params values must be non-empty strings without control characters");
        }
        clean2[key] = val;
      }
      return clean2;
    }
    function reconstructWriteTargetFromTemplate(urlTemplate, paramsMap) {
      if (typeof urlTemplate !== "string" || !urlTemplate.startsWith("https://") || urlTemplate !== urlTemplate.trim() || hasControlChar(urlTemplate) || urlTemplate.includes("?") || urlTemplate.includes("#")) {
        throw new Error("write_preview url_template must be a valid https URL template without query or fragment");
      }
      const templateRest = urlTemplate.slice("https://".length);
      if (templateRest.length === 0 || templateRest.includes("://") || /\s/.test(templateRest) || templateRest.indexOf("/") <= 0) {
        throw new Error("write_preview url_template has invalid host or path");
      }
      let expandedTemplate = "";
      const usedPathParams = /* @__PURE__ */ new Set();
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
        if (paramName.length === 0 || paramName.includes("{") || paramName.includes("}") || paramName !== paramName.trim() || hasControlChar(paramName) || FORBIDDEN_PARAM_KEYS.has(paramName)) {
          throw new Error("write_preview url_template has invalid placeholder name");
        }
        if (usedPathParams.has(paramName)) {
          throw new Error("write_preview url_template has duplicate placeholder");
        }
        if (!(paramName in paramsMap)) {
          throw new Error("write_preview params missing required path parameter: " + paramName);
        }
        const rawVal = paramsMap[paramName];
        if (rawVal.trim().length === 0 || hasControlChar(rawVal) || rawVal === "." || rawVal === ".." || /[\\/?#]/.test(rawVal) || containsPercentEscape(rawVal)) {
          throw new Error("write_preview path parameter has disallowed value: " + paramName);
        }
        usedPathParams.add(paramName);
        expandedTemplate += goPathEscape(rawVal);
        cursor = closeIdx + 1;
      }
      const queryKeys = Object.keys(paramsMap).filter((k) => !usedPathParams.has(k)).sort();
      const encodedQuery = queryKeys.map((k) => goQueryEscape(k) + "=" + goQueryEscape(paramsMap[k])).join("&");
      return expandedTemplate + (encodedQuery ? "?" + encodedQuery : "");
    }
    function validateReviewedWriteProposal(proposal, reviewedConstraints) {
      const hasWritePreview = proposal.write_preview !== void 0 && proposal.write_preview !== null;
      const hasAnyWriteConstraint = reviewedConstraints.keys.some((k) => k.startsWith("write_"));
      if (hasWritePreview !== hasAnyWriteConstraint) {
        throw new Error(
          "write lease proposal mismatch between write_preview and write_* resource_constraints"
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
      if (!Array.isArray(proposal.allowed_ops) || proposal.allowed_ops.length !== 1 || typeof wp.op !== "string" || wp.op.trim().length === 0 || wp.op !== wp.op.trim() || proposal.allowed_ops[0] !== wp.op) {
        throw new Error("delegated write lease allowed_ops must match single write_preview.op");
      }
      if (reviewedConstraints.keys.length !== WRITE_LEASE_CONSTRAINT_KEYS.length || WRITE_LEASE_CONSTRAINT_KEYS.some((k, idx) => reviewedConstraints.keys[idx] !== k)) {
        throw new Error("delegated write lease resource_constraints must contain exact write binding keys only");
      }
      if (typeof wp.http_method !== "string" || wp.http_method.trim().length === 0 || wp.http_method !== wp.http_method.trim() || typeof wp.target !== "string" || wp.target.trim().length === 0 || wp.target !== wp.target.trim() || wp.target.includes("://")) {
        throw new Error("write_preview has invalid http_method or target");
      }
      if (!isLowerHex64(wp.target_sha256) || !isLowerHex64(wp.body_sha256) || !isLowerHex64(wp.preview_sha256)) {
        throw new Error("write_preview SHA-256 digests must be 64-char lowercase hex");
      }
      if (reviewedConstraints.map.write_op !== wp.op || reviewedConstraints.map.write_target_sha256 !== wp.target_sha256 || reviewedConstraints.map.write_body_sha256 !== wp.body_sha256 || reviewedConstraints.map.write_preview_sha256 !== wp.preview_sha256) {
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
        sha256Digest(utf8Bytes(wp.http_method + " " + fullURL))
      );
      if (computedTargetHex !== wp.target_sha256 || computedTargetHex !== reviewedConstraints.map.write_target_sha256) {
        throw new Error("write_preview target does not match target_sha256 digest");
      }
      const previewFramed = encodeFields(
        utf8Bytes("workit/lease-write-preview/v1"),
        utf8Bytes("google"),
        utf8Bytes(String(proposal.account || "").trim().toLowerCase()),
        utf8Bytes(wp.op),
        utf8Bytes(wp.http_method),
        utf8Bytes(fullURL),
        computedBodyBytes
      );
      const computedPreviewHex = bytesToLowerHex(sha256Digest(previewFramed));
      if (computedPreviewHex !== wp.preview_sha256 || computedPreviewHex !== reviewedConstraints.map.write_preview_sha256) {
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
        "reviewed resource_constraints"
      );
      if (reviewedConstraints.map.provider !== proposal.provider || String(reviewedConstraints.map.account || "").toLowerCase() !== String(proposal.account || "").toLowerCase()) {
        throw new Error("reviewed lease proposal constraints do not match provider or account");
      }
      return validateReviewedWriteProposal(proposal, reviewedConstraints);
    }
    async function approveLeaseProposal(opts) {
      const gen = currentGen();
      const assertReviewCurrent = opts && typeof opts.assertReviewCurrent === "function" ? opts.assertReviewCurrent : null;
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
      const manifest = opts && opts.manifest || cachedManifest;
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
        "reviewed resource_constraints"
      );
      if (reviewedConstraints.map.provider !== proposal.provider || String(reviewedConstraints.map.account || "").toLowerCase() !== String(proposal.account || "").toLowerCase()) {
        throw new Error("reviewed lease proposal constraints do not match provider or account");
      }
      const isWriteProposal = validateReviewedWriteProposal(proposal, reviewedConstraints);
      if (!grant || !grant.grant_id || !grant.blob) {
        throw new Error("matching unlocked vault grant is required");
      }
      if (grant.provider !== proposal.provider || String(grant.account || "").toLowerCase() !== String(proposal.account || "").toLowerCase()) {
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
        nowSec: preNowSec
      });
      const offerCeremony = await shell.runVerifiedCeremony("lease_approve", {
        epoch: manifest.vault.epoch,
        revision: manifest.vault.revision,
        proposalDigest: proposal.proposal_digest,
        expectedGen: gen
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
          expected_revision: manifest.vault.revision
        },
        gen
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
        nowSec: postOfferNowSec
      });
      if (!offer || offer.grant_id !== grant.grant_id || Number(offer.generation) !== Number(grant.generation) || !offer.proposal || offer.proposal.action !== "lease_approve" || offer.proposal.client_id !== proposal.client_id || offer.proposal.sid !== proposal.sid || offer.proposal.request_hash !== proposal.proposal_digest || Number(offer.proposal.max_calls) !== Number(proposal.max_calls)) {
        throw new Error("lease guest offer does not match the reviewed immutable proposal");
      }
      assertCanonicalOpsEqual(proposal.allowed_ops, offer.proposal.allowed_ops);
      if (isWriteProposal && (Number(offer.proposal.max_calls) !== 1 || offer.proposal.allowed_ops.length !== 1 || offer.proposal.allowed_ops[0] !== proposal.write_preview.op)) {
        throw new Error("write lease guest offer violates single-write max_calls=1 or allowed_ops invariant");
      }
      if (!sameCanonicalStringMap(proposal.resource_constraints, offer.proposal.resource_constraints)) {
        throw new Error("lease guest offer resource_constraints mismatch against reviewed proposal");
      }
      if (typeof offer.offer_expiry !== "number" || !Number.isSafeInteger(offer.offer_expiry) || postOfferNowSec >= offer.offer_expiry) {
        throw new Error("lease guest offer is expired or invalid");
      }
      if (typeof offer.proposal.deadline !== "number" || !Number.isSafeInteger(offer.proposal.deadline) || postOfferNowSec >= offer.proposal.deadline) {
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
        requestHash: requestHashBytes
      });
      const transcriptBytes = marshalGuestOfferTranscript({
        bindingBytes: verified.parsed.outerB,
        blobDigest: verified.parsed.blobDigest,
        proposalBytes: qBytes,
        bootId: decodeBase64URL(offer.boot_id),
        challenge: decodeBase64URL(offer.challenge),
        guestPublicKey: guestPub,
        offerExpiry: BigInt(offer.offer_expiry)
      });
      verifyOffer(
        trustSet,
        decodeBase64URL(offer.signer_id),
        decodeBase64URL(offer.offer_signature),
        transcriptBytes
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
        expectedGen: gen
      });
      assertApprovalCurrent();
      const postApproveNowSec = sampleNowSec(opts);
      if (postApproveNowSec >= offer.offer_expiry || postApproveNowSec >= offer.proposal.deadline || BigInt(postApproveNowSec) >= verified.parsed.binding.expiresAt) {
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
          guest_frame: encodeBase64URL(guestFrame)
        },
        gen
      );
      assertOpCurrent(gen);
      if (approveRes.data && (approveRes.data.rotated === true || Number.isSafeInteger(approveRes.data.generation) && approveRes.data.generation !== grant.generation)) {
        cachedUnlockedGrants = cachedUnlockedGrants.filter((g) => !g || g.grant_id !== grant.grant_id);
      }
      shell.setText("vault-error", "");
      shell.setText("vault-status", "Delegated lease approved and active in RAM");
      return approveRes.data;
    }
    async function listActiveLeases() {
      const gen = currentGen();
      const res = await shell.fetchVaultAPI("/leases/v1", "GET", void 0, gen);
      assertOpCurrent(gen);
      return res.data && Array.isArray(res.data.leases) ? res.data.leases : [];
    }
    async function revokeLease(leaseId) {
      const gen = currentGen();
      const trimmed = String(leaseId || "").trim();
      if (!trimmed) {
        throw new Error("lease_id is required");
      }
      await shell.fetchVaultAPI("/leases/v1/" + encodeURIComponent(trimmed), "DELETE", void 0, gen);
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
        grantCount: cachedUnlockedGrants.length
      })
    };
  }

  // entry.mjs
  var vaultExports = Object.freeze({
    ...crypto_exports,
    ...wrap_exports,
    ...prf_exports,
    ...shell_exports,
    ...trust_exports,
    ...unlock_exports
  });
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
    const shouldStayBlank = preserveMissingAsBlank && items.length > 0 && (missingPrev || keepBlank && prevValue === "");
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
  var DEFAULT_READ_OP_BY_PROVIDER = Object.freeze({
    google: "gmail_search",
    m365: "m365_outlook_search"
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
    return a.grant_id === b.grant_id && a.provider === b.provider && a.account === b.account && a.epoch === b.epoch && a.generation === b.generation && a.revision === b.revision && a.state === b.state && a.blob_hash === b.blob_hash && a.binding_hash === b.binding_hash;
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
      const base = typeof window !== "undefined" && window && window.location && window.location.origin ? window.location.origin : "https://workit.automagik.si";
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
  function bootstrapVaultBrowserUI(win, doc) {
    const shell = createVaultShell({
      window: win,
      document: doc,
      fetch: win.fetch.bind(win),
      navigator: win.navigator,
      setTimeout: win.setTimeout.bind(win),
      clearTimeout: win.clearTimeout.bind(win)
    });
    const client = createVaultClient(shell, {
      pinnedTrustSet: getPinnedGuestTrustSet()
    });
    shell.installLifecycleGuards();
    let pendingRecoveryConfirm = null;
    let displayedVaultVersion = null;
    let displayedSlotsById = /* @__PURE__ */ new Map();
    let displayedGrantsById = /* @__PURE__ */ new Map();
    let displayedLeaseProposal = null;
    let displayedLeaseGrant = null;
    let leaseLookupSeq = 0;
    let activeLeasesSeq = 0;
    const blankedSelects = /* @__PURE__ */ new Set();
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
      displayedSlotsById = /* @__PURE__ */ new Map();
      displayedGrantsById = /* @__PURE__ */ new Map();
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
          reject
        };
      });
    }
    function reconcileManifestGrants(manifest) {
      const manifestGrants = manifest && Array.isArray(manifest.grants) ? manifest.grants : [];
      const unlockedById = /* @__PURE__ */ new Map();
      for (const g of client.getUnlockedGrants()) {
        if (g && g.grant_id) {
          unlockedById.set(g.grant_id, g);
        }
      }
      return manifestGrants.map((summary) => {
        const cached = unlockedById.get(summary.grant_id);
        if (cached && cached.blob && cached.signer_id && cached.receipt && cached.epoch === summary.epoch && cached.generation === summary.generation && cached.provider === summary.provider && cached.account === summary.account && cached.blob_hash === summary.blob_hash && cached.binding_hash === summary.binding_hash) {
          return Object.assign({}, summary, {
            blob: cached.blob,
            signer_id: cached.signer_id,
            receipt: cached.receipt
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
        label: "Passkey " + String(idx + 1) + " (" + String(c.credential_id).slice(0, 12) + (c.device_type ? ", " + String(c.device_type) : "") + ")"
      }));
      setSelectOptions(doc, "vault-create-cred-select", credOptions);
      setSelectOptions(doc, "vault-recovery-cred-select", credOptions);
      setSelectOptions(doc, "vault-reset-cred-select", credOptions);
      const enrolledSlots = manifest.has_vault && manifest.vault && Array.isArray(manifest.vault.slots) ? manifest.vault.slots : [];
      const nextVaultVersion = manifest.has_vault && manifest.vault ? {
        vaultId: manifest.vault.vault_id,
        epoch: manifest.vault.epoch,
        revision: manifest.vault.revision
      } : null;
      const nextSlotsById = /* @__PURE__ */ new Map();
      for (const s of enrolledSlots) {
        if (s && s.kind === "passkey" && s.slot_id) {
          nextSlotsById.set(s.slot_id, {
            slot_id: s.slot_id,
            kind: s.kind,
            epoch: s.epoch
          });
        }
      }
      const nextSelectedSlot = prevSelectedSlotId ? nextSlotsById.get(prevSelectedSlotId) || null : null;
      if (!prevSelectedSlotId || !sameVaultVersion(prevVaultVersion, nextVaultVersion) || !sameSlotTarget(prevSelectedSlot, nextSelectedSlot)) {
        setCheckboxChecked(doc, "vault-remove-slot-confirm", false);
      }
      if (!sameVaultVersion(prevVaultVersion, nextVaultVersion)) {
        setCheckboxChecked(doc, "lease-approve-confirm", false);
      }
      displayedVaultVersion = nextVaultVersion;
      displayedSlotsById = nextSlotsById;
      const enrolledPasskeyIds = new Set(
        enrolledSlots.filter((s) => s.kind === "passkey").map((s) => s.slot_id)
      );
      const addableCreds = credOptions.filter((opt) => !enrolledPasskeyIds.has(opt.value));
      setSelectOptions(doc, "vault-add-slot-select", addableCreds.length > 0 ? addableCreds : credOptions);
      const removableSlots = enrolledSlots.filter((s) => s.kind === "passkey").map((s, idx) => ({
        value: s.slot_id,
        label: "Enrolled passkey " + String(idx + 1) + " (" + String(s.slot_id).slice(0, 12) + ")"
      }));
      const slotSelectResult = setSelectOptions(doc, "vault-remove-slot-select", removableSlots, {
        preserveMissingAsBlank: true,
        keepBlank: blankedSelects.has("vault-remove-slot-select"),
        blankLabel: "-- Select passkey slot --"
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
          String(pkCount) + " passkey slot(s), " + String(recCount) + " recovery slot(s)"
        );
      } else {
        shell.setText("vault-slots-list", "No vault slots enrolled");
      }
      const displayGrants = reconcileManifestGrants(manifest);
      const nextGrantsById = /* @__PURE__ */ new Map();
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
          (g) => String(g.provider) + " / " + String(g.account || "(pending)") + " [" + String(g.state) + ", gen " + String(g.generation) + ", rev " + String(g.revision) + "]"
        );
        shell.setText("vault-grants-list", summaryLines.join(" | "));
        const grantSelectResult = setSelectOptions(
          doc,
          "vault-grant-select",
          displayGrants.map((g) => ({
            value: g.grant_id,
            label: String(g.provider) + ": " + String(g.account || g.grant_id.slice(0, 10)) + " (" + String(g.state) + ", gen " + String(g.generation) + ", rev " + String(g.revision) + ")"
          })),
          {
            preserveMissingAsBlank: true,
            keepBlank: blankedSelects.has("vault-grant-select"),
            blankLabel: "-- Select vault grant --"
          }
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
          "Print requested (warning: OS print spooler and printer memory will process this recovery code)."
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
        const normalized = String(entered || "").replace(/[\s-]+/g, "").toUpperCase();
        if (normalized !== pendingRecoveryConfirm.expectedCanonical) {
          shell.setText(
            "vault-error",
            "Re-entered recovery code does not match. Commit blocked until the exact 52-char code is entered."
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
            confirmRecoveryCode: requestRecoveryConfirmation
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
            (c) => c && c.credential_id === replacementCredentialId
          );
          await client.recoverVault({
            manifest,
            recoveryCode: code,
            replacementCredentialId,
            transports: credMeta && credMeta.transports,
            confirmNewRecoveryCode: requestRecoveryConfirmation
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
            transports: credMeta && credMeta.transports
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
          const freshSlot = freshVault && Array.isArray(freshVault.slots) ? freshVault.slots.find((s) => s && s.kind === "passkey" && s.slot_id === capturedSlotId) || null : null;
          if (!freshVault || !freshSlot || freshVault.vault_id !== capturedVaultVersion.vaultId || freshVault.epoch !== capturedVaultVersion.epoch || freshVault.revision !== capturedVaultVersion.revision || freshSlot.epoch !== capturedSlot.epoch) {
            setCheckboxChecked(doc, "vault-remove-slot-confirm", false);
            throw new Error(
              "selected passkey slot or vault version changed before removal; review the updated selection and confirm again"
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
            (c) => c && c.credential_id === replacementCredentialId
          );
          await client.destructiveResetVault({
            manifest,
            confirmDestructive: true,
            replacementCredentialId,
            transports: credMeta && credMeta.transports,
            confirmNewRecoveryCode: requestRecoveryConfirmation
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
            readonly: true
          };
          if (provider === "google") {
            startOpts.services = ["gmail", "calendar"];
          }
          const started = await client.startVaultGrant(startOpts);
          setSafeAuthorizeLink(doc, started && started.authorize_url ? started.authorize_url : "");
          shell.setText("vault-error", "");
          shell.setText(
            "vault-status",
            "Provider authorization started (" + String(provider) + "). Complete consent and return here to acknowledge."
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
                pending_until: void 0
              })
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
              "selected vault grant changed or disappeared before deletion; review the updated grant and confirm again"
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
          const capturedToolName = readInputValue(doc, "vault-exec-op-select") || capturedGrant && DEFAULT_READ_OP_BY_PROVIDER[capturedGrant.provider] || DEFAULT_READ_OP_BY_PROVIDER.google;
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
          if (!freshVault || freshVault.vault_id !== capturedVaultVersion.vaultId || freshVault.epoch !== capturedVaultVersion.epoch || freshVault.revision !== capturedVaultVersion.revision || !grant || !sameGrantTarget(capturedGrant, grant)) {
            setCheckboxChecked(doc, "vault-exec-approve-check", false);
            throw new Error(
              "selected vault grant or vault version changed before execution; review and approve again"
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
              tool: capturedToolName
            },
            requestRaw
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
        const constraints = p.resource_constraints && typeof p.resource_constraints === "object" ? Object.keys(p.resource_constraints).sort().map((k) => String(k) + "=" + String(p.resource_constraints[k])).join(", ") : "";
        const wp = p.write_preview && typeof p.write_preview === "object" && !Array.isArray(p.write_preview) ? p.write_preview : null;
        if (wp) {
          const paramsText = wp.params && typeof wp.params === "object" && !Array.isArray(wp.params) ? Object.keys(wp.params).sort().map((k) => String(k) + "=" + String(wp.params[k])).join(", ") || "(none)" : "(none)";
          const disclosureText = p.disclosure_summary || "Explicit one-write approval only. App op constraints may be narrower than provider OAuth permissions.";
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
            "Proposal expires: " + String(p.expires_at || "")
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
          "Proposal expires: " + String(p.expires_at || "")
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
          "Active delegated leases: " + items.map(
            (l) => String(l.client_id) + " -> " + String(l.provider) + ":" + String(l.account) + " (" + String(l.used_calls) + "/" + String(l.max_calls) + " calls, expires " + String(l.expires_at) + ")"
          ).join("; ")
        );
        setSelectOptions(
          doc,
          "lease-revoke-select",
          items.map((l) => ({
            value: l.lease_id,
            label: String(l.client_id) + " — " + String(l.provider) + ":" + String(l.account) + " (" + String(l.lease_id).slice(0, 8) + ")"
          }))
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
          const hasWriteField = proposal && proposal.write_preview !== void 0 && proposal.write_preview !== null || proposal && proposal.resource_constraints && typeof proposal.resource_constraints === "object" && Object.keys(proposal.resource_constraints).some((k) => k.startsWith("write_"));
          if (hasWriteField) {
            await client.validateLeaseProposalPreview(proposal);
            if (reqSeq !== leaseLookupSeq) {
              return;
            }
          }
          if (readInputValue(doc, "lease-pairing-ref-input").trim() !== pairingRef) {
            return;
          }
          const matchedGrant = proposal && proposal.grant && proposal.grant.grant_id ? findGrantById(manifest, proposal.grant.grant_id) || Object.assign({}, proposal.grant) : null;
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
          const capturedGrant = displayedLeaseGrant ? Object.assign({}, displayedLeaseGrant) : capturedProposal && capturedProposal.grant ? Object.assign({}, capturedProposal.grant) : null;
          const capturedVaultVersion = displayedVaultVersion ? Object.assign({}, displayedVaultVersion) : null;
          if (!capturedProposal || !capturedProposal.pairing_ref || !capturedProposal.proposal_digest || !capturedProposal.grant || !capturedGrant || !capturedVaultVersion || capturedPairingRef !== capturedProposal.pairing_ref) {
            setCheckboxChecked(doc, "lease-approve-confirm", false);
            throw new Error("look up a valid lease pairing reference before approving");
          }
          const matchesActiveLeaseReview = () => leaseLookupSeq === capturedLookupSeq && Boolean(displayedLeaseProposal) && displayedLeaseProposal.pairing_ref === capturedProposal.pairing_ref && displayedLeaseProposal.proposal_digest === capturedProposal.proposal_digest && Boolean(displayedLeaseGrant) && sameGrantTarget(capturedGrant, displayedLeaseGrant) && sameVaultVersion(capturedVaultVersion, displayedVaultVersion) && readInputValue(doc, "lease-pairing-ref-input").trim() === capturedPairingRef;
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
          if (!freshVault || freshVault.vault_id !== capturedVaultVersion.vaultId || freshVault.epoch !== capturedVaultVersion.epoch || freshVault.revision !== capturedVaultVersion.revision) {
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
            assertReviewCurrent: assertReviewTargetCurrent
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
          return client.loadManifest().then((manifest) => {
            if (manifest) {
              renderManifestState(manifest);
              if (manifest.delegated_leases_enabled === true) {
                return refreshActiveLeases().then(() => manifest);
              }
            }
            return manifest;
          }).catch(() => null);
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
})();
