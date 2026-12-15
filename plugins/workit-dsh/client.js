window.__ModuleLoader__.load({
  id: '@automagik/workit-dsh',
  factory: (require) => {
    const module = { exports: {} }
var __create = Object.create;
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __getProtoOf = Object.getPrototypeOf;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toESM = (mod, isNodeMode, target) => (target = mod != null ? __create(__getProtoOf(mod)) : {}, __copyProps(
  // If the importer is in node compatibility mode or this is not an ESM
  // file that has been converted to a CommonJS file using a Babel-
  // compatible transform (i.e. "__esModule" has not been set), then set
  // "default" to the CommonJS "module.exports" for node compatibility.
  isNodeMode || !mod || !mod.__esModule ? __defProp(target, "default", { value: mod, enumerable: true }) : target,
  mod
));
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// src/client/index.js
var index_exports = {};
__export(index_exports, {
  apply: () => apply
});
module.exports = __toCommonJS(index_exports);

// src/client/payload.js
var WORKIT_MCP_PREFIX = "mcp__workit__";
var SENSITIVE_KEY_RE = /(?:^|[_-])(token|access_token|refresh_token|id_token|secret|client_secret|password|passwd|authorization|auth_header|bearer|cookie|credential|credentials|private_key|api_key|apikey|client_key|master_key)(?:$|[_-])/i;
var SENSITIVE_SUBSTR_RE = /token|secret|password|passwd|credential|cookie|bearer|private_key|api_key/i;
function normalizeToolName(rawName) {
  if (typeof rawName !== "string") {
    return "";
  }
  const trimmed = rawName.trim();
  if (trimmed.startsWith(WORKIT_MCP_PREFIX)) {
    return trimmed.slice(WORKIT_MCP_PREFIX.length);
  }
  return trimmed;
}
function expandWorkitToolNames(bareNames) {
  const out = [];
  const seen = /* @__PURE__ */ new Set();
  for (const name of bareNames) {
    if (typeof name !== "string" || !name.trim()) {
      continue;
    }
    const bare = normalizeToolName(name);
    const mounted = `${WORKIT_MCP_PREFIX}${bare}`;
    if (!seen.has(mounted)) {
      seen.add(mounted);
      out.push(mounted);
    }
    if (!seen.has(bare)) {
      seen.add(bare);
      out.push(bare);
    }
  }
  return out;
}
function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}
function asObject(value) {
  return isPlainObject(value) ? value : {};
}
function asArray(value) {
  return Array.isArray(value) ? value : [];
}
function firstString(...values) {
  for (const val of values) {
    if (typeof val === "string" && val.trim().length > 0) {
      return val.replace(/^ +| +$/g, "");
    }
  }
  return "";
}
function truncateText(raw, maxLen = 180) {
  if (typeof raw !== "string") {
    return "";
  }
  const clean = raw.replace(/\s+/g, " ").trim();
  if (clean.length <= maxLen) {
    return clean;
  }
  return clean.slice(0, Math.max(0, maxLen - 1)).trimEnd() + "…";
}
function formatBytes(bytes) {
  const num = Number(bytes);
  if (!Number.isFinite(num) || num < 0) {
    return "";
  }
  if (num < 1024) {
    return `${Math.round(num)} B`;
  }
  if (num < 1024 * 1024) {
    return `${(num / 1024).toFixed(1)} KB`;
  }
  return `${(num / (1024 * 1024)).toFixed(1)} MB`;
}
var SAFE_ERROR_CODE_RE = /^[a-zA-Z0-9_.-]{1,48}$/;
var SAFE_SCOPE_TOKEN_RE = /^[a-zA-Z0-9_.:/-]{1,160}$/;
var ISO_DATE_ONLY_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
var ISO_DATETIME_RE = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?$/i;
var UTC_ZONES = /* @__PURE__ */ new Set(["utc", "etc/utc", "gmt", "etc/gmt", "z"]);
function sanitizeErrorCode(raw) {
  if (typeof raw !== "string") {
    return "";
  }
  const trimmed = raw.trim();
  if (!SAFE_ERROR_CODE_RE.test(trimmed)) {
    return "";
  }
  return trimmed;
}
function formatSafeError(defaultMessage, errorCode = "") {
  const code = sanitizeErrorCode(errorCode);
  if (code) {
    return `${defaultMessage} (${code})`;
  }
  return defaultMessage;
}
function sanitizeScopeToken(raw) {
  if (typeof raw !== "string") {
    return "";
  }
  const trimmed = raw.trim();
  if (!SAFE_SCOPE_TOKEN_RE.test(trimmed)) {
    return "";
  }
  return trimmed;
}
function formatShortDate(raw, timeZone = "") {
  if (typeof raw !== "string" || !raw.trim()) {
    return "";
  }
  const trimmed = raw.trim();
  const tz = typeof timeZone === "string" ? timeZone.replace(/\s+/g, " ").trim() : "";
  const dateOnly = ISO_DATE_ONLY_RE.exec(trimmed);
  if (dateOnly) {
    return `${dateOnly[1]}-${dateOnly[2]}-${dateOnly[3]}`;
  }
  const isoMatch = ISO_DATETIME_RE.exec(trimmed);
  if (isoMatch) {
    const [, yyyy2, mm2, dd2, hh2, min2, , offset] = isoMatch;
    if (offset) {
      const normOffset = offset.length === 5 && (offset[0] === "+" || offset[0] === "-") ? `${offset.slice(0, 3)}:${offset.slice(3)}` : offset;
      const parseTarget = offset === normOffset ? trimmed : `${trimmed.slice(0, -offset.length)}${normOffset}`;
      const ms2 = Date.parse(parseTarget);
      if (Number.isFinite(ms2)) {
        const d2 = new Date(ms2);
        const uY = d2.getUTCFullYear();
        const uM = String(d2.getUTCMonth() + 1).padStart(2, "0");
        const uD = String(d2.getUTCDate()).padStart(2, "0");
        const uH = String(d2.getUTCHours()).padStart(2, "0");
        const uMin = String(d2.getUTCMinutes()).padStart(2, "0");
        return `${uY}-${uM}-${uD} ${uH}:${uMin} UTC`;
      }
      return `${yyyy2}-${mm2}-${dd2} ${hh2}:${min2}`;
    }
    if (tz) {
      if (UTC_ZONES.has(tz.toLowerCase())) {
        return `${yyyy2}-${mm2}-${dd2} ${hh2}:${min2} UTC`;
      }
      return `${yyyy2}-${mm2}-${dd2} ${hh2}:${min2} ${truncateText(tz, 32)}`;
    }
    return `${yyyy2}-${mm2}-${dd2} ${hh2}:${min2}`;
  }
  const ms = Date.parse(trimmed);
  if (!Number.isFinite(ms)) {
    return truncateText(trimmed, 32);
  }
  const d = new Date(ms);
  const yyyy = d.getUTCFullYear();
  const mm = String(d.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(d.getUTCDate()).padStart(2, "0");
  const hh = String(d.getUTCHours()).padStart(2, "0");
  const min = String(d.getUTCMinutes()).padStart(2, "0");
  if (trimmed.length <= 10) {
    return `${yyyy}-${mm}-${dd}`;
  }
  return `${yyyy}-${mm}-${dd} ${hh}:${min} UTC`;
}
function isSensitiveKey(key) {
  if (typeof key !== "string") {
    return false;
  }
  return SENSITIVE_KEY_RE.test(key) || SENSITIVE_SUBSTR_RE.test(key);
}
function tryParseJsonString(raw) {
  if (typeof raw !== "string") {
    return { parsed: null, ok: false };
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return { parsed: null, ok: false };
  }
  if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) {
    return { parsed: null, ok: false };
  }
  try {
    return { parsed: JSON.parse(trimmed), ok: true };
  } catch {
    return { parsed: null, ok: false };
  }
}
function readArgField(argSource, key) {
  if (!argSource || typeof key !== "string" || !key) {
    return void 0;
  }
  if (typeof argSource === "function") {
    try {
      return argSource(key);
    } catch {
      return void 0;
    }
  }
  if (isPlainObject(argSource)) {
    return argSource[key];
  }
  return void 0;
}
function coerceStructuredArgValue(key, rawValue) {
  if (rawValue === void 0 || rawValue === null) {
    return void 0;
  }
  if (typeof rawValue !== "string") {
    return rawValue;
  }
  const trimmed = rawValue.trim();
  if (key === "dry_run" || key === "check" || key === "readonly" || key === "export_docx") {
    if (trimmed === "true") return true;
    if (trimmed === "false") return false;
  }
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    const res = tryParseJsonString(trimmed);
    if (res.ok) {
      return res.parsed;
    }
  }
  return rawValue;
}
function extractToolArgs(argValue, arg = null, knownKeys = []) {
  const out = {};
  const seedFrom = (source) => {
    if (isPlainObject(source)) {
      Object.assign(out, source);
    } else if (typeof source === "string") {
      const res = tryParseJsonString(source);
      if (res.ok && isPlainObject(res.parsed)) {
        Object.assign(out, res.parsed);
      }
    }
  };
  seedFrom(arg);
  seedFrom(argValue);
  if (Array.isArray(knownKeys)) {
    for (const key of knownKeys) {
      const fromVal = readArgField(argValue, key);
      if (fromVal !== void 0) {
        out[key] = coerceStructuredArgValue(key, fromVal);
        continue;
      }
      const fromArg = readArgField(arg, key);
      if (fromArg !== void 0) {
        out[key] = coerceStructuredArgValue(key, fromArg);
      }
    }
  }
  return out;
}
function extractSafePreviewEntries(obj, maxEntries = 8) {
  if (!isPlainObject(obj)) {
    return [];
  }
  const entries = [];
  for (const [key, val] of Object.entries(obj)) {
    if (entries.length >= maxEntries) {
      break;
    }
    if (isSensitiveKey(key) || val === void 0 || val === null || val === "") {
      continue;
    }
    let formatted = "";
    if (typeof val === "string") {
      formatted = truncateText(val, 120);
    } else if (typeof val === "number" || typeof val === "boolean") {
      formatted = String(val);
    } else if (Array.isArray(val)) {
      const simple = val.filter((item) => typeof item === "string" || typeof item === "number").slice(0, 4);
      formatted = simple.length > 0 ? truncateText(simple.join(", "), 120) : `${val.length} item${val.length === 1 ? "" : "s"}`;
    } else if (isPlainObject(val)) {
      const subKeys = Object.keys(val).filter((k) => !isSensitiveKey(k));
      formatted = subKeys.length > 0 ? `{${subKeys.slice(0, 4).join(", ")}${subKeys.length > 4 ? ", …" : ""}}` : "{}";
    }
    if (formatted) {
      entries.push({ key, value: formatted });
    }
  }
  return entries;
}
function parseToolPayload(content, argValue = null, options = {}) {
  const safeOpts = isPlainObject(options) ? options : {};
  const args = extractToolArgs(argValue, safeOpts.arg || null, safeOpts.argKeys || []);
  const callObj = isPlainObject(safeOpts.call) ? safeOpts.call : null;
  let data = null;
  let list = null;
  let parseFailed = false;
  let isError = Boolean(callObj && (callObj.isError === true || callObj.is_error === true));
  const inspectStructured = (obj) => {
    if (!isPlainObject(obj)) {
      return;
    }
    if (obj.isError === true || obj.is_error === true || obj.ok === false) {
      isError = true;
    }
    if (obj.structuredContent && isPlainObject(obj.structuredContent)) {
      data = obj.structuredContent;
      return;
    }
    if (Array.isArray(obj.content)) {
      const texts = [];
      for (const item of obj.content) {
        if (isPlainObject(item) && typeof item.text === "string") {
          texts.push(item.text);
        } else if (typeof item === "string") {
          texts.push(item);
        }
      }
      const joined = texts.join("\n").trim();
      if (joined) {
        const res = tryParseJsonString(joined);
        if (res.ok) {
          if (isPlainObject(res.parsed)) {
            data = res.parsed;
          } else if (Array.isArray(res.parsed)) {
            list = res.parsed;
          }
        } else if (joined.startsWith("{") || joined.startsWith("[")) {
          parseFailed = true;
        }
      }
      return;
    }
    data = obj;
  };
  try {
    if (typeof content === "string") {
      const trimmed = content.trim();
      const res = tryParseJsonString(trimmed);
      if (res.ok) {
        if (isPlainObject(res.parsed)) {
          inspectStructured(res.parsed);
        } else if (Array.isArray(res.parsed)) {
          list = res.parsed;
        }
      } else if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
        parseFailed = true;
      }
    } else if (Array.isArray(content)) {
      const texts = [];
      for (const item of content) {
        if (isPlainObject(item) && typeof item.text === "string") {
          texts.push(item.text);
        } else if (typeof item === "string") {
          texts.push(item);
        }
      }
      if (texts.length > 0) {
        const joined = texts.join("\n").trim();
        const res = tryParseJsonString(joined);
        if (res.ok) {
          if (isPlainObject(res.parsed)) {
            inspectStructured(res.parsed);
          } else if (Array.isArray(res.parsed)) {
            list = res.parsed;
          }
        } else if (joined.startsWith("{") || joined.startsWith("[")) {
          parseFailed = true;
        }
      } else {
        list = content;
      }
    } else if (isPlainObject(content)) {
      inspectStructured(content);
    }
  } catch {
    parseFailed = true;
  }
  let errorCode = "";
  if (data) {
    if (typeof data.error === "string" && data.error.trim()) {
      isError = true;
    } else if (isPlainObject(data.error)) {
      isError = true;
      errorCode = sanitizeErrorCode(data.error.code);
    } else if (data.outcome === "rejected" || data.outcome === "failed" || data.outcome === "error") {
      isError = true;
    }
  }
  const errorMessage = errorCode ? formatSafeError("Operation failed.", errorCode) : "";
  return {
    data,
    list,
    args,
    isError,
    errorCode,
    errorMessage,
    parseFailed
  };
}

// src/client/safe-url.js
var CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
var EXPLICIT_HTTPS_PREFIX_RE = /^https:\/\//i;
var GOOGLE_DOCS_ALLOWED_HOSTS = /* @__PURE__ */ new Set([
  "docs.google.com",
  "drive.google.com"
]);
function validateHttpsUrl(rawUrl, allowedHosts = null) {
  if (typeof rawUrl !== "string" || CONTROL_CHAR_RE.test(rawUrl)) {
    return null;
  }
  const trimmed = rawUrl.trim();
  if (!trimmed || !EXPLICIT_HTTPS_PREFIX_RE.test(trimmed)) {
    return null;
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:") {
    return null;
  }
  if (parsed.username || parsed.password) {
    return null;
  }
  if (!parsed.hostname) {
    return null;
  }
  if (allowedHosts) {
    const allowedSet = allowedHosts instanceof Set ? allowedHosts : new Set(Array.from(allowedHosts, (h2) => String(h2).toLowerCase()));
    if (!allowedSet.has(parsed.hostname.toLowerCase())) {
      return null;
    }
  }
  return parsed.toString();
}
function validateGoogleDocsUrl(rawUrl) {
  return validateHttpsUrl(rawUrl, GOOGLE_DOCS_ALLOWED_HOSTS);
}
function firstValidHttpsUrl(candidates, allowedHosts = null) {
  if (!Array.isArray(candidates)) {
    return null;
  }
  for (const candidate of candidates) {
    const valid = validateHttpsUrl(candidate, allowedHosts);
    if (valid) {
      return valid;
    }
  }
  return null;
}
function firstValidGoogleDocsUrl(candidates) {
  return firstValidHttpsUrl(candidates, GOOGLE_DOCS_ALLOWED_HOSTS);
}

// src/client/workspace-path.js
var CONTROL_CHAR_RE2 = /[\u0000-\u001f\u007f]/;
var WINDOWS_DRIVE_RE = /^[A-Za-z]:/;
var SAFE_FILENAME_CHARS_RE = /[^A-Za-z0-9._\- ()[\]+]/g;
var PREVIEWABLE_EXTENSIONS = /* @__PURE__ */ new Set([
  ".docx",
  ".pptx",
  ".xlsx",
  ".pdf",
  ".doc",
  ".ppt",
  ".xls",
  ".csv",
  ".md",
  ".txt"
]);
function sanitizeFilename(rawName) {
  if (typeof rawName !== "string" || CONTROL_CHAR_RE2.test(rawName)) {
    return "";
  }
  const trimmed = rawName.trim();
  if (!trimmed) {
    return "";
  }
  const base = trimmed.replace(/\\/g, "/").split("/").pop() || "";
  if (!base || base === "." || base === "..") {
    return "";
  }
  return base.replace(SAFE_FILENAME_CHARS_RE, "_").slice(0, 180);
}
function validateWorkitSubsegments(tailSegments) {
  if (!Array.isArray(tailSegments) || tailSegments.length === 0) {
    return null;
  }
  const cleaned = [];
  for (const rawSeg of tailSegments) {
    if (!rawSeg || rawSeg === "." || rawSeg === "..") {
      return null;
    }
    if (CONTROL_CHAR_RE2.test(rawSeg) || WINDOWS_DRIVE_RE.test(rawSeg)) {
      return null;
    }
    if (rawSeg.startsWith(".")) {
      return null;
    }
    cleaned.push(rawSeg);
  }
  const filename = cleaned[cleaned.length - 1];
  if (!filename || filename.length > 255) {
    return null;
  }
  return cleaned;
}
function normalizeWorkitRelPath(rawPath) {
  if (typeof rawPath !== "string" || CONTROL_CHAR_RE2.test(rawPath)) {
    return null;
  }
  const trimmed = rawPath.trim();
  if (!trimmed) {
    return null;
  }
  if (trimmed.startsWith("/") || trimmed.startsWith("\\")) {
    return null;
  }
  if (WINDOWS_DRIVE_RE.test(trimmed)) {
    return null;
  }
  const normalized = trimmed.replace(/\\/g, "/");
  const rawSegments = normalized.split("/");
  const segments = [];
  for (const seg of rawSegments) {
    if (seg === "" || seg === ".") {
      continue;
    }
    if (seg === "..") {
      return null;
    }
    segments.push(seg);
  }
  if (segments.length < 3) {
    return null;
  }
  if (WINDOWS_DRIVE_RE.test(segments[0])) {
    return null;
  }
  if (segments[0] !== ".workit" || segments[1] !== "docs") {
    return null;
  }
  const tail = validateWorkitSubsegments(segments.slice(2));
  if (!tail) {
    return null;
  }
  return [".workit", "docs", ...tail].join("/");
}
function extractWorkitDocFromAbsolutePath(absolutePath) {
  if (typeof absolutePath !== "string" || CONTROL_CHAR_RE2.test(absolutePath)) {
    return null;
  }
  const trimmed = absolutePath.trim();
  if (!trimmed) {
    return null;
  }
  const normalized = trimmed.replace(/\\/g, "/");
  const parts = normalized.split("/");
  for (const part of parts) {
    if (part === "..") {
      return null;
    }
  }
  const markerIndices = [];
  for (let i = 0; i < parts.length - 1; i += 1) {
    if (parts[i] === ".workit" && parts[i + 1] === "docs") {
      markerIndices.push(i);
    }
  }
  if (markerIndices.length !== 1) {
    return null;
  }
  const markerIndex = markerIndices[0];
  for (let i = 0; i < markerIndex; i += 1) {
    if (parts[i] === ".meta") {
      return null;
    }
  }
  const rawTail = parts.slice(markerIndex + 2);
  const tail = validateWorkitSubsegments(rawTail);
  if (!tail) {
    return null;
  }
  const relPath = [".workit", "docs", ...tail].join("/");
  const filename = tail[tail.length - 1];
  const dotIdx = filename.lastIndexOf(".");
  const extension = dotIdx > 0 ? filename.slice(dotIdx).toLowerCase() : "";
  return { relPath, filename, extension };
}
function normalizeVerifiedAbsolutePath(rawAbsolutePath) {
  const doc = extractWorkitDocFromAbsolutePath(rawAbsolutePath);
  if (!doc) {
    return null;
  }
  const trimmed = rawAbsolutePath.trim();
  const isPosixAbs = trimmed.startsWith("/");
  const isWinAbs = /^[A-Za-z]:[/\\]/.test(trimmed);
  if (!isPosixAbs && !isWinAbs) {
    return null;
  }
  const normalized = trimmed.replace(/\\/g, "/");
  const parts = normalized.split("/");
  const cleaned = [];
  for (let i = 0; i < parts.length; i += 1) {
    const seg = parts[i];
    if (!seg || seg === ".") {
      continue;
    }
    if (seg === "..") {
      return null;
    }
    cleaned.push(seg);
  }
  if (cleaned.length < 3) {
    return null;
  }
  if (isWinAbs) {
    cleaned[0] = cleaned[0].toUpperCase();
    return cleaned.join("/");
  }
  return `/${cleaned.join("/")}`;
}
function buildVerifiedAbsolutePath(rawWorkspaceRoot, rawRelPath) {
  if (typeof rawWorkspaceRoot !== "string" || CONTROL_CHAR_RE2.test(rawWorkspaceRoot)) {
    return null;
  }
  const root = rawWorkspaceRoot.trim().replace(/\\/g, "/").replace(/\/+$/, "");
  if (!root) {
    return null;
  }
  if (!root.startsWith("/") && !/^[A-Za-z]:/.test(root)) {
    return null;
  }
  const relPath = normalizeWorkitRelPath(rawRelPath);
  if (!relPath) {
    return null;
  }
  return normalizeVerifiedAbsolutePath(`${root}/${relPath}`);
}
function isPreviewableDocPath(relPath) {
  if (typeof relPath !== "string") {
    return false;
  }
  const dotIdx = relPath.lastIndexOf(".");
  if (dotIdx <= 0) {
    return false;
  }
  return PREVIEWABLE_EXTENSIONS.has(relPath.slice(dotIdx).toLowerCase());
}
function extractMirrorPathFromPayload(payload, argValue = null) {
  const candidates = [];
  const collect = (obj) => {
    if (!obj || typeof obj !== "object") {
      return;
    }
    const keys = [
      "workspace_path",
      "mirror_path",
      "local_path",
      "rel_path",
      "workit_doc_path",
      "file_path",
      "output_path",
      "path"
    ];
    for (const key of keys) {
      if (typeof obj[key] === "string") {
        candidates.push(obj[key]);
      }
    }
    if (obj.mirror && typeof obj.mirror === "object") {
      if (typeof obj.mirror.path === "string") candidates.push(obj.mirror.path);
      if (typeof obj.mirror.rel_path === "string") candidates.push(obj.mirror.rel_path);
    }
    if (obj.file && typeof obj.file === "object") {
      if (typeof obj.file.workspace_path === "string") candidates.push(obj.file.workspace_path);
      if (typeof obj.file.path === "string") candidates.push(obj.file.path);
    }
  };
  collect(payload);
  collect(argValue);
  for (const candidate of candidates) {
    const rel = normalizeWorkitRelPath(candidate);
    if (rel) {
      return rel;
    }
  }
  return null;
}
function openWorkitPreview(omni2, sessionId, rawRelPath, options) {
  if (!omni2 || typeof omni2.openWorkspaceFile !== "function") {
    return false;
  }
  if (typeof sessionId !== "string" || CONTROL_CHAR_RE2.test(sessionId) || !sessionId.trim()) {
    return false;
  }
  const relPath = normalizeWorkitRelPath(rawRelPath);
  if (!relPath) {
    return false;
  }
  try {
    return Boolean(omni2.openWorkspaceFile(sessionId.trim(), relPath, options));
  } catch {
    return false;
  }
}

// src/client/ui.js
var import_react = __toESM(require("react"), 1);
var h = import_react.default.createElement;
var TONE_STYLES = {
  neutral: {
    background: "var(--bg-tertiary, rgba(127, 127, 127, 0.14))",
    color: "var(--text-secondary, #4b5563)",
    borderColor: "var(--border-subtle, rgba(127, 127, 127, 0.22))"
  },
  info: {
    background: "rgba(0, 112, 135, 0.12)",
    color: "var(--accent-primary, #007087)",
    borderColor: "rgba(0, 112, 135, 0.28)"
  },
  success: {
    background: "rgba(22, 163, 74, 0.12)",
    color: "#15803d",
    borderColor: "rgba(22, 163, 74, 0.28)"
  },
  warning: {
    background: "rgba(217, 119, 6, 0.14)",
    color: "#b45309",
    borderColor: "rgba(217, 119, 6, 0.3)"
  },
  danger: {
    background: "rgba(220, 38, 38, 0.12)",
    color: "#b91c1c",
    borderColor: "rgba(220, 38, 38, 0.28)"
  }
};
var styles = {
  card: {
    display: "flex",
    flexDirection: "column",
    gap: "8px",
    padding: "10px 12px",
    borderRadius: "10px",
    border: "1px solid var(--border-subtle, rgba(127, 127, 127, 0.22))",
    background: "var(--bg-secondary, rgba(127, 127, 127, 0.05))",
    color: "var(--text-primary, inherit)",
    fontSize: "12.5px",
    lineHeight: 1.45
  },
  header: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "8px",
    flexWrap: "wrap"
  },
  titleGroup: {
    display: "flex",
    alignItems: "center",
    gap: "6px",
    minWidth: 0,
    flexWrap: "wrap"
  },
  title: {
    fontWeight: 600,
    fontSize: "13px",
    overflowWrap: "anywhere"
  },
  muted: {
    color: "var(--text-secondary, rgba(127, 127, 127, 0.85))",
    fontSize: "11.5px",
    overflowWrap: "anywhere"
  },
  badge: {
    display: "inline-flex",
    alignItems: "center",
    padding: "1px 7px",
    borderRadius: "999px",
    border: "1px solid transparent",
    fontSize: "11px",
    fontWeight: 600,
    lineHeight: 1.5,
    whiteSpace: "nowrap"
  },
  rowList: {
    display: "flex",
    flexDirection: "column",
    gap: "6px"
  },
  row: {
    display: "flex",
    flexDirection: "column",
    gap: "2px",
    padding: "6px 8px",
    borderRadius: "7px",
    background: "var(--bg-primary, rgba(255, 255, 255, 0.04))",
    border: "1px solid var(--border-subtle, rgba(127, 127, 127, 0.16))"
  },
  rowTop: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "8px",
    flexWrap: "wrap"
  },
  actionsRow: {
    display: "flex",
    alignItems: "center",
    gap: "6px",
    flexWrap: "wrap",
    marginTop: "2px"
  },
  button: {
    appearance: "none",
    display: "inline-flex",
    alignItems: "center",
    justifyContent: "center",
    gap: "5px",
    padding: "4px 10px",
    borderRadius: "7px",
    border: "1px solid var(--border-subtle, rgba(127, 127, 127, 0.3))",
    background: "var(--bg-primary, transparent)",
    color: "var(--text-primary, inherit)",
    fontSize: "12px",
    fontWeight: 600,
    cursor: "pointer",
    textDecoration: "none"
  },
  buttonPrimary: {
    background: "var(--accent-primary, #007087)",
    borderColor: "var(--accent-primary, #007087)",
    color: "#ffffff"
  },
  buttonDanger: {
    background: "rgba(220, 38, 38, 0.12)",
    borderColor: "rgba(220, 38, 38, 0.32)",
    color: "#b91c1c"
  },
  code: {
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
    fontSize: "11.5px",
    padding: "1px 4px",
    borderRadius: "4px",
    background: "var(--bg-tertiary, rgba(127, 127, 127, 0.12))",
    overflowWrap: "anywhere"
  },
  delText: {
    textDecoration: "line-through",
    background: "rgba(220, 38, 38, 0.14)",
    color: "#b91c1c",
    padding: "1px 4px",
    borderRadius: "4px",
    overflowWrap: "anywhere"
  },
  insText: {
    background: "rgba(22, 163, 74, 0.14)",
    color: "#15803d",
    padding: "1px 4px",
    borderRadius: "4px",
    overflowWrap: "anywhere"
  }
};
function Badge({ label, tone = "neutral" }) {
  if (!label) {
    return null;
  }
  const palette = TONE_STYLES[tone] || TONE_STYLES.neutral;
  return h(
    "span",
    {
      style: { ...styles.badge, ...palette },
      "data-workit-badge": tone
    },
    label
  );
}
function Card({ testId, title, badge, badgeTone = "neutral", subtitle, children }) {
  return h(
    "div",
    {
      style: styles.card,
      "data-workit-card": testId || "workit"
    },
    h(
      "div",
      { style: styles.header },
      h(
        "div",
        { style: styles.titleGroup },
        h("span", { style: styles.title }, title),
        badge ? h(Badge, { label: badge, tone: badgeTone }) : null
      ),
      subtitle ? h("span", { style: styles.muted }, subtitle) : null
    ),
    children
  );
}
function ActionButton({ label, onClick, primary = false, danger = false, disabled = false, testId }) {
  const extra = primary ? styles.buttonPrimary : danger ? styles.buttonDanger : null;
  return h(
    "button",
    {
      type: "button",
      onClick,
      disabled,
      "data-workit-action": testId || void 0,
      style: {
        ...styles.button,
        ...extra || {},
        ...disabled ? { opacity: 0.6, cursor: "default" } : {}
      }
    },
    label
  );
}
function SafeExternalLink({ href, label, allowedHosts = null, primary = false, testId }) {
  const safeHref = validateHttpsUrl(href, allowedHosts);
  if (!safeHref) {
    return null;
  }
  return h(
    "a",
    {
      href: safeHref,
      target: "_blank",
      rel: "noopener noreferrer",
      "data-workit-link": testId || void 0,
      style: {
        ...styles.button,
        ...primary ? styles.buttonPrimary : {}
      }
    },
    label
  );
}
function PreviewButton({ omni: omni2, sessionId, relPath, label = "Open Live Preview" }) {
  if (!relPath) {
    return null;
  }
  return h(ActionButton, {
    label,
    primary: true,
    testId: "open-live-preview",
    onClick: () => {
      openWorkitPreview(omni2, sessionId, relPath);
    }
  });
}
function ErrorBanner({ message }) {
  if (!message) {
    return null;
  }
  return h(
    "div",
    {
      role: "alert",
      style: {
        ...styles.row,
        ...TONE_STYLES.danger
      }
    },
    message
  );
}
function WarningBanner({ message }) {
  if (!message) {
    return null;
  }
  return h(
    "div",
    {
      role: "status",
      style: {
        ...styles.row,
        ...TONE_STYLES.warning
      }
    },
    message
  );
}

// src/client/cards/calendar.js
var CALENDAR_BARE_TOOLS = [
  "calendar_list_events",
  "m365_calendar_events",
  "m365_calendar_freebusy"
];
var CALENDAR_TOOLS = expandWorkitToolNames(CALENDAR_BARE_TOOLS);
var CALENDAR_ARG_KEYS = ["account", "calendar_id", "from", "to", "time_min", "time_max", "users"];
function extractTimeValue(val) {
  if (typeof val === "string") {
    return formatShortDate(val);
  }
  if (isPlainObject(val)) {
    const dt = firstString(val.dateTime, val.date_time, val.date);
    const tz = firstString(val.timeZone, val.time_zone);
    return formatShortDate(dt, tz);
  }
  return "";
}
function normalizeEvent(raw, scheduleId = "") {
  if (!isPlainObject(raw)) {
    return null;
  }
  const start = extractTimeValue(raw.start);
  const end = extractTimeValue(raw.end);
  const timeRange = start && end ? `${start} → ${end}` : start || end || "";
  const status = firstString(raw.status, raw.showAs, raw.response_status).toLowerCase();
  const fallbackTitle = scheduleId ? status ? `${status.charAt(0).toUpperCase()}${status.slice(1)}` : "Busy" : "(Untitled event)";
  const title = truncateText(firstString(raw.summary, raw.subject, raw.title, fallbackTitle), 120);
  const location = truncateText(
    firstString(
      typeof raw.location === "string" ? raw.location : "",
      isPlainObject(raw.location) ? raw.location.displayName : "",
      scheduleId
    ),
    96
  );
  const meetingUrl = firstValidHttpsUrl([
    raw.meet_link,
    raw.hangout_link,
    raw.hangoutLink,
    raw.online_meeting_url,
    isPlainObject(raw.onlineMeeting) ? raw.onlineMeeting.joinUrl : null,
    raw.html_link,
    raw.htmlLink,
    raw.web_link,
    raw.webLink
  ]);
  const attendees = asArray(raw.attendees);
  const attendeeCount = Number.isFinite(Number(raw.attendee_count)) ? Number(raw.attendee_count) : attendees.length;
  return {
    id: firstString(raw.id, raw.event_id),
    title,
    timeRange,
    location,
    meetingUrl,
    attendeeCount,
    status
  };
}
function normalizeSchedules(rawSchedules) {
  const intervals = [];
  const scheduleErrors = [];
  for (const schedule of rawSchedules) {
    if (!isPlainObject(schedule)) {
      continue;
    }
    const scheduleId = firstString(schedule.schedule_id, schedule.scheduleId);
    const hasSchedError = typeof schedule.error === "string" && schedule.error.trim().length > 0 || isPlainObject(schedule.error);
    if (hasSchedError) {
      const schedErrorCode = isPlainObject(schedule.error) ? sanitizeErrorCode(schedule.error.code) : "";
      scheduleErrors.push({
        scheduleId: scheduleId || "Schedule",
        errorCode: schedErrorCode
      });
    }
    const items = asArray(schedule.schedule_items || schedule.scheduleItems);
    for (const item of items) {
      const normalized = normalizeEvent(item, scheduleId);
      if (normalized) {
        intervals.push(normalized);
      }
    }
  }
  return { intervals, scheduleErrors };
}
function toneForEventStatus(status) {
  if (status === "cancelled" || status === "declined") return "danger";
  if (status === "tentative" || status === "oof" || status === "workingelsewhere") return "warning";
  if (status === "confirmed" || status === "accepted" || status === "busy") return "success";
  return "neutral";
}
function phraseCalendarTool(arg) {
  try {
    const cal = firstString(readArgField(arg, "calendar_id"));
    if (cal) {
      return {
        label: `Loading calendar (${truncateText(cal, 32)})`,
        state: "running"
      };
    }
    const users = readArgField(arg, "users");
    if (Array.isArray(users) && users.length > 0) {
      return { label: "Checking calendar availability", state: "running" };
    }
    return { label: "Loading calendar events", state: "running" };
  } catch {
    return { label: "Loading calendar", state: "running" };
  }
}
function createCalendarCard() {
  return {
    names: CALENDAR_TOOLS,
    phrase: phraseCalendarTool,
    render(props) {
      try {
        const safeProps = isPlainObject(props) ? props : {};
        const done = Boolean(safeProps.done);
        const toolName = normalizeToolName(
          firstString(safeProps.tool, safeProps.call && safeProps.call.name, "calendar_list_events")
        );
        const { data, list, args, isError, errorCode } = parseToolPayload(safeProps.content, safeProps.argValue, {
          arg: safeProps.arg,
          call: safeProps.call,
          argKeys: CALENDAR_ARG_KEYS
        });
        const obj = asObject(data);
        const isM365 = toolName.startsWith("m365_");
        const isFreeBusy = toolName === "m365_calendar_freebusy" || Array.isArray(obj.schedules);
        const rawSchedules = asArray(obj.schedules).filter(isPlainObject);
        let events = [];
        let scheduleErrors = [];
        if (rawSchedules.length > 0) {
          const parsed = normalizeSchedules(rawSchedules);
          events = parsed.intervals.slice(0, 12);
          scheduleErrors = parsed.scheduleErrors;
        } else {
          const rawEvents = asArray(obj.events || obj.items || obj.value || obj.busy || list);
          events = rawEvents.map((ev) => normalizeEvent(ev)).filter(Boolean).slice(0, 12);
        }
        const account = firstString(obj.account, args.account);
        const calendarId = firstString(obj.calendar_id, args.calendar_id);
        const subtitle = [account, calendarId && calendarId !== account ? calendarId : ""].filter(Boolean).join(" · ");
        let badge = isFreeBusy ? `${events.length} interval${events.length === 1 ? "" : "s"}` : `${events.length} event${events.length === 1 ? "" : "s"}`;
        let badgeTone = "info";
        if (isError) {
          badge = "Failed";
          badgeTone = "danger";
        } else if (scheduleErrors.length > 0 && events.length === 0) {
          badge = "Error";
          badgeTone = "danger";
        } else if (!done && events.length === 0) {
          badge = "Running";
          badgeTone = "info";
        }
        const title = isFreeBusy ? "Microsoft 365 Availability" : isM365 ? "Microsoft 365 Calendar" : "Google Calendar";
        return h(
          Card,
          {
            testId: "calendar",
            title,
            badge,
            badgeTone,
            subtitle: subtitle || void 0
          },
          isError ? h(ErrorBanner, { message: formatSafeError("Unable to load calendar events.", errorCode) }) : null,
          scheduleErrors.length > 0 ? h(
            "div",
            { style: styles.rowList },
            scheduleErrors.map(
              (item, idx) => h(ErrorBanner, {
                key: `sched-err-${idx}`,
                message: formatSafeError(`${item.scheduleId}: Availability lookup failed.`, item.errorCode)
              })
            )
          ) : null,
          events.length > 0 ? h(
            "div",
            { style: styles.rowList },
            events.map(
              (ev, idx) => h(
                "div",
                { key: ev.id || `ev-${idx}`, style: styles.row },
                h(
                  "div",
                  { style: styles.rowTop },
                  h(
                    "div",
                    { style: styles.titleGroup },
                    h("span", { style: styles.title }, ev.title),
                    ev.status ? h(Badge, { label: ev.status, tone: toneForEventStatus(ev.status) }) : null
                  ),
                  ev.meetingUrl ? h(SafeExternalLink, {
                    href: ev.meetingUrl,
                    label: "Join / Open",
                    testId: "calendar-link"
                  }) : null
                ),
                ev.timeRange ? h("div", { style: styles.muted }, ev.timeRange) : null,
                ev.location || ev.attendeeCount > 0 ? h(
                  "div",
                  { style: styles.muted },
                  [
                    ev.location,
                    ev.attendeeCount > 0 ? `${ev.attendeeCount} attendee${ev.attendeeCount === 1 ? "" : "s"}` : ""
                  ].filter(Boolean).join(" · ")
                ) : null
              )
            )
          ) : !isError && scheduleErrors.length === 0 ? h(
            "div",
            { style: styles.muted },
            done ? isFreeBusy ? "No busy intervals found." : "No upcoming events." : "Loading calendar…"
          ) : null
        );
      } catch {
        return null;
      }
    }
  };
}

// src/client/cards/connection.js
var CONNECTION_BARE_TOOLS = [
  "workit_connection_status",
  "workit_connect_provider"
];
var CONNECTION_TOOLS = expandWorkitToolNames(CONNECTION_BARE_TOOLS);
var CONNECTION_ARG_KEYS = ["provider", "account", "check", "readonly"];
var GOOGLE_SCOPE_PREFIX_RE = /^https:\/\/www\.googleapis\.com\/auth\//i;
var DOCTOR_SERVICE_KEYS = [
  "gmail",
  "drive",
  "calendar",
  "outlook",
  "onedrive",
  "tasks",
  "docs",
  "sheets",
  "slides",
  "contacts",
  "people"
];
var HEALTHY_STATUSES = /* @__PURE__ */ new Set(["ok", "connected", "healthy"]);
var WARNING_STATUSES = /* @__PURE__ */ new Set([
  "missing_scope",
  "not_connected",
  "unconfigured",
  "ambiguous_account",
  "locked",
  "degraded"
]);
var DANGER_STATUSES = /* @__PURE__ */ new Set([
  "auth_error",
  "expired",
  "unavailable",
  "rate_limited",
  "error",
  "failed"
]);
var SERVER_WRITE_RESTRICTION_VALUES = /* @__PURE__ */ new Set([
  "disabled_readonly_server",
  "missing_write_scope"
]);
var KNOWN_WRITE_SCOPES = /* @__PURE__ */ new Set([
  // Google Workspace write scopes
  "gmail.send",
  "gmail.compose",
  "gmail.modify",
  "gmail.insert",
  "gmail.labels",
  "gmail.settings.basic",
  "gmail.settings.sharing",
  "mail.google.com",
  "calendar",
  "calendar.events",
  "calendar.events.owned",
  "calendar.acls",
  "calendar.calendarlist",
  "drive",
  "drive.file",
  "drive.appdata",
  "drive.scripts",
  "documents",
  "spreadsheets",
  "presentations",
  "tasks",
  "contacts",
  "chat.messages",
  "chat.messages.create",
  "forms.body",
  "classroom.courses",
  // Microsoft 365 write scopes
  "mail.send",
  "mail.readwrite",
  "mail.readwrite.shared",
  "calendars.readwrite",
  "calendars.readwrite.shared",
  "files.readwrite",
  "files.readwrite.all",
  "tasks.readwrite",
  "contacts.readwrite"
]);
var KNOWN_READONLY_SCOPES = /* @__PURE__ */ new Set([
  "gmail.readonly",
  "gmail.metadata",
  "drive.readonly",
  "drive.metadata",
  "drive.metadata.readonly",
  "calendar.readonly",
  "calendar.events.readonly",
  "calendar.calendarlist.readonly",
  "documents.readonly",
  "spreadsheets.readonly",
  "presentations.readonly",
  "tasks.readonly",
  "contacts.readonly",
  "mail.read",
  "mail.readbasic",
  "calendars.read",
  "files.read",
  "files.read.all",
  "tasks.read",
  "contacts.read",
  "user.read"
]);
var IDENTITY_OR_SESSION_SCOPES = /* @__PURE__ */ new Set([
  "openid",
  "email",
  "profile",
  "offline_access",
  "userinfo.email",
  "userinfo.profile"
]);
function normalizeScopeName(rawScope) {
  if (typeof rawScope !== "string") {
    return "";
  }
  let normalized = rawScope.trim().toLowerCase();
  if (!normalized) {
    return "";
  }
  normalized = normalized.replace(GOOGLE_SCOPE_PREFIX_RE, "");
  if (normalized === "https://mail.google.com/" || normalized === "https://mail.google.com") {
    return "mail.google.com";
  }
  return normalized;
}
function isKnownReadOnlyScope(normScope) {
  return KNOWN_READONLY_SCOPES.has(normScope) || normScope.endsWith(".readonly") || normScope.endsWith(".read") || normScope.endsWith(".read.all") || normScope.endsWith(".metadata");
}
function inferReadWriteBadge(conn, topLevelObj) {
  if (!isPlainObject(conn)) {
    return null;
  }
  const topWrites = firstString(topLevelObj && topLevelObj.writes).toLowerCase();
  const connWrites = firstString(conn.writes).toLowerCase();
  const serverReadOnly = SERVER_WRITE_RESTRICTION_VALUES.has(topWrites) || SERVER_WRITE_RESTRICTION_VALUES.has(connWrites) || topLevelObj && (topLevelObj.readonly === true || topLevelObj.read_only === true);
  if (serverReadOnly || conn.readonly === true || conn.read_only === true) {
    return { label: "Read-Only", tone: "neutral" };
  }
  const scopes = asArray(conn.confirmed_scopes || conn.scopes).filter((s) => typeof s === "string").map(normalizeScopeName).filter(Boolean);
  if (scopes.length === 0) {
    return null;
  }
  if (scopes.some((scope) => KNOWN_WRITE_SCOPES.has(scope))) {
    return { label: "Read-Write", tone: "info" };
  }
  let hasKnownReadOnly = false;
  for (const scope of scopes) {
    if (IDENTITY_OR_SESSION_SCOPES.has(scope)) {
      continue;
    }
    if (isKnownReadOnlyScope(scope)) {
      hasKnownReadOnly = true;
      continue;
    }
    return null;
  }
  if (hasKnownReadOnly) {
    return { label: "Read-Only", tone: "neutral" };
  }
  return null;
}
function toneForHealth(status) {
  const s = (status || "").toLowerCase();
  if (HEALTHY_STATUSES.has(s)) return "success";
  if (WARNING_STATUSES.has(s)) return "warning";
  if (DANGER_STATUSES.has(s)) return "danger";
  return "neutral";
}
function sanitizeHealthStatus(raw) {
  const code = sanitizeErrorCode(raw);
  return code ? code.toLowerCase() : "";
}
function aggregateServiceStatuses(services) {
  if (services.length === 0) {
    return "unknown";
  }
  const statuses = services.map((s) => s.status);
  if (statuses.every((s) => HEALTHY_STATUSES.has(s))) {
    return "ok";
  }
  const unique = new Set(statuses);
  if (unique.size === 1) {
    return statuses[0];
  }
  const firstDanger = statuses.find((s) => DANGER_STATUSES.has(s));
  if (firstDanger) {
    return firstDanger;
  }
  const firstWarning = statuses.find((s) => WARNING_STATUSES.has(s));
  if (firstWarning) {
    return firstWarning;
  }
  const firstUnknown = statuses.find((s) => !HEALTHY_STATUSES.has(s));
  return firstUnknown || "unknown";
}
function parseDoctorProviderCheck(providerKey, val) {
  if (typeof val === "string" && val.trim()) {
    const status2 = sanitizeHealthStatus(val) || "unknown";
    return { provider: providerKey, status: status2, detail: "", services: [] };
  }
  if (!isPlainObject(val)) {
    return null;
  }
  const services = [];
  for (const svcKey of DOCTOR_SERVICE_KEYS) {
    if (typeof val[svcKey] === "string" && val[svcKey].trim()) {
      services.push({
        service: svcKey,
        status: sanitizeHealthStatus(val[svcKey]) || "unknown"
      });
    }
  }
  let status = "";
  if (services.length > 0) {
    status = aggregateServiceStatuses(services);
  } else {
    const explicit = firstString(val.status, val.overall, val.health);
    status = explicit ? sanitizeHealthStatus(explicit) || "unknown" : "unknown";
  }
  const detail = firstString(val.account);
  return { provider: providerKey, status, detail, services };
}
function phraseConnectionTool(arg) {
  try {
    const provider = firstString(readArgField(arg, "provider"));
    if (provider) {
      return { label: `Checking ${provider} connection`, state: "running" };
    }
    return { label: "Checking workspace connections", state: "running" };
  } catch {
    return { label: "Checking connections", state: "running" };
  }
}
function createConnectionCard() {
  return {
    names: CONNECTION_TOOLS,
    phrase: phraseConnectionTool,
    render(props) {
      try {
        const safeProps = isPlainObject(props) ? props : {};
        const done = Boolean(safeProps.done);
        const toolName = normalizeToolName(
          firstString(safeProps.tool, safeProps.call && safeProps.call.name, "workit_connection_status")
        );
        const { data, args, isError, errorCode } = parseToolPayload(safeProps.content, safeProps.argValue, {
          arg: safeProps.arg,
          call: safeProps.call,
          argKeys: CONNECTION_ARG_KEYS
        });
        const obj = asObject(data);
        const connections = asArray(obj.connections).filter(isPlainObject);
        const providers = isPlainObject(obj.providers) ? ["google", "m365"].filter((k) => k in obj.providers && (typeof obj.providers[k] === "boolean" || typeof obj.providers[k] === "string")).map((k) => [k, obj.providers[k]]) : [];
        const authorizeUrl = firstValidHttpsUrl([
          obj.authorize_url,
          obj.auth_url,
          obj.consent_url,
          obj.verification_uri_complete
        ]);
        const doctorChecks = [];
        for (const providerKey of ["google", "m365"]) {
          const val = obj[providerKey] !== void 0 ? obj[providerKey] : isPlainObject(obj.checks) ? obj.checks[providerKey] : null;
          const parsed = parseDoctorProviderCheck(providerKey, val);
          if (parsed) {
            doctorChecks.push(parsed);
          }
        }
        const titleByTool = {
          workit_connection_status: "Workit Connections",
          workit_connect_provider: "Connect Workspace Provider"
        };
        let badge = done ? "Checked" : "Running";
        let badgeTone = done ? "neutral" : "info";
        if (isError) {
          badge = "Error";
          badgeTone = "danger";
        } else if (authorizeUrl) {
          badge = "Action Required";
          badgeTone = "warning";
        } else if (doctorChecks.length > 0) {
          const hasDanger = doctorChecks.some((c) => DANGER_STATUSES.has(c.status));
          const hasWarning = doctorChecks.some((c) => WARNING_STATUSES.has(c.status));
          const allOk = doctorChecks.every((c) => HEALTHY_STATUSES.has(c.status));
          if (hasDanger) {
            badge = "Attention";
            badgeTone = "danger";
          } else if (hasWarning) {
            badge = "Attention";
            badgeTone = "warning";
          } else if (allOk) {
            badge = connections.length > 0 ? `${connections.length} connected` : "Healthy";
            badgeTone = "success";
          } else {
            badge = "Unknown";
            badgeTone = "neutral";
          }
        } else if (connections.length > 0) {
          badge = `${connections.length} connected`;
          badgeTone = "success";
        }
        const hasDisplayContent = connections.length > 0 || doctorChecks.length > 0 || providers.length > 0 || Boolean(authorizeUrl);
        return h(
          Card,
          {
            testId: "connection",
            title: titleByTool[toolName] || "Workit Connection",
            badge,
            badgeTone,
            subtitle: firstString(obj.provider, args.provider) || void 0
          },
          isError ? h(ErrorBanner, { message: formatSafeError("Connection request failed.", errorCode) }) : null,
          connections.length > 0 ? h(
            "div",
            { style: styles.rowList },
            connections.map((conn, idx) => {
              const provider = firstString(conn.provider, "workspace");
              const account = firstString(conn.account, conn.email, "Connected account");
              const modeBadge = inferReadWriteBadge(conn, obj);
              const scopeCount = asArray(conn.confirmed_scopes || conn.scopes).length;
              return h(
                "div",
                { key: `${provider}-${account}-${idx}`, style: styles.row },
                h(
                  "div",
                  { style: styles.rowTop },
                  h(
                    "div",
                    { style: styles.titleGroup },
                    h(Badge, {
                      label: provider.toLowerCase() === "m365" ? "Microsoft 365" : "Google",
                      tone: "info"
                    }),
                    h("span", { style: styles.title }, account)
                  ),
                  modeBadge ? h(Badge, { label: modeBadge.label, tone: modeBadge.tone }) : null
                ),
                scopeCount > 0 ? h("div", { style: styles.muted }, `${scopeCount} confirmed scope${scopeCount === 1 ? "" : "s"}`) : null
              );
            })
          ) : null,
          doctorChecks.length > 0 ? h(
            "div",
            { style: styles.rowList },
            doctorChecks.map(
              (check) => h(
                "div",
                { key: check.provider, style: styles.row },
                h(
                  "div",
                  { style: styles.rowTop },
                  h("span", { style: styles.title }, check.provider === "m365" ? "Microsoft 365" : "Google Workspace"),
                  h(
                    "div",
                    { style: styles.titleGroup },
                    check.detail ? h("span", { style: styles.muted }, truncateText(check.detail, 60)) : null,
                    h(Badge, { label: check.status, tone: toneForHealth(check.status) })
                  )
                ),
                check.services.length > 0 ? h(
                  "div",
                  { style: styles.muted },
                  check.services.map((svc) => `${svc.service}: ${svc.status}`).join(" · ")
                ) : null
              )
            )
          ) : null,
          providers.length > 0 && connections.length === 0 && doctorChecks.length === 0 ? h(
            "div",
            { style: styles.muted },
            `Available providers: ${providers.map(([k, v]) => `${k}: ${String(v)}`).join(", ")}`
          ) : null,
          authorizeUrl ? h(
            "div",
            { style: styles.actionsRow },
            h(SafeExternalLink, {
              href: authorizeUrl,
              label: "Authorize Connection",
              primary: true,
              testId: "authorize-provider"
            })
          ) : null,
          !hasDisplayContent && !isError ? h("div", { style: styles.muted }, done ? "No connected accounts returned." : "Checking connections…") : null
        );
      } catch {
        return null;
      }
    }
  };
}

// src/client/doc-meta-store.js
var CONTROL_CHAR_RE3 = /[\u0000-\u001f\u007f]/;
var MAX_DOC_META_ENTRIES = 128;
var docMetaMap = /* @__PURE__ */ new Map();
function normalizeSessionId(rawSessionId) {
  if (typeof rawSessionId !== "string" || CONTROL_CHAR_RE3.test(rawSessionId)) {
    return null;
  }
  const trimmed = rawSessionId.trim();
  return trimmed || null;
}
function makeKey(sessionId, relPath) {
  return `${JSON.stringify(sessionId)}::${relPath}`;
}
function cleanField(value) {
  if (typeof value !== "string" || CONTROL_CHAR_RE3.test(value)) {
    return "";
  }
  return value.trim();
}
function isSameDocumentIdentity(existing, incoming) {
  if (!existing) {
    return false;
  }
  const hasArtifactMatch = Boolean(incoming.artifactId && existing.artifactId && incoming.artifactId === existing.artifactId);
  const hasFileMatch = Boolean(incoming.fileId && existing.fileId && incoming.fileId === existing.fileId);
  if (!hasArtifactMatch && !hasFileMatch) {
    return false;
  }
  if (incoming.artifactId && existing.artifactId && incoming.artifactId !== existing.artifactId) {
    return false;
  }
  if (incoming.fileId && existing.fileId && incoming.fileId !== existing.fileId) {
    return false;
  }
  if (incoming.account && existing.account && incoming.account !== existing.account) {
    return false;
  }
  return true;
}
function resolveIncomingAbsolutePath(info, relPath) {
  if (typeof info.absolutePath === "string" && info.absolutePath.trim()) {
    const abs = normalizeVerifiedAbsolutePath(info.absolutePath);
    const extracted = abs ? extractWorkitDocFromAbsolutePath(abs) : null;
    if (abs && extracted && extracted.relPath === relPath) {
      return abs;
    }
    return null;
  }
  if (typeof info.workspaceRoot === "string" && info.workspaceRoot.trim()) {
    return buildVerifiedAbsolutePath(info.workspaceRoot, relPath);
  }
  return null;
}
function recordDocMeta(rawSessionId, rawRelPath, info) {
  const sessionId = normalizeSessionId(rawSessionId);
  const relPath = normalizeWorkitRelPath(rawRelPath);
  if (!sessionId || !relPath || !info || typeof info !== "object") {
    return;
  }
  const key = makeKey(sessionId, relPath);
  const existing = docMetaMap.get(key) || null;
  const incoming = {
    filename: cleanField(info.filename),
    artifactId: cleanField(info.artifactId),
    fileId: cleanField(info.fileId),
    account: cleanField(info.account),
    googleUrl: validateGoogleDocsUrl(info.googleUrl) || null,
    absolutePath: resolveIncomingAbsolutePath(info, relPath)
  };
  const base = isSameDocumentIdentity(existing, incoming) ? existing : {};
  const next = {
    sessionId,
    relPath,
    absolutePath: incoming.absolutePath || base.absolutePath || null,
    filename: incoming.filename || base.filename || relPath.split("/").pop() || "",
    artifactId: incoming.artifactId || base.artifactId || "",
    fileId: incoming.fileId || base.fileId || "",
    account: incoming.account || base.account || "",
    googleUrl: incoming.googleUrl || base.googleUrl || null
  };
  docMetaMap.delete(key);
  docMetaMap.set(key, next);
  if (docMetaMap.size > MAX_DOC_META_ENTRIES) {
    const oldestKey = docMetaMap.keys().next().value;
    if (oldestKey !== void 0) {
      docMetaMap.delete(oldestKey);
    }
  }
}
function getDocMeta(rawSessionId, rawRelPath, rawAbsolutePath = null) {
  const sessionId = normalizeSessionId(rawSessionId);
  const relPath = normalizeWorkitRelPath(rawRelPath);
  if (!sessionId || !relPath) {
    return null;
  }
  const entry = docMetaMap.get(makeKey(sessionId, relPath)) || null;
  if (!entry) {
    return null;
  }
  if (entry.absolutePath && rawAbsolutePath) {
    const targetAbs = normalizeVerifiedAbsolutePath(rawAbsolutePath);
    if (!targetAbs || entry.absolutePath !== targetAbs) {
      return null;
    }
  }
  return entry;
}
function resolveVerifiedAbsoluteDocMeta(rawAbsolutePath) {
  const targetAbs = normalizeVerifiedAbsolutePath(rawAbsolutePath);
  if (!targetAbs) {
    return null;
  }
  let match = null;
  for (const entry of docMetaMap.values()) {
    if (!entry.absolutePath || entry.absolutePath !== targetAbs) {
      continue;
    }
    if (match !== null) {
      return null;
    }
    match = entry;
  }
  return match;
}
function clearDocMeta() {
  docMetaMap.clear();
}

// src/client/cards/docx-diff.js
var import_react2 = __toESM(require("react"), 1);
var DOCX_DIFF_BARE_TOOLS = [
  "workit_docx_track_replace",
  "workit_docx_inspect",
  "workit_artifact_fetch",
  "workit_artifact_upload"
];
var DOCX_DIFF_TOOLS = expandWorkitToolNames(DOCX_DIFF_BARE_TOOLS);
var DOCX_ARG_KEYS = [
  "filename",
  "output_filename",
  "name",
  "artifact_id",
  "file_id",
  "author",
  "account",
  "edits",
  "workspace_path",
  "mirror_path",
  "local_path",
  "rel_path",
  "workit_doc_path",
  "file_path",
  "output_path",
  "path"
];
var MAX_AUTO_OPENED_KEYS = 256;
var autoOpenedKeys = /* @__PURE__ */ new Set();
function resetAutoOpenHistory() {
  autoOpenedKeys.clear();
}
function trackAutoOpen(omni2, key, sessionId, relPath) {
  if (!key || autoOpenedKeys.has(key)) {
    return;
  }
  if (!isPreviewableDocPath(relPath)) {
    return;
  }
  const opened = openWorkitPreview(omni2, sessionId, relPath);
  if (opened) {
    if (autoOpenedKeys.size >= MAX_AUTO_OPENED_KEYS) {
      const oldest = autoOpenedKeys.values().next().value;
      if (oldest !== void 0) {
        autoOpenedKeys.delete(oldest);
      }
    }
    autoOpenedKeys.add(key);
  }
}
function normalizeDiffItems(data, args) {
  const items = [];
  const applied = asArray(data && (data.edits_applied || data.changes || data.diff || data.replacements));
  for (const entry of applied) {
    if (!isPlainObject(entry)) {
      continue;
    }
    const oldText = typeof entry.old === "string" ? entry.old : typeof entry.old_text === "string" ? entry.old_text : typeof entry.before === "string" ? entry.before : "";
    const newText = typeof entry.new === "string" ? entry.new : typeof entry.new_text === "string" ? entry.new_text : typeof entry.after === "string" ? entry.after : "";
    const count = Number.isFinite(Number(entry.count)) ? Number(entry.count) : null;
    if (oldText || newText) {
      items.push({ kind: "replace", oldText, newText, count });
    }
  }
  if (items.length === 0 && data && Array.isArray(data.changed_spans)) {
    for (const entry of data.changed_spans) {
      if (!isPlainObject(entry)) {
        continue;
      }
      const text = typeof entry.text === "string" ? entry.text : "";
      if (!text) {
        continue;
      }
      const kind = entry.type === "del" || entry.type === "deletion" ? "del" : "ins";
      items.push({
        kind,
        oldText: kind === "del" ? text : "",
        newText: kind === "ins" ? text : "",
        author: firstString(entry.author),
        count: null
      });
    }
  }
  if (items.length === 0 && data && isPlainObject(data.existing_tracked_changes)) {
    const trackedItems = asArray(data.existing_tracked_changes.items);
    for (const entry of trackedItems) {
      if (!isPlainObject(entry)) {
        continue;
      }
      const text = typeof entry.text === "string" ? entry.text : "";
      if (!text) {
        continue;
      }
      const kind = entry.type === "del" || entry.type === "deletion" ? "del" : "ins";
      items.push({
        kind,
        oldText: kind === "del" ? text : "",
        newText: kind === "ins" ? text : "",
        author: firstString(entry.author),
        count: null
      });
    }
  }
  if (items.length === 0 && isPlainObject(args)) {
    const argEdits = asArray(args.edits);
    for (const entry of argEdits) {
      if (!isPlainObject(entry)) {
        continue;
      }
      const oldText = typeof entry.old === "string" ? entry.old : typeof entry.old_text === "string" ? entry.old_text : "";
      const newText = typeof entry.new === "string" ? entry.new : typeof entry.new_text === "string" ? entry.new_text : "";
      if (oldText || newText) {
        items.push({ kind: "replace", oldText, newText, count: null });
      }
    }
  }
  return items.slice(0, 12);
}
function hasEditsArg(rawEdits) {
  if (Array.isArray(rawEdits)) {
    return rawEdits.length > 0;
  }
  if (typeof rawEdits === "string") {
    const trimmed = rawEdits.trim();
    return trimmed.startsWith("[") && trimmed.length > 2;
  }
  return false;
}
function phraseDocxTool(arg) {
  try {
    const rawFilename = firstString(
      readArgField(arg, "output_filename"),
      readArgField(arg, "filename"),
      readArgField(arg, "name")
    );
    const filename = sanitizeFilename(rawFilename);
    const suffix = filename ? ` (${filename})` : "";
    const rawEdits = readArgField(arg, "edits");
    if (hasEditsArg(rawEdits)) {
      return { label: `Applying tracked changes${suffix}`, state: "running" };
    }
    const artifactId = firstString(readArgField(arg, "artifact_id"));
    const fileId = firstString(readArgField(arg, "file_id"));
    if (artifactId && !fileId) {
      return { label: `Processing document artifact${suffix}`, state: "running" };
    }
    return { label: `Preparing Office document${suffix}`, state: "running" };
  } catch {
    return { label: "Working on document", state: "running" };
  }
}
function extractAppliedEditCount(rawEditsApplied) {
  if (typeof rawEditsApplied === "number" && Number.isFinite(rawEditsApplied) && rawEditsApplied >= 0) {
    return rawEditsApplied;
  }
  if (Array.isArray(rawEditsApplied) && rawEditsApplied.length > 0) {
    let sum = 0;
    let hasCounts = false;
    for (const item of rawEditsApplied) {
      if (isPlainObject(item) && typeof item.count === "number" && Number.isFinite(item.count) && item.count >= 0) {
        sum += item.count;
        hasCounts = true;
      }
    }
    return hasCounts ? sum : rawEditsApplied.length;
  }
  return null;
}
function DocxDiffCard({ omni: omni2, cardProps }) {
  let state = null;
  try {
    const safeProps = isPlainObject(cardProps) ? cardProps : {};
    const toolName2 = normalizeToolName(
      firstString(safeProps.tool, safeProps.call && safeProps.call.name, "workit_docx_track_replace")
    );
    const { data, args: args2, isError: isError2, errorCode: errorCode2 } = parseToolPayload(safeProps.content, safeProps.argValue, {
      arg: safeProps.arg,
      call: safeProps.call,
      argKeys: DOCX_ARG_KEYS
    });
    const obj2 = asObject(data);
    const relPath2 = extractMirrorPathFromPayload(obj2, args2);
    const filename2 = sanitizeFilename(
      firstString(
        obj2.filename,
        obj2.name,
        args2.output_filename,
        args2.filename,
        args2.name,
        relPath2 ? relPath2.split("/").pop() : ""
      )
    );
    const artifactId2 = firstString(
      obj2.output_artifact_id,
      obj2.artifact_id,
      obj2.source_artifact_id,
      args2.artifact_id
    );
    const fileId = firstString(obj2.file_id, obj2.source_id, args2.file_id);
    const account = firstString(obj2.account, args2.account);
    const author2 = firstString(obj2.author, args2.author);
    const editsAppliedCount2 = extractAppliedEditCount(obj2.edits_applied);
    const changedSpansPreviewCount2 = Array.isArray(obj2.changed_spans) ? obj2.changed_spans.length : null;
    const trackedSummary2 = isPlainObject(obj2.existing_tracked_changes) ? obj2.existing_tracked_changes : null;
    const googleDocsLink2 = firstValidGoogleDocsUrl([
      obj2.google_docs_url,
      obj2.web_view_link,
      obj2.webViewLink
    ]);
    const sizeLabel2 = formatBytes(obj2.output_size_bytes || obj2.size_bytes || obj2.size);
    const sessionId2 = typeof safeProps.sessionId === "string" ? safeProps.sessionId : "";
    const workspaceRoot = firstString(safeProps.workspaceRoot, safeProps.workspaceDir);
    const callId = firstString(
      safeProps.call && safeProps.call.callId,
      safeProps.call && safeProps.call.id
    );
    const autoOpenKey = sessionId2 && callId ? `${sessionId2}::${callId}` : sessionId2 && artifactId2 && relPath2 ? `${sessionId2}::${toolName2}:${artifactId2}:${relPath2}` : sessionId2 && relPath2 ? `${sessionId2}::${toolName2}:${relPath2}` : "";
    state = {
      done: Boolean(safeProps.done),
      toolName: toolName2,
      obj: obj2,
      args: args2,
      isError: isError2,
      errorCode: errorCode2,
      relPath: relPath2,
      filename: filename2,
      artifactId: artifactId2,
      fileId,
      account,
      author: author2,
      editsAppliedCount: editsAppliedCount2,
      changedSpansPreviewCount: changedSpansPreviewCount2,
      trackedSummary: trackedSummary2,
      googleDocsLink: googleDocsLink2,
      sizeLabel: sizeLabel2,
      sessionId: sessionId2,
      workspaceRoot,
      autoOpenKey
    };
  } catch {
    state = null;
  }
  const effDone = Boolean(state && state.done);
  const effError = Boolean(state && state.isError);
  const effSessionId = state ? state.sessionId : "";
  const effWorkspaceRoot = state ? state.workspaceRoot : "";
  const effRelPath = state ? state.relPath : null;
  const effFilename = state ? state.filename : "";
  const effArtifactId = state ? state.artifactId : "";
  const effFileId = state ? state.fileId : "";
  const effGoogleUrl = state ? state.googleDocsLink : null;
  const effAccount = state ? state.account : "";
  const effAutoOpenKey = state ? state.autoOpenKey : "";
  import_react2.default.useEffect(() => {
    if (!effDone || effError || !effSessionId || !effRelPath) {
      return;
    }
    recordDocMeta(effSessionId, effRelPath, {
      filename: effFilename || effRelPath.split("/").pop(),
      artifactId: effArtifactId,
      fileId: effFileId,
      googleUrl: effGoogleUrl || void 0,
      account: effAccount,
      workspaceRoot: effWorkspaceRoot || void 0
    });
    if (effAutoOpenKey) {
      trackAutoOpen(omni2, effAutoOpenKey, effSessionId, effRelPath);
    }
  }, [
    effDone,
    effError,
    effSessionId,
    effWorkspaceRoot,
    effRelPath,
    effFilename,
    effArtifactId,
    effFileId,
    effGoogleUrl,
    effAccount,
    effAutoOpenKey,
    omni2
  ]);
  if (!state) {
    return null;
  }
  const {
    done,
    toolName,
    obj,
    args,
    isError,
    errorCode,
    relPath,
    filename,
    artifactId,
    author,
    editsAppliedCount,
    changedSpansPreviewCount,
    trackedSummary,
    googleDocsLink,
    sizeLabel,
    sessionId
  } = state;
  const diffs = normalizeDiffItems(obj, args);
  const validationWarningsCount = asArray(obj.validation_warnings).filter(
    (w) => typeof w === "string" && w.trim()
  ).length;
  const warningsCount = asArray(obj.warnings).filter((w) => typeof w === "string" && w.trim()).length;
  const uploadSucceeded = Boolean(done && !isError && firstString(obj.file_id, obj.id));
  const fetchSucceeded = Boolean(done && !isError && firstString(obj.artifact_id));
  const titleByTool = {
    workit_docx_track_replace: "Tracked Changes",
    workit_docx_inspect: "DOCX Inspection",
    workit_artifact_fetch: fetchSucceeded ? "Document Staged" : "Artifact Fetch",
    workit_artifact_upload: uploadSucceeded ? "Uploaded to Drive" : "Drive Upload"
  };
  const title = filename ? `${titleByTool[toolName] || "Workit Document"}: ${filename}` : titleByTool[toolName] || "Workit Document";
  let badge = done ? "Ready" : "Running";
  let badgeTone = done ? "success" : "info";
  if (isError) {
    badge = "Failed";
    badgeTone = "danger";
  } else if (!done) {
    badge = "Running";
    badgeTone = "info";
  } else if (toolName === "workit_artifact_upload" && !uploadSucceeded) {
    badge = "Unverified";
    badgeTone = "neutral";
  } else if (toolName === "workit_artifact_fetch" && !fetchSucceeded) {
    badge = "Unverified";
    badgeTone = "neutral";
  } else if (toolName === "workit_docx_track_replace" && editsAppliedCount !== null) {
    badge = `${editsAppliedCount} edit${editsAppliedCount === 1 ? "" : "s"} applied`;
    badgeTone = "info";
  } else if (toolName === "workit_docx_track_replace" && changedSpansPreviewCount !== null) {
    badge = `${changedSpansPreviewCount} preview span${changedSpansPreviewCount === 1 ? "" : "s"}`;
    badgeTone = "info";
  } else if (trackedSummary && Number.isFinite(Number(trackedSummary.total))) {
    const total = Number(trackedSummary.total);
    badge = `${total} tracked change${total === 1 ? "" : "s"}`;
    badgeTone = total > 0 ? "info" : "neutral";
  }
  const metaParts = [];
  if (author) metaParts.push(`Author: ${author}`);
  if (artifactId) metaParts.push(`Artifact: ${truncateText(artifactId, 28)}`);
  if (changedSpansPreviewCount !== null) {
    metaParts.push(`Preview spans: ${changedSpansPreviewCount}`);
  }
  if (sizeLabel) metaParts.push(sizeLabel);
  if (Number.isFinite(Number(obj.paragraphs_count))) {
    metaParts.push(`${Number(obj.paragraphs_count)} paragraphs`);
  }
  if (Number.isFinite(Number(obj.tables_count))) {
    metaParts.push(`${Number(obj.tables_count)} tables`);
  }
  if (Number.isFinite(Number(obj.comments_count)) && Number(obj.comments_count) > 0) {
    metaParts.push(`${Number(obj.comments_count)} comments`);
  }
  const showWarnings = done && !isError && (validationWarningsCount > 0 || warningsCount > 0);
  const hasContent = metaParts.length > 0 || diffs.length > 0 || Boolean(relPath) || Boolean(googleDocsLink) || showWarnings;
  return h(
    Card,
    {
      testId: "docx-diff",
      title,
      badge,
      badgeTone,
      subtitle: relPath || void 0
    },
    isError ? h(ErrorBanner, { message: formatSafeError("Document operation failed.", errorCode) }) : null,
    metaParts.length > 0 ? h("div", { style: styles.muted }, metaParts.join(" · ")) : null,
    diffs.length > 0 ? h(
      "div",
      { style: styles.rowList, "data-workit-diff-list": "true" },
      diffs.map(
        (item, idx) => h(
          "div",
          { key: `diff-${idx}`, style: styles.row },
          item.oldText ? h("div", { style: styles.delText }, `- ${truncateText(item.oldText, 160)}`) : null,
          item.newText ? h("div", { style: styles.insText }, `+ ${truncateText(item.newText, 160)}`) : null,
          item.count !== null || item.author ? h(
            "div",
            { style: styles.muted },
            [
              item.count !== null ? `${item.count} match${item.count === 1 ? "" : "es"}` : "",
              item.author ? `by ${item.author}` : ""
            ].filter(Boolean).join(" · ")
          ) : null
        )
      )
    ) : !isError && !hasContent ? h("div", { style: styles.muted }, done ? "No document details returned." : "Working on document…") : null,
    showWarnings ? h(
      "div",
      { style: styles.actionsRow },
      validationWarningsCount > 0 ? h(Badge, {
        label: `${validationWarningsCount} validation warning${validationWarningsCount === 1 ? "" : "s"}`,
        tone: "warning"
      }) : null,
      warningsCount > 0 ? h(Badge, {
        label: `${warningsCount} warning${warningsCount === 1 ? "" : "s"}`,
        tone: "warning"
      }) : null
    ) : null,
    relPath || googleDocsLink ? h(
      "div",
      { style: styles.actionsRow },
      relPath ? h(PreviewButton, {
        omni: omni2,
        sessionId,
        relPath,
        label: "Open Live Preview"
      }) : null,
      googleDocsLink ? h(SafeExternalLink, {
        href: googleDocsLink,
        allowedHosts: GOOGLE_DOCS_ALLOWED_HOSTS,
        label: "Open in Google Docs",
        testId: "open-drive-link"
      }) : null
    ) : null
  );
}
function createDocxDiffCard(omni2) {
  return {
    names: DOCX_DIFF_TOOLS,
    phrase: phraseDocxTool,
    render(props) {
      return h(DocxDiffCard, { omni: omni2, cardProps: props });
    }
  };
}

// src/client/cards/files.js
var FILES_AND_READ_BARE_TOOLS = [
  "drive_list",
  "drive_search",
  "drive_get",
  "drive_read",
  "workit_read",
  "workit_describe"
];
var FILES_AND_READ_TOOLS = expandWorkitToolNames(FILES_AND_READ_BARE_TOOLS);
var FILES_ARG_KEYS = [
  "account",
  "query",
  "q",
  "file_id",
  "mime_type",
  "op",
  "service",
  "kind",
  "limit",
  "calls",
  "workspace_path",
  "mirror_path",
  "rel_path"
];
function detectFileTypeBadge(name, mimeType) {
  const mime = (mimeType || "").toLowerCase();
  const lower = (name || "").toLowerCase();
  if (mime === "application/vnd.google-apps.folder" || mime === "folder") {
    return { label: "Folder", tone: "neutral" };
  }
  if (mime.includes("wordprocessingml") || lower.endsWith(".docx") || lower.endsWith(".doc")) {
    return { label: "DOCX", tone: "info" };
  }
  if (mime.includes("spreadsheetml") || lower.endsWith(".xlsx") || lower.endsWith(".xls") || lower.endsWith(".csv")) {
    return { label: "XLSX", tone: "success" };
  }
  if (mime.includes("presentationml") || lower.endsWith(".pptx") || lower.endsWith(".ppt")) {
    return { label: "PPTX", tone: "warning" };
  }
  if (mime === "application/pdf" || lower.endsWith(".pdf")) {
    return { label: "PDF", tone: "danger" };
  }
  if (mime === "application/vnd.google-apps.document") {
    return { label: "GDOC", tone: "info" };
  }
  if (mime === "application/vnd.google-apps.spreadsheet") {
    return { label: "GSHEET", tone: "success" };
  }
  if (mime === "application/vnd.google-apps.presentation") {
    return { label: "GSLIDE", tone: "warning" };
  }
  return { label: "File", tone: "neutral" };
}
function normalizeFileItem(raw) {
  if (!isPlainObject(raw)) {
    return null;
  }
  const name = sanitizeFilename(firstString(raw.name, raw.filename, raw.title)) || firstString(raw.name, raw.id, raw.file_id, "Untitled");
  const mimeType = firstString(raw.mime_type, raw.mimeType, raw.folder ? "folder" : "");
  const typeBadge = detectFileTypeBadge(name, mimeType);
  const modified = formatShortDate(firstString(raw.modified_time, raw.modifiedTime, raw.lastModifiedDateTime));
  const size = formatBytes(raw.size_bytes !== void 0 ? raw.size_bytes : raw.size);
  const url = firstValidHttpsUrl([raw.web_view_link, raw.webViewLink, raw.webUrl, raw.url]);
  const mirrorPath = extractMirrorPathFromPayload(raw, null);
  const truncated = raw.truncated === true;
  return {
    id: firstString(raw.id, raw.file_id),
    name: truncateText(name, 120),
    typeBadge,
    modified,
    size,
    url,
    mirrorPath,
    truncated
  };
}
function summarizeReadDataCount(data) {
  if (Array.isArray(data)) {
    return `${data.length} item${data.length === 1 ? "" : "s"}`;
  }
  if (!isPlainObject(data)) {
    return "";
  }
  const arrayFields = ["files", "items", "messages", "events", "values", "threads", "tasks", "lists", "sheets"];
  for (const field of arrayFields) {
    if (Array.isArray(data[field])) {
      const n = data[field].length;
      return `${n} ${field}`;
    }
  }
  if (Number.isFinite(Number(data.items_count))) {
    const n = Number(data.items_count);
    return `${n} item${n === 1 ? "" : "s"}`;
  }
  const title = firstString(data.name, data.title, data.summary);
  if (title) {
    return truncateText(title, 80);
  }
  return "";
}
function normalizeReadCallResult(raw, idx) {
  if (!isPlainObject(raw)) {
    return null;
  }
  const id = firstString(raw.id);
  const op = firstString(raw.op) || id || `Operation ${idx + 1}`;
  const errObj = isPlainObject(raw.error) ? raw.error : null;
  const errStr = typeof raw.error === "string" && raw.error.trim() ? raw.error.trim() : "";
  const hasError = Boolean(errObj || errStr);
  const errorCode = errObj ? sanitizeErrorCode(errObj.code) : "";
  const errorStatus = errObj && Number.isFinite(Number(errObj.status)) ? Number(errObj.status) : null;
  const missingScopes = errObj ? asArray(errObj.missing_scopes).map(sanitizeScopeToken).filter(Boolean) : [];
  const truncated = raw.truncated === true || !hasError && raw.complete === false;
  const hasNextCursor = Boolean(firstString(raw.next_cursor));
  const dataSummary = !hasError ? summarizeReadDataCount(raw.data) : "";
  return {
    key: id || `${op}-${idx}`,
    id,
    op,
    hasError,
    errorCode,
    errorStatus,
    missingScopes,
    truncated,
    hasNextCursor,
    dataSummary
  };
}
function phraseFilesTool(arg) {
  try {
    const op = firstString(readArgField(arg, "op"));
    if (op) {
      return { label: `Reading ${truncateText(op, 48)}`, state: "running" };
    }
    const calls = readArgField(arg, "calls");
    if (Array.isArray(calls) && calls.length > 0 && isPlainObject(calls[0]) && typeof calls[0].op === "string") {
      const firstOp = calls[0].op.trim();
      const suffix = calls.length > 1 ? ` (+${calls.length - 1})` : "";
      return { label: `Reading ${truncateText(firstOp, 40)}${suffix}`, state: "running" };
    }
    const q = firstString(readArgField(arg, "query"), readArgField(arg, "q"));
    if (q) {
      return { label: `Searching files for "${truncateText(q, 40)}"`, state: "running" };
    }
    const service = firstString(readArgField(arg, "service"));
    const kind = firstString(readArgField(arg, "kind"));
    if (service || kind) {
      return { label: `Inspecting ${truncateText(service || kind, 32)} operations`, state: "running" };
    }
    return { label: "Browsing workspace files", state: "running" };
  } catch {
    return { label: "Reading workspace data", state: "running" };
  }
}
function createFilesCard(omni2) {
  return {
    names: FILES_AND_READ_TOOLS,
    phrase: phraseFilesTool,
    render(props) {
      try {
        const safeProps = isPlainObject(props) ? props : {};
        const done = Boolean(safeProps.done);
        const toolName = normalizeToolName(
          firstString(safeProps.tool, safeProps.call && safeProps.call.name, "drive_list")
        );
        const { data, list, args, isError, errorCode } = parseToolPayload(safeProps.content, safeProps.argValue, {
          arg: safeProps.arg,
          call: safeProps.call,
          argKeys: FILES_ARG_KEYS
        });
        const obj = asObject(data);
        const account = firstString(obj.account, args.account);
        const topMirrorPath = extractMirrorPathFromPayload(obj, args);
        if (toolName === "workit_describe") {
          const exactOp = firstString(obj.op);
          const rawOps = asArray(obj.operations).filter(isPlainObject).slice(0, 10);
          const totalMatches = Number.isFinite(Number(obj.total_matches)) ? Number(obj.total_matches) : rawOps.length;
          const kind = firstString(obj.kind, args.kind);
          const service = firstString(obj.service, args.service);
          const requiredParams = asArray(obj.required_params).map(sanitizeErrorCode).filter(Boolean);
          const scopes = asArray(obj.scopes).map(sanitizeScopeToken).filter(Boolean);
          const missingScopes = asArray(obj.missing_scopes).map(sanitizeScopeToken).filter(Boolean);
          const title = exactOp ? `Workit Describe: ${exactOp}` : "Workit Catalog Operations";
          let badge2 = done ? "0 ops" : "Running";
          let badgeTone2 = done ? "neutral" : "info";
          if (isError) {
            badge2 = "Failed";
            badgeTone2 = "danger";
          } else if (!done) {
            badge2 = "Running";
            badgeTone2 = "info";
          } else if (exactOp) {
            if (obj.authorized === true) {
              badge2 = "Authorized";
              badgeTone2 = "success";
            } else if (obj.authorized === false) {
              badge2 = "Scope Needed";
              badgeTone2 = "warning";
            } else {
              badge2 = "Schema";
              badgeTone2 = "info";
            }
          } else if (rawOps.length > 0) {
            badge2 = `${rawOps.length} op${rawOps.length === 1 ? "" : "s"}`;
            badgeTone2 = "info";
          }
          const subtitle = [account, service || kind].filter(Boolean).join(" · ");
          return h(
            Card,
            {
              testId: "workit-describe",
              title,
              badge: badge2,
              badgeTone: badgeTone2,
              subtitle: subtitle || void 0
            },
            isError ? h(ErrorBanner, { message: formatSafeError("Unable to describe catalog operations.", errorCode) }) : null,
            exactOp ? h(
              "div",
              { style: styles.rowList },
              firstString(obj.description) ? h("div", { style: styles.muted }, truncateText(firstString(obj.description), 200)) : null,
              h(
                "div",
                { style: styles.muted },
                [
                  kind ? `Kind: ${kind}` : "",
                  firstString(obj.http_method) ? firstString(obj.http_method) : "",
                  firstString(obj.tool) ? `Tool: ${firstString(obj.tool)}` : ""
                ].filter(Boolean).join(" · ")
              ),
              requiredParams.length > 0 ? h("div", { style: styles.muted }, `Required params: ${requiredParams.join(", ")}`) : null,
              missingScopes.length > 0 ? h("div", { style: styles.muted }, `Missing scopes: ${truncateText(missingScopes.join(", "), 160)}`) : scopes.length > 0 ? h("div", { style: styles.muted }, `Scopes: ${truncateText(scopes.join(", "), 160)}`) : null
            ) : rawOps.length > 0 ? h(
              "div",
              { style: styles.rowList },
              rawOps.map((item, idx) => {
                const itemOp = firstString(item.op) || `op-${idx + 1}`;
                const itemKind = firstString(item.kind);
                const itemDesc = truncateText(firstString(item.description), 120);
                const itemReq = asArray(item.required_params).map(sanitizeErrorCode).filter(Boolean);
                const authBadge = item.authorized === true ? { label: "Authorized", tone: "success" } : item.authorized === false ? { label: "Scope Needed", tone: "warning" } : null;
                return h(
                  "div",
                  { key: itemOp, style: styles.row },
                  h(
                    "div",
                    { style: styles.rowTop },
                    h("code", { style: styles.code }, itemOp),
                    h(
                      "div",
                      { style: styles.titleGroup },
                      itemKind ? h(Badge, { label: itemKind, tone: "neutral" }) : null,
                      authBadge ? h(Badge, { label: authBadge.label, tone: authBadge.tone }) : null
                    )
                  ),
                  itemDesc ? h("div", { style: styles.muted }, itemDesc) : null,
                  itemReq.length > 0 ? h("div", { style: styles.muted }, `Required: ${itemReq.join(", ")}`) : null
                );
              })
            ) : !isError ? h("div", { style: styles.muted }, done ? "No matching operations found." : "Inspecting workspace catalog…") : null,
            !exactOp && totalMatches > rawOps.length ? h("div", { style: styles.muted }, `Showing ${rawOps.length} of ${totalMatches} matching operations`) : null
          );
        }
        if (toolName === "workit_read" || Array.isArray(obj.results)) {
          const rawResults = asArray(obj.results).filter(isPlainObject);
          const results = rawResults.map(normalizeReadCallResult).filter(Boolean).slice(0, 12);
          const failedCount = results.filter((r) => r.hasError).length;
          const truncatedCount = results.filter((r) => r.truncated).length;
          const singleOp = firstString(
            obj.op,
            args.op,
            results.length === 1 ? results[0].op : ""
          );
          const title = singleOp ? `Workit Read: ${singleOp}` : "Workit Catalog Read";
          let badge2 = done ? "Complete" : "Running";
          let badgeTone2 = done ? "success" : "info";
          if (isError || results.length > 0 && failedCount === results.length) {
            badge2 = "Failed";
            badgeTone2 = "danger";
          } else if (failedCount > 0) {
            badge2 = `${failedCount} failed`;
            badgeTone2 = "warning";
          } else if (truncatedCount > 0) {
            badge2 = "Truncated";
            badgeTone2 = "warning";
          } else if (done && results.length === 0) {
            const legacySummary2 = summarizeReadDataCount(obj.data);
            if (!legacySummary2) {
              badge2 = "Empty";
              badgeTone2 = "neutral";
            }
          }
          const legacySummary = results.length === 0 ? summarizeReadDataCount(obj.data) : "";
          return h(
            Card,
            {
              testId: "workit-read",
              title,
              badge: badge2,
              badgeTone: badgeTone2,
              subtitle: account || void 0
            },
            isError ? h(ErrorBanner, { message: formatSafeError("Read operation failed.", errorCode) }) : null,
            results.length > 0 ? h(
              "div",
              { style: styles.rowList },
              results.map((res) => {
                const detailParts = [];
                if (res.hasError) {
                  if (res.errorCode) detailParts.push(res.errorCode);
                  if (res.errorStatus) detailParts.push(`HTTP ${res.errorStatus}`);
                  if (detailParts.length === 0) detailParts.push("Operation failed");
                  if (res.missingScopes.length > 0) {
                    detailParts.push(`Missing scopes: ${truncateText(res.missingScopes.join(", "), 100)}`);
                  }
                } else {
                  if (res.dataSummary) detailParts.push(res.dataSummary);
                  if (res.hasNextCursor) detailParts.push("More pages available");
                }
                const opBadge = res.hasError ? { label: "Failed", tone: "danger" } : res.truncated ? { label: "Truncated", tone: "warning" } : { label: "OK", tone: "success" };
                return h(
                  "div",
                  { key: res.key, style: styles.row },
                  h(
                    "div",
                    { style: styles.rowTop },
                    h("code", { style: styles.code }, res.op),
                    h(Badge, { label: opBadge.label, tone: opBadge.tone })
                  ),
                  detailParts.length > 0 ? h("div", { style: styles.muted }, detailParts.join(" · ")) : null
                );
              })
            ) : legacySummary ? h("div", { style: styles.muted }, legacySummary) : !isError ? h("div", { style: styles.muted }, done ? "No items returned." : "Reading workspace data…") : null,
            topMirrorPath ? h(
              "div",
              { style: styles.actionsRow },
              h(PreviewButton, {
                omni: omni2,
                sessionId: safeProps.sessionId,
                relPath: topMirrorPath,
                label: "Open Live Preview"
              })
            ) : null
          );
        }
        const nestedData = isPlainObject(obj.data) ? obj.data : obj;
        let rawFiles = asArray(nestedData.files || nestedData.value || obj.files || list);
        if (rawFiles.length === 0 && (obj.name || obj.mime_type || obj.mimeType || obj.web_view_link || obj.file_id)) {
          rawFiles = [obj];
        }
        const files = rawFiles.map(normalizeFileItem).filter(Boolean).slice(0, 12);
        const hasMore = Boolean(firstString(obj.next_page_token, obj.nextPageToken, nestedData.nextPageToken));
        const hasTruncatedFile = files.some((f) => f.truncated);
        let badge = `${files.length} file${files.length === 1 ? "" : "s"}`;
        let badgeTone = "info";
        if (isError) {
          badge = "Failed";
          badgeTone = "danger";
        } else if (hasTruncatedFile) {
          badge = "Truncated";
          badgeTone = "warning";
        } else if (!done && files.length === 0) {
          badge = "Running";
          badgeTone = "info";
        }
        return h(
          Card,
          {
            testId: "files",
            title: "Google Drive",
            badge,
            badgeTone,
            subtitle: account || void 0
          },
          isError ? h(ErrorBanner, { message: formatSafeError("Unable to load files.", errorCode) }) : null,
          files.length > 0 ? h(
            "div",
            { style: styles.rowList },
            files.map(
              (file, idx) => h(
                "div",
                { key: file.id || `file-${idx}`, style: styles.row },
                h(
                  "div",
                  { style: styles.rowTop },
                  h(
                    "div",
                    { style: styles.titleGroup },
                    h(Badge, { label: file.typeBadge.label, tone: file.typeBadge.tone }),
                    h("span", { style: styles.title }, file.name),
                    file.truncated ? h(Badge, { label: "Truncated", tone: "warning" }) : null
                  ),
                  h(
                    "div",
                    { style: styles.actionsRow },
                    file.mirrorPath ? h(PreviewButton, {
                      omni: omni2,
                      sessionId: safeProps.sessionId,
                      relPath: file.mirrorPath,
                      label: "Preview"
                    }) : null,
                    file.url ? h(SafeExternalLink, {
                      href: file.url,
                      label: "Open",
                      testId: "file-open-link"
                    }) : null
                  )
                ),
                file.modified || file.size ? h(
                  "div",
                  { style: styles.muted },
                  [file.modified ? `Modified ${file.modified}` : "", file.size].filter(Boolean).join(" · ")
                ) : null
              )
            )
          ) : !isError ? h("div", { style: styles.muted }, done ? "No files found." : "Loading files…") : null,
          topMirrorPath ? h(
            "div",
            { style: styles.actionsRow },
            h(PreviewButton, {
              omni: omni2,
              sessionId: safeProps.sessionId,
              relPath: topMirrorPath,
              label: "Open Live Preview"
            })
          ) : null,
          hasMore ? h("div", { style: styles.muted }, "More files available (paginated)") : null
        );
      } catch {
        return null;
      }
    }
  };
}

// src/client/cards/mail.js
var MAIL_BARE_TOOLS = [
  "gmail_search",
  "gmail_get",
  "m365_outlook_search",
  "m365_outlook_get"
];
var MAIL_TOOLS = expandWorkitToolNames(MAIL_BARE_TOOLS);
var MAIL_ARG_KEYS = ["account", "query", "q", "message_id", "format"];
function formatEmailAddress(rawFrom) {
  if (typeof rawFrom === "string") {
    return rawFrom.trim();
  }
  if (!isPlainObject(rawFrom)) {
    return "";
  }
  const addrObj = isPlainObject(rawFrom.emailAddress) ? rawFrom.emailAddress : rawFrom;
  const name = firstString(addrObj.name);
  const address = firstString(addrObj.address, addrObj.email);
  if (name && address && name.toLowerCase() !== address.toLowerCase()) {
    return `${name} <${address}>`;
  }
  return name || address;
}
function normalizeMessage(raw) {
  if (!isPlainObject(raw)) {
    return null;
  }
  const headers = isPlainObject(raw.headers) ? raw.headers : {};
  const sender = firstString(
    formatEmailAddress(raw.from),
    headers.from,
    headers.From,
    raw.sender
  );
  const subject = firstString(raw.subject, headers.subject, headers.Subject, "(No subject)");
  const date = formatShortDate(
    firstString(
      raw.date,
      headers.date,
      headers.Date,
      raw.received_date_time,
      raw.receivedDateTime,
      raw.received_at
    )
  );
  const snippet = truncateText(
    firstString(raw.snippet, raw.body_preview, raw.bodyPreview, raw.body_text, raw.body),
    160
  );
  const labels = asArray(raw.label_ids || raw.labelIds);
  const unread = raw.unread === true || raw.is_unread === true || raw.is_read === false || raw.isRead === false || labels.includes("UNREAD");
  const messageCount = Number.isFinite(Number(raw.message_count)) ? Number(raw.message_count) : Array.isArray(raw.messages) ? raw.messages.length : null;
  const metadataErrorCode = sanitizeErrorCode(firstString(raw.metadata_error));
  const hasMetadataError = Boolean(firstString(raw.metadata_error));
  const truncated = raw.truncated === true || raw.complete === false;
  return {
    id: firstString(raw.id, raw.message_id, raw.thread_id),
    subject: truncateText(subject, 120),
    sender: truncateText(sender, 80),
    date,
    snippet,
    unread,
    messageCount,
    hasMetadataError,
    metadataErrorCode,
    truncated
  };
}
function phraseMailTool(arg) {
  try {
    const query = firstString(readArgField(arg, "query"), readArgField(arg, "q"));
    if (query) {
      return { label: `Searching mail for "${truncateText(query, 48)}"`, state: "running" };
    }
    return { label: "Reading mailbox", state: "running" };
  } catch {
    return { label: "Reading mailbox", state: "running" };
  }
}
function createMailCard() {
  return {
    names: MAIL_TOOLS,
    phrase: phraseMailTool,
    render(props) {
      try {
        const safeProps = isPlainObject(props) ? props : {};
        const done = Boolean(safeProps.done);
        const toolName = normalizeToolName(
          firstString(safeProps.tool, safeProps.call && safeProps.call.name, "gmail_search")
        );
        const { data, list, args, isError, errorCode } = parseToolPayload(safeProps.content, safeProps.argValue, {
          arg: safeProps.arg,
          call: safeProps.call,
          argKeys: MAIL_ARG_KEYS
        });
        const obj = asObject(data);
        const isM365 = toolName.startsWith("m365_");
        const providerLabel = isM365 ? "Outlook Mail" : "Gmail";
        let rawItems = asArray(obj.messages || obj.threads || obj.value || obj.items || list);
        if (rawItems.length === 0 && isPlainObject(obj.message)) {
          rawItems = [obj.message];
        } else if (rawItems.length === 0 && (obj.subject || obj.from || obj.snippet || obj.body || obj.body_text || obj.body_preview || isPlainObject(obj.headers) || obj.id)) {
          rawItems = [obj];
        }
        const items = rawItems.map(normalizeMessage).filter(Boolean).slice(0, 10);
        const hasMore = Boolean(
          firstString(obj.next_page_token, obj.nextPageToken, obj.next_link, obj["@odata.nextLink"]) || obj.has_more === true
        );
        const account = firstString(obj.account, args.account);
        const truncated = obj.truncated === true || obj.complete === false;
        return h(
          Card,
          {
            testId: "mail",
            title: providerLabel,
            badge: isError ? "Failed" : !done && items.length === 0 ? "Running" : `${items.length} message${items.length === 1 ? "" : "s"}`,
            badgeTone: isError ? "danger" : "info",
            subtitle: account || void 0
          },
          isError ? h(ErrorBanner, { message: formatSafeError("Unable to load mail.", errorCode) }) : null,
          items.length > 0 ? h(
            "div",
            { style: styles.rowList },
            items.map(
              (item, idx) => h(
                "div",
                { key: item.id || `msg-${idx}`, style: styles.row },
                h(
                  "div",
                  { style: styles.rowTop },
                  h(
                    "div",
                    { style: styles.titleGroup },
                    h("span", { style: styles.title }, item.subject),
                    item.unread ? h(Badge, { label: "Unread", tone: "info" }) : null,
                    item.truncated ? h(Badge, { label: "Truncated", tone: "warning" }) : null,
                    item.messageCount && item.messageCount > 1 ? h(Badge, { label: `${item.messageCount}`, tone: "neutral" }) : null
                  ),
                  item.date ? h("span", { style: styles.muted }, item.date) : null
                ),
                item.sender ? h("div", { style: styles.muted }, item.sender) : null,
                item.snippet ? h("div", { style: styles.muted }, item.snippet) : null,
                item.hasMetadataError ? h("div", { style: styles.muted }, formatSafeError("Metadata unavailable.", item.metadataErrorCode)) : null
              )
            )
          ) : !isError ? h("div", { style: styles.muted }, done ? "No messages found." : "Loading messages…") : null,
          done && !isError && truncated && !hasMore ? h("div", { style: styles.muted }, "More results available") : null,
          done && !isError && hasMore ? h("div", { style: styles.muted }, "More results available (paginated)") : null
        );
      } catch {
        return null;
      }
    }
  };
}

// src/client/cards/write-approval.js
var WRITE_APPROVAL_BARE_TOOLS = [
  "workit_apply",
  "gmail_send",
  "calendar_create_event"
];
var WRITE_APPROVAL_TOOLS = expandWorkitToolNames(WRITE_APPROVAL_BARE_TOOLS);
var CONTROL_CHAR_RE4 = /[\u0000-\u001f\u007f]/;
var WRITE_ARG_KEYS = [
  "op",
  "dry_run",
  "args",
  "params",
  "body",
  "account",
  "to",
  "cc",
  "subject",
  "calendar_id",
  "summary",
  "description",
  "location",
  "start",
  "end",
  "attendees"
];
function normalizeSessionId2(rawSessionId) {
  if (typeof rawSessionId !== "string" || CONTROL_CHAR_RE4.test(rawSessionId)) {
    return "";
  }
  return rawSessionId.trim();
}
function isRosterEntryWritable(entry) {
  if (!isPlainObject(entry)) {
    return true;
  }
  if (entry.writable === false || entry.canSend === false || entry.can_send === false) {
    return false;
  }
  if (Boolean(entry.readOnly) || Boolean(entry.readonly) || Boolean(entry.read_only) || Boolean(entry.disabled)) {
    return false;
  }
  const status = firstString(entry.status, entry.state).toLowerCase();
  if (status === "archived" || status === "closed" || status === "ended" || status === "readonly" || status === "read_only" || status === "deleted") {
    return false;
  }
  const mode = firstString(entry.mode, entry.role).toLowerCase();
  if (mode === "readonly" || mode === "read_only" || mode === "observer" || mode === "viewer") {
    return false;
  }
  return true;
}
function isRosterWritable(roster, sessionId) {
  if (roster === void 0 || roster === null) {
    return true;
  }
  if (typeof roster === "boolean") {
    return roster;
  }
  if (Array.isArray(roster)) {
    const matched = roster.find(
      (item) => isPlainObject(item) && (item.sessionId === sessionId || item.session_id === sessionId || item.id === sessionId)
    );
    if (matched) {
      return isRosterEntryWritable(matched);
    }
    const hasSessionEntries = roster.some(
      (item) => isPlainObject(item) && (typeof item.sessionId === "string" || typeof item.session_id === "string" || typeof item.id === "string")
    );
    return !hasSessionEntries;
  }
  if (isPlainObject(roster)) {
    if (!isRosterEntryWritable(roster)) {
      return false;
    }
    if (Array.isArray(roster.sessions)) {
      return isRosterWritable(roster.sessions, sessionId);
    }
    if (Array.isArray(roster.members)) {
      return isRosterWritable(roster.members, sessionId);
    }
  }
  return true;
}
function sanitizeForDigest(value, depth = 0) {
  if (depth > 4 || value === void 0 || value === null) {
    return null;
  }
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.slice(0, 24).map((item) => sanitizeForDigest(item, depth + 1));
  }
  if (isPlainObject(value)) {
    const out = {};
    const keys = Object.keys(value).sort().slice(0, 24);
    for (const key of keys) {
      if (isSensitiveKey(key)) {
        continue;
      }
      out[key] = sanitizeForDigest(value[key], depth + 1);
    }
    return out;
  }
  return null;
}
function fnv1aHex(input) {
  let hash = 2166136261;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return (hash >>> 0).toString(16).padStart(8, "0");
}
function computePreviewFingerprint(opId, obj, args, callId) {
  const payload = {
    callId: callId || "",
    op: opId || "",
    method: firstString(obj.http_method),
    url: firstString(obj.url_template),
    bodyBytes: Number.isFinite(Number(obj.body_bytes)) ? Number(obj.body_bytes) : null,
    params: sanitizeForDigest(obj.params),
    args: sanitizeForDigest(isPlainObject(args.args) ? args.args : args.params),
    body: sanitizeForDigest(isPlainObject(obj.body) ? obj.body : args.body)
  };
  return fnv1aHex(JSON.stringify(payload));
}
var NEGATIVE_WRITE_OUTCOMES = /* @__PURE__ */ new Set([
  "rejected",
  "failed",
  "error",
  "not_sent",
  "not_applied",
  "not_created",
  "cancelled",
  "canceled",
  "denied",
  "aborted"
]);
var ACTIVE_APPROVAL_STATUSES = /* @__PURE__ */ new Set([
  "pending",
  "waiting",
  "open"
]);
function isAllowedApprovalStatus(raw) {
  if (raw === void 0 || raw === null || raw === "") {
    return true;
  }
  if (typeof raw !== "string") {
    return false;
  }
  const normalized = raw.trim().toLowerCase();
  return normalized === "" || ACTIVE_APPROVAL_STATUSES.has(normalized);
}
function resolveWriteOutcome(toolName, data, args, done, isError) {
  const rawOutcome = data.outcome;
  const outcome = firstString(rawOutcome).toLowerCase();
  const hasRawOutcome = rawOutcome !== void 0 && rawOutcome !== null && rawOutcome !== "";
  const hasStructuredError = Boolean(data.error);
  const requestDryRun = args.dry_run;
  const isRequestPreview = requestDryRun === true || requestDryRun === "true";
  if (rawOutcome === "applied") {
    if (isError || hasStructuredError) {
      return {
        key: "applied_verify",
        label: "Applied (Verify)",
        tone: "warning",
        isDryRun: false,
        needsReconcile: true
      };
    }
    if (!done) {
      return {
        key: "running",
        label: "Running",
        tone: "info",
        isDryRun: false,
        needsReconcile: false
      };
    }
    if (toolName === "workit_apply" && data.dry_run === false && requestDryRun === false) {
      return {
        key: "executed",
        label: "Executed",
        tone: "success",
        isDryRun: false,
        needsReconcile: false
      };
    }
    return {
      key: "unverified",
      label: "Unverified",
      tone: "neutral",
      isDryRun: false,
      needsReconcile: false
    };
  }
  if (outcome === "unknown" || outcome === "uncertain") {
    return {
      key: "uncertain",
      label: "Uncertain",
      tone: "warning",
      isDryRun: false,
      needsReconcile: true
    };
  }
  if (isError || hasStructuredError || NEGATIVE_WRITE_OUTCOMES.has(outcome)) {
    return {
      key: "failed",
      label: "Failed",
      tone: "danger",
      isDryRun: false,
      needsReconcile: false
    };
  }
  if (toolName === "workit_apply" && (data.dry_run === true || !done && isRequestPreview)) {
    return {
      key: "dry_run",
      label: "Dry Run",
      tone: "warning",
      isDryRun: true,
      needsReconcile: false
    };
  }
  if (!done) {
    return {
      key: "running",
      label: "Running",
      tone: "info",
      isDryRun: false,
      needsReconcile: false
    };
  }
  if (outcome || hasRawOutcome) {
    return {
      key: "unverified",
      label: "Unverified",
      tone: "neutral",
      isDryRun: false,
      needsReconcile: false
    };
  }
  if (toolName === "gmail_send" && Boolean(firstString(data.message_id, data.id))) {
    return {
      key: "executed",
      label: "Executed",
      tone: "success",
      isDryRun: false,
      needsReconcile: false
    };
  }
  if (toolName === "calendar_create_event" && Boolean(firstString(isPlainObject(data.event) ? data.event.id : "", data.id))) {
    return {
      key: "executed",
      label: "Executed",
      tone: "success",
      isDryRun: false,
      needsReconcile: false
    };
  }
  return {
    key: "unverified",
    label: "Unverified",
    tone: "neutral",
    isDryRun: false,
    needsReconcile: false
  };
}
function buildTargetSummary(toolName, data, args) {
  const targetParts = [];
  const responseParams = isPlainObject(data.params) ? data.params : {};
  const inputArgs = isPlainObject(args.args) ? args.args : isPlainObject(args.params) ? args.params : {};
  const to = firstString(args.to, data.to);
  const subject = firstString(args.subject, data.subject);
  const calendarId = firstString(args.calendar_id, data.calendar_id);
  const summary = firstString(args.summary, data.summary, data.event && data.event.summary);
  const targetId = firstString(
    responseParams.documentId,
    inputArgs.documentId,
    responseParams.spreadsheetId,
    inputArgs.spreadsheetId,
    responseParams.presentationId,
    inputArgs.presentationId,
    responseParams.tasklist,
    inputArgs.tasklist,
    responseParams.task,
    inputArgs.task,
    responseParams.fileId,
    inputArgs.fileId,
    responseParams.eventId,
    inputArgs.eventId,
    data.message_id,
    data.event && data.event.id
  );
  if (to) targetParts.push(`To: ${truncateText(to, 80)}`);
  if (subject) targetParts.push(`Subject: ${truncateText(subject, 80)}`);
  if (calendarId) targetParts.push(`Calendar: ${calendarId}`);
  if (summary) targetParts.push(`Event: ${truncateText(summary, 80)}`);
  if (targetId) targetParts.push(`Target: ${truncateText(targetId, 48)}`);
  if (targetParts.length === 0 && data.http_method && data.url_template) {
    targetParts.push(`${data.http_method} ${truncateText(data.url_template, 96)}`);
  }
  if (targetParts.length === 0 && toolName) {
    targetParts.push(toolName);
  }
  return targetParts;
}
function buildConfirmExecuteMessage(opId, targets, previewId) {
  const summaryParts = [...targets];
  if (previewId) {
    summaryParts.push(`preview #${previewId}`);
  }
  const detailText = summaryParts.length > 0 ? ` (${summaryParts.join(", ")})` : "";
  return `Confirm executing workit_apply for ${opId}${detailText} with dry_run: false.`;
}
function resolveAnswerableApproval(safeProps, sessionId, callId) {
  if (!sessionId || !callId) {
    return "";
  }
  const candidates = [
    safeProps.approval,
    safeProps.pendingApproval,
    isPlainObject(safeProps.call) ? safeProps.call.approval : null
  ];
  for (const candidate of candidates) {
    if (!isPlainObject(candidate)) {
      continue;
    }
    const id = firstString(candidate.id, candidate.approvalId, candidate.requestId);
    if (!id) {
      continue;
    }
    if (candidate.answerable !== true || Boolean(candidate.resolved) || Boolean(candidate.answered) || Boolean(candidate.expired)) {
      continue;
    }
    if (!isAllowedApprovalStatus(candidate.status) || !isAllowedApprovalStatus(candidate.state)) {
      continue;
    }
    const apprCallId = firstString(
      candidate.callId,
      candidate.call_id,
      candidate.toolCallId,
      candidate.tool_call_id
    );
    const apprSessionId = normalizeSessionId2(
      firstString(candidate.sessionId, candidate.session_id)
    );
    if (apprCallId === callId && apprSessionId === sessionId) {
      return id;
    }
  }
  return "";
}
function phraseWriteTool(arg) {
  try {
    const op = firstString(readArgField(arg, "op"));
    const rawDryRun = readArgField(arg, "dry_run");
    const isDryRun = rawDryRun === true || rawDryRun === "true";
    const isLiveRun = rawDryRun === false || rawDryRun === "false";
    if (op) {
      return {
        label: isDryRun ? `Previewing ${op} (dry run)` : isLiveRun ? `Executing ${op}` : `Running ${op}`,
        state: "running"
      };
    }
    if (firstString(readArgField(arg, "to"))) {
      return {
        label: "Sending email",
        state: "running"
      };
    }
    if (firstString(readArgField(arg, "summary"))) {
      return {
        label: "Creating calendar event",
        state: "running"
      };
    }
    return {
      label: isDryRun ? "Previewing write operation" : isLiveRun ? "Executing write operation" : "Running write operation",
      state: "running"
    };
  } catch {
    return { label: "Running write operation", state: "running" };
  }
}
function createWriteApprovalCard() {
  return {
    names: WRITE_APPROVAL_TOOLS,
    phrase: phraseWriteTool,
    render(props) {
      try {
        const safeProps = isPlainObject(props) ? props : {};
        const done = Boolean(safeProps.done);
        const sessionId = normalizeSessionId2(safeProps.sessionId);
        const callId = firstString(
          isPlainObject(safeProps.call) ? safeProps.call.callId : "",
          isPlainObject(safeProps.call) ? safeProps.call.id : ""
        );
        const toolName = normalizeToolName(
          firstString(safeProps.tool, safeProps.call && safeProps.call.name, "workit_apply")
        );
        const { data, args, isError, errorCode } = parseToolPayload(safeProps.content, safeProps.argValue, {
          arg: safeProps.arg,
          call: safeProps.call,
          argKeys: WRITE_ARG_KEYS
        });
        const obj = asObject(data);
        const outcome = resolveWriteOutcome(toolName, obj, args, done, isError);
        const opId = firstString(obj.op, args.op, toolName);
        const targets = buildTargetSummary(toolName, obj, args);
        let payloadSource = null;
        if (isPlainObject(obj.body)) {
          payloadSource = obj.body;
        } else if (isPlainObject(args.body)) {
          payloadSource = args.body;
        } else if (isPlainObject(obj.params)) {
          payloadSource = obj.params;
        } else if (isPlainObject(args.args)) {
          payloadSource = args.args;
        } else if (isPlainObject(args.params)) {
          payloadSource = args.params;
        } else if (toolName === "gmail_send") {
          payloadSource = {
            to: args.to,
            cc: args.cc,
            subject: args.subject
          };
        } else if (toolName === "calendar_create_event") {
          payloadSource = {
            calendar_id: args.calendar_id,
            summary: args.summary,
            start: args.start,
            end: args.end,
            location: args.location,
            attendees: args.attendees
          };
        }
        const previewEntries = extractSafePreviewEntries(payloadSource, 6);
        const scopes = asArray(obj.required_scopes).map(sanitizeScopeToken).filter(Boolean);
        const actions = isPlainObject(safeProps.actions) ? safeProps.actions : null;
        const pendingApprovalId = !done ? resolveAnswerableApproval(safeProps, sessionId, callId) : "";
        const canAnswerApproval = Boolean(
          pendingApprovalId && actions && typeof actions.answerApproval === "function"
        );
        const canConfirmDryRun = Boolean(
          toolName === "workit_apply" && done && outcome.key === "dry_run" && obj.dry_run === true && !isError && sessionId && isRosterWritable(safeProps.roster, sessionId) && actions && typeof actions.send === "function"
        );
        const previewId = canConfirmDryRun ? computePreviewFingerprint(opId, obj, args, callId) : "";
        const titleByTool = {
          workit_apply: `Write Operation: ${opId}`,
          gmail_send: "Send Email",
          calendar_create_event: "Create Calendar Event"
        };
        const reconcileMessage = outcome.key === "applied_verify" ? formatSafeError(
          "Mutation succeeded upstream, but the response could not be read safely. Reconcile via workit_read before considering another write; do not blindly retry.",
          errorCode
        ) : outcome.key === "uncertain" ? formatSafeError(
          "Outcome is uncertain. Reconcile state via workit_read before considering another write; do not blindly retry.",
          errorCode
        ) : "";
        return h(
          Card,
          {
            testId: "write-approval",
            title: titleByTool[toolName] || `Write Operation: ${opId}`,
            badge: outcome.label,
            badgeTone: outcome.tone,
            subtitle: opId !== toolName ? toolName : void 0
          },
          outcome.needsReconcile ? h(WarningBanner, { message: reconcileMessage }) : outcome.key === "failed" ? h(ErrorBanner, { message: formatSafeError("Write operation failed.", errorCode) }) : null,
          targets.length > 0 ? h("div", { style: styles.muted }, targets.join(" · ")) : null,
          previewEntries.length > 0 ? h(
            "div",
            { style: styles.rowList, "data-workit-write-preview": outcome.key },
            previewEntries.map(
              (entry) => h(
                "div",
                { key: entry.key, style: styles.rowTop },
                h("code", { style: styles.code }, entry.key),
                h("span", { style: styles.muted }, entry.value)
              )
            )
          ) : null,
          scopes.length > 0 ? h("div", { style: styles.muted }, `Scopes: ${truncateText(scopes.join(", "), 160)}`) : null,
          canAnswerApproval ? h(
            "div",
            { style: styles.actionsRow },
            h(ActionButton, {
              label: "Allow",
              primary: true,
              testId: "approve-write",
              onClick: () => {
                try {
                  Promise.resolve(actions.answerApproval(pendingApprovalId, "allow")).catch(() => {
                  });
                } catch {
                }
              }
            }),
            h(ActionButton, {
              label: "Reject",
              danger: true,
              testId: "reject-write",
              onClick: () => {
                try {
                  Promise.resolve(actions.answerApproval(pendingApprovalId, "reject")).catch(() => {
                  });
                } catch {
                }
              }
            })
          ) : canConfirmDryRun ? h(
            "div",
            { style: styles.actionsRow },
            h(ActionButton, {
              label: "Confirm & Execute",
              primary: true,
              testId: "confirm-execute-write",
              onClick: () => {
                try {
                  Promise.resolve(
                    actions.send(sessionId, buildConfirmExecuteMessage(opId, targets, previewId))
                  ).catch(() => {
                  });
                } catch {
                }
              }
            })
          ) : null
        );
      } catch {
        return null;
      }
    }
  };
}

// src/client/document-actions.js
function createDocumentActionsComponent() {
  return function WorkitDocumentActions(props) {
    try {
      const safeProps = isPlainObject(props) ? props : {};
      const doc = extractWorkitDocFromAbsolutePath(safeProps.absolutePath);
      if (!doc) {
        return null;
      }
      const explicitMeta = isPlainObject(safeProps.metadata) ? safeProps.metadata : isPlainObject(safeProps.docMeta) ? safeProps.docMeta : null;
      const hasSessionId = typeof safeProps.sessionId === "string" && safeProps.sessionId.trim().length > 0;
      const storedMeta = hasSessionId ? getDocMeta(safeProps.sessionId, doc.relPath, safeProps.absolutePath) : resolveVerifiedAbsoluteDocMeta(safeProps.absolutePath);
      const googleUrl = firstValidGoogleDocsUrl([
        explicitMeta && explicitMeta.googleUrl,
        explicitMeta && explicitMeta.google_docs_url,
        explicitMeta && explicitMeta.web_view_link,
        explicitMeta && explicitMeta.webViewLink,
        explicitMeta && explicitMeta.url,
        storedMeta && storedMeta.googleUrl
      ]);
      if (!googleUrl) {
        return null;
      }
      return h(
        "div",
        {
          style: styles.actionsRow,
          "data-workit-doc-actions": doc.relPath
        },
        h(SafeExternalLink, {
          href: googleUrl,
          allowedHosts: GOOGLE_DOCS_ALLOWED_HOSTS,
          label: "Open in Google Docs",
          testId: "open-in-google-docs"
        })
      );
    } catch {
      return null;
    }
  };
}

// src/client/index.js
var import_client = require("@automagik/bots-dsh/client");
function registerCard(card) {
  if (!import_client.omni || !import_client.omni.toolCards || typeof import_client.omni.toolCards.register !== "function") {
    return () => {
    };
  }
  const options = { phrase: card.phrase };
  if (card.asks === true) {
    options.asks = true;
  }
  const disposer = import_client.omni.toolCards.register(card.names, card.render, options);
  return typeof disposer === "function" ? disposer : () => {
  };
}
function apply(ctx) {
  const cards = [
    createDocxDiffCard(import_client.omni),
    createWriteApprovalCard(),
    createMailCard(),
    createCalendarCard(),
    createFilesCard(import_client.omni),
    createConnectionCard()
  ];
  if (ctx && typeof ctx.effect === "function") {
    ctx.effect(() => {
      const disposers = cards.map(registerCard);
      return () => {
        for (const dispose of disposers) {
          try {
            dispose();
          } catch {
          }
        }
        clearDocMeta();
        resetAutoOpenHistory();
      };
    }, "workit-dsh-cards");
  }
  const WorkitDocumentActions = createDocumentActionsComponent();
  if (ctx && typeof ctx.inject === "function") {
    ctx.inject(["slots"], (scope) => {
      if (!scope || typeof scope.effect !== "function" || !scope.slots || typeof scope.slots.register !== "function") {
        return;
      }
      scope.effect(
        () => scope.slots.register("sidebar.right.tab.document.actions", {
          id: "workit-doc-actions",
          order: 20,
          component: WorkitDocumentActions
        }),
        "workit-doc-actions"
      );
    });
  }
}
    return Object.defineProperty({ ...module.exports }, Symbol.toStringTag, { value: 'Module' })
  },
})
