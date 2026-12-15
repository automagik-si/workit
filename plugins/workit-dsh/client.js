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
var SENSITIVE_KEY_RE = /(?:^|[_-])(token|access_token|refresh_token|id_token|password|passwd|authorization|auth_header|bearer|cookie|credential|credentials|private_key|api_key|apikey|client_key|master_key)(?:$|[_-])/i;
var SENSITIVE_SUBSTR_RE = /token|password|passwd|credential|cookie|bearer|private_key|api_key/i;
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
    if (typeof val === "string" && val.trim()) {
      return val.trim();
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
function formatShortDate(raw) {
  if (typeof raw !== "string" || !raw.trim()) {
    return "";
  }
  const trimmed = raw.trim();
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
function parseToolPayload(content, argValue = null) {
  const args = (() => {
    if (isPlainObject(argValue)) {
      return argValue;
    }
    if (typeof argValue === "string") {
      const res = tryParseJsonString(argValue);
      if (res.ok && isPlainObject(res.parsed)) {
        return res.parsed;
      }
    }
    return {};
  })();
  let rawText = "";
  let data = null;
  let list = null;
  let parseFailed = false;
  let isError = false;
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
      rawText = texts.join("\n").trim();
      if (rawText) {
        const res = tryParseJsonString(rawText);
        if (res.ok) {
          if (isPlainObject(res.parsed)) {
            data = res.parsed;
          } else if (Array.isArray(res.parsed)) {
            list = res.parsed;
          }
        } else if (rawText.startsWith("{") || rawText.startsWith("[")) {
          parseFailed = true;
        }
      }
      return;
    }
    data = obj;
  };
  try {
    if (typeof content === "string") {
      rawText = content.trim();
      const res = tryParseJsonString(rawText);
      if (res.ok) {
        if (isPlainObject(res.parsed)) {
          inspectStructured(res.parsed);
        } else if (Array.isArray(res.parsed)) {
          list = res.parsed;
        }
      } else if (rawText.startsWith("{") || rawText.startsWith("[")) {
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
        rawText = texts.join("\n").trim();
        const res = tryParseJsonString(rawText);
        if (res.ok) {
          if (isPlainObject(res.parsed)) {
            inspectStructured(res.parsed);
          } else if (Array.isArray(res.parsed)) {
            list = res.parsed;
          }
        } else if (rawText.startsWith("{") || rawText.startsWith("[")) {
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
  let errorMessage = "";
  if (data) {
    if (typeof data.error === "string" && data.error.trim()) {
      isError = true;
      errorMessage = data.error.trim();
    } else if (isPlainObject(data.error)) {
      isError = true;
      errorMessage = firstString(data.error.message, data.error.code, data.error.hint);
    } else if (data.outcome === "rejected" || data.outcome === "failed") {
      isError = true;
      errorMessage = firstString(data.message, data.reason);
    }
  }
  if (!errorMessage && isError && rawText) {
    errorMessage = truncateText(rawText, 240);
  }
  return {
    data,
    list,
    args,
    text: rawText,
    isError,
    errorMessage,
    parseFailed
  };
}

// src/client/safe-url.js
var CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
var GOOGLE_DOCS_ALLOWED_HOSTS = /* @__PURE__ */ new Set([
  "docs.google.com",
  "drive.google.com"
]);
function validateHttpsUrl(rawUrl, allowedHosts = null) {
  if (typeof rawUrl !== "string") {
    return null;
  }
  const trimmed = rawUrl.trim();
  if (!trimmed || CONTROL_CHAR_RE.test(trimmed)) {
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
  if (typeof rawName !== "string") {
    return "";
  }
  const trimmed = rawName.trim();
  if (!trimmed || CONTROL_CHAR_RE2.test(trimmed)) {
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
  if (typeof rawPath !== "string") {
    return null;
  }
  const trimmed = rawPath.trim();
  if (!trimmed || CONTROL_CHAR_RE2.test(trimmed)) {
    return null;
  }
  if (trimmed.startsWith("/") || trimmed.startsWith("\\")) {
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
  if (typeof absolutePath !== "string") {
    return null;
  }
  const trimmed = absolutePath.trim();
  if (!trimmed || CONTROL_CHAR_RE2.test(trimmed)) {
    return null;
  }
  const normalized = trimmed.replace(/\\/g, "/");
  const parts = normalized.split("/");
  for (const part of parts) {
    if (part === "..") {
      return null;
    }
  }
  let markerIndex = -1;
  for (let i = 0; i < parts.length - 1; i += 1) {
    if (parts[i] === ".workit" && parts[i + 1] === "docs") {
      markerIndex = i;
    }
  }
  if (markerIndex < 0) {
    return null;
  }
  const rawTail = parts.slice(markerIndex + 2).filter((s) => s !== "");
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
    const extracted = extractWorkitDocFromAbsolutePath(candidate);
    if (extracted) {
      return extracted.relPath;
    }
  }
  return null;
}
function openWorkitPreview(omni2, sessionId, rawRelPath, options) {
  if (!omni2 || typeof omni2.openWorkspaceFile !== "function") {
    return false;
  }
  if (typeof sessionId !== "string" || !sessionId.trim() || CONTROL_CHAR_RE2.test(sessionId)) {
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

// src/client/cards/calendar.js
var CALENDAR_TOOLS = [
  "calendar_list_events",
  "m365_calendar_events",
  "m365_calendar_freebusy"
];
function extractTimeValue(val) {
  if (typeof val === "string") {
    return formatShortDate(val);
  }
  if (isPlainObject(val)) {
    return formatShortDate(firstString(val.dateTime, val.date_time, val.date));
  }
  return "";
}
function normalizeEvent(raw) {
  if (!isPlainObject(raw)) {
    return null;
  }
  const start = extractTimeValue(raw.start);
  const end = extractTimeValue(raw.end);
  const timeRange = start && end ? `${start} → ${end}` : start || end || "";
  const title = truncateText(firstString(raw.summary, raw.subject, raw.title, "(Untitled event)"), 120);
  const location = truncateText(
    firstString(
      typeof raw.location === "string" ? raw.location : "",
      isPlainObject(raw.location) ? raw.location.displayName : ""
    ),
    96
  );
  const meetingUrl = validateHttpsUrl(
    firstString(
      raw.meet_link,
      raw.hangout_link,
      raw.hangoutLink,
      raw.online_meeting_url,
      isPlainObject(raw.onlineMeeting) ? raw.onlineMeeting.joinUrl : "",
      raw.html_link,
      raw.htmlLink,
      raw.web_link,
      raw.webLink
    )
  );
  const attendees = asArray(raw.attendees);
  const attendeeCount = Number.isFinite(Number(raw.attendee_count)) ? Number(raw.attendee_count) : attendees.length;
  const status = firstString(raw.status, raw.showAs, raw.response_status).toLowerCase();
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
function toneForEventStatus(status) {
  if (status === "cancelled" || status === "declined") return "danger";
  if (status === "tentative") return "warning";
  if (status === "confirmed" || status === "accepted" || status === "busy") return "success";
  return "neutral";
}
function phraseCalendarTool(arg) {
  try {
    const parsed = isPlainObject(arg) ? arg : {};
    const cal = firstString(parsed.calendar_id);
    return {
      label: cal ? `Loading calendar (${truncateText(cal, 32)})` : "Loading calendar events",
      state: "running"
    };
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
        const toolName = firstString(safeProps.tool, safeProps.call && safeProps.call.name, "calendar_list_events");
        const { data, list, args, text, isError, errorMessage } = parseToolPayload(
          safeProps.content,
          safeProps.argValue || safeProps.arg
        );
        const obj = asObject(data);
        const isM365 = toolName.startsWith("m365_");
        const rawEvents = asArray(obj.events || obj.items || obj.value || obj.busy || list);
        const events = rawEvents.map(normalizeEvent).filter(Boolean).slice(0, 12);
        const account = firstString(obj.account, args.account);
        const calendarId = firstString(obj.calendar_id, args.calendar_id);
        const subtitle = [account, calendarId && calendarId !== account ? calendarId : ""].filter(Boolean).join(" · ");
        return h(
          Card,
          {
            testId: "calendar",
            title: isM365 ? "Microsoft 365 Calendar" : "Google Calendar",
            badge: isError ? "Failed" : `${events.length} event${events.length === 1 ? "" : "s"}`,
            badgeTone: isError ? "danger" : "info",
            subtitle: subtitle || void 0
          },
          isError ? h(ErrorBanner, { message: errorMessage || "Unable to load calendar events." }) : null,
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
          ) : !isError ? h("div", { style: styles.muted }, text ? truncateText(text, 200) : "No upcoming events.") : null
        );
      } catch {
        return null;
      }
    }
  };
}

// src/client/cards/connection.js
var CONNECTION_TOOLS = [
  "workit_connection_status",
  "workit_connect_provider",
  "workit_doctor",
  "workit_disconnect_provider"
];
function inferReadWriteBadge(conn) {
  if (!isPlainObject(conn)) {
    return null;
  }
  if (conn.readonly === true || conn.read_only === true) {
    return { label: "Read-Only", tone: "neutral" };
  }
  if (conn.readonly === false || conn.read_only === false) {
    return { label: "Read-Write", tone: "info" };
  }
  const scopes = asArray(conn.scopes || conn.confirmed_scopes).filter((s) => typeof s === "string");
  if (scopes.length > 0) {
    const hasWrite = scopes.some((s) => {
      const lower = s.toLowerCase();
      return !lower.includes("readonly") && !lower.endsWith(".read") && !lower.includes("metadata");
    });
    return hasWrite ? { label: "Read-Write", tone: "info" } : { label: "Read-Only", tone: "neutral" };
  }
  return null;
}
function toneForHealth(status) {
  const s = (status || "").toLowerCase();
  if (s === "ok" || s === "connected" || s === "healthy") return "success";
  if (s === "missing_scope" || s === "not_connected" || s === "ambiguous_account" || s === "locked") return "warning";
  if (s === "auth_error" || s === "unavailable" || s === "rate_limited" || s === "error") return "danger";
  return "neutral";
}
function phraseConnectionTool(arg) {
  try {
    const parsed = isPlainObject(arg) ? arg : {};
    const provider = firstString(parsed.provider);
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
        const toolName = firstString(safeProps.tool, safeProps.call && safeProps.call.name, "workit_connection_status");
        const { data, args, text, isError, errorMessage } = parseToolPayload(
          safeProps.content,
          safeProps.argValue || safeProps.arg
        );
        const obj = asObject(data);
        const connections = asArray(obj.connections).filter(isPlainObject);
        const providers = isPlainObject(obj.providers) ? obj.providers : null;
        const authorizeUrl = validateHttpsUrl(
          firstString(obj.authorize_url, obj.auth_url, obj.consent_url, obj.verification_uri_complete)
        );
        const doctorChecks = [];
        for (const providerKey of ["google", "m365"]) {
          const val = obj[providerKey] || (isPlainObject(obj.checks) ? obj.checks[providerKey] : null);
          if (typeof val === "string" && val.trim()) {
            doctorChecks.push({ provider: providerKey, status: val.trim(), detail: "" });
          } else if (isPlainObject(val)) {
            const status = firstString(val.status, val.overall, val.health, "ok");
            const detail = firstString(val.account, val.writes, val.message);
            doctorChecks.push({ provider: providerKey, status, detail });
          }
        }
        const titleByTool = {
          workit_connection_status: "Workit Connections",
          workit_connect_provider: "Connect Workspace Provider",
          workit_doctor: "Workit Health Check",
          workit_disconnect_provider: "Disconnect Provider"
        };
        let badge = "Checked";
        let badgeTone = "neutral";
        if (isError) {
          badge = "Error";
          badgeTone = "danger";
        } else if (authorizeUrl) {
          badge = "Action Required";
          badgeTone = "warning";
        } else if (toolName === "workit_disconnect_provider" && safeProps.done) {
          badge = "Disconnected";
          badgeTone = "neutral";
        } else if (connections.length > 0) {
          badge = `${connections.length} connected`;
          badgeTone = "success";
        } else if (doctorChecks.length > 0) {
          const allOk = doctorChecks.every((c) => c.status.toLowerCase() === "ok");
          badge = allOk ? "Healthy" : "Attention";
          badgeTone = allOk ? "success" : "warning";
        }
        return h(
          Card,
          {
            testId: "connection",
            title: titleByTool[toolName] || "Workit Connection",
            badge,
            badgeTone,
            subtitle: firstString(obj.provider, args.provider) || void 0
          },
          isError ? h(ErrorBanner, { message: errorMessage || "Connection request failed." }) : null,
          connections.length > 0 ? h(
            "div",
            { style: styles.rowList },
            connections.map((conn, idx) => {
              const provider = firstString(conn.provider, "workspace");
              const account = firstString(conn.account, conn.email, "Connected account");
              const modeBadge = inferReadWriteBadge(conn);
              const scopeCount = asArray(conn.scopes || conn.confirmed_scopes).length;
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
                { key: check.provider, style: styles.rowTop },
                h("span", { style: styles.title }, check.provider === "m365" ? "Microsoft 365" : "Google Workspace"),
                h(
                  "div",
                  { style: styles.titleGroup },
                  check.detail ? h("span", { style: styles.muted }, truncateText(check.detail, 60)) : null,
                  h(Badge, { label: check.status, tone: toneForHealth(check.status) })
                )
              )
            )
          ) : null,
          providers && connections.length === 0 && doctorChecks.length === 0 ? h(
            "div",
            { style: styles.muted },
            `Available providers: ${Object.entries(providers).map(([k, v]) => `${k}: ${String(v)}`).join(", ")}`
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
          connections.length === 0 && doctorChecks.length === 0 && !authorizeUrl && !isError && text ? h("div", { style: styles.muted }, truncateText(text, 200)) : null
        );
      } catch {
        return null;
      }
    }
  };
}

// src/client/doc-meta-store.js
var MAX_DOC_META_ENTRIES = 128;
var docMetaMap = /* @__PURE__ */ new Map();
function recordDocMeta(rawRelPath, info) {
  const relPath = normalizeWorkitRelPath(rawRelPath);
  if (!relPath || !info || typeof info !== "object") {
    return;
  }
  const existing = docMetaMap.get(relPath) || {};
  const validatedGoogleUrl = validateGoogleDocsUrl(info.googleUrl) || existing.googleUrl || null;
  const next = {
    relPath,
    filename: typeof info.filename === "string" && info.filename.trim() ? info.filename.trim() : existing.filename || relPath.split("/").pop() || "",
    artifactId: typeof info.artifactId === "string" && info.artifactId.trim() ? info.artifactId.trim() : existing.artifactId || "",
    fileId: typeof info.fileId === "string" && info.fileId.trim() ? info.fileId.trim() : existing.fileId || "",
    account: typeof info.account === "string" && info.account.trim() ? info.account.trim() : existing.account || "",
    googleUrl: validatedGoogleUrl
  };
  docMetaMap.delete(relPath);
  docMetaMap.set(relPath, next);
  if (docMetaMap.size > MAX_DOC_META_ENTRIES) {
    const oldestKey = docMetaMap.keys().next().value;
    if (oldestKey !== void 0) {
      docMetaMap.delete(oldestKey);
    }
  }
}
function getDocMeta(rawRelPath) {
  const relPath = normalizeWorkitRelPath(rawRelPath);
  if (!relPath) {
    return null;
  }
  return docMetaMap.get(relPath) || null;
}
function clearDocMeta() {
  docMetaMap.clear();
}

// src/client/cards/docx-diff.js
var import_react2 = __toESM(require("react"), 1);
var DOCX_DIFF_TOOLS = [
  "workit_docx_track_replace",
  "workit_docx_inspect",
  "workit_artifact_download",
  "workit_artifact_fetch",
  "workit_artifact_upload",
  "drive_download"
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
function phraseDocxTool(arg) {
  try {
    const parsed = isPlainObject(arg) ? arg : {};
    const filename = sanitizeFilename(firstString(parsed.filename, parsed.name));
    const suffix = filename ? ` (${filename})` : "";
    if (Array.isArray(parsed.edits)) {
      return { label: `Applying tracked changes${suffix}`, state: "running" };
    }
    if (typeof parsed.artifact_id === "string" && !parsed.file_id) {
      return { label: `Processing document artifact${suffix}`, state: "running" };
    }
    return { label: `Preparing Office document${suffix}`, state: "running" };
  } catch {
    return { label: "Working on document", state: "running" };
  }
}
function createDocxDiffCard(omni2) {
  return {
    names: DOCX_DIFF_TOOLS,
    phrase: phraseDocxTool,
    render(props) {
      try {
        const safeProps = isPlainObject(props) ? props : {};
        const toolName = firstString(safeProps.tool, safeProps.call && safeProps.call.name, "workit_docx");
        const { data, args, text, isError, errorMessage } = parseToolPayload(
          safeProps.content,
          safeProps.argValue || safeProps.arg
        );
        const obj = asObject(data);
        const relPath = extractMirrorPathFromPayload(obj, args);
        const filename = sanitizeFilename(
          firstString(
            obj.filename,
            obj.name,
            args.filename,
            args.name,
            relPath ? relPath.split("/").pop() : ""
          )
        );
        const artifactId = firstString(
          obj.output_artifact_id,
          obj.artifact_id,
          obj.source_artifact_id,
          args.artifact_id
        );
        const author = firstString(obj.author, args.author);
        const changedSpans = Number.isFinite(Number(obj.changed_spans)) ? Number(obj.changed_spans) : null;
        const trackedSummary = isPlainObject(obj.existing_tracked_changes) ? obj.existing_tracked_changes : null;
        const webViewLink = validateHttpsUrl(firstString(obj.web_view_link, obj.webViewLink, obj.google_docs_url));
        const googleDocsLink = validateGoogleDocsUrl(firstString(obj.google_docs_url, obj.web_view_link, obj.webViewLink));
        const sizeLabel = formatBytes(obj.output_size_bytes || obj.size_bytes || obj.size);
        if (relPath) {
          recordDocMeta(relPath, {
            filename: filename || relPath.split("/").pop(),
            artifactId,
            fileId: firstString(obj.file_id, args.file_id),
            googleUrl: googleDocsLink || void 0,
            account: firstString(obj.account, args.account)
          });
        }
        const callKey = firstString(
          safeProps.call && safeProps.call.id,
          artifactId && relPath ? `${toolName}:${artifactId}:${relPath}` : ""
        );
        if (typeof import_react2.default.useEffect === "function") {
          try {
            import_react2.default.useEffect(() => {
              if (safeProps.done && !isError && relPath && safeProps.sessionId) {
                trackAutoOpen(omni2, callKey || `${toolName}:${relPath}`, safeProps.sessionId, relPath);
              }
            }, [safeProps.done, isError, relPath, safeProps.sessionId, callKey, toolName]);
          } catch {
          }
        }
        const diffs = normalizeDiffItems(obj, args);
        const warnings = asArray(obj.validation_warnings || obj.warnings).filter((w) => typeof w === "string" && w.trim());
        const titleByTool = {
          workit_docx_track_replace: "Tracked Changes",
          workit_docx_inspect: "DOCX Inspection",
          workit_artifact_download: "Document Mirrored",
          workit_artifact_fetch: "Document Staged",
          workit_artifact_upload: "Uploaded to Drive",
          drive_download: "Drive Download"
        };
        const title = filename ? `${titleByTool[toolName] || "Workit Document"}: ${filename}` : titleByTool[toolName] || "Workit Document";
        let badge = safeProps.done ? "Ready" : "Running";
        let badgeTone = safeProps.done ? "success" : "info";
        if (isError) {
          badge = "Failed";
          badgeTone = "danger";
        } else if (toolName === "workit_docx_track_replace" && changedSpans !== null) {
          badge = `${changedSpans} change${changedSpans === 1 ? "" : "s"}`;
          badgeTone = "info";
        } else if (trackedSummary && Number.isFinite(Number(trackedSummary.total))) {
          const total = Number(trackedSummary.total);
          badge = `${total} tracked change${total === 1 ? "" : "s"}`;
          badgeTone = total > 0 ? "info" : "neutral";
        }
        const metaParts = [];
        if (author) metaParts.push(`Author: ${author}`);
        if (artifactId) metaParts.push(`Artifact: ${truncateText(artifactId, 28)}`);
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
        return h(
          Card,
          {
            testId: "docx-diff",
            title,
            badge,
            badgeTone,
            subtitle: relPath || void 0
          },
          isError ? h(ErrorBanner, { message: errorMessage || "Document operation failed." }) : null,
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
          ) : !isError && !relPath && text ? h("div", { style: styles.muted }, truncateText(text, 220)) : null,
          warnings.length > 0 ? h(
            "div",
            { style: styles.muted },
            `Warnings: ${truncateText(warnings.slice(0, 2).join("; "), 180)}`
          ) : null,
          relPath || webViewLink ? h(
            "div",
            { style: styles.actionsRow },
            relPath ? h(PreviewButton, {
              omni: omni2,
              sessionId: safeProps.sessionId,
              relPath,
              label: "Open Live Preview"
            }) : null,
            webViewLink ? h(SafeExternalLink, {
              href: webViewLink,
              label: googleDocsLink ? "Open in Google Docs" : "Open in Drive",
              testId: "open-drive-link"
            }) : null
          ) : null
        );
      } catch {
        return null;
      }
    }
  };
}

// src/client/cards/files.js
var FILES_AND_READ_TOOLS = [
  "drive_list",
  "drive_search",
  "drive_get",
  "drive_read",
  "m365_files_list",
  "workit_read"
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
  const name = sanitizeFilename(firstString(raw.name, raw.filename, raw.title)) || firstString(raw.name, raw.id, "Untitled");
  const mimeType = firstString(raw.mime_type, raw.mimeType, raw.folder ? "folder" : "");
  const typeBadge = detectFileTypeBadge(name, mimeType);
  const modified = formatShortDate(firstString(raw.modified_time, raw.modifiedTime, raw.lastModifiedDateTime));
  const size = formatBytes(raw.size);
  const url = validateHttpsUrl(firstString(raw.web_view_link, raw.webViewLink, raw.webUrl, raw.url));
  const mirrorPath = extractMirrorPathFromPayload(raw, null);
  return {
    id: firstString(raw.id, raw.file_id),
    name: truncateText(name, 120),
    typeBadge,
    modified,
    size,
    url,
    mirrorPath
  };
}
function phraseFilesTool(arg) {
  try {
    const parsed = isPlainObject(arg) ? arg : {};
    const op = firstString(parsed.op);
    if (op) {
      return { label: `Reading ${truncateText(op, 48)}`, state: "running" };
    }
    const q = firstString(parsed.query, parsed.q);
    if (q) {
      return { label: `Searching files for "${truncateText(q, 40)}"`, state: "running" };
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
        const toolName = firstString(safeProps.tool, safeProps.call && safeProps.call.name, "drive_list");
        const { data, list, args, text, isError, errorMessage } = parseToolPayload(
          safeProps.content,
          safeProps.argValue || safeProps.arg
        );
        const obj = asObject(data);
        const op = firstString(obj.op, args.op);
        const account = firstString(obj.account, args.account);
        const topMirrorPath = extractMirrorPathFromPayload(obj, args);
        const nestedData = isPlainObject(obj.data) ? obj.data : obj;
        let rawFiles = asArray(nestedData.files || nestedData.value || obj.files || list);
        if (rawFiles.length === 0 && toolName !== "workit_read" && (obj.name || obj.mime_type || obj.mimeType || obj.web_view_link)) {
          rawFiles = [obj];
        }
        const isFileShape = toolName !== "workit_read" || rawFiles.some((item) => isPlainObject(item) && (item.mime_type || item.mimeType || item.web_view_link || item.webViewLink || item.folder));
        if (isFileShape && rawFiles.length > 0) {
          const files = rawFiles.map(normalizeFileItem).filter(Boolean).slice(0, 12);
          const hasMore = Boolean(firstString(obj.next_page_token, obj.nextPageToken, nestedData.nextPageToken));
          const title2 = toolName === "m365_files_list" ? "OneDrive Files" : op ? `Workit Read: ${op}` : "Google Drive";
          return h(
            Card,
            {
              testId: "files",
              title: title2,
              badge: isError ? "Failed" : `${files.length} file${files.length === 1 ? "" : "s"}`,
              badgeTone: isError ? "danger" : "info",
              subtitle: account || void 0
            },
            isError ? h(ErrorBanner, { message: errorMessage || "Unable to list files." }) : null,
            h(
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
                      h("span", { style: styles.title }, file.name)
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
            ),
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
        }
        const summaryEntries = extractSafePreviewEntries(nestedData, 8);
        const title = toolName === "workit_read" ? op ? `Workit Read: ${op}` : "Workit Catalog Read" : toolName === "m365_files_list" ? "OneDrive Files" : "Google Drive";
        return h(
          Card,
          {
            testId: toolName === "workit_read" ? "workit-read" : "files",
            title,
            badge: isError ? "Failed" : safeProps.done ? "Complete" : "Running",
            badgeTone: isError ? "danger" : safeProps.done ? "success" : "info",
            subtitle: account || void 0
          },
          isError ? h(ErrorBanner, { message: errorMessage || "Read operation failed." }) : null,
          summaryEntries.length > 0 ? h(
            "div",
            { style: styles.rowList },
            summaryEntries.map(
              (entry) => h(
                "div",
                { key: entry.key, style: styles.rowTop },
                h("code", { style: styles.code }, entry.key),
                h("span", { style: styles.muted }, entry.value)
              )
            )
          ) : !isError ? h("div", { style: styles.muted }, text ? truncateText(text, 220) : "No items returned.") : null,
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
      } catch {
        return null;
      }
    }
  };
}

// src/client/cards/mail.js
var MAIL_TOOLS = [
  "gmail_search",
  "gmail_read",
  "gmail_get",
  "m365_mail_search",
  "m365_mail_read",
  "m365_outlook_search",
  "m365_outlook_get"
];
function normalizeMessage(raw) {
  if (!isPlainObject(raw)) {
    return null;
  }
  const headers = isPlainObject(raw.headers) ? raw.headers : {};
  const fromObj = isPlainObject(raw.from) && isPlainObject(raw.from.emailAddress) ? raw.from.emailAddress : null;
  const sender = firstString(
    typeof raw.from === "string" ? raw.from : "",
    fromObj && (fromObj.name || fromObj.address),
    headers.from,
    headers.From,
    raw.sender
  );
  const subject = firstString(raw.subject, headers.subject, headers.Subject, "(No subject)");
  const date = formatShortDate(
    firstString(raw.date, headers.date, headers.Date, raw.receivedDateTime, raw.received_at)
  );
  const snippet = truncateText(
    firstString(raw.snippet, raw.bodyPreview, raw.body_preview, raw.body_text, raw.body),
    160
  );
  const labels = asArray(raw.label_ids || raw.labelIds);
  const unread = raw.unread === true || raw.is_unread === true || raw.isRead === false || labels.includes("UNREAD");
  const messageCount = Number.isFinite(Number(raw.message_count)) ? Number(raw.message_count) : Array.isArray(raw.messages) ? raw.messages.length : null;
  return {
    id: firstString(raw.id, raw.message_id, raw.thread_id),
    subject: truncateText(subject, 120),
    sender: truncateText(sender, 80),
    date,
    snippet,
    unread,
    messageCount
  };
}
function phraseMailTool(arg) {
  try {
    const parsed = isPlainObject(arg) ? arg : {};
    const query = firstString(parsed.query, parsed.q);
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
        const toolName = firstString(safeProps.tool, safeProps.call && safeProps.call.name, "gmail_search");
        const { data, list, args, text, isError, errorMessage } = parseToolPayload(
          safeProps.content,
          safeProps.argValue || safeProps.arg
        );
        const obj = asObject(data);
        const isM365 = toolName.startsWith("m365_");
        const providerLabel = isM365 ? "Outlook Mail" : "Gmail";
        let rawItems = asArray(obj.messages || obj.threads || obj.value || obj.items || list);
        if (rawItems.length === 0 && (obj.subject || obj.from || obj.snippet || obj.body || obj.body_text || obj.id)) {
          rawItems = [obj];
        }
        const items = rawItems.map(normalizeMessage).filter(Boolean).slice(0, 10);
        const hasMore = Boolean(
          firstString(obj.next_page_token, obj.nextPageToken, obj.next_link, obj["@odata.nextLink"]) || obj.has_more === true
        );
        const account = firstString(obj.account, args.account);
        return h(
          Card,
          {
            testId: "mail",
            title: providerLabel,
            badge: isError ? "Failed" : `${items.length} message${items.length === 1 ? "" : "s"}`,
            badgeTone: isError ? "danger" : "info",
            subtitle: account || void 0
          },
          isError ? h(ErrorBanner, { message: errorMessage || "Unable to load mail." }) : null,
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
                    item.messageCount && item.messageCount > 1 ? h(Badge, { label: `${item.messageCount}`, tone: "neutral" }) : null
                  ),
                  item.date ? h("span", { style: styles.muted }, item.date) : null
                ),
                item.sender ? h("div", { style: styles.muted }, item.sender) : null,
                item.snippet ? h("div", { style: styles.muted }, item.snippet) : null
              )
            )
          ) : !isError ? h("div", { style: styles.muted }, text ? truncateText(text, 200) : "No messages found.") : null,
          hasMore ? h("div", { style: styles.muted }, "More results available (paginated)") : null
        );
      } catch {
        return null;
      }
    }
  };
}

// src/client/cards/write-approval.js
var WRITE_APPROVAL_TOOLS = [
  "workit_apply",
  "gmail_send",
  "gmail_draft_create",
  "calendar_create_event",
  "calendar_update_event",
  "calendar_delete_event"
];
function resolveWriteOutcome(data, args, done, isError) {
  const outcome = firstString(data.outcome).toLowerCase();
  const isDryRun = data.dry_run === true || args.dry_run === true && !outcome && !done;
  if (outcome === "unknown" || outcome === "uncertain") {
    return { key: "uncertain", label: "Uncertain", tone: "warning", isDryRun: false };
  }
  if (isError || outcome === "rejected" || outcome === "failed" || outcome === "not_sent" && data.error) {
    return { key: "failed", label: "Failed", tone: "danger", isDryRun: false };
  }
  if (isDryRun || data.dry_run === true) {
    return { key: "dry_run", label: "Dry Run", tone: "warning", isDryRun: true };
  }
  if (outcome === "applied" || outcome === "executed" || done) {
    return { key: "executed", label: "Executed", tone: "success", isDryRun: false };
  }
  return { key: "dry_run", label: "Preview", tone: "info", isDryRun: true };
}
function buildTargetSummary(toolName, data, args) {
  const targetParts = [];
  const params = isPlainObject(data.params) ? data.params : isPlainObject(args.params) ? args.params : {};
  const to = firstString(args.to, data.to);
  const subject = firstString(args.subject, data.subject);
  const calendarId = firstString(args.calendar_id, data.calendar_id);
  const summary = firstString(args.summary, data.summary, data.event && data.event.summary);
  const targetId = firstString(
    params.documentId,
    params.spreadsheetId,
    params.presentationId,
    params.tasklist,
    params.fileId,
    params.eventId,
    args.event_id,
    args.draft_id,
    data.message_id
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
function invokeActionCallback(actions, names, payload) {
  if (!isPlainObject(actions)) {
    return false;
  }
  for (const name of names) {
    if (typeof actions[name] === "function") {
      try {
        actions[name](payload);
        return true;
      } catch {
        return false;
      }
    }
  }
  return false;
}
function hasActionCallback(actions, names) {
  if (!isPlainObject(actions)) {
    return false;
  }
  return names.some((name) => typeof actions[name] === "function");
}
function phraseWriteTool(arg) {
  try {
    const parsed = isPlainObject(arg) ? arg : {};
    const op = firstString(parsed.op);
    const dryRun = parsed.dry_run === true;
    if (op) {
      return {
        label: dryRun ? `Previewing ${op} (dry run)` : `Executing ${op}`,
        state: "running"
      };
    }
    if (parsed.to) {
      return {
        label: dryRun ? "Previewing email send" : "Sending email",
        state: "running"
      };
    }
    if (parsed.summary) {
      return {
        label: dryRun ? "Previewing calendar update" : "Updating calendar",
        state: "running"
      };
    }
    return {
      label: dryRun ? "Previewing write operation" : "Executing write operation",
      state: "running"
    };
  } catch {
    return { label: "Running write operation", state: "running" };
  }
}
function createWriteApprovalCard() {
  return {
    names: WRITE_APPROVAL_TOOLS,
    asks: true,
    phrase: phraseWriteTool,
    render(props) {
      try {
        const safeProps = isPlainObject(props) ? props : {};
        const toolName = firstString(safeProps.tool, safeProps.call && safeProps.call.name, "workit_apply");
        const { data, args, text, isError, errorMessage } = parseToolPayload(
          safeProps.content,
          safeProps.argValue || safeProps.arg
        );
        const obj = asObject(data);
        const outcome = resolveWriteOutcome(obj, args, Boolean(safeProps.done), isError);
        const opId = firstString(obj.op, args.op, toolName);
        const targets = buildTargetSummary(toolName, obj, args);
        const payloadSource = isPlainObject(obj.body) ? obj.body : isPlainObject(args.body) ? args.body : isPlainObject(obj.params) ? obj.params : args;
        const previewEntries = extractSafePreviewEntries(payloadSource, 6);
        const scopes = asArray(obj.required_scopes).filter((s) => typeof s === "string" && s.trim());
        const guidance = firstString(obj.guidance, obj.hint, obj.error && obj.error.hint);
        const actions = isPlainObject(safeProps.actions) ? safeProps.actions : null;
        const canApprove = outcome.isDryRun && hasActionCallback(actions, ["approve", "confirm", "allow", "respond"]);
        const canCancel = outcome.isDryRun && hasActionCallback(actions, ["cancel", "reject", "deny", "respond"]);
        const titleByTool = {
          workit_apply: `Write Operation: ${opId}`,
          gmail_send: "Send Email",
          gmail_draft_create: "Create Email Draft",
          calendar_create_event: "Create Calendar Event",
          calendar_update_event: "Update Calendar Event",
          calendar_delete_event: "Delete Calendar Event"
        };
        return h(
          Card,
          {
            testId: "write-approval",
            title: titleByTool[toolName] || `Write Operation: ${opId}`,
            badge: outcome.label,
            badgeTone: outcome.tone,
            subtitle: opId !== toolName ? toolName : void 0
          },
          isError ? h(ErrorBanner, { message: errorMessage || "Write operation failed." }) : null,
          outcome.key === "uncertain" ? h(
            "div",
            { style: styles.muted },
            guidance || "Outcome is uncertain; verify state with a read tool before retrying."
          ) : null,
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
          ) : !isError && text ? h("div", { style: styles.muted }, truncateText(text, 200)) : null,
          scopes.length > 0 ? h("div", { style: styles.muted }, `Scopes: ${truncateText(scopes.join(", "), 160)}`) : null,
          canApprove || canCancel ? h(
            "div",
            { style: styles.actionsRow },
            canApprove ? h(ActionButton, {
              label: "Approve & Execute",
              primary: true,
              testId: "approve-write",
              onClick: () => invokeActionCallback(actions, ["approve", "confirm", "allow", "respond"], {
                approved: true,
                decision: "approve",
                op: opId,
                tool: toolName
              })
            }) : null,
            canCancel ? h(ActionButton, {
              label: "Cancel",
              danger: true,
              testId: "cancel-write",
              onClick: () => invokeActionCallback(actions, ["cancel", "reject", "deny", "respond"], {
                approved: false,
                decision: "cancel",
                op: opId,
                tool: toolName
              })
            }) : null
          ) : null
        );
      } catch {
        return null;
      }
    }
  };
}

// src/client/document-actions.js
var GOOGLE_DOCS_HOSTS = /* @__PURE__ */ new Set(["docs.google.com", "drive.google.com"]);
function buildUploadPrompt(doc, meta) {
  if (meta && meta.artifactId) {
    return `Upload mirrored document "${doc.relPath}" (artifact_id: ${meta.artifactId}) back to Google Drive using workit_artifact_upload.`;
  }
  return `Upload mirrored document "${doc.relPath}" back to Google Drive using workit_artifact_upload.`;
}
function triggerDriveUpload(omni2, doc, meta, props) {
  const toolArgs = {
    name: doc.filename,
    ...meta && meta.artifactId ? { artifact_id: meta.artifactId } : {},
    ...meta && meta.account ? { account: meta.account } : {},
    workspace_path: doc.relPath
  };
  const prompt = buildUploadPrompt(doc, meta);
  try {
    if (props && isPlainObject(props.actions)) {
      if (typeof props.actions.runTool === "function") {
        props.actions.runTool("workit_artifact_upload", toolArgs);
        return true;
      }
      if (typeof props.actions.invokeTool === "function") {
        props.actions.invokeTool("workit_artifact_upload", toolArgs);
        return true;
      }
      if (typeof props.actions.sendMessage === "function") {
        props.actions.sendMessage(prompt);
        return true;
      }
    }
    if (props && typeof props.onUpload === "function") {
      props.onUpload(toolArgs);
      return true;
    }
    if (props && typeof props.onAction === "function") {
      props.onAction({ type: "workit_artifact_upload", ...toolArgs, prompt });
      return true;
    }
    if (omni2 && typeof omni2.sendPrompt === "function") {
      omni2.sendPrompt(prompt, props && props.sessionId ? { sessionId: props.sessionId } : void 0);
      return true;
    }
  } catch {
    return false;
  }
  return false;
}
function createDocumentActionsComponent(omni2) {
  return function WorkitDocumentActions(props) {
    try {
      const safeProps = isPlainObject(props) ? props : {};
      const doc = extractWorkitDocFromAbsolutePath(safeProps.absolutePath);
      if (!doc) {
        return null;
      }
      const storedMeta = getDocMeta(doc.relPath);
      const explicitMeta = isPlainObject(safeProps.metadata) ? safeProps.metadata : isPlainObject(safeProps.docMeta) ? safeProps.docMeta : null;
      const mergedMeta = {
        ...storedMeta || {},
        ...explicitMeta || {}
      };
      const rawGoogleUrl = firstString(
        explicitMeta && explicitMeta.googleUrl,
        explicitMeta && explicitMeta.google_docs_url,
        explicitMeta && explicitMeta.web_view_link,
        explicitMeta && explicitMeta.webViewLink,
        explicitMeta && explicitMeta.url,
        storedMeta && storedMeta.googleUrl
      );
      const googleUrl = validateGoogleDocsUrl(rawGoogleUrl);
      return h(
        "div",
        {
          style: styles.actionsRow,
          "data-workit-doc-actions": doc.relPath
        },
        h(ActionButton, {
          label: "Upload back to Drive",
          primary: true,
          testId: "upload-back-to-drive",
          onClick: () => triggerDriveUpload(omni2, doc, mergedMeta, safeProps)
        }),
        googleUrl ? h(SafeExternalLink, {
          href: googleUrl,
          allowedHosts: GOOGLE_DOCS_HOSTS,
          label: "Open in Google Docs",
          testId: "open-in-google-docs"
        }) : null
      );
    } catch {
      return null;
    }
  };
}

// src/client/strings.js
var WORKIT_STRINGS = {
  en: {
    "workit.plugin.title": "Workit Workspace & Office",
    "workit.action.openPreview": "Open Live Preview",
    "workit.action.uploadToDrive": "Upload back to Drive",
    "workit.action.uploadingToDrive": "Upload requested",
    "workit.action.openInGoogleDocs": "Open in Google Docs",
    "workit.action.approve": "Approve & Execute",
    "workit.action.cancel": "Cancel",
    "workit.action.authorize": "Authorize Connection",
    "workit.action.openExternal": "Open",
    "workit.badge.dryRun": "Dry Run",
    "workit.badge.executed": "Executed",
    "workit.badge.uncertain": "Uncertain",
    "workit.badge.failed": "Failed",
    "workit.badge.readOnly": "Read-Only",
    "workit.badge.readWrite": "Read-Write",
    "workit.badge.unread": "Unread",
    "workit.empty.noItems": "No items returned.",
    "workit.empty.parseFallback": "Raw tool output"
  },
  "pt-BR": {
    "workit.plugin.title": "Workit Workspace & Office",
    "workit.action.openPreview": "Abrir Prévia ao Vivo",
    "workit.action.uploadToDrive": "Enviar de volta ao Drive",
    "workit.action.uploadingToDrive": "Envio solicitado",
    "workit.action.openInGoogleDocs": "Abrir no Google Docs",
    "workit.action.approve": "Aprovar e Executar",
    "workit.action.cancel": "Cancelar",
    "workit.action.authorize": "Autorizar Conexão",
    "workit.action.openExternal": "Abrir",
    "workit.badge.dryRun": "Simulação",
    "workit.badge.executed": "Executado",
    "workit.badge.uncertain": "Incerto",
    "workit.badge.failed": "Falhou",
    "workit.badge.readOnly": "Somente leitura",
    "workit.badge.readWrite": "Leitura e escrita",
    "workit.badge.unread": "Não lida",
    "workit.empty.noItems": "Nenhum item retornado.",
    "workit.empty.parseFallback": "Saída bruta da ferramenta"
  }
};
function registerWorkitStrings(omni2) {
  if (!omni2 || typeof omni2.addStrings !== "function") {
    return () => {
    };
  }
  const disposers = [];
  for (const [locale, table] of Object.entries(WORKIT_STRINGS)) {
    try {
      const maybeDisposer = omni2.addStrings(locale, table);
      if (typeof maybeDisposer === "function") {
        disposers.push(maybeDisposer);
      }
    } catch {
    }
  }
  return () => {
    for (const dispose of disposers) {
      try {
        dispose();
      } catch {
      }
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
      const disposeStrings = registerWorkitStrings(import_client.omni);
      const disposers = cards.map(registerCard);
      return () => {
        for (const dispose of disposers) {
          try {
            dispose();
          } catch {
          }
        }
        disposeStrings();
        clearDocMeta();
        resetAutoOpenHistory();
      };
    }, "workit-dsh-cards");
  }
  const WorkitDocumentActions = createDocumentActionsComponent(import_client.omni);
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
