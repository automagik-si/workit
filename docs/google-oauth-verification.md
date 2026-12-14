# Official Google OAuth Verification & Entra Publisher Runbook

This runbook documents the exact steps required to complete **official Google OAuth App Verification** (eliminating the `"Google hasn't verified this app"` warning screen) and **Microsoft Entra ID Verified Publisher** setup for **Workit** (`https://workit.automagik.si`), a product of [Automagik](https://automagik.si) (Namastex Labs).

> **Stop-Gate Notice:** Do not submit live Google Cloud Console verification requests, modify DNS/production secrets, or strip release build injection flags without explicit maintainer approval.

---

## 1. Architecture & Secret Hygiene Alignment

Google OAuth App Verification and CASA assessments forbid shipping embedded OAuth client secrets inside public client binaries:

1. **Zero Hardcoded Secrets in Repository:** `automagik-si/workit` contains zero hardcoded OAuth client secrets in source files.
2. **Server-Side OAuth Exchange in `wk mcp serve` (Cloudflare-Fronted):**
   - Hosted multi-tenant Google OAuth exchanges occur strictly server-side inside `wk mcp serve` (`POST /connections/google/start` -> `GET`/`POST /connections/google/begin` identity confirmation -> `GET /connections/google/callback`) using server-side environment variables (`WK_CLIENT_ID`, `WK_CLIENT_SECRET`, `WK_MCP_MASTER_KEY`).
   - `https://workit.automagik.si` is targeted for **Cloudflare-fronted hosting** (aligned with `id.automagik.si`); ensure Cloudflare passes `X-Forwarded-Proto: https` and TLS `Full (strict)` so `Secure` CSRF and browser-binding cookies work reliably end to end.
   - Legacy `auth.automagik.dev` is retired and replaced by `id.automagik.si` and `workit.automagik.si`.
   - Refresh tokens are encrypted per `(iss, sub)` tenant using AES-256-GCM bound with tenant Associated Data (`issuer\0subject\0provider\0account`).
3. **BYO Credentials for Local CLI Users:**
   - Local CLI users configure their own OAuth client via `wk auth credentials set <credentials.json>` or `WK_CLIENT_ID` / `WK_CLIENT_SECRET`.
4. **Staged Release Injection Removal (Stop-Gate):**
   - Removal of `WK_CLIENT_SECRET` / `DefaultClientSecret` build-time `-ldflags` injection from `.github/workflows/release.yml` and `.goreleaser.yaml` is staged behind an explicit release stop-gate so existing CLI distribution channels are not disrupted prematurely.

---

## 2. Google Cloud Console & Search Console Setup

### 2.1 Domain Verification (Google Search Console)

1. Open **Google Search Console** (`https://search.google.com/search-console`) using the Google Cloud project owner/editor account.
2. Add a **Domain** property (or URL-prefix property) for `workit.automagik.si` (or `automagik.si`).
3. Add the DNS `TXT` verification record and confirm ownership.
4. In **Google Cloud Console -> APIs & Services -> OAuth consent screen -> Branding / Authorized domains**, add `automagik.si` (and `workit.automagik.si` if required).

### 2.2 OAuth Consent Screen Branding & Legal Endpoints

Configure the **External** OAuth consent screen using the exact URLs served on the same origin by `wk mcp serve`:

| Field | Value |
| :--- | :--- |
| App name | `Workit MCP` (configurable via `--app-name`) |
| User support email | `support@automagik.dev` (configurable via `--support-email`) |
| Application home page | `https://workit.automagik.si/` |
| Application privacy policy link | `https://workit.automagik.si/privacy` |
| Application terms of service link | `https://workit.automagik.si/terms` |
| Authorized domains | `automagik.si`, `automagik.dev` |
| Developer contact email | `support@automagik.dev` |

`wk mcp serve` serves `/`, `/privacy`, and `/terms` unauthenticated on the same origin as the OAuth callback, and `/privacy` includes explicit **Google API Services User Data Policy & Limited Use** disclosures, encryption-at-rest details, and user revocation instructions (`DELETE /connections/google/{account}` and Google Account permissions). Canonical Automagik policies are published at [https://automagik.si/privacy/](https://automagik.si/privacy/) and [https://automagik.si/terms/](https://automagik.si/terms/).

### 2.3 Authorized Redirect URIs (Web OAuth Client)

In **Google Cloud Console -> APIs & Services -> Credentials -> OAuth 2.0 Client IDs (Web application)**:

- **Authorized JavaScript origins:** `https://workit.automagik.si`
- **Authorized redirect URIs:**
  - `https://workit.automagik.si/connections/google/callback`

*(Note: The legacy shared relay `https://auth.automagik.dev/callback` is retired and is not part of the official `workit.automagik.si` verification scope.)*

---

## 3. Scope Tier Breakdown & Verification Fast-Track

Workit implements **incremental, least-privilege consent**:
- `/connections/google/start` always sets `access_type=offline` and `include_granted_scopes=true`.
- When `readonly` is omitted, `"drive_file"` maps to non-sensitive `drive.file` (`readonly: false`, rejecting `drive_file` + `readonly: true` with `400 Bad Request`), whereas `"drive"`, `"gmail"`, and `"calendar"` default to `*.readonly` unless write access is explicitly requested.

### 3.1 Scope Tiers

| Tier | Scopes | Verification Requirement |
| :--- | :--- | :--- |
| **Non-sensitive** | `openid`, `email`, `profile`, `https://www.googleapis.com/auth/drive.file` | Brand/domain verification only; **no sensitive/restricted scope review and zero CASA audit**. |
| **Sensitive** | `https://www.googleapis.com/auth/calendar`, `https://www.googleapis.com/auth/calendar.readonly`, `https://www.googleapis.com/auth/tasks`, `https://www.googleapis.com/auth/contacts`, per-file Docs/Sheets/Slides scopes | Google OAuth Trust & Safety review + scope justification + YouTube demo video (typically 1–3 weeks). |
| **Restricted** | `https://www.googleapis.com/auth/gmail.readonly`, `https://www.googleapis.com/auth/gmail.send`, `https://www.googleapis.com/auth/gmail.modify`, `https://www.googleapis.com/auth/drive`, `https://www.googleapis.com/auth/drive.readonly` | Google Trust & Safety review + demo video + **annual CASA Tier 2** security assessment (LAB-verified or self/authorized assessor per Google's current tiering; budget typically several weeks and ~$500–$4,500+ depending on assessor). |

### 3.2 Fast-Track Options Prior to Public CASA Tier 2

1. **Phase 1 — Non-Sensitive Launch (`drive.file` + `openid`/`email`/`profile`):**
   - Launch Workspace Drive file creation/access immediately via `drive.file` (`services: ["drive_file"]`) once domain & branding verification pass.
2. **Phase 2 — Google Workspace "Internal" / Marketplace App (Single-Org Fast-Track):**
   - For internal organization users on a single Google Workspace domain, setting User Type to **Internal** (or publishing an unlisted/org-scoped Google Workspace Marketplace listing trusted by Workspace Admins) bypasses external unverified-app warnings and external CASA requirements for Workspace-owned data.
3. **Phase 3 — Sensitive + Restricted Public Verification (CASA Tier 2):**
   - Complete Google's **CASA Tier 2** assessment via an authorized CASA assessor (e.g., TAC Security / Bishop Fox / Leviathan / Google-listed lab) against the deployed `wk mcp serve` instance (`https://workit.automagik.si`) and upload the Letter of Validation (LOV) in Cloud Console.

---

## 4. Demo Video Script & Per-Scope Justification Matrix

Google reviewers reject verification videos that hide the browser URL bar, omit the `client_id` parameter, or fail to demonstrate each requested scope end to end.

### 4.1 Screen-Recording Checklist (Unlisted YouTube Video)

1. **Show Application Context (`0:00–0:20`):**
   - Show `https://workit.automagik.si/` homepage, `/privacy`, and `/terms` in the browser.
2. **Show OAuth Consent URL & Client ID (`0:20–0:50`):**
   - Trigger `POST /connections/google/start` from an authenticated MCP session, confirm identity on `/connections/google/begin`, and open the resulting Google OAuth URL in Chrome with the **full address bar visible** (`client_id=...`, `redirect_uri=https://workit.automagik.si/connections/google/callback`, `include_granted_scopes=true`).
   - Show the English consent screen naming `Workit MCP` and listing the requested scopes.
3. **Demonstrate Incremental Consent & Callback (`0:50–1:20`):**
   - Approve consent, show redirect to `https://workit.automagik.si/connections/google/callback`, and show the connected status confirmation.
4. **Demonstrate Each Scope End to End (`1:20–3:30`):**
   - `drive.file` / `drive.readonly`: run `drive_search` / `drive_list` / `drive_get` / `drive_read` in the MCP client and show the corresponding Drive file in Google Drive.
   - `calendar.readonly` / `calendar`: run `calendar_list_events` and (if requesting write) `calendar_create_event`, then show the event in Google Calendar.
   - `gmail.readonly` / `gmail.send`: run `gmail_search` / `gmail_get` and (if requesting write) `gmail_send`, then show the sent message in Gmail.
5. **Demonstrate Disconnect / Revocation (`3:30–3:50`):**
   - Call `DELETE /connections/google/{account}` and confirm `workit_connection_status` shows the account removed.

### 4.2 Per-Scope Justification Matrix

| Scope | Workit MCP Tool(s) | Reviewer Justification |
| :--- | :--- | :--- |
| `openid`, `email`, `profile` | `workit_connection_status`, `/connections/google/callback` | Identifies the connected Google account email so the user can manage and disambiguate multiple linked accounts within their isolated tenant. |
| `drive.file` | `drive_list`, `drive_search`, `drive_get`, `drive_read` (user-selected/app files) | Least-privilege non-sensitive scope allowing users to work with files explicitly opened or created via the MCP workflow without broad Drive access. |
| `drive.readonly` / `drive` | `drive_list`, `drive_search`, `drive_get`, `drive_read` | Enables user-initiated search and reading of existing Google Drive documents requested by the user inside their AI assistant session. |
| `gmail.readonly` | `gmail_search`, `gmail_get` | Enables user-initiated search and reading of specific email threads requested during an interactive MCP session. |
| `gmail.send` | `gmail_send` | Enables sending an email explicitly composed and approved by the authenticated user (disabled when `--read-only` is active). |
| `calendar.readonly` | `calendar_list_events` | Enables user-initiated lookup of upcoming calendar events for scheduling and availability context. |
| `calendar` | `calendar_create_event` | Enables creating calendar events explicitly requested by the authenticated user (disabled when `--read-only` is active). |

---

## 5. Microsoft Entra ID Verified Publisher / MPN Parity

To prevent Microsoft 365 users from seeing an `"Unverified"` publisher badge on the Entra ID consent prompt:

1. **Enroll in Microsoft AI Cloud Partner Program (MPN):**
   - Obtain a verified **PartnerID (MPN ID)** for the organization in Microsoft Partner Center.
2. **Verify Publisher Domain on the Entra App Registration:**
   - Open **Microsoft Entra admin center -> App registrations -> `<Workit M365 App>` -> Branding & properties**.
   - Set **Publisher domain** to `automagik.si` (or `workit.automagik.si`) and host the `/.well-known/microsoft-identity-association.json` verification file on that domain (or verify via Microsoft 365 tenant domain ownership).
   - Set **Home page URL**, **Privacy statement URL** (`https://workit.automagik.si/privacy`), and **Terms of service URL** (`https://workit.automagik.si/terms`).
3. **Link MPN ID for Publisher Verification:**
   - Under **Branding & properties -> Publisher verification**, enter the MPN ID and complete verification so Entra displays the blue **Verified** checkmark on consent screens.
4. **Redirect URIs & Scope Discipline:**
   - Cloud MCP web redirect URI: `https://workit.automagik.si/connections/m365/callback`
   - Local CLI public client redirect URI: `http://localhost` (loopback) + device code flow
   - Scopes remain strictly read-only per the M365 pilot contract: `User.Read`, `Mail.Read`, `Calendars.Read`, `offline_access`.
