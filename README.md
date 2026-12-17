# Workit by Automagik

> Your workspace, from the terminal or any MCP client. A product of [Automagik](https://automagik.si) (Namastex Labs).

<p align="center">
  <a href="https://github.com/automagik-si/workit/blob/dev/LICENSE"><img src="https://img.shields.io/github/license/automagik-si/workit" alt="License"></a>
  <a href="https://github.com/automagik-si/workit/releases"><img src="https://img.shields.io/github/v/release/automagik-si/workit" alt="Release"></a>
  <a href="https://golang.org"><img src="https://img.shields.io/github/go-mod/go-version/automagik-si/workit" alt="Go"></a>
  <a href="https://glama.ai/mcp/connectors/io.github.automagik-si/workit"><img src="https://glama.ai/mcp/connectors/io.github.automagik-si/workit/badges/score.svg" alt="Glama MCP Score"></a>
</p>

<p align="center">
  Agent-native Go CLI (<code>wk</code>) and hosted Streamable HTTP MCP server (<code>https://workit.automagik.si/mcp</code>) for Google Workspace (hosted), optional self-hosted Microsoft 365 (read-only pilot), and local DOCX editing — zero Google Cloud setup required.
</p>

<p align="center">
  <a href="#hosted-mcp-server">Hosted MCP</a> &middot;
  <a href="#why-workit-vs-diy-google-cloud-mcp-wrappers">Comparison</a> &middot;
  <a href="#cli-install">CLI Install</a> &middot;
  <a href="#quick-start">Quick Start</a> &middot;
  <a href="#self-hosted-oci-container">Self-Host</a> &middot;
  <a href="#services">Services</a> &middot;
  <a href="#agent-features">Agent Features</a> &middot;
  <a href="#docx-editing">DOCX Editing</a> &middot;
  <a href="#faq">FAQ</a> &middot;
  <a href="#documentation">Docs</a>
</p>

---

Workit is built and maintained by **[Automagik](https://automagik.si)** (Namastex Labs), part of the **[we unfold](https://weunfold.ai)** Open Intelligence ecosystem, and licensed under the **Apache License 2.0** ([LICENSE](LICENSE), [NOTICE](NOTICE)). It ships in two complementary ways from a single Go binary (`v2.261211+`):

1. **Hosted Streamable HTTP MCP server** at `https://workit.automagik.si/mcp` (MCP 2025-03-26+, OAuth 2.1 + RFC 9728, signed in with [Automagik ID](https://id.automagik.si)). Connect Claude Code, Claude Web/Desktop, ChatGPT Connectors, Codex, Antigravity, Cursor, or VS Code in one step — no local binary or GCP project required.
2. **Native Go CLI (`wk`)** for terminal workflows, scripts, CI, and coding agents — 18+ Google Workspace services, optional read-only Microsoft 365 pilot, local DOCX editing with tracked changes, and JSON-first safety controls in one binary.

Both share the same Automagik ID identity (`https://id.automagik.si`) and encrypted cloud connections at `https://workit.automagik.si`, so connecting Google Workspace once works across both the CLI and MCP. (On the public hosted server `https://workit.automagik.si`, Microsoft 365 is not enabled yet; the read-only Microsoft 365 pilot is available for self-hosted deployments configured with `WK_M365_CLIENT_ID`.) Machine-readable discovery endpoints are published at [workit.automagik.si/llms.txt](https://workit.automagik.si/llms.txt) and [workit.automagik.si/.well-known/mcp.json](https://workit.automagik.si/.well-known/mcp.json).

---

## Why Workit?

| | |
|---|---|
| **CLI + Hosted MCP** | Use the `wk` binary in your shell or connect directly to `https://workit.automagik.si/mcp` over Streamable HTTP (MCP 2025-03-26+) |
| **Zero GCP setup** | Sign in with [Automagik ID](https://id.automagik.si) and connect Google Workspace on the public hosted server (or the Microsoft 365 read-only pilot on a self-hosted server configured with `WK_M365_CLIENT_ID`) — no OAuth app or Cloud Console needed |
| **Standards-based OAuth 2.1** | RFC 9728 Protected Resource Metadata, RFC 8414 AS Metadata, RFC 7591 DCR, CIMD, and mandatory `S256` PKCE |
| **Headless ready** | Device-code login and `--no-browser` provider consent work on any server or container without tunnels |
| **18+ services + DOCX** | Gmail, Calendar, Drive, Docs, Sheets, Slides, Chat, Classroom, Tasks, Contacts, Keep, M365 read-only pilot, and offline DOCX editing |
| **Agent-native UX** | JSON-first output, field discovery (`--select ""`), input templates (`--generate-input`), and deterministic exit codes |
| **Agent safety** | `--read-only`, `--dry-run`, `--command-tier`, and `--enable-commands` sandboxing |
| **Self-hostable** | Multi-arch `scratch` OCI image (`ghcr.io/automagik-si/workit`) for `linux/amd64` and `linux/arm64` |

---

## Why Workit vs DIY Google Cloud MCP Wrappers

| Dimension | Workit by Automagik | DIY Google Cloud MCP Wrappers |
|---|---|---|
| **Google Cloud Console setup** | **Zero GCP setup** — OAuth 2.1 via Automagik ID (optional BYO GCP in CLI) | Requires creating a GCP project, OAuth consent screen, test users, and JSON client secrets |
| **Transport & Protocol** | Hosted **Streamable HTTP** (`MCP 2025-03-26+`) + native Go CLI (`wk`) | Typically local `stdio` Python/Node process per client |
| **OAuth & Multi-Tenant Security** | RFC 9728, RFC 8414, DCR, CIMD, mandatory `S256` PKCE, per-tenant AES-256-GCM encryption | Plaintext local `token.json` files or manual token refresh scripts |
| **Client Compatibility** | Claude Code, Claude Web/Desktop, ChatGPT Connectors, Codex, Antigravity, Cursor, VS Code | Local desktop/CLI clients only; breaks in web connectors without custom hosting |
| **Service Breadth** | 18+ Google Workspace services, Microsoft 365 read-only pilot, offline OOXML DOCX track changes | Narrow single-service wrappers (often Gmail or Drive only) |
| **Agent Safety Controls** | Built-in `--read-only`, `--dry-run`, `--command-tier`, `--enable-commands`, `--select` | Ad-hoc or no runtime write guardrails |
| **Deployment & License** | Hosted or self-hosted multi-arch `scratch` OCI image (`ghcr.io/automagik-si/workit`), **Apache-2.0** | Manual dependency management (Python/Node runtimes) |

---

## Hosted MCP Server

Connect any MCP 2025-03-26+ client to **`https://workit.automagik.si/mcp`**. The server implements OAuth 2.1 with RFC 9728 Protected Resource Metadata and federates sign-in to [Automagik ID](https://id.automagik.si) — no Google Cloud project or static API keys required.

### Automagik (Built-in Connector & Visual Plugin)

- **Built-in connector:** Open **Settings > Apps** in [Automagik](https://automagik.si) and enable **Workit** (`https://workit.automagik.si/mcp`, OAuth 2.1 via Automagik ID).
- **Visual DSH 0.3 plugin (`@automagik/workit-dsh`):** Included in [`plugins/workit-dsh/`](plugins/workit-dsh/) and listed in the official Automagik Global Marketplace (`automagik-si/automagik`) for rich Gmail, Calendar, Drive, Microsoft 365, tracked-change DOCX diff, and `workit_apply` dry-run preview cards, plus native DSH sidebar preview for workspace-mirrored `.workit/docs/` files.

### Claude Code

```bash
claude mcp add --transport http workit https://workit.automagik.si/mcp
```

### Claude Web & Desktop Connectors

1. Open **Settings -> Connectors -> Add custom connector**.
2. Name it **Workit** and set the remote MCP server URL to:
   ```text
   https://workit.automagik.si/mcp
   ```
3. Complete the OAuth 2.1 sign-in with Automagik ID and link Google Workspace (Microsoft 365 is not enabled on `https://workit.automagik.si` yet; available for self-hosted deployments with `WK_M365_CLIENT_ID`).

### ChatGPT Connectors

1. Open **Settings -> Apps & Connectors -> Create** (Developer Mode / Custom MCP Connector).
2. Set the MCP server URL to:
   ```text
   https://workit.automagik.si/mcp
   ```
3. Choose **OAuth** authentication and sign in with Automagik ID.

### Codex

```bash
codex mcp add workit --url https://workit.automagik.si/mcp
```

### Antigravity

Add to `~/.gemini/antigravity/mcp_config.json` (or your workspace MCP config):

```json
{
  "mcpServers": {
    "workit": {
      "serverUrl": "https://workit.automagik.si/mcp"
    }
  }
}
```

### Cursor

Add to `~/.cursor/mcp.json` (or `.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "workit": {
      "url": "https://workit.automagik.si/mcp"
    }
  }
}
```

### VS Code

Add to `.vscode/mcp.json`:

```json
{
  "servers": {
    "workit": {
      "type": "http",
      "url": "https://workit.automagik.si/mcp"
    }
  }
}
```

### Compact Tool Profile (`?profile=core`)

For clients with tighter context budgets or models that perform better with a smaller tool list, append `?profile=core` to the MCP URL (`https://workit.automagik.si/mcp?profile=core`). It exposes the core `workit_*` router/status/catalog tools (`workit_connection_status`, `workit_connect_provider`, `workit_describe`, `workit_read`, plus `workit_apply` for the compiled 10-op Google Workspace write catalog when `workit:write` is granted on a non-read-only server, and `workit_lease_request` when opt-in delegated leases are enabled) instead of all dedicated service and DOCX tools, while retaining full read access across all 8 Google Workspace services via `workit_read`. `workit_apply` requires an explicit `dry_run` boolean (`true` to preview, `false` to execute; callers should preview and confirm before setting `dry_run: false`, without a server-side check requiring a prior preview — separate from Tier 2 delegated single-write approvals):

```bash
# Claude Code (compact tool profile)
claude mcp add --transport http workit "https://workit.automagik.si/mcp?profile=core"

# Codex (compact tool profile)
codex mcp add workit --url "https://workit.automagik.si/mcp?profile=core"
```

On first connection, your MCP client completes OAuth 2.1 sign-in with Automagik ID (`id.automagik.si`), then you can connect Google Workspace via the `workit_connect_provider` tool or `wk auth connect google`. Microsoft 365 (read-only pilot) is not enabled on the public hosted server (`https://workit.automagik.si`) yet and is available for self-hosted deployments configured with `WK_M365_CLIENT_ID`.

---

## CLI Install

### One Command (macOS / Linux)

```bash
curl -sSL https://raw.githubusercontent.com/automagik-si/workit/dev/install.sh | sh
```

### Windows (PowerShell)

```powershell
irm https://raw.githubusercontent.com/automagik-si/workit/dev/install.ps1 | iex
```

This installs:
- The `wk` binary to `~/.local/bin/wk` (or `%LOCALAPPDATA%\workit\bin\wk.exe` on Windows)
- The Workit plugin (29 skill files) to `~/.workit/plugin/`, linked for Claude Code (`~/.claude/plugins/workit`) and Codex (`~/.agents/skills/workit`)

### Update

```bash
wk update
```

See [INSTALL.md](INSTALL.md) for installer flags, keyring setup, and platform notes.

<details>
<summary>Build from source</summary>

Requires Go 1.26+ (see `go.mod`).

```bash
git clone https://github.com/automagik-si/workit.git
cd workit
make build
./bin/wk --help
```

</details>

---

## Quick Start

Sign in with Automagik ID at `https://id.automagik.si` and connect Google Workspace through `https://workit.automagik.si` — zero Google Cloud setup required. (The legacy shared relay at `auth.automagik.dev` is retired.)

### 1. Sign in and connect Google

```bash
wk auth id-login
wk auth connect google
```

On a headless or remote machine, open the printed links in a browser on any device:

```bash
wk auth id-login --device-code
wk auth connect google --no-browser
```

### 2. Optional: Connect Microsoft 365 (read-only pilot, self-hosted)

> **Note:** Microsoft 365 is not enabled on the public hosted server (`https://workit.automagik.si`) yet. It is available for self-hosted `wk mcp serve` deployments configured with `WK_M365_CLIENT_ID`. Sign in against your self-hosted server resource first (add `--issuer <url>` if your deployment uses a custom OIDC issuer):

```bash
wk auth id-login --resource https://workit.example.org
wk auth connect m365
wk m365 outlook search --read-only --query invoice
wk m365 calendar events --read-only
```

### 3. Verify and run your first queries

```bash
wk auth status
wk auth connections

# Search recent emails
wk gmail search 'newer_than:7d' --json --select "id,snippet"

# List Drive files
wk drive ls --json --select "name,id,mimeType"

# Edit a local DOCX (no account or network needed)
wk docx cat report.docx
wk docx replace report.docx "DRAFT" "FINAL" -o report.docx
```

<details>
<summary>Optional: BYO local Google OAuth credentials (no cloud connection)</summary>

Use your own Google Cloud project and Desktop OAuth client to store Google tokens locally without Workit cloud connections.

1. In [Google Cloud Console](https://console.cloud.google.com/apis/credentials), create a **Desktop app** OAuth 2.0 client and download the JSON file.
2. Store the credentials:

```bash
wk auth credentials ~/Downloads/client_secret_....json
```

3. Authorize your account locally:

```bash
wk auth add you@gmail.com --no-relay
```

4. Run a query:

```bash
export WK_ACCOUNT=you@gmail.com
wk gmail search 'newer_than:7d' --json
```

For named clients, domain mapping, or an optional self-hosted `--callback-server`, see [docs/auth-clients.md](docs/auth-clients.md) and [docs/headless-auth.md](docs/headless-auth.md).

</details>

---

## Self-Hosted OCI Container

Run your own `wk mcp serve` instance using the multi-arch `scratch` OCI image (`linux/amd64`, `linux/arm64`) published to GitHub Container Registry:

```bash
docker run --read-only \
  -e WK_MCP_RESOURCE_URL=https://workit.example.com \
  -v workit-state:/var/lib/workit \
  -v /path/to/secrets:/run/arca-secrets:ro \
  -p 8080:8080 \
  ghcr.io/automagik-si/workit:dev
```

- Published tags follow `dev`, release tags (`v*`), and commit SHAs (`sha-*`); pin a release tag or an immutable `@sha256:...` digest in production.
- Set `WK_MCP_RESOURCE_URL` to your own public origin (otherwise it defaults to `https://workit.automagik.si`) and register that origin's OAuth callback URLs (`/oauth/callback` and `/connections/{provider}/callback`) with your identity and provider OAuth apps.
- Runs as unprivileged user `10001:10001` with a read-only root filesystem and CA certificates only.
- Persists encrypted SQLite token state in `/var/lib/workit/mcp_tokens.db` (`0600`).
- Reads secrets file-first from `/run/arca-secrets/<KEY>` (`WK_MCP_MASTER_KEY`, `WK_MCP_WORKIT_CLIENT_SECRET`, `WK_CLIENT_ID`, `WK_CLIENT_SECRET`, `WK_M365_CLIENT_ID`, `WK_M365_TENANT_ID`), falling back to environment variables when a file is absent.
- Exposes `GET /healthz` (`200 {"status":"ok"}`) for liveness/readiness probes.

Full runtime and OAuth contract: [docs/apps-id-contract.md](docs/apps-id-contract.md).

---

## Services

| Service | Highlights |
|---------|-----------|
| **Gmail** | Search, send, labels, drafts, filters, delegation, open-tracking, Pub/Sub watch |
| **Calendar** | Events, conflicts, free/busy, team calendars, focus/OOO, recurrence |
| **Chat** | Spaces, messages, threads, DMs (Workspace) |
| **Classroom** | Courses, roster, coursework, submissions, announcements, guardians |
| **Drive** | List, search, upload, download, permissions, comments, shared drives |
| **Drive Sync** | Bidirectional folder sync with daemon mode and conflict resolution |
| **Docs** | Export PDF/DOCX, create, copy, full-text extraction |
| **DOCX** | Local editing: find/replace, insert, tracked changes, comments, tables, rewrite from markdown |
| **Slides** | Create, export PPTX/PDF, speaker notes, markdown decks |
| **Sheets** | Read/write ranges, format cells, create sheets, export via Drive |
| **Forms** | Create/get forms, inspect responses |
| **Apps Script** | Create/get projects, inspect content, run functions |
| **Contacts** | Search, create, update, Workspace directory, other contacts |
| **Tasks** | Tasklists, create/update/complete/undo, repeat schedules |
| **People** | Profile information, directory |
| **Keep** | List/get/search notes, download attachments (Workspace) |
| **Groups** | List groups, view members (Workspace) |
| **Microsoft 365** | Read-only pilot for Outlook mail search/read and Calendar events/free-busy (not enabled on `https://workit.automagik.si` yet; available for self-hosted deployments with `WK_M365_CLIENT_ID`) |
| **Templates** | Manage reusable DOCX templates, inspect placeholders, fill from JSON |
| **Time** | Local/UTC time display for scripts and agents |

---

## Agent Features

Designed for AI agents that need structured, predictable output and safety guardrails.

### Structured output

```bash
# JSON output with field selection
wk gmail search 'from:boss' --json --select "id,snippet,date"

# Discover available fields for any command
wk drive ls --json --select ""

# Generate input template for any command
wk gmail send --generate-input

# Filter output with jq expressions
wk drive ls --json --jq '.[].name'
```

### Safety controls

```bash
# Read-only mode -- blocks all write operations
wk --read-only drive ls

# Dry-run mode -- preview what would happen without executing
wk --dry-run gmail send --to user@example.com --subject "Test" --body "Hello"

# Restrict to specific services
wk --enable-commands calendar,tasks calendar events --today

# Tier-based access control
wk --command-tier core calendar ls       # OK
wk --command-tier core calendar create   # BLOCKED

# Non-interactive mode -- never prompt, fail instead
wk --no-input drive upload file.pdf

# Combine for maximum restriction
wk --read-only --command-tier core --enable-commands drive,calendar drive ls
```

| Flag | Effect |
|------|--------|
| `--read-only` | Blocks all write, delete, and send operations |
| `--dry-run` | Previews the operation without executing |
| `--command-tier core\|extended\|complete` | Restricts available commands by tier |
| `--enable-commands <list>` | Allowlists specific services or commands |
| `--no-input` | Fails instead of prompting for missing input |
| `--generate-input` | Prints a JSON input template for the command |

### Built-in help topics

```bash
wk agent help topics      # list all topics
wk agent help auth        # authentication guide
wk agent help output      # output modes, --json, --select, exit codes
wk agent help agent       # zero-shot patterns, recommended flags
```

Full details: [docs/agent.md](docs/agent.md)

---

## DOCX Editing

DOCX editing is fully local — no Google account or internet connection required.

```bash
# Read document content
wk docx cat report.docx

# Find and replace text
wk docx replace report.docx "DRAFT" "FINAL" -o report.docx

# Insert a paragraph after a heading or paragraph
wk docx insert report.docx --after "heading:Summary" --text "New paragraph."

# Add tracked changes (review mode)
wk docx track report.docx --replace "old text" --new "new text"

# Rewrite document from markdown
wk docx rewrite report.docx --from content.md

# Convert to PDF (via LibreOffice)
wk docx to-pdf report.docx -o report.pdf
```

See [docs/commands.md](docs/commands.md) for the full DOCX and Workspace command reference.

---

## Skills & Plugin

`install.sh` and `install.ps1` install the Workit plugin alongside the `wk` binary:

- 29 skill files covering Google Workspace services, hosted MCP vs CLI routing, authentication, safety defaults, and local DOCX editing
- Installed to `~/.workit/plugin/`, linked to `~/.claude/plugins/workit` (Claude Code) and `~/.agents/skills/workit` (Codex)
- Intent-based routing with read-only and dry-run safety defaults

---

## Configuration

### Multi-account

```bash
# List cloud connections
wk auth connections

# Connect a second Google account and select it at consent
wk auth connect google

# Use a specific account for one command
wk --account other@example.com gmail search 'is:unread'

# Set a default account via environment variable
export WK_ACCOUNT=you@gmail.com
```

### Keyring backends

Local session credentials are stored in your OS keychain by default (macOS Keychain, Linux GNOME Keyring/libsecret, Windows Credential Manager). For headless servers or CI:

```bash
export WK_KEYRING_BACKEND=file
export WK_KEYRING_PASSWORD=your-encryption-passphrase
```

Full details: [docs/configuration.md](docs/configuration.md) and [docs/headless-auth.md](docs/headless-auth.md).

---

## Security & Privacy

- On live hosted `https://workit.automagik.si`, cloud provider refresh tokens are encrypted at rest per `(issuer, subject)` tenant using server-held AES-256-GCM custody pending staged rollout; the CLI receives short-lived access tokens only. For self-hosted `wk mcp serve` deployments, all opt-in sealed custody, Browser Vault, and delegated lease controls are wired as CLI/env flags (all disabled by default; zero-value `CustodyPolicy` selects shared custody): Tier 1A client-held post-quantum hybrid HPKE grants (`--enable-client-custody` / `WK_MCP_ENABLE_CLIENT_CUSTODY`, `--custody-environment` / `WK_MCP_CUSTODY_ENVIRONMENT`), custody policy controls (`--custody-default-mode` / `WK_MCP_CUSTODY_DEFAULT_MODE`, `--custody-sealed-only` / `WK_MCP_CUSTODY_SEALED_ONLY`), Tier 1B Browser WebAuthn Passkey-PRF Vault (`--enable-browser-vault` / `WK_MCP_ENABLE_BROWSER_VAULT`, `--vault-rp-id` / `WK_MCP_VAULT_RP_ID`, `--upstream-passkey-lookup-url` / `WK_MCP_UPSTREAM_PASSKEY_LOOKUP_URL`, `--upstream-passkey-counter-url` / `WK_MCP_UPSTREAM_PASSKEY_COUNTER_URL`), and Tier 2 RAM-only delegated leases & gated single-write approvals (`--enable-delegated-leases` / `WK_MCP_ENABLE_DELEGATED_LEASES`, `--enable-delegated-lease-writes` / `WK_MCP_ENABLE_DELEGATED_LEASE_WRITES`; see [SECURITY.md](SECURITY.md) and [docs/apps-id-contract.md](docs/apps-id-contract.md)).
- Local CLI tokens are stored via [99designs/keyring](https://github.com/99designs/keyring) (OS keychain or encrypted file backend).
- OAuth scopes are least-privilege and per-service; use `--read-only` to enforce read-only execution at runtime.
- Revoke all active MCP OAuth refresh sessions across clients at any time with `wk auth sessions revoke` (`DELETE /oauth/sessions`, requiring a direct Automagik ID token with `workit:write`). Once revocation commits, Workit rejects new requests using those broker sessions. Work already accepted may finish. Normal broker access JWTs remain bounded to 5 minutes (`300s` plus `30s` clock skew). Disconnect a workspace account separately via `wk auth connections disconnect <provider> <account>` (`DELETE /connections/{provider}/{account}`).
- Run the built-in 29-test Blue-Team security mutation suite locally: `go test -race -shuffle=on -run '^TestSecurityMutation' ./internal/mcp`.
- Never commit OAuth client credential JSON files or secret files to version control.
- Security & legal policies: [Security Policy](SECURITY.md) &middot; [Workit Privacy Policy](https://workit.automagik.si/privacy) &middot; [Automagik Privacy Policy](https://automagik.si/privacy/) &middot; [Automagik Terms of Service](https://automagik.si/terms/).

Full details: [SECURITY.md](SECURITY.md), [docs/auth.md](docs/auth.md), and [docs/google-oauth-verification.md](docs/google-oauth-verification.md).

---

## FAQ

### How do I connect Google Workspace to Claude, ChatGPT, or Cursor with zero GCP setup?
Add `https://workit.automagik.si/mcp` as a Streamable HTTP MCP server in Claude Code, Claude Web/Desktop Connectors, ChatGPT Connectors, Codex, Antigravity, Cursor, or VS Code. Sign in with [Automagik ID](https://id.automagik.si) over OAuth 2.1 and approve Google Workspace scopes — no Google Cloud Console project or client JSON file is required.

### Which services and local DOCX features does Workit support?
Workit supports Gmail, Drive, Calendar, Docs, Sheets, Slides, Tasks, People, and 18+ CLI services (Chat, Classroom, Forms, Apps Script, Contacts, Keep, Groups, Drive Sync, Templates, Time), a read-only Microsoft 365 pilot (Outlook mail and Calendar — not enabled on `https://workit.automagik.si` yet; available for self-hosted deployments configured with `WK_M365_CLIENT_ID`), and offline OOXML DOCX editing with tracked changes (`wk docx track`), comments, tables, and Markdown rewrites.

### How does Workit secure OAuth 2.1 tokens and isolate multi-tenant sessions?
Workit implements OAuth 2.1 with RFC 9728 Protected Resource Metadata, RFC 8414 Authorization Server Metadata, RFC 7591 Dynamic Client Registration (DCR), Client ID Metadata Documents (CIMD), and mandatory `S256` PKCE. Provider refresh tokens are encrypted at rest with AES-256-GCM bound to each authenticated `(issuer, subject)` tenant and are never shared across tenants.

### Can I self-host Workit and what license does it use?
Yes. Workit is licensed under the **Apache License 2.0** (see [LICENSE](LICENSE) and [NOTICE](NOTICE)) and publishes a multi-arch `scratch` OCI image at `ghcr.io/automagik-si/workit` (`linux/amd64` and `linux/arm64`) running unprivileged with a read-only root filesystem.

---

## Glama MCP Directory

<a href="https://glama.ai/mcp/servers/automagik-si/workit">
  <img width="380" height="200" src="https://glama.ai/mcp/servers/automagik-si/workit/badge" alt="Workit MCP server" />
</a>

[![Glama MCP Connector Score](https://glama.ai/mcp/connectors/io.github.automagik-si/workit/badges/score.svg)](https://glama.ai/mcp/connectors/io.github.automagik-si/workit)

- Browse Workit's tools, metadata, and quality score on the [Glama Server listing](https://glama.ai/mcp/servers/automagik-si/workit) and [Glama Connector listing](https://glama.ai/mcp/connectors/io.github.automagik-si/workit).
- Inspect tool schemas and test the server online with [MCP Inspector](https://glama.ai/mcp/inspector).

---

## Documentation

| Topic | Link |
|-------|------|
| Machine-Readable LLM Reference | [workit.automagik.si/llms.txt](https://workit.automagik.si/llms.txt) &middot; [llms-full.txt](https://workit.automagik.si/llms-full.txt) |
| MCP Server Card | [workit.automagik.si/.well-known/mcp.json](https://workit.automagik.si/.well-known/mcp.json) |
| Installation Guide | [INSTALL.md](INSTALL.md) |
| Security Policy | [SECURITY.md](SECURITY.md) |
| Authentication & Secrets | [docs/auth.md](docs/auth.md) |
| Automagik ID & MCP Contract | [docs/apps-id-contract.md](docs/apps-id-contract.md) |
| OAuth Clients (BYO GCP) | [docs/auth-clients.md](docs/auth-clients.md) |
| Headless Auth | [docs/headless-auth.md](docs/headless-auth.md) |
| Command Reference | [docs/commands.md](docs/commands.md) |
| Service Scopes | [docs/services.md](docs/services.md) |
| Configuration | [docs/configuration.md](docs/configuration.md) |
| Agent Features | [docs/agent.md](docs/agent.md) |
| Drive Sync | [docs/sync.md](docs/sync.md) |
| OAuth Verification Runbook | [docs/google-oauth-verification.md](docs/google-oauth-verification.md) |
| Development | [docs/development.md](docs/development.md) |
| Releasing | [docs/RELEASING.md](docs/RELEASING.md) |

---

<p align="center">
  A product of <a href="https://automagik.si">Automagik</a> (Namastex Labs) &middot;
  <a href="https://weunfold.ai">we unfold</a> &middot;
  <a href="https://github.com/automagik-si/workit/blob/dev/LICENSE">Apache-2.0 License</a> &middot;
  <a href="https://github.com/automagik-si/workit/blob/dev/NOTICE">NOTICE</a> &middot;
  <a href="https://automagik.si/privacy/">Privacy</a> &middot;
  <a href="https://automagik.si/terms/">Terms</a>
</p>
