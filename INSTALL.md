# Workit by Automagik — Installation Guide

> Give your terminal and AI agents access to Google Workspace, Microsoft 365 (read-only pilot), and local DOCX editing via the `wk` CLI or the hosted Streamable HTTP MCP server (`https://workit.automagik.si/mcp`).
> Workit is a product of [Automagik](https://automagik.si) (Namastex Labs).

---

## 0. Zero-Install Option: Hosted MCP Server

If you only need Workit inside an MCP-compatible AI client (Antigravity, Claude Code, Codex, Cursor), you do not need to install a binary or configure Google Cloud:

- **Endpoint:** `https://workit.automagik.si/mcp` (MCP 2025-03-26+ Streamable HTTP, OAuth 2.1 + RFC 9728)
- **Compact profile:** `https://workit.automagik.si/mcp?profile=core` — for clients with tighter context budgets or models that perform better with a smaller tool list (exposes the core `workit_*` router/status/catalog tools — `workit_connection_status`, `workit_connect_provider`, `workit_describe`, `workit_read`, plus `workit_apply` for the compiled 10-op Google Workspace write catalog when `workit:write` is granted on a non-read-only server, and `workit_lease_request` when opt-in delegated leases are enabled — instead of all dedicated service and DOCX tools, while retaining full read access across all 8 Google Workspace services via `workit_read`; `workit_apply` requires an explicit `dry_run` boolean — `true` to preview, `false` to execute, so callers should preview and confirm before setting `dry_run: false` without a server-side check requiring a prior preview, separate from Tier 2 delegated single-write approvals).
- **Sign-in:** [Automagik ID](https://id.automagik.si)

```bash
# Claude Code
claude mcp add --transport http workit https://workit.automagik.si/mcp

# Claude Code (compact tool profile)
claude mcp add --transport http workit "https://workit.automagik.si/mcp?profile=core"

# Codex
codex mcp add workit --url https://workit.automagik.si/mcp

# Codex (compact tool profile)
codex mcp add workit --url "https://workit.automagik.si/mcp?profile=core"
```

For Antigravity (`mcp_config.json`) or Cursor (`mcp.json`), add a remote server entry pointing to `https://workit.automagik.si/mcp` (or `https://workit.automagik.si/mcp?profile=core` for the compact tool list; see [README.md](README.md#hosted-mcp-server)).

---

## 1. Quick CLI Install (Recommended)

Install the latest release binary and agent skills in one command:

### macOS / Linux

```bash
curl -sSL https://raw.githubusercontent.com/automagik-si/workit/dev/install.sh | sh
```

### Windows (PowerShell)

```powershell
irm https://raw.githubusercontent.com/automagik-si/workit/dev/install.ps1 | iex
```

This downloads the pre-built binary for your platform from GitHub Releases, verifies its SHA-256 checksum, and installs it to `~/.local/bin/wk` (or `%LOCALAPPDATA%\workit\bin\wk.exe` on Windows).

### Installer Flags

Pass flags after a `--` separator when piping to `sh`:

```bash
# Force overwrite an existing installation
curl -sSL https://raw.githubusercontent.com/automagik-si/workit/dev/install.sh | sh -s -- --force

# Install a specific version
curl -sSL https://raw.githubusercontent.com/automagik-si/workit/dev/install.sh | sh -s -- --version v2.261211.1

# Show installer help
curl -sSL https://raw.githubusercontent.com/automagik-si/workit/dev/install.sh | sh -s -- --help
```

| Flag | Description |
|------|-------------|
| `--force` | Overwrite existing installation without prompting |
| `--version VERSION` | Install a specific release tag (e.g. `v2.261211.1`) |
| `--help` | Show installer usage |

### Environment Variables

| Variable | Description |
|----------|-------------|
| `WK_RELEASE_URL` | Override the download URL (useful for offline/air-gapped testing) |

### Update

```bash
wk update
```

---

## 2. What Gets Installed

The Unix installer places the following on your system:

| Path | Description |
|------|-------------|
| `~/.local/bin/wk` | The `wk` CLI binary |
| `~/.workit/plugin/` | Plugin directory containing 29 skill files |
| `~/.claude/plugins/workit` | Plugin link for Claude Code |
| `~/.agents/skills/workit` | Skills link for Codex |

---

## 3. Authentication (Zero GCP Setup)

Sign in with Automagik ID at `https://id.automagik.si`, then connect Google Workspace through `https://workit.automagik.si`. This flow requires no Google Cloud project. The former shared relay at `auth.automagik.dev` is retired. (Microsoft 365 read-only pilot is not yet enabled on public hosted `https://workit.automagik.si`; it is available on self-hosted `wk mcp serve` deployments configured with `WK_M365_CLIENT_ID`.)

### Interactive (default)

```bash
wk auth id-login
wk auth connect google
```

Follow the browser prompts to sign in and grant Google Workspace access.

### Optional: Microsoft 365 (read-only pilot, self-hosted)

Microsoft 365 (read-only pilot) is not yet enabled on public hosted `https://workit.automagik.si`; it is available on self-hosted `wk mcp serve` deployments configured with `WK_M365_CLIENT_ID`. Sign in against your self-hosted server resource first (add `--issuer <url>` if your deployment uses a custom OIDC issuer):

```bash
wk auth id-login --resource https://workit.example.org
wk auth connect m365
wk m365 outlook search --read-only --query invoice
```

### Headless (agents and servers without a browser)

```bash
wk auth id-login --device-code
wk auth connect google --no-browser
```

Open the printed links on any device with a browser and complete each prompt. The CLI waits for login and consent.

### Check Auth Status

```bash
# Show auth state for all accounts
wk auth status

# List cloud connections
wk auth connections
```

---

## 4. Advanced: BYO GCP Credentials (Optional)

Use your own Google Cloud OAuth client to store Google tokens locally without Workit cloud connections.

### Steps

1. Go to [Google Cloud Console](https://console.cloud.google.com/apis/credentials) and create an OAuth 2.0 client ID (**Desktop app** type).
2. Download the `client_secret_*.json` file.
3. Register it with `wk`:

```bash
wk auth credentials ~/path/to/client_secret.json
```

4. Authorize your account locally:

```bash
wk auth add user@example.com --no-relay
```

For environments with multiple OAuth clients:

```bash
# Register and name a specific client
wk --client my-project auth credentials ~/path/to/client_secret.json

# List registered credential sets
wk auth credentials list

# Authorize with this credential set
wk --client my-project auth add user@example.com --no-relay
```

For an optional self-hosted callback server with `--callback-server`, see [docs/headless-auth.md](docs/headless-auth.md).

---

## 5. Keyring Configuration

`wk` stores local session tokens in the system keyring. The default backend is chosen automatically:

| Platform | Default Backend |
|----------|----------------|
| macOS | macOS Keychain |
| Linux (desktop) | GNOME Keyring / Secret Service |
| Windows | Windows Credential Manager |
| Linux (headless) | Encrypted file backend |

### File Backend (Headless / Server Environments)

On servers without a desktop keyring, you can configure the file backend explicitly:

```bash
export WK_KEYRING_BACKEND=file
export WK_KEYRING_PASSWORD="your-secure-passphrase"
```

Add these to your shell profile or service environment to persist across sessions.

### Service Account (Google Workspace Only)

For server-to-server automation via domain-wide delegation without interactive login:

```bash
wk auth service-account set impersonate@company.com --key /path/to/key.json
```

---

## 6. Self-Hosted MCP Server (OCI Container)

Pull and run the multi-arch container image (`linux/amd64`, `linux/arm64`) from GHCR (use `:dev` or a `v*` release tag, or pin an immutable `@sha256:...` digest in production):

```bash
docker run --read-only \
  -e WK_MCP_RESOURCE_URL=https://workit.example.com \
  -v workit-state:/var/lib/workit \
  -v /path/to/secrets:/run/arca-secrets:ro \
  -p 8080:8080 \
  ghcr.io/automagik-si/workit:dev
```

Set `WK_MCP_RESOURCE_URL` to your public HTTPS origin (otherwise the server advertises `https://workit.automagik.si` by default) and register that origin's OAuth callback URLs (`/oauth/callback` and `/connections/{provider}/callback`) with your identity and provider OAuth apps.

See [docs/apps-id-contract.md](docs/apps-id-contract.md#6-self-hosted-oci-runtime-contract) for required secret files (`WK_MCP_MASTER_KEY`, OAuth client credentials) and proxy headers.

---

## 7. Build from Source (Developer / Contributor)

If you want to contribute to Workit or build a custom binary, you need Go 1.26+ and GNU Make.

### Requirements

- Go 1.26 or newer — [go.dev/doc/install](https://go.dev/doc/install) (matches `go.mod`)
- GNU Make

### Steps

```bash
git clone https://github.com/automagik-si/workit.git
cd workit
make build
./bin/wk --help
```

### Makefile Targets

| Target | Description |
|--------|-------------|
| `make build` | Build binary to `bin/wk` |
| `make test` | Run test suite |
| `make fmt-check` | Verify formatting (`goimports` + `gofumpt`) |
| `make lint` | Run `golangci-lint` against `origin/dev` |
| `make ci` | Run full local CI gate |

After building from source, authenticate using `wk auth id-login` and `wk auth connect google` (or the headless flow) as described in [Authentication](#3-authentication-zero-gcp-setup).

---

## TL;DR for Agents

Copy-paste block to get up and running immediately using Automagik ID and Workit cloud connections — no GCP setup or credential env vars needed.

```bash
# Install
curl -sSL https://raw.githubusercontent.com/automagik-si/workit/dev/install.sh | sh

# Ensure wk is on PATH (add to shell profile if needed)
export PATH="$HOME/.local/bin:$PATH"

# Check auth status
wk auth status

# Authenticate interactively (opens browser)
wk auth id-login
wk auth connect google

# On a headless host, use these commands instead
# wk auth id-login --device-code
# wk auth connect google --no-browser

# First queries
wk gmail search "is:unread" --account user@example.com --json
wk drive ls --account user@example.com --json
wk calendar events --account user@example.com --json
```

---

Legal: [Automagik Privacy Policy](https://automagik.si/privacy/) &middot; [Automagik Terms of Service](https://automagik.si/terms/)
