# Authentication & Secrets

> Back to [README](../README.md)

## Quick Start with Automagik ID

Sign in through `id.automagik.si`, then connect Google Workspace through
`workit.automagik.si`. This flow requires no Google Cloud project. The former
shared relay at `auth.automagik.dev` is retired.

```bash
wk auth id-login
wk auth connect google
wk auth connect m365
wk auth connections
```

Workit opens a browser to confirm the target Automagik ID identity and obtain provider consent.
The CLI and MCP use the same connected accounts when they authenticate as the same Automagik ID
identity. Workit stores provider refresh tokens encrypted on the server and sends short-lived
provider access tokens to the CLI. The CLI refreshes its Automagik ID session through the local
keyring as needed.

Google requests Gmail, Calendar, Drive, Docs, Sheets, Slides, Contacts, and Tasks by default.
Use `--services gmail,calendar,drive,docs` to limit the grant or `--readonly` to request
read-only scopes. With `--services all` or named services outside the default set, check
that the cloud OAuth client is approved for those scopes. For Google Keep, include `keep`
in `--services` after the Workspace administrator approves the cloud OAuth client.
Microsoft 365 uses the read-only mail and calendar pilot scopes. Use `--read-only` with the
M365 data commands.

```bash
wk gmail search 'is:unread'
wk drive ls
wk m365 outlook search --read-only --query invoice
```

The CLI selects a sole connected account for each provider. With multiple connected accounts,
pass `--account` or set `WK_ACCOUNT`. Local Google service accounts and BYO OAuth credentials
take precedence when configured for the selected account. With multiple Automagik ID sessions,
set `WK_ID_SUBJECT` to the intended ID subject or email.

For a remote terminal, use `wk auth id-login --device-code` and
`wk auth connect google --no-browser`. Open the printed link on a machine with a browser. The
command waits up to five minutes for consent. Add `--no-wait` to return after creating the link,
or set a different waiting period with `--timeout`. Connection commands use the ID session
resource as their server. Pass `--server` when using a different Workit origin.

To remove a connection from both the CLI and MCP, run
`wk auth connections disconnect google account@example.com`.

## Account Management

For local BYO OAuth credentials, use the account manager:

```bash
wk auth manage
```

Other individual commands:

```bash
# Add a single account directly
wk auth add you@gmail.com

# Remove an account
wk auth remove you@gmail.com

# List stored accounts
wk auth list

# Verify tokens are usable (spots revoked/expired tokens)
wk auth list --check

# Show auth state and enabled services for the active account
wk auth status

# List available services and their scopes
wk auth services
```

### Granted scopes

`wk auth add` records the scopes it *requested*. Google can grant more than that
(for example when earlier grants are folded in), so a least-privilege check has
to read what was *granted*. `wk auth scopes` refreshes the stored token once and
reports the scopes from the token endpoint's response. When that response has
no `scope` field, it asks Google's tokeninfo endpoint instead; `source` says
which one answered (`token_endpoint` or `tokeninfo`):

```bash
wk --client brain-ro --account you@gmail.com auth scopes --json
# {"client":"brain-ro","email":"you@gmail.com","granted":[...],"write_scopes":[],"read_only":true,"source":"token_endpoint"}
```

`write_scopes` is every granted scope that is not on the read-only allowlist
(`*.readonly`, `openid`, `email`, `profile`, `userinfo.email`,
`userinfo.profile`). A scope that is read-only in practice but not named so
(for example `drive.metadata`) counts as a write scope. `read_only` is true only
when `write_scopes` is empty. A missing, revoked or expired token, or a stored
record without a refresh token, exits with code 4.

Accounts can be authorized either via OAuth refresh tokens or Workspace service accounts (domain-wide delegation). If a service account key is configured for an account, it takes precedence over OAuth refresh tokens (see `wk auth list`).

## Multi-Account Usage

### Account Selection

Specify the account using a flag or environment variable:

```bash
# Via flag
wk gmail search 'newer_than:7d' --account you@gmail.com

# Via alias
wk auth alias set work work@company.com
wk gmail search 'newer_than:7d' --account work

# Via environment variable
export WK_ACCOUNT=you@gmail.com
wk gmail search 'newer_than:7d'

# Auto-select (default account or the single stored token)
wk gmail labels list --account auto
```

### Account Aliases

```bash
wk auth alias set work work@company.com
wk auth alias list
wk auth alias unset work
```

Aliases work anywhere you pass `--account` or `WK_ACCOUNT` (reserved names: `auto`, `default`).

## Headless / Agent Auth

On a machine without a browser, open the printed links in a browser on another device.

```bash
wk auth id-login --device-code
wk auth connect google --no-browser
```

### Optional self-hosted callback server

With your own OAuth client and callback server, use `wk auth add --headless` and
provide `--callback-server`. Configure the server for `wk auth manage --print-url`
using the environment or config file. See [headless authentication](headless-auth.md).

### BYO manual flow

```bash
wk auth add you@gmail.com --services user --manual
```

The CLI prints an auth URL. Open it in a local browser, then paste the full loopback redirect URL back when prompted.

### Split remote flow

Useful for two-step/scripted handoff:

```bash
# Step 1: print auth URL (open locally in a browser)
wk auth add you@gmail.com --services user --remote --step 1

# Step 2: paste the full redirect URL from your browser address bar
wk auth add you@gmail.com --services user --remote --step 2 --auth-url 'http://127.0.0.1:<port>/oauth2/callback?code=...&state=...'
```

The `state` is cached on disk for ~10 minutes. If it expires, rerun step 1.

### Read-only access for agents

For a consumer that must never write, authorize a read-only token under its own
client name and keep it off the relay:

```bash
wk --client brain-ro auth add you@gmail.com --services drive,sheets --readonly --no-relay
```

- `--readonly` requests only `*.readonly` scopes (plus the OIDC identity scopes)
  and leaves `include_granted_scopes` out of the consent URL, so Google does not
  fold earlier grants (for example full `drive`) into the new refresh token.
- A read-only `auth add` (or `auth poll --readonly`) refuses to merge into, or
  overwrite, a stored token for the same client and email that is not provably
  read-only: one that records write scopes, or one that records no scopes at
  all (for example a token brought in by `auth tokens import`). It fails before
  the OAuth flow starts, exits 2, and tells you to use a dedicated `--client`.
  `auth poll --readonly --email <email>` likewise refuses before it polls the
  relay; without `--email` the address is known only after the poll, so the
  refusal comes when the token would be stored. Your existing login stays
  untouched.
- When that store-time refusal happens (`auth poll --readonly` without
  `--email`), Google has already issued a read-only refresh token. `wk` drops
  it without storing or printing it, and does **not** revoke it. Google's
  revocation is not per token: "Revocation removes all OAuth 2.0 scopes
  previously granted to a project, invalidating any issued access or refresh
  tokens for all clients registered under that project"
  ([Google OAuth 2.0 for installed apps, Token revocation](https://developers.google.com/identity/protocols/oauth2/native-app)).
  The refused token was issued to the same OAuth client as the stored token
  the refusal protects, so it belongs to the same Google Cloud project, and
  revoking it would also sign that login out. The read-only scopes stay in
  your grant for that project until you remove the app's access at
  <https://myaccount.google.com/permissions>, which also revokes the stored
  token. To avoid the leftover grant, pass `--email` so the
  refusal comes before the poll, or use a dedicated `--client` whose OAuth
  client lives in a separate Google Cloud project.
- `--no-relay` never uses the headless callback relay: config
  `auth_mode: headless` and no-TTY auto-detection fall back to the local
  loopback browser flow, and `--headless`, `--no-poll` or `--callback-server`
  are rejected. `--manual` and `--remote` still work.

A named client never falls back to `default`'s `credentials.json`. `wk` resolves
the OAuth client for `--client brain-ro` in this order:

1. its own `credentials-brain-ro.json`, stored with
   `wk --client brain-ro auth credentials <file>`;
2. the OAuth client ID built into the `wk` binary, when the build has one;
3. `WK_CLIENT_ID` and `WK_CLIENT_SECRET`, when both are set.

If none of these resolves, the command fails with a missing-credentials error
(exit 10).

So when `default` and `brain-ro` both resolve to the built-in client ID (neither
has its own credentials file), they are the same OAuth client to Google: the
two refresh tokens are separate only in the local keyring, and removing the
app's access in the Google account revokes both. The same holds when both
resolve to `WK_CLIENT_ID`. For Google-side separation (independent consent and
revocation), use an OAuth client in a separate Google Cloud project and store
it with `wk --client brain-ro auth credentials <file>`. A second OAuth client in
the same project is not enough: Google revokes per project, invalidating the
tokens of every client registered under it (see the revocation note above).

See [docs/headless-auth.md](headless-auth.md) for full details.

## Token Management

```bash
# List stored tokens
wk auth tokens list

# Export tokens (for backup or migration)
wk auth tokens export

# Import tokens
wk auth tokens import

# Delete a token
wk auth tokens delete you@gmail.com
```

## Keyring Backends

`wk` stores OAuth refresh tokens in a "keyring" backend. The default is `auto` (best available for your OS/environment).

Available backends:

- `auto` (default): picks the best backend for the platform.
- `keychain`: macOS Keychain (recommended on macOS; avoids password management).
- `file`: encrypted on-disk keyring (requires a password).

```bash
# Set backend
wk auth keyring file
wk auth keyring keychain
wk auth keyring auto

# Show current backend + source and config path
wk auth keyring
```

Force backend via env (overrides config):

```bash
export WK_KEYRING_BACKEND=file
```

### Linux Headless / CI Auto-Setup

On Linux headless environments (servers, containers, WSL without a desktop), `wk` automatically configures the `file` keyring backend and sets up an encryption password — no manual `WK_KEYRING_PASSWORD` required for typical use:

```bash
wk auth id-login --device-code
wk auth connect google --no-browser
```

For fully non-interactive CI runs where you want to supply the password explicitly:

```bash
export WK_KEYRING_PASSWORD='...'
wk --no-input auth status
```

### Keychain Prompts (macOS)

macOS Keychain may prompt more than expected when the app identity keeps changing (different binary path, `go run` temp builds, rebuilding to a new `./bin/wk`, multiple copies). Keychain treats those as different apps.

Options:

- **Default (recommended):** keep using Keychain and run a stable `wk` binary path to reduce repeat prompts.
- **Force Keychain:** `WK_KEYRING_BACKEND=keychain` (disables file-backend fallback).
- **Avoid Keychain prompts entirely:** `WK_KEYRING_BACKEND=file` (stores encrypted entries on disk under your config dir). For non-interactive/CI use: `WK_KEYRING_PASSWORD=...` (tradeoff: secret in env).

### Credential Storage Locations

OAuth credentials are stored securely in your system's keychain:

- **macOS**: Keychain Access
- **Linux**: Secret Service (GNOME Keyring, KWallet)
- **Windows**: Credential Manager

The CLI uses [github.com/99designs/keyring](https://github.com/99designs/keyring) for secure storage.

If no OS keychain backend is available (e.g., Linux/WSL/container), keyring falls back to an encrypted on-disk store and may prompt for a password; for non-interactive runs set `WK_KEYRING_PASSWORD`.

## Advanced: BYO GCP Credentials (Optional)

> This section is for advanced users who want to use their own Google Cloud project and OAuth client instead of Automagik ID and Workit cloud connections. Most users do not need this.

### Create OAuth Credentials (Google Cloud Console)

1. Open the [Google Cloud Console credentials page](https://console.cloud.google.com/apis/credentials)
2. [Create a project](https://console.cloud.google.com/projectcreate)
3. Enable the APIs you need:
   - [Gmail API](https://console.cloud.google.com/apis/api/gmail.googleapis.com)
   - [Google Calendar API](https://console.cloud.google.com/apis/api/calendar-json.googleapis.com)
   - [Google Chat API](https://console.cloud.google.com/apis/api/chat.googleapis.com)
   - [Google Drive API](https://console.cloud.google.com/apis/api/drive.googleapis.com)
   - [Google Classroom API](https://console.cloud.google.com/apis/api/classroom.googleapis.com)
   - [People API (Contacts)](https://console.cloud.google.com/apis/api/people.googleapis.com)
   - [Google Tasks API](https://console.cloud.google.com/apis/api/tasks.googleapis.com)
   - [Google Sheets API](https://console.cloud.google.com/apis/api/sheets.googleapis.com)
   - [Google Forms API](https://console.cloud.google.com/apis/api/forms.googleapis.com)
   - [Apps Script API](https://console.cloud.google.com/apis/api/script.googleapis.com)
   - [Cloud Identity API (Groups)](https://console.cloud.google.com/apis/api/cloudidentity.googleapis.com)
4. [Configure OAuth consent screen](https://console.cloud.google.com/auth/branding)
5. If your app is in "Testing", [add test users](https://console.cloud.google.com/auth/audience)
6. Create OAuth client:
   - Go to https://console.cloud.google.com/auth/clients
   - Click "Create Client"
   - Application type: "Desktop app"
   - Download the JSON file (usually named `client_secret_....apps.googleusercontent.com.json`)

### Store Your Credentials

```bash
wk auth credentials ~/Downloads/client_secret_....json
```

For multiple OAuth clients/projects:

```bash
wk --client work auth credentials ~/Downloads/work-client.json
wk auth credentials list
```

### Multiple OAuth Clients

Use `--client` (or `WK_CLIENT`) to select a named OAuth client:

```bash
wk --client work auth credentials ~/Downloads/work.json
wk --client work auth add you@company.com
```

Optional domain mapping for auto-selection:

```bash
wk --client work auth credentials ~/Downloads/work.json --domain example.com
```

How it works:

- Default client is `default` (stored in `credentials.json`).
- Named clients are stored as `credentials-<client>.json`.
- Tokens are isolated per client (`token:<client>:<email>`); defaults are per client too.

Client selection order (when `--client` is not set):

1. `--client` / `WK_CLIENT`
2. `account_clients` config (email -> client)
3. `client_domains` config (domain -> client)
4. Credentials file named after the email domain (`credentials-example.com.json`)
5. `default`

Config example (JSON5):

```json5
{
  account_clients: { "you@company.com": "work" },
  client_domains: { "example.com": "work" },
}
```

List stored credentials:

```bash
wk auth credentials list
```

See [docs/auth-clients.md](auth-clients.md) for the full client selection and mapping rules.

### Configuring a Self-Hosted Callback Server

The CLI resolves an optional callback server URL in this order.

1. **Flag**: `--callback-server=https://your-server.example.com`
2. **Environment**: `WK_CALLBACK_SERVER=https://your-server.example.com`
3. **Config file**: `wk config set callback_server https://your-server.example.com`
4. **Build-time default**: Set `github.com/automagik-si/workit/internal/config.DefaultCallbackServer` with `-ldflags -X`

## Service Accounts (Workspace Only)

A service account is a non-human Google identity that belongs to a Google Cloud project. In Google Workspace, a service account can impersonate a user via **domain-wide delegation** (admin-controlled) and access APIs like Gmail/Calendar/Drive as that user.

In `wk`, service accounts are an **optional auth method** that can be configured per account email. If a service account key is configured for an account, it takes precedence over OAuth refresh tokens (see `wk auth list`).

### 1) Create a Service Account (Google Cloud)

1. Create (or pick) a Google Cloud project.
2. Enable the APIs you'll use (e.g. Gmail, Calendar, Drive, Sheets, Docs, People, Tasks, Cloud Identity).
3. Go to **IAM & Admin -> Service Accounts** and create a service account.
4. In the service account details, enable **Domain-wide delegation**.
5. Create a key (**Keys -> Add key -> Create new key -> JSON**) and download the JSON key file.

### 2) Allowlist Scopes (Google Workspace Admin Console)

Domain-wide delegation is enforced by Workspace admin settings.

1. Open **Admin console -> Security -> API controls -> Domain-wide delegation**.
2. Add a new API client:
   - Client ID: use the service account's "Client ID" from Google Cloud.
   - OAuth scopes: comma-separated list of scopes you want to allow (copy from `wk auth services` and/or your `wk auth add --services ...` usage).

If a scope is missing from the allowlist, service-account token minting can fail (or API calls will 403 with insufficient permissions).

### 3) Configure `wk` to Use the Service Account

Store the key for the user you want to impersonate:

```bash
wk auth service-account set you@yourdomain.com --key ~/Downloads/service-account.json
```

Verify `wk` is preferring the service account for that account:

```bash
wk --account you@yourdomain.com auth status
wk auth list
```

Remove the service account config:

```bash
wk auth service-account unset you@yourdomain.com

# Check current status
wk auth service-account status you@yourdomain.com
```

## Google Keep (Workspace Only)

With Workspace admin approval for the Workit OAuth client, include `keep` in the Google
connection's `--services` list. See [Google Keep authorization](https://developers.google.com/workspace/keep/api/guides).

For local domain-wide delegation, configure a service account.

```bash
wk auth service-account set you@yourdomain.com --key ~/Downloads/service-account.json
wk keep list --account you@yourdomain.com
wk keep get <noteId> --account you@yourdomain.com
```

## Environment Variables

| Variable | Description |
|---|---|
| `WK_ACCOUNT` | Default account email or alias to use (avoids repeating `--account`; otherwise uses keyring default or a single stored token) |
| `WK_CLIENT` | OAuth client name (selects stored credentials + token bucket) |
| `WK_KEYRING_BACKEND` | Force keyring backend: `auto`, `keychain`, or `file` (overrides config) |
| `WK_KEYRING_PASSWORD` | Password for the encrypted on-disk keyring (file backend; avoids interactive prompt) |
| `WK_CALLBACK_SERVER` | Optional self-hosted callback server URL |

See also [docs/configuration.md](configuration.md) for the full environment variables reference.

## Best Practices

- **Never commit OAuth client credentials** to version control.
- Store client credentials outside your project directory.
- Use different OAuth clients for development and production.
- Re-authorize with `--force-consent` if you suspect token compromise.
- Remove unused accounts with `wk auth remove <email>`.

## Note on OAuth Client IDs in Open Source

Some open source Google CLIs ship a pre-configured OAuth client ID/secret copied from other desktop apps to avoid OAuth consent verification, testing-user limits, or quota issues. This makes the consent screen/security emails show the other app's name and can stop working at any time.

`workit` does not do this. Supported auth methods:

- Cloud Google OAuth via `wk auth id-login` and `wk auth connect google`
- Your own OAuth Desktop client JSON via `wk auth credentials ...` + `wk auth add ...`
- Google Workspace service accounts with domain-wide delegation (Workspace only)
