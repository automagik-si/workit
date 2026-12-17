# Automagik ID (`apps/id`) Integration Contract

This document defines the exact, locked-in integration contract between **Workit** (`automagik-si/workit`) and **Automagik ID** (`id.automagik.si`, backed by `apps/id` in `automagik-si/automagik`) for both the native CLI (`wk auth id-*`) and the cloud-native Streamable HTTP MCP server (`wk mcp serve`).

> **Scope, Hosting & Coordination Boundary:** Changes to `apps/id` are coordinated with the `apps/id` maintainer via PR/staging proposals only. Legacy `auth.automagik.dev` is retired; both `id.automagik.si` and `https://workit.automagik.si` (`wk mcp serve`) target **Cloudflare-fronted hosting**. Live production deployments to `id.automagik.si` and `workit.automagik.si` remain gated on explicit operator approval.

---

## 1. Locked-In Architectural Decisions

All four integration parameters between Workit and `apps/id` are finalized:

1. **Canonical Workit MCP Resource URI (RFC 8707 `resource`):** `https://workit.automagik.si`
   - Streamable HTTP MCP endpoint: `https://workit.automagik.si/mcp`
   - OAuth 2.1 AS/broker endpoints: `https://workit.automagik.si/oauth/*`
   - Provider connection callbacks: `https://workit.automagik.si/connections/{provider}/callback`
   - Official verification & legal pages: `https://workit.automagik.si/`, `/privacy`, `/terms`
2. **Scopes, Access Token TTL & Refresh Policy:**
   - Default client scopes (`automagik-si/automagik` PR `#2490`): `openid`, `profile`, `offline_access`, `workit:read`, `workit:write` (**NO `email` scope**).
   - Resource scopes: `workit:read`, `workit:write`
   - `accessTokenTtl`: `300` seconds (5 minutes)
   - `refreshRevocationPolicy`: `rfc0032` (rotating refresh tokens with reuse detection)
3. **`workit-cli` Redirect URI Policy:**
   - **Drop `http://localhost/callback` completely for `id.automagik.si`.**
   - Use **ONLY** IP-literal loopback `http://127.0.0.1:<ephemeral-port>/callback` (registered as `http://127.0.0.1:49152/callback` in `apps/id`, matching `apps/id` `strictRedirectUri` RFC 8252 rules where arbitrary-port matching applies only to `127.0.0.1` / `[::1]`, never DNS `localhost`).
   - Fixed `http://localhost:8085/oauth2/callback` remains solely for legacy local BYO Google OAuth flows, never in `apps/id`.
4. **External MCP Client Onboarding Architecture:**
   - Workit MCP acts as its own **OAuth 2.1 Authorization Server / broker** on `https://workit.automagik.si` (serving RFC 9728 Protected Resource Metadata, RFC 8414 AS Metadata, RFC 7591 DCR `/oauth/register`, HTTPS CIMD, `/oauth/authorize`, `/oauth/callback`, `/oauth/token`, and `/oauth/jwks`), federating upstream login to `id.automagik.si` via confidential client `workit-mcp` (with mandatory `S256` PKCE).
   - Workit MCP **also** accepts direct `id.automagik.si` `EdDSA` `at+jwt` Bearer tokens (for `workit-cli` and Automagik bots) with identical `(upstream_iss, sub)` tenant isolation.

---

## 2. Grounded `id.automagik.si` Discovery & Token Parameters

Verified against `id.automagik.si` OIDC discovery and `apps/id` PR `#2422`:

| Parameter | Exact Value |
| :--- | :--- |
| `issuer` | `https://id.automagik.si/api/auth` (exact, NOT bare origin) |
| `authorization_endpoint` | `https://id.automagik.si/api/auth/oauth2/authorize` |
| `token_endpoint` | `https://id.automagik.si/api/auth/oauth2/token` |
| `device_authorization_endpoint` | `https://id.automagik.si/api/auth/device/code` (approval UI: `https://id.automagik.si/device`) |
| `jwks_uri` | `https://id.automagik.si/api/auth/jwks` |
| `userinfo_endpoint` | `https://id.automagik.si/api/auth/oauth2/userinfo` |
| `id_token_signing_alg_values_supported` | `["EdDSA"]` |
| `code_challenge_methods_supported` | `["S256"]` |
| `authorization_response_iss_parameter_supported` | `true` |

### `at+jwt` Verification & Better Auth `aud` Handling

- Access tokens issued by `id.automagik.si` use `alg: "EdDSA"` (`Ed25519` `OKP` JWK) and `typ: "at+jwt"` (or `application/at+jwt`).
- Claims: `iss`, `sub`, `aud`, `scope`, `azp`, `client_id`, `sid`, `iat`, `exp`, `jti` (plus `amr: ["webauthn"]` and `https://id.automagik.si/sign_in_method: "passkey"` on initial passkey-backed code/device grants).
- **Critical `aud` Claim Shape (Better Auth 1.7.21):**
  - Resource-only grants (without `openid`) emit scalar `aud: "https://workit.automagik.si"`.
  - Grants combining `openid` + `resource` emit array `aud: ["https://workit.automagik.si", "https://id.automagik.si/api/auth/oauth2/userinfo"]`.
  - Both `internal/automagikid` and `internal/mcp` accept **both** scalar string and string-array `aud` claims and require exact membership of `https://workit.automagik.si`.

---

## 3. `apps/id` Registration Payload (`automagik-si/automagik` PR `#2490`)

Tracked in `automagik-si/automagik` PR `#2490` (head `b098a54abcbdc7e0bc63811e78ff6ec8b9337503` -> `dev`, Cross-Provider Double SHIP; production deploy remains gated behind explicit operator approval):

### 3.1 API Resource (`oauthResource`)

```json
{
  "resource": "https://workit.automagik.si",
  "name": "Workit MCP",
  "scopes": ["workit:read", "workit:write"],
  "accessTokenTtl": 300,
  "refreshRevocationPolicy": "rfc0032"
}
```

### 3.2 Client 1 — `workit-cli` (Native Public Client)

- **Client ID:** `workit-cli`
- **Application Type:** `"native"` / Public (`token_endpoint_auth_method: "none"`)
- **PKCE:** `requirePKCE: true`, `code_challenge_methods_supported: ["S256"]`
- **Consent:** `skipConsent: false`
- **Allowed Scopes:** `["openid", "profile", "offline_access", "workit:read", "workit:write"]` (**NO `email` scope**)
- **Grant Types:**
  - `authorization_code`
  - `refresh_token`
  - `urn:ietf:params:oauth:grant-type:device_code`
- **Redirect URIs:**
  - `["http://127.0.0.1:49152/callback"]`
- **Exclusive Resource Link (`enforcePerClientResources: true`):**
  - `https://workit.automagik.si` (`workit:read`, `workit:write`)

**Device Flow Contract (RFC 8628):**
- `POST https://id.automagik.si/api/auth/device/code` with `client_id=workit-cli`, `scope=...`, `resource=https://workit.automagik.si`.
- **MUST NOT include `user_id`** (`apps/id` rejects `user_id` with `400 invalid_request`).
- Poll `POST https://id.automagik.si/api/auth/oauth2/token` with `grant_type=urn:ietf:params:oauth:grant-type:device_code`.

**CLI Mapping (`internal/cmd/auth_id.go`):**
- `wk auth id-login [--device-code] [--no-browser] [--issuer ...] [--client-id ...] [--resource ...] [--scopes ...]` (defaults to `openid,profile,offline_access,workit:read,workit:write`)
- `wk auth id-status [--subject ...]`
- `wk auth id-logout [--subject ... | --all]`

### 3.3 Client 2 — `workit-mcp` (Confidential Server Client)

- **Client ID:** `workit-mcp`
- **Application Type:** `"web"` (Confidential)
- **Token Endpoint Auth Method:** `client_secret_basic`
- **PKCE:** **`requirePKCE: true` (mandatory `S256` PKCE even for confidential clients)**
- **Consent:** `skipConsent: false`
- **Allowed Scopes:** `["openid", "profile", "offline_access", "workit:read", "workit:write"]` (**NO `email` scope**)
- **Grant Types:**
  - `authorization_code`
  - `refresh_token`
- **Exclusive Resource Link (`enforcePerClientResources: true`):**
  - `https://workit.automagik.si` (`workit:read`, `workit:write`)
- **Checked-In Safe Defaults (`apps/id/clients.json`):**
  - `redirectUris: []`, `disabled: true`
  - Environment overrides:
    - `ID_CLIENT_REDIRECT_URIS_WORKIT_MCP=https://workit.automagik.si/oauth/callback`
    - `ID_CLIENT_SECRET_FILE_WORKIT_MCP=/run/secrets/workit_mcp_client_secret`
    - `ID_CLIENT_ENABLED_WORKIT_MCP=true`

---

## 4. Workit MCP OAuth 2.1 AS/Broker & Dual Bearer Flow

Because `id.automagik.si` keeps RFC 7591 DCR permanently disabled (`allowDynamicClientRegistration: false`) and does not currently expose CIMD, external MCP clients (IDE assistants, web connectors, Claude/Cursor/Codex MCP clients) authenticate against Workit's origin:

1. Client hits `POST https://workit.automagik.si/mcp` without a token -> receives `401 Unauthorized` with:
   `WWW-Authenticate: Bearer resource_metadata="https://workit.automagik.si/.well-known/oauth-protected-resource", scope="workit:read"`
2. Client fetches `GET /.well-known/oauth-protected-resource` (or `/.well-known/oauth-protected-resource/mcp`):
   ```json
   {
     "resource": "https://workit.automagik.si",
     "authorization_servers": [
       "https://workit.automagik.si",
       "https://id.automagik.si/api/auth"
     ],
     "scopes_supported": ["workit:read", "workit:write"],
     "bearer_methods_supported": ["header"]
   }
   ```
3. External MCP clients discover `GET /.well-known/oauth-authorization-server`, register via `POST /oauth/register` (RFC 7591 DCR) or HTTPS CIMD `client_id` metadata documents (SSRF-guarded), and visit `GET /oauth/authorize` (`S256` PKCE required).
4. **Consent Interstitial & CSRF Binding (`GET`/`POST /oauth/authorize`):** `GET /oauth/authorize` sets an `HttpOnly`, `SameSite=Lax`, `Secure` CSRF cookie (`workit_oauth_csrf`) and renders an explicit consent interstitial displaying the client identity, redirect URI, and requested scopes. On user approval, `POST /oauth/authorize` verifies the CSRF cookie against the AEAD-sealed consent state (single-use nonce + `csrf_hash`) and redirects upstream to `https://id.automagik.si/api/auth/oauth2/authorize` as confidential client `workit-mcp` with upstream `S256` PKCE and AEAD-encrypted state.
5. On `GET /oauth/callback`, Workit validates state + RFC 9207 `iss`, exchanges the upstream code at `id.automagik.si/api/auth/oauth2/token`, extracts the verified upstream `(iss, sub)` identity, and issues a short-lived downstream authorization code.
6. On `POST /oauth/token`, Workit issues a **300s** `EdDSA` `at+jwt` (`iss: https://workit.automagik.si`, `upstream_iss: https://id.automagik.si/api/auth`, `aud: https://workit.automagik.si`, `sub`) and rotating `rfc0032` refresh tokens.
7. `/mcp` and `/connections/*` validate both broker-issued tokens and direct `id.automagik.si` tokens via `DualBearerValidator`, normalizing `TenantKey{Issuer: "https://id.automagik.si/api/auth", Subject: claims.Subject}` so encrypted SQLite credentials (`mcp_provider_tokens`) and `Mcp-Session-Id` sessions share identical `(iss, sub)` tenant isolation.
8. **Hardened Provider Connection Flow (`/connections/{provider}/begin`):** `POST /connections/{provider}/start` (and the equivalent `workit_connect_provider` MCP tool, both requiring `workit:write`) returns a sealed single-use `begin` URL (`https://workit.automagik.si/connections/{provider}/begin?ticket=...`). `GET /connections/{provider}/begin` sets an `HttpOnly`, `SameSite=Lax`, `Secure` CSRF cookie (`workit_conn_csrf`) and browser-binding cookie while rendering an identity confirmation interstitial (`issuer`, `subject`, provider scopes); `POST /connections/{provider}/begin` verifies the CSRF cookie + ticket before redirecting to Google/Microsoft OAuth, and `GET /connections/{provider}/callback` enforces the browser-binding cookie alongside the AEAD `state`.

### 4.1 CLI provider access token exchange

Run `wk auth id-login` and then `wk auth connect google` or `wk auth connect m365`. The CLI
polls `GET /connections` after displaying the consent URL and uses the connection for provider
API calls. MCP uses the same connection for the verified Automagik ID issuer and subject.

The CLI refreshes its ID access token using `grant_type=refresh_token`, `client_id`, and
`resource`. It verifies the issuer, subject, signature, expiry, `at+jwt` type, and scalar or
array audience before updating the keyring with the new access token and rotated refresh token.

| Endpoint | Result |
| --- | --- |
| `POST /connections/{provider}/{account}/token` | Exchange the specified tenant connection for a fresh provider access token. |
| `POST /connections/{provider}/token` | Use the sole connection for that provider. Returns HTTP 409 with `{"error":"account_required","accounts":[...]}` if the tenant has multiple accounts for that provider. |
| `GET /connections` | List the authenticated tenant's providers, accounts, scopes, and connection update times. |
| `DELETE /connections/{provider}/{account}` | Remove the tenant's connection. Requires `workit:write`. |

Both token endpoints accept a Workit bearer with `workit:read` or `workit:write`. A Google grant
that permits writes requires `workit:write` and a write-enabled server. Microsoft 365 grants are
restricted to the read-only pilot scopes. Missing connections return HTTP 404. The server resolves
the tenant from the verified issuer and subject and stores rotated Microsoft refresh tokens in
encrypted SQLite. Provider access tokens expire at the time set by the provider.

A successful exchange returns `provider`, `account`, `access_token`, `token_type`,
`expires_at` (RFC 3339), and `scopes`. The response contains only the provider access token as
credential material. Every response sends `Cache-Control: no-store`, `Pragma: no-cache`, and
`X-Accel-Buffering: no`. Clients keep the provider access token in memory until it nears expiry.


---

## 5. Cloudflare Hosting, Proxy Headers & Production Rollout Stop-Gates

### 5.1 Cloudflare Fronting & Retirement of Legacy Relay

- **Legacy Relay Retirement:** `auth.automagik.dev` is retired and replaced by `id.automagik.si` and `workit.automagik.si`. The standard CLI flow uses `wk auth id-login` and `wk auth connect`. Local BYO credentials remain available through `wk auth credentials`.
- **Cloudflare Proxy / TLS Configuration for `https://workit.automagik.si`:**
  - Terminate TLS at Cloudflare (`Full (strict)` SSL/TLS or Cloudflare Tunnel) forwarding to `wk mcp serve --addr :8080 --resource-url https://workit.automagik.si`.
  - Ensure Cloudflare passes `X-Forwarded-Proto: https` (and preserves `Authorization` and `Mcp-Session-Id` headers). Because `wk mcp serve` derives cookie `Secure` flags, OAuth metadata URLs, and `redirect_uri` values from `--base-url` / `--resource-url` (`https://workit.automagik.si`), `Secure` cookies (`workit_oauth_csrf`, `workit_conn_csrf`, and browser-binding cookies) remain enforced even when internal origin traffic runs over local HTTP/tunnel.
  - Do not buffer or cache `/mcp`, `/oauth/*`, and `/connections/*` so Streamable HTTP SSE streams (`GET /mcp` and `POST /mcp` with `Accept: text/event-stream`) flush immediately. `wk mcp serve` sends `Cache-Control: no-store` and `X-Accel-Buffering: no` on every response from those routes, so a proxy that honors origin headers needs no extra rule.
  - The `/oauth/authorize` consent page and the `/connections/{provider}/begin` confirmation page send `X-Frame-Options: DENY` and `Content-Security-Policy: frame-ancestors 'none'`; the proxy must pass both headers through unchanged.

### 5.2 Rollout Checklist & External Dependencies

Before enabling live production traffic on `id.automagik.si` and `workit.automagik.si`:

1. **`apps/id` PR `#2490` & Staging/Production Deployment:**
   - `automagik-si/automagik` PR `#2490` (`b098a54abcbdc7e0bc63811e78ff6ec8b9337503` -> `dev`, Cross-Provider Double SHIP) registers `oauthResource` (`https://workit.automagik.si`, `workit:read`, `workit:write`, `300s`, `rfc0032`), `workit-cli` (`native`/`none`/`http://127.0.0.1:49152/callback`, scopes `openid profile offline_access workit:read workit:write`), and `workit-mcp` (`web`/`client_secret_basic`/`requirePKCE: true`/`disabled: true` by default in `clients.json`).
   - Deploy `apps/id` PR `#2422` and PR `#2490` so `https://id.automagik.si/api/auth/device/code`, `https://id.automagik.si/device`, and the Workit clients/resource are live in production (behind operator stop-gate).
2. **Workit Cloud MCP Runtime (`wk mcp serve` behind Cloudflare):**
   - Provision `WK_MCP_MASTER_KEY` (32-byte hex/base64), `WK_MCP_WORKIT_CLIENT_SECRET`, and server-side Google/M365 OAuth credentials as secret files (see section 6.1), and set `WK_MCP_WORKIT_CLIENT_ID=workit-mcp`.
   - Bind Cloudflare DNS & origin routing for `https://workit.automagik.si` and enable `ID_CLIENT_*_WORKIT_MCP` on `id.automagik.si`.
3. **Human Approval Gate:**
   - All live deployments to `id.automagik.si` and `workit.automagik.si` require explicit operator approval before execution.

---

## 6. Self-Hosted OCI Runtime Contract

`wk mcp serve` ships as a multi-arch OCI image (`linux/amd64`, `linux/arm64`) built from the root `Dockerfile` and published by `.github/workflows/oci.yml` to `ghcr.io/automagik-si/workit`. Pull requests only build and smoke-test the image; pushes to `dev`, `v*` tags, and manual runs publish it. The contract below is what a container or microVM runtime must provide; nothing in it depends on a particular host.

### 6.1 File-First Secrets (`/run/arca-secrets/<KEY>`)

Each secret is one file named exactly after its key inside the secrets directory (`--secrets-dir`, env `WK_MCP_SECRETS_DIR`, default `/run/arca-secrets`):

| File | Purpose | Required |
| :--- | :--- | :--- |
| `WK_MCP_MASTER_KEY` | 32-byte hex/base64 key for token-store encryption, OAuth state sealing, and the broker signing key | yes |
| `WK_MCP_WORKIT_CLIENT_SECRET` | Secret of the confidential `workit-mcp` client on `id.automagik.si` | for the broker flow |
| `WK_CLIENT_ID`, `WK_CLIENT_SECRET` | Server-side Google OAuth client | for Google connections |
| `WK_M365_CLIENT_ID`, `WK_M365_TENANT_ID` | Server-side Microsoft 365 OAuth client | for Microsoft 365 connections |
| `WK_MCP_GUEST_SIGNER_KEY`, `WK_MCP_GUEST_SIGNER_ID` | Dedicated Ed25519 guest signer private key (32-byte seed or 64-byte key, base64url/base64/hex) and key ID | when client custody, Browser Vault, or delegated leases are enabled |
| `WK_MCP_GUEST_TRUST_KEYS` | Optional comma-separated `<signer_id_b64url>=<ed25519_pubkey_b64url>` trust set for guest signer rotation | optional (sealed custody) |

Resolution rules, applied per key:

1. If `<secrets-dir>/<KEY>` exists it is used, and the environment variable of the same name is ignored. Trailing whitespace and newlines are trimmed. An empty file means an empty value; it does not fall back to the environment.
2. If the file does not exist (including when the whole directory is absent), the environment variable `<KEY>` is used. Existing environment-only deployments keep working unchanged.
3. A secret path that exists but cannot be used (unreadable, a directory, or larger than 64 KiB) stops startup with an error that names the key. The server never falls back to the environment in that case and never prints a secret value.
4. An explicit `--upstream-client-secret` flag wins over both the file and the environment for `WK_MCP_WORKIT_CLIENT_SECRET`.

Mount the directory read-only, preferably from memory-backed storage, with files readable only by the runtime user (UID/GID `10001`). Non-secret settings (`WK_MCP_RESOURCE_URL`, `WK_MCP_ISSUER`, `WK_MCP_WORKIT_CLIENT_ID`, `WK_MCP_ALLOWED_ORIGINS`, ...) stay ordinary flags or environment variables.

### 6.2 Read-Only Root Filesystem and `/var/lib/workit`

- The image is `scratch` plus CA certificates and the static `/usr/local/bin/wk` binary. There is no shell or package manager.
- The process runs as `10001:10001` and writes nowhere except `/var/lib/workit`, so the root filesystem can and should be mounted read-only.
- `/var/lib/workit` (owner `10001:10001`, mode `0700`) is the only persistent state. Mount a writable volume there. It holds the SQLite token store `mcp_tokens.db` (the image sets `WK_MCP_DB_PATH=/var/lib/workit/mcp_tokens.db`) and its `-wal` / `-shm` sidecars.
- The server forces mode `0600` on the database file before SQLite opens it and on any existing sidecars, so refresh-token ciphertext is never group- or world-readable even on a volume created with a permissive umask.
- Refresh tokens in the store are encrypted with a key derived from `WK_MCP_MASTER_KEY`. Losing or changing the master key makes stored connections undecryptable (users reconnect their accounts) and invalidates broker-issued tokens; back up the key separately from the volume.
- Run a single instance per volume: the SQLite store is not shared between replicas.

### 6.3 Network and Entrypoint

- The container listens on `:8080` (plain HTTP). Terminate TLS in front of it as described in section 5.1 and forward to port `8080`.
- Default command: `wk mcp serve` with no flags, which listens on `:8080` and uses `https://workit.automagik.si` as the resource URL. Set `WK_MCP_ADDR`, `WK_MCP_RESOURCE_URL` or `WK_MCP_BASE_URL` (or pass the matching flags) to serve under a different address or public URL. Self-hosted deployments must set `WK_MCP_RESOURCE_URL` to their own public origin and register that origin's OAuth callback URLs (`/oauth/callback` and `/connections/{provider}/callback`) with Automagik ID and the configured provider OAuth apps.
- Liveness/readiness: `GET /healthz` returns `200 {"status":"ok"}` without authentication.

### 6.4 Opt-In Sealed Custody, Browser Vault & Delegated Lease Switches

All Phase 2 custody, Browser Vault, and delegated lease switches default to disabled / shared custody so existing deployments observe zero behavior change when unset. Startup validation fails closed before opening SQLite or binding a listener if required dependencies, secrets, or URL formats are missing or inconsistent:

| CLI Flag | Environment Variable | Default | Purpose / Dependencies |
| :--- | :--- | :--- | :--- |
| `--custody-default-mode` | `WK_MCP_CUSTODY_DEFAULT_MODE` | `shared` (`client` if `--custody-sealed-only`) | Default credential custody mode (`shared`, `client`, or `vault`). `client` requires `--enable-client-custody`; `vault` requires `--enable-browser-vault`. When set to `client` or `vault` without `--custody-sealed-only`, ordinary `/connections/{provider}/start` and `workit_connect_provider` calls fail closed unless `"custody_mode": "shared"` is explicitly requested. |
| `--custody-sealed-only` | `WK_MCP_CUSTODY_SEALED_ONLY` | `false` | Disable all shared-custody reads and writes (rejecting both unspecified and explicit `"custody_mode": "shared"` requests). Requires `--enable-client-custody` or `--enable-browser-vault` and cannot be combined with `--custody-default-mode=shared`. |
| `--custody-environment` | `WK_MCP_CUSTODY_ENVIRONMENT` | `production` | Environment label bound into sealed grants and vault/lease domain separation. |
| `--enable-client-custody` | `WK_MCP_ENABLE_CLIENT_CUSTODY` | `false` | Enable Tier 1A `/custody/v1/*` client-custody endpoints. Requires `WK_MCP_GUEST_SIGNER_KEY` and `WK_MCP_GUEST_SIGNER_ID`. |
| `--enable-browser-vault` | `WK_MCP_ENABLE_BROWSER_VAULT` | `false` | Enable Tier 1B `/vault` and `/unlock` WebAuthn Passkey-PRF browser vault endpoints. Requires `WK_MCP_GUEST_SIGNER_KEY`, `WK_MCP_GUEST_SIGNER_ID`, `--upstream-client-id`, and `WK_MCP_WORKIT_CLIENT_SECRET`. |
| `--enable-delegated-leases` | `WK_MCP_ENABLE_DELEGATED_LEASES` | `false` | Enable Tier 2 RAM-only `/leases/v1/*` delegated lease endpoints. Requires `--enable-browser-vault` and guest signer identity. |
| `--enable-delegated-lease-writes` | `WK_MCP_ENABLE_DELEGATED_LEASE_WRITES` | `false` | Enable gated single-write approvals on delegated leases for the compiled Google Workspace write catalog. Requires `--enable-delegated-leases` and non-read-only mode (cannot combine with `--read-only`). |
| `--vault-rp-id` | `WK_MCP_VAULT_RP_ID` | `automagik.si` | WebAuthn Relying Party ID for Browser Vault verification (valid lowercase ASCII DNS domain or `localhost`; no port, scheme, slash, IP literal, whitespace, or control characters). |
| `--upstream-passkey-lookup-url` | `WK_MCP_UPSTREAM_PASSKEY_LOOKUP_URL` | `<issuer-origin>/api/id/passkeys/v1/lookup` | Override upstream passkey lookup endpoint URL (`https://`, or explicit loopback `http://` on `127.0.0.1`/`::1`/`localhost`; no userinfo, query string, or fragment). Both explicit overrides and issuer-derived endpoints are validated before opening SQLite. |
| `--upstream-passkey-counter-url` | `WK_MCP_UPSTREAM_PASSKEY_COUNTER_URL` | `<issuer-origin>/api/id/passkeys/v1/counter` | Override upstream passkey counter CAS endpoint URL (`https://`, or explicit loopback `http://` on `127.0.0.1`/`::1`/`localhost`; no userinfo, query string, or fragment). Both explicit overrides and issuer-derived endpoints are validated before opening SQLite. |

Example with a generic container runtime (use `:dev` or a `v*` release tag, or pin an immutable `@sha256:...` digest in production):

```sh
docker run --read-only \
  -e WK_MCP_RESOURCE_URL=https://workit.example.com \
  -v workit-state:/var/lib/workit \
  -v /path/to/secrets:/run/arca-secrets:ro \
  -p 8080:8080 \
  ghcr.io/automagik-si/workit:dev
```
