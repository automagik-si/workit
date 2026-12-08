# Automagik ID (`apps/id`) Integration Contract

This document defines the exact, locked-in integration contract between **Workit** (`automagik-si/workit`) and **Automagik ID** (`id.automagik.si`, backed by `apps/id` in `automagik-si/automagik`) for both the native CLI (`wk auth id-*`) and the cloud-native Streamable HTTP MCP server (`wk mcp serve`).

> **Scope & Coordination Boundary:** Changes to `apps/id` are coordinated with the `apps/id` maintainer via PR/staging proposals only. Live production deployments to `id.automagik.si` and `workit.automagik.si` remain gated on explicit release approval.

---

## 1. Locked-In Architectural Decisions

All four integration parameters between Workit and `apps/id` are finalized:

1. **Canonical Workit MCP Resource URI (RFC 8707 `resource`):** `https://workit.automagik.si`
   - Streamable HTTP MCP endpoint: `https://workit.automagik.si/mcp`
   - OAuth 2.1 AS/broker endpoints: `https://workit.automagik.si/oauth/*`
   - Provider connection callbacks: `https://workit.automagik.si/connections/{provider}/callback`
   - Official verification & legal pages: `https://workit.automagik.si/`, `/privacy`, `/terms`
2. **Scopes, Access Token TTL & Refresh Policy:**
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

## 3. `apps/id` Registration Payload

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
- **Application Type:** Native / Public (`token_endpoint_auth_method: "none"`)
- **PKCE:** `requirePKCE: true`, `code_challenge_methods_supported: ["S256"]`
- **Consent:** `skipConsent: false`
- **Grant Types:**
  - `authorization_code`
  - `refresh_token`
  - `urn:ietf:params:oauth:grant-type:device_code`
- **Redirect URIs:**
  - `["http://127.0.0.1:49152/callback"]`
- **Resource Link (`enforcePerClientResources: true`):**
  - `https://workit.automagik.si` (`workit:read`, `workit:write`)

**Device Flow Contract (RFC 8628):**
- `POST https://id.automagik.si/api/auth/device/code` with `client_id=workit-cli`, `scope=...`, `resource=https://workit.automagik.si`.
- **MUST NOT include `user_id`** (`apps/id` rejects `user_id` with `400 invalid_request`).
- Poll `POST https://id.automagik.si/api/auth/oauth2/token` with `grant_type=urn:ietf:params:oauth:grant-type:device_code`.

**CLI Mapping (`internal/cmd/auth_id.go`):**
- `wk auth id-login [--device-code] [--no-browser] [--issuer ...] [--client-id ...] [--resource ...] [--scopes ...]`
- `wk auth id-status [--subject ...]`
- `wk auth id-logout [--subject ... | --all]`

### 3.3 Client 2 — `workit-mcp` (Confidential Server Client)

- **Client ID:** `workit-mcp`
- **Application Type:** `"web"` (Confidential)
- **Token Endpoint Auth Method:** `client_secret_basic` (or `private_key_jwt`)
- **PKCE:** **`requirePKCE: true` (mandatory `S256` PKCE even for confidential clients)**
- **Consent:** `skipConsent: false`
- **Grant Types:**
  - `authorization_code`
  - `refresh_token`
- **Resource Link (`enforcePerClientResources: true`):**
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
3. External MCP clients discover `GET /.well-known/oauth-authorization-server`, register via `POST /oauth/register` (RFC 7591 DCR) or HTTPS CIMD `client_id` metadata documents (SSRF-guarded), and authorize at `GET /oauth/authorize` (`S256` PKCE required).
4. Workit redirects the browser upstream to `https://id.automagik.si/api/auth/oauth2/authorize` as confidential client `workit-mcp` with upstream `S256` PKCE and AES-256-GCM encrypted state.
5. On `GET /oauth/callback`, Workit validates state + RFC 9207 `iss`, exchanges the upstream code at `id.automagik.si/api/auth/oauth2/token`, extracts the verified upstream `(iss, sub)` identity, and issues a short-lived downstream authorization code.
6. On `POST /oauth/token`, Workit issues a **300s** `EdDSA` `at+jwt` (`iss: https://workit.automagik.si`, `upstream_iss: https://id.automagik.si/api/auth`, `aud: https://workit.automagik.si`, `sub`) and rotating `rfc0032` refresh tokens.
7. `/mcp` and `/connections/*` validate both broker-issued tokens and direct `id.automagik.si` tokens via `DualBearerValidator`, normalizing `TenantKey{Issuer: "https://id.automagik.si/api/auth", Subject: claims.Subject}` so encrypted SQLite credentials (`mcp_provider_tokens`) and `Mcp-Session-Id` sessions share identical `(iss, sub)` tenant isolation.

---

## 5. Production Rollout Stop-Gates & External Dependencies

Before enabling live production traffic on `id.automagik.si` and `workit.automagik.si`:

1. **`apps/id` PR & Staging Deployment:**
   - Register `oauthResource` (`https://workit.automagik.si`, `workit:read`, `workit:write`, `300s`, `rfc0032`), `workit-cli`, and `workit-mcp` (`disabled: true` by default in `clients.json`).
   - Deploy `apps/id` PR `#2422` so `https://id.automagik.si/api/auth/device/code` and `https://id.automagik.si/device` are live in production.
2. **Workit Cloud MCP Runtime (`wk mcp serve`):**
   - Provision `WK_MCP_MASTER_KEY` (32-byte hex/base64), `WK_MCP_WORKIT_CLIENT_ID=workit-mcp`, `WK_MCP_WORKIT_CLIENT_SECRET`, and server-side Google/M365 OAuth credentials.
   - Bind TLS & DNS for `https://workit.automagik.si` and enable `ID_CLIENT_*_WORKIT_MCP` on `id.automagik.si`.
3. **Human Approval Gate:**
   - All live deployments to `id.automagik.si`, `workit.automagik.si`, and `auth.automagik.dev` require explicit operator approval before execution.
