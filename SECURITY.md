# Security Policy

## Supported Versions

Security fixes are maintained for the latest `v2.x` release and the active `dev` branch (including the corresponding `v*` and `dev` OCI images published to `ghcr.io/automagik-si/workit`).

| Version / Branch | Supported |
|------------------|-----------|
| Latest `v2.x` release | Yes |
| `dev` branch | Yes |
| Older releases | No (please upgrade to the latest release) |

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately rather than opening a public GitHub issue:

- **GitHub Security Advisories (preferred):** [https://github.com/automagik-si/workit/security/advisories/new](https://github.com/automagik-si/workit/security/advisories/new)
- **Email:** [security@automagik.dev](mailto:security@automagik.dev)

Please include:
- A clear description of the issue and affected component or endpoint.
- Step-by-step reproduction instructions (against a local instance).
- Any relevant commit SHA, configuration flags, or proof-of-concept test case.

### Expected Triage Timeline

- **Acknowledgment:** within 72 hours.
- **Initial assessment & remediation plan:** within 7 days.
- **Coordinated disclosure:** we ask that you allow a reasonable window to ship a fix and release updated binaries/images before public disclosure.

## Rules of Engagement

**All security research and testing MUST be performed against a local instance (for example, `wk mcp serve` running on localhost) or a dedicated, isolated staging/test environment that you control.**

- **NEVER** run scans, fuzzers, credential tests, or exploit attempts against live production `https://workit.automagik.si` or `https://id.automagik.si`.
- **NEVER** target real user accounts, third-party Google Workspace or Microsoft 365 tenants, or data that does not belong to you.
- **NEVER** attempt denial-of-service, resource exhaustion, or social engineering against hosted infrastructure or maintainers.

## Current Security Architecture

The following reflects the verified posture of the current codebase (`internal/mcp/`):

- **Multi-tenant identity isolation:** Authenticated human routes bind all data, connections, and sessions to a verified OIDC `(issuer, sub)` tenant key extracted from `EdDSA` access tokens with `typ` equal to `at+jwt` (or `application/at+jwt`). `RS256` workload tokens and non-`at+jwt` tokens are rejected on human routes.
- **At-rest encryption & key separation:** Persisted state in SQLite (`mcp_tokens.db`, mode `0600`) encrypts provider refresh tokens and OAuth record payloads using AES-256-GCM with domain-separated HMAC-SHA-256 subkeys derived from `WK_MCP_MASTER_KEY` and explicit table/row Associated Data (AAD):
  - Provider refresh tokens bind `(issuer, subject, provider, account)` as AAD.
  - OAuth clients (`mcp_oauth_clients`), authorization codes (`mcp_oauth_auth_codes`), and refresh token records (`mcp_oauth_refresh_tokens`) each encrypt their record payloads using dedicated derived subkeys and row-bound AAD, while storing family IDs, expiry timestamps, and usage flags as separate columns.
  - Raw MCP refresh tokens are indexed by a SHA-256 digest (`token_hash`) and are never persisted inside encrypted row payloads.
- **Direct-token boundaries & broker token isolation:** Sensitive credential-export and account-wide session-revocation routes reject broker-issued MCP access tokens:
  - Provider token export (`POST /connections/{provider}/token` and `POST /connections/{provider}/{account}/token`) rejects broker-issued MCP tokens with HTTP `403` `insufficient_scope`.
  - Account-wide session revocation (`DELETE /oauth/sessions`) requires a direct Automagik ID token carrying `workit:write` and rejects broker-issued MCP tokens with HTTP `403` `direct_token_required`.
  - Connection listing, start, and disconnect routes (`GET /connections`, `POST /connections/{provider}/start`, `DELETE /connections/{provider}/{account}`) accept authenticated callers (direct or broker) holding the required scopes (`workit:read` / `workit:write`).
- **OAuth 2.1 & session hygiene:** Mandatory `S256` PKCE, single-use 2-minute authorization codes, 10-minute anti-replay state nonces, capacity-evicted DCR client table (`10,000` max entries), 30-day sliding refresh token families with reuse-triggered family revocation, and short-lived 5-minute (`300s`, plus `30s` clock skew) broker access JWTs verified against the authoritative live refresh family (`sid`, owner, `client_id`, and approved scope set) on each new request.
- **Strict zero-JS default browser CSP & isolated opt-in Browser Vault CSP:** All default browser pages served by `wk mcp serve` (`/`, `/privacy`, `/terms`, `/oauth/authorize`, `/oauth/callback`, `/connections/{provider}/callback`) enforce strict zero-JS `Content-Security-Policy: default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`, `Referrer-Policy: no-referrer`, and `X-Content-Type-Options: nosniff` (plus `X-Frame-Options: DENY` and `Cache-Control: no-store` on interactive consent and callback pages). Opt-in Browser Vault routes (`/vault` and `/unlock`, disabled by default via `EnableBrowserVault=false`) authorize a single pinned external bundle via an isolated CSP3 external-hash policy (`script-src 'sha384-...'`, zero inline scripts or inline handlers, `Cache-Control: no-store`).
- **Ephemeral artifact isolation:** Staged files for `workit_artifact_fetch` and `workit_docx_*` are isolated per tenant, bounded by size/count quotas, and enforced with a 30-minute access lifetime (new opens stop at expiry or immediately on account disconnect/invalidation). Physical file removal on disk is asynchronous and deferred while active readers finish, runs periodically via background reaping, and disk-backed servers sweep their marked artifact directory on restart.

### Current Trust Boundary

In the current live hosted deployment (`https://workit.automagik.si`), the Workit server holds the master key (`WK_MCP_MASTER_KEY`) used with AES-256-GCM to encrypt and decrypt stored workspace refresh tokens while an account remains linked, pending staged rollout of sealed custody modes. Organizations requiring direct control over encryption keys, logs, backups, or data residency can self-host the Apache-2.0 binary or OCI container.

Optional sealed custody, Browser Vault, and delegated lease controls are wired as opt-in `wk mcp serve` CLI flags and `WK_MCP_*` environment variables (all disabled by default; zero-value `CustodyPolicy` selects shared custody, with fail-closed startup validation on dependencies and URLs):
- **Custody policy (`--custody-default-mode` / `WK_MCP_CUSTODY_DEFAULT_MODE`, `--custody-sealed-only` / `WK_MCP_CUSTODY_SEALED_ONLY`, `--custody-environment` / `WK_MCP_CUSTODY_ENVIRONMENT`):** Selects the default custody mode (`shared`, `client`, or `vault`; defaults to `shared`, or `client` when `--custody-sealed-only` is set) and optionally disables all shared-custody reads and writes.
- **Tier 1A client-held sealed grants (`--enable-client-custody` / `WK_MCP_ENABLE_CLIENT_CUSTODY`):** Post-quantum hybrid HPKE (`MLKEM768-X25519 + HKDF-SHA384 + AES-256-GCM`) sealed grant custody where clients hold the sealed blob rather than persisting plaintext provider refresh tokens on the server (requires `WK_MCP_GUEST_SIGNER_KEY` and `WK_MCP_GUEST_SIGNER_ID`, plus optional `WK_MCP_GUEST_TRUST_KEYS`).
- **Tier 1B Browser WebAuthn Passkey-PRF Vault (`--enable-browser-vault` / `WK_MCP_ENABLE_BROWSER_VAULT`, `--vault-rp-id` / `WK_MCP_VAULT_RP_ID`, `--upstream-passkey-lookup-url` / `WK_MCP_UPSTREAM_PASSKEY_LOOKUP_URL`, `--upstream-passkey-counter-url` / `WK_MCP_UPSTREAM_PASSKEY_COUNTER_URL`):** Opt-in browser vault (`/vault`, `/unlock`) wrapping credentials with WebAuthn Passkey-PRF derived keys (requires guest signer configuration and `WK_MCP_WORKIT_CLIENT_SECRET`).
- **Tier 2 RAM-only delegated leases (`--enable-delegated-leases` / `WK_MCP_ENABLE_DELEGATED_LEASES`, `--enable-delegated-lease-writes` / `WK_MCP_ENABLE_DELEGATED_LEASE_WRITES`):** Time-bounded, single-account, in-memory delegated leases (`/leases/v1/*`) with explicit user approval (requires `--enable-browser-vault` and guest signer configuration), plus opt-in gated single-write approvals for the compiled 10-op Google Workspace write catalog (requires `--enable-delegated-leases` and non-read-only mode).

## Self-Service Revocation

- **Disconnect a workspace account:** `DELETE /connections/{provider}/{account}` or `wk auth connections disconnect <provider> <account>` deletes the stored workspace refresh token from SQLite and immediately invalidates linked ephemeral artifacts (stopping new opens; physical file removal on disk completes asynchronously once active readers finish). Revoking access in Google Account or Microsoft Account settings withdraws upstream provider authorization, but does not itself delete Workit's stored copy.
- **Revoke all MCP OAuth sessions:** `DELETE /oauth/sessions` or `wk auth sessions revoke` (requires a direct Automagik ID token with `workit:write`) revokes all active MCP refresh token families for your tenant. Once revocation commits, Workit rejects new requests using those broker sessions. Work already accepted may finish. Normal broker access JWTs remain bounded to 5 minutes (`300s`, plus `30s` clock skew); revoking MCP sessions does not revoke direct Automagik ID tokens or upstream provider grants.

## Local Security Verification (Blue-Team Mutation Suite)

Workit ships with an automated 29-test Blue-Team security mutation suite (`internal/mcp/security_mutations_test.go`) covering cross-tenant AAD substitution, refresh-token transplantation, cross-tenant session revocation isolation, broker-token isolation, `RS256`/non-`at+jwt` rejection, loopback redirect validation, replay/reuse across restarts, fail-closed error handling, raw refresh-token non-persistence, post-quantum hybrid HPKE (`internal/grantseal`), custody boundaries, Tier 1A client custody, Browser Passkey-PRF Vault isolation and lifecycle, and Tier 2 delegated leases & gated single-write approvals.

Run it locally against your checkout:

```bash
go test -race -shuffle=on -run '^TestSecurityMutation' ./internal/mcp
```
