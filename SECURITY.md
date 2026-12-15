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
- **At-rest encryption & key separation:** Persisted state in SQLite (`mcp_tokens.db`, mode `0600`) encrypts provider refresh tokens and OAuth metadata using AES-256-GCM with domain-separated HMAC-SHA-256 subkeys derived from `WK_MCP_MASTER_KEY` and explicit table/row Associated Data (AAD):
  - Provider refresh tokens bind `(issuer, subject, provider, account)` as AAD.
  - OAuth clients (`mcp_oauth_clients`), authorization codes (`mcp_oauth_auth_codes`), and refresh token records (`mcp_oauth_refresh_tokens`) each use dedicated derived subkeys and row-bound AAD.
  - Raw MCP refresh tokens are indexed by SHA-256 hash (`token_hash`) and are never persisted inside encrypted row payloads.
- **Execution-only broker token isolation:** Broker-issued MCP access tokens are restricted to MCP tool execution:
  - `POST /connections/{provider}/token` (and `POST /connections/{provider}/{account}/token`) requires a direct Automagik ID token and rejects broker-issued MCP tokens with `403 insufficient_scope`.
  - `DELETE /oauth/sessions` requires a direct Automagik ID token carrying `workit:write` and rejects broker-issued MCP tokens with `403 direct_token_required`.
- **OAuth 2.1 & session hygiene:** Mandatory `S256` PKCE, single-use 2-minute authorization codes, 10-minute anti-replay state nonces, capacity-evicted DCR client table (`10,000` max entries), 30-day sliding refresh token families with reuse-triggered family revocation, and short-lived 5-minute (`300s`, plus `30s` clock skew) broker access JWTs.
- **Strict zero-JS browser CSP:** All browser pages served by `wk mcp serve` enforce `Content-Security-Policy: default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`, `Referrer-Policy: no-referrer`, and `X-Content-Type-Options: nosniff` (plus `X-Frame-Options: DENY` and `Cache-Control: no-store` on interactive consent and callback pages).
- **Ephemeral artifact isolation:** Staged files for `workit_artifact_fetch` and `workit_docx_*` are isolated per tenant, bounded by size/count quotas, retained for up to 30 minutes, purged immediately on account disconnect, and cleared on server shutdown or restart.

### Current Trust Boundary

In the current hosted architecture, the Workit server holds the master key (`WK_MCP_MASTER_KEY`) required to decrypt stored workspace refresh tokens while an account remains linked. Organizations requiring direct control over encryption keys, logs, backups, or data residency can self-host the Apache-2.0 binary or OCI container. Independent client / Passkey-PRF key custody is a planned future phase and is not yet implemented.

## Self-Service Revocation

- **Disconnect a workspace account:** `DELETE /connections/{provider}/{account}` or `wk auth connections disconnect <provider> <account>` immediately deletes the stored workspace refresh token and purges linked ephemeral artifacts.
- **Revoke all MCP OAuth sessions:** `DELETE /oauth/sessions` or `wk auth sessions revoke` (requires a direct Automagik ID token with `workit:write`) immediately revokes all active MCP refresh token families for your tenant; previously issued 5-minute broker access JWTs expire within 5 minutes (up to 330 seconds including clock skew).

## Local Security Verification (Blue-Team Mutation Suite)

Workit ships with an automated Blue-Team security mutation test suite (`internal/mcp/security_mutations_test.go`) covering cross-tenant AAD substitution, refresh-token transplantation, cross-tenant session revocation isolation, broker-token isolation, `RS256`/non-`at+jwt` rejection, loopback redirect validation, replay/reuse across restarts, fail-closed error handling, and raw refresh-token non-persistence.

Run it locally against your checkout:

```bash
go test -race -shuffle=on -run '^TestSecurityMutation' ./internal/mcp
```
