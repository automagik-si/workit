# CLAUDE.md

Guidance for contributors and coding agents working in `automagik-si/workit`.

## Product & Brand

- **Workit** is a product of **Automagik** (Namastex Labs, <https://automagik.si>), not a standalone brand.
- Ships from one Go module (`github.com/automagik-si/workit`, `v2.261211+`) as both:
  - The native Go CLI (`wk`) for Google Workspace (18+ services), Microsoft 365 (read-only pilot), and offline DOCX editing.
  - The Streamable HTTP MCP server (`wk mcp serve`, hosted at `https://workit.automagik.si/mcp`, multi-arch OCI image `ghcr.io/automagik-si/workit`).
- Authentication uses **Automagik ID** (`https://id.automagik.si`, issuer `https://id.automagik.si/api/auth`) with zero GCP setup (`wk auth id-login` + `wk auth connect google` / `m365`), plus optional BYO local credentials (`wk auth credentials` + `--no-relay`).
- The legacy shared relay at `auth.automagik.dev` is retired and removed from the repository.
- Canonical legal policies: <https://automagik.si/privacy/> and <https://automagik.si/terms/>.

## Branch & Release Model

- Default and release branch: `dev`.
- Pushes to `dev` trigger `.github/workflows/auto-release.yml` (calver tags `v2.YYMMDD.N`), `.github/workflows/oci.yml` (GHCR multi-arch image), `.github/workflows/version.yml`, `.github/workflows/ci.yml`, and `.github/workflows/secrets-scan.yml`.
- Lint diffs default to `LINT_NEW_FROM ?= origin/dev` in `Makefile`.

## Repository Layout

- `cmd/wk/` — CLI entrypoint (`main.go`).
- `internal/cmd/` — Kong CLI commands, flags, read-only classification, `wk mcp serve`, and `wk auth` flows.
- `internal/mcp/` — Streamable HTTP MCP 2025-03-26+ server, OAuth 2.1 AS/broker (RFC 9728 / RFC 8414 / RFC 7591 / CIMD), dual bearer validator, encrypted SQLite token store, provider connections, and browser UI.
- `internal/automagikid/` — Automagik ID OIDC/PKCE/device-code client and `EdDSA` `at+jwt` verifier.
- `internal/googleapi/`, `internal/googleauth/` — Google Workspace clients and local OAuth helpers.
- `internal/msauth/`, `internal/msgraph/` — Microsoft 365 OAuth helpers and read-only pilot Graph client (Outlook mail & calendar).
- `internal/docx/`, `internal/sync/`, `internal/config/`, `internal/secrets/` — Local DOCX editing, Drive sync, JSON5 config, and keyring backends.
- `plugins/workit/` — Agent plugin and 29 skill files.
- `docs/` — User and operator documentation (`auth.md`, `apps-id-contract.md`, `google-oauth-verification.md`, `commands.md`, `agent.md`, `development.md`, `RELEASING.md`).

## Build, Test & Verification

Requires Go 1.25+ (see `go.mod`) and GNU Make.

```bash
make build       # Build ./bin/wk
make test        # go test ./...
make fmt-check   # goimports + gofumpt clean diff check
make lint        # golangci-lint against origin/dev
make deadcode    # Verify deadcode baseline (.deadcode-baseline.txt)
make race        # go test -race ./...
make coverage    # Coverage gate (COVERAGE_MIN=70)
make ci          # Full local verification gate
```

## Guardrails

- Never commit secrets, OAuth client JSON files, private hostnames, personal paths, or internal tenant names.
- Never add hardcoded OAuth client secrets to source files.
- Keep `internal/cmd/readonly_classification_test.go` updated whenever adding or changing CLI commands.
- Keep documentation links relative and valid across `README.md`, `INSTALL.md`, and `docs/`.
