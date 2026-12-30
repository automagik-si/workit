# CLAUDE.md

Non-obvious project constraints and CI invariants for `automagik-si/workit`.

- **Branch & release:** Default and release branch is `dev` (not `main`). Pushes to `dev` trigger auto-release calver tags (`v2.YYMMDD.N`) and GHCR OCI builds.
- **Brand & legacy:** Workit is a product of Automagik (Namastex Labs), not a standalone brand. The legacy shared relay at `auth.automagik.dev` is retired and removed.
- **Full CI gate:** Run `make ci` (`fmt-check`, `lint` diffed against `origin/dev`, `test`, `deadcode` against `.deadcode-baseline.txt`, `race`, `coverage`). GitHub runs these Go checks as separate steps, plus the container build, a secret scan and the version check.
- **Committed JS bundles:** Browser vault (`internal/mcp/ui/assets/vault.js`) and DSH plugin (`plugins/workit-dsh/client.js`) are deterministic committed bundles. Remove `node_modules` before committing and run both offline suites:
  - `node --test internal/mcp/ui/vault/shell_test.mjs internal/mcp/ui/vault/vault.test.mjs`
  - `node --test plugins/workit-dsh/test/*.test.mjs`
- **CLI command changes:** Update `internal/cmd/readonly_classification_test.go` whenever adding or changing CLI commands.
- **Version-locked manifests:** Keep `serverCardVersion` (`internal/mcp/geo.go`) synced with `server.json`, `plugins/workit/{plugin,openclaw.plugin,package}.json`, and `.claude-plugin/{plugin,marketplace}.json`.
- **Public repo hygiene:** Never commit secrets, OAuth client JSONs, private hostnames, personal paths, or internal tenant names. Keep relative Markdown links valid across `README.md`, `INSTALL.md`, `SECURITY.md`, and `docs/`.
