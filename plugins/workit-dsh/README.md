# `@automagik/workit-dsh`

Visual DSH 0.3 client plugin for [Workit by Automagik](https://workit.automagik.si) — bringing rich Gmail, Calendar, Drive, Microsoft 365, DOCX tracked-change diff, and `workit_apply` dry-run preview cards, plus native DSH sidebar preview for workspace-mirrored `.workit/docs/` files in [Automagik](https://automagik.si).

## How It Works with Automagik

Automagik ships a built-in Workit connector (`Settings > Apps`, `https://workit.automagik.si/mcp`, OAuth 2.1 via Automagik ID) mounted under `mcp__workit__*`. Installing `@automagik/workit-dsh` registers visual cards for all 22 Workit MCP tools (both `mcp__workit__*` mounted names and bare aliases):

- **Native Sidebar Preview for Workspace-Mirrored `.workit/docs/` Files**: When a tool call payload or argument includes a validated workspace-relative `.workit/docs/<file>` path, the card offers an **Open Live Preview** action (and deduplicated auto-open on completion) through `omni.openWorkspaceFile(sessionId, relPath)`. Workit's remote MCP server stages artifacts on the server side (`artifact_id`); sidebar preview activates only when a workspace-mirrored `.workit/docs/` file path is present.
- **Document Preview Header Actions (`sidebar.right.tab.document.actions`)**: When DSH opens a validated `/.workit/docs/<file>` document and unambiguous verified Google Docs/Drive metadata is bound to that session and file, renders an **Open in Google Docs** link (`docs.google.com` / `drive.google.com` only). Omits actions whenever no unambiguous verified link is available.
- **Rich Tool Cards (`omni.toolCards`)**:
  - **Tracked-Change DOCX Diffs & Artifacts**: Inline `- old` / `+ new` redline previews, author and change counts, artifact IDs, Google-host-validated links, and workspace preview buttons for `workit_docx_track_replace`, `workit_docx_inspect`, `workit_artifact_fetch`, and `workit_artifact_upload`.
  - **Write Operation & Dry-Run Previews**: Structured dry-run previews for `workit_apply` (with preview-bound confirmation messaging via `actions.send(sessionId, message)` when supported by a writable session), answerable host approval controls (`allow` / `reject`) via `actions.answerApproval` only when bound to the active call and session, affirmative success verification, and fixed `Applied (Verify)` / `Uncertain` reconciliation guidance for `workit_apply`, `gmail_send`, and `calendar_create_event`.
  - **Mail Threads & Messages**: Compact subject, sender, date, unread badge, snippet, and pagination views for `gmail_search`, `gmail_get`, `m365_outlook_search`, and `m365_outlook_get`.
  - **Calendar Timeline & Availability**: Chronological schedule rows, time ranges, locations, validated `https://` meeting links, attendee counts, and Microsoft 365 free/busy intervals for `calendar_list_events`, `m365_calendar_events`, and `m365_calendar_freebusy`.
  - **Google Drive & Catalog Operations**: File type badges (`DOCX`, `XLSX`, `PPTX`, `PDF`, `Folder`), modified timestamps, safe external links, `workit_describe` operation schemas and authorization summaries, and per-operation `workit_read` `results[]` status/error/truncation summaries for `drive_list`, `drive_search`, `drive_get`, `drive_read`, `workit_read`, and `workit_describe`.
  - **Connection & OAuth Status**: Provider health checks, explicit write-scope-based `Read-Only` / `Read-Write` badges (respecting server read-only restrictions and omitting unknown access levels), and validated `https://` authorization links for `workit_connection_status` and `workit_connect_provider`.

## Security & Runtime Boundaries

- **Zero runtime npm dependencies**: `react`, `react-dom`, `@deepseek-ai/dsh-client-ui-primitives`, and `@automagik/bots-dsh/client` are external host modules.
- **Strict URL and path validation**: External links require an explicit `https://` prefix with no control characters (checked before trimming) and no embedded credentials, rendered with `target="_blank"` and `rel="noopener noreferrer"`; workspace tool paths accept strictly validated relative `.workit/docs/` paths only (rejecting absolute paths, drive prefixes, traversal, control chars, and `.meta/` segments).
- **Allowlisted rendering with zero raw fallback**: Cards never fall back to rendering unfiltered `rawText` or raw JSON error strings, and sensitive fields (`token`, `secret`, `client_secret`, `password`, `authorization`, `cookie`, `private_key`, `api_key`, etc.) are redacted from preview summaries.
- **No raw HTML injection**: Built strictly with `React.createElement` (no `dangerouslySetInnerHTML`, no `eval`, no web storage).
- **Clean lifecycle**: Every registration runs inside `ctx.effect(...)` so unloading the plugin disposes all cards, slots, auto-open history, and in-memory metadata.

## Development

```bash
# Install devDependency (esbuild) and rebuild deterministic client.js
npm ci --prefix plugins/workit-dsh
npm run --prefix plugins/workit-dsh build:client

# Verify committed client.js matches source byte-for-byte
node plugins/workit-dsh/scripts/build-client.mjs --check

# Run offline tests (requires zero node_modules)
node --test plugins/workit-dsh/test/*.test.mjs
```

## License

Apache License 2.0 — see [LICENSE](./LICENSE) and [NOTICE](./NOTICE).
