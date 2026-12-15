# `@automagik/workit-dsh`

Visual DSH 0.3 client plugin for [Workit by Automagik](https://workit.automagik.si) — bringing live Office document preview, tracked-change DOCX diffs, dry-run write approvals, and rich Google Workspace & Microsoft 365 tool cards to [Automagik](https://automagik.si).

## How It Works with Automagik

Automagik ships a built-in Workit connector (`Settings > Apps`, `https://workit.automagik.si/mcp`, OAuth 2.1 via Automagik ID). Installing `@automagik/workit-dsh` enhances Workit tool calls inside DSH 0.3 without reinventing any document viewer:

- **Native Live Document Preview (`sidebar-documentpreview`)**: When Workit mirrors a `.docx`, `.xlsx`, `.pptx`, or `.pdf` file into `.workit/docs/`, the plugin opens it through `omni.openWorkspaceFile(sessionId, relPath)` so DSH 0.3's built-in document preview renders and auto-refreshes live on changes.
- **Document Preview Header Actions**: Adds contextual **Upload back to Drive** and **Open in Google Docs** buttons in the `sidebar.right.tab.document.actions` slot exclusively for validated `.workit/docs/` files.
- **Rich Tool Cards (`omni.toolCards`)**:
  - **Tracked-Change DOCX Diffs**: Inline `- old` / `+ new` redline previews, author and change counts, artifact IDs, and 1-click **Open Live Preview** for `workit_docx_track_replace`, `workit_docx_inspect`, `workit_artifact_fetch`, `workit_artifact_download`, `workit_artifact_upload`, and `drive_download`.
  - **Dry-Run Write Approvals (`asks: true`)**: Structured preview and interactive approve/cancel actions for `workit_apply`, `gmail_send`, `gmail_draft_create`, `calendar_create_event`, `calendar_update_event`, and `calendar_delete_event` with clear `dry_run`, `executed`, `uncertain`, and `failed` badges.
  - **Mail Threads & Search**: Compact subject, sender, date, unread badge, snippet, and pagination views for `gmail_search`, `gmail_read`, `gmail_get`, `m365_mail_search`, `m365_mail_read`, `m365_outlook_search`, and `m365_outlook_get`.
  - **Calendar Timeline**: Chronological schedule rows with time ranges, locations, validated `https:` meeting links, attendee counts, and status badges for `calendar_list_events`, `m365_calendar_events`, and `m365_calendar_freebusy`.
  - **Drive & OneDrive File Browser + Catalog Reads**: File type badges (`DOCX`, `XLSX`, `PPTX`, `PDF`, `Folder`), modified timestamps, safe external links, preview triggers, and `workit_read` summaries.
  - **Connection & OAuth Status**: Provider health, read-only vs read-write mode badges, scope diagnostics, and validated `https:` authorization links for `workit_connection_status`, `workit_connect_provider`, `workit_doctor`, and `workit_disconnect_provider`.

## Security & Runtime Boundaries

- **Zero runtime npm dependencies**: `react`, `react-dom`, `@deepseek-ai/dsh-client-ui-primitives`, and `@automagik/bots-dsh/client` are external host modules.
- **Strict URL and path validation**: External links accept validated `https://` URLs only (rejecting `javascript:`, `data:`, and non-HTTPS schemes) with `rel="noopener noreferrer"`; workspace paths are restricted to normalized `.workit/docs/` files with traversal and `.meta/` segments rejected.
- **No raw HTML injection**: Built strictly with `React.createElement` (no `dangerouslySetInnerHTML`, no `eval`, no web storage).
- **Clean lifecycle**: Every registration runs inside `ctx.effect(...)` so unloading the plugin disposes all cards, slots, and in-memory metadata.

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
