# Hosted MCP vs Local `wk` CLI

Workit ships both a hosted Streamable HTTP MCP server (`https://workit.automagik.si/mcp`) and the native `wk` CLI. Both share the same Automagik ID login (`https://id.automagik.si`) and encrypted cloud connections, so linking Google Workspace once works in both.

## When to use Hosted MCP (`https://workit.automagik.si/mcp`)

Use the hosted MCP server when an AI client needs zero-install, OAuth 2.1 access to Google Workspace:

- **8 Google Workspace services (read):** Gmail, Calendar, Drive, Docs, Sheets, Slides, Tasks, and People via the 51-op compiled `workit_read` batch tool (up to 8 reads per batch, 4 running concurrently) plus `workit_describe` for live schema and scope discovery.
- **Dedicated convenience & write tools:** `gmail_search`, `gmail_get`, `gmail_send`, `calendar_list_events`, `calendar_create_event`, `drive_list`, `drive_search`, `drive_get`, `drive_read`.
- **Staged DOCX tracked changes:** `workit_artifact_fetch`, `workit_docx_inspect`, `workit_docx_track_replace`, and `workit_artifact_upload` (creates a new Drive file; never overwrites).
- **Compact context profile (`?profile=core`):** Point clients to `https://workit.automagik.si/mcp?profile=core` when working with tighter context budgets or models that perform better with a smaller tool list. It exposes only the 4 core `workit_*` tools (`workit_connection_status`, `workit_connect_provider`, `workit_describe`, `workit_read`) instead of all dedicated service and DOCX tools, while keeping full read access across all 8 Google Workspace services via `workit_read`.

## When to use the Local `wk` CLI

Use the native `wk` binary when you need broader service coverage, mutations, local files, or automation:

- **18+ Google Workspace services:** Full read/write workflows beyond the hosted MCP set — including Slides/Docs/Sheets batch updates and deck creation, Classroom, Forms, Chat, Apps Script, Keep, Contacts, Groups, and Tasks writes.
- **Local DOCX creation & conversion:** Offline `wk docx` read, edit, create from templates/Markdown, tracked changes, comments, tables, and PDF export via LibreOffice (no cloud account required).
- **Folder sync daemon:** `wk sync start <local-path>` continuous local-to-Drive mirroring.
- **Headless CI, scripts & shell pipelines:** Deterministic `--json`, `--select`, `--read-only`, `--dry-run`, `--no-input`, `--command-tier`, and `--enable-commands`.

## Quick setup verification

- **In MCP:** Call `workit_connection_status` with `{"check": true}` for a single metadata-only health check across linked services (no user content returned). If no account is linked, call `workit_connect_provider`.
- **In CLI:** Run:
  ```bash
  wk auth id-status    # Automagik ID session
  wk auth status       # Local config and keyring backend
  wk auth connections  # Linked Google Workspace / M365 accounts
  ```
