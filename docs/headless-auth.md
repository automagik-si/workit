# Headless Authentication

Sign in with Automagik ID at `id.automagik.si`, then connect Google Workspace
through `workit.automagik.si`. This flow requires no Google Cloud project or
local OAuth client. The former shared relay at `auth.automagik.dev` is retired.

```bash
wk auth id-login --device-code
wk auth connect google --no-browser
wk auth connections
```

Open the verification link on a device with a browser and enter the device code
if prompted. Then open the connection link and grant Google Workspace access.
`wk auth connect` waits up to five minutes for consent. Set `--timeout` to change
that limit or use `--no-wait` to return after creating the link.

For scripts that need the connection link as JSON, use
`wk --json auth connect google --no-browser --no-wait`. Use
`wk auth connections` to check the connected account after consent.

## Optional BYO Google OAuth

Register your own OAuth client with `wk auth credentials set credentials.json`.
Use `wk auth add user@example.com --no-relay` for local loopback authorization.
For a remote terminal, add `--manual` to paste the browser's loopback redirect URL,
or use `--remote` to split the flow into two commands. Google also offers device
authorization for TV and Limited-Input OAuth clients via `wk auth add --device-code`.
See the [BYO setup and remote flow](auth.md).

### Use a self-hosted callback server

Configure a Google Web OAuth client that allows the server's HTTPS callback URI.
Provide the callback server when starting and, if polling separately, when
retrieving the token.

```bash
wk auth add user@example.com --headless --callback-server https://relay.example.com

# Emit the consent link and state without polling.
wk auth add user@example.com --headless --no-poll --json --callback-server https://relay.example.com
wk auth poll STATE --callback-server https://relay.example.com
```

The CLI resolves the server URL from `--callback-server`, `WK_CALLBACK_SERVER`,
`config.callback_server`, then an optional build-time `DefaultCallbackServer`
set via `-ldflags`. For `wk auth manage --print-url`, use the environment, config,
or build-time setting. The JSON output includes `auth_url`, `state`, `poll_url`,
and `expires_in`.

The relay handles the refresh token before the CLI retrieves it. Use a server
you operate and protect the callback and poll endpoints with HTTPS.

### Troubleshoot relay authorization

- **Callback server URL required.** Use Automagik ID for cloud authorization or
  supply your own server with `--callback-server`.
- **Relay unavailable.** Use the cloud flow above or use `--no-relay` with your
  own Google OAuth client.
- **Timeout waiting for token.** Start a new flow and increase `--poll-timeout`
  if the user needs more time to complete consent.
- **Token has already been retrieved.** Start a new flow. Each relay token can be
  retrieved once.
- **Authorized as a different account.** Select the email address passed to
  `wk auth add` when granting consent.
