# wk setup and authentication

## Quick Start (no GCP setup needed)

Sign in through `id.automagik.si` and connect Google Workspace through
`workit.automagik.si`. This flow requires no Google Cloud project or local
OAuth client. The former shared relay at `auth.automagik.dev` is retired.

Install:
```bash
# Linux amd64
curl -sSL https://github.com/automagik-si/workit/releases/latest/download/workit_linux_amd64.tar.gz | tar xz -C ~/.local/bin
# macOS arm64
curl -sSL https://github.com/automagik-si/workit/releases/latest/download/workit_darwin_arm64.tar.gz | tar xz -C ~/.local/bin
```

Check: `wk version` and `wk auth status`

---

## Auth flows by environment

### Agent / automation / headless server (recommended)
```bash
wk auth id-login --device-code
wk auth connect google --no-browser
```

Open each link in a browser and complete the sign-in or consent prompt. The CLI
waits for completion.

### Scripted connection
```bash
wk --json auth connect google --no-browser --no-wait
wk auth connections
```

After signing in with Automagik ID, use this form to return the consent link as
JSON and check the connection after the user grants consent.

### Desktop / laptop
```bash
wk auth id-login
wk auth connect google
```

**Linux headless keyring:** auto-configured. No manual setup or `source` needed after v2.260303.2+.

---

## 1) Inspect auth state
```bash
wk auth status          # overall state + keyring backend
wk auth connections     # cloud-connected accounts
wk auth list            # locally stored accounts
wk auth services        # services enabled per account
```

## 2) Add / remove accounts
```bash
wk auth connect google
wk auth connections disconnect google user@example.com
```

## 3) Multi-account
```bash
wk auth connections
wk -a user@company.com drive ls            # per-command account
wk auth alias set work user@company.com
wk auth alias list
wk auth alias unset work
```

## 4) Token management
```bash
wk auth tokens list
wk auth tokens export <key> --out token.json   # sensitive
wk auth tokens import <path>                    # sensitive
wk auth tokens delete <key>
```

## 5) OAuth client credentials (BYO GCP)
```bash
wk auth credentials list
wk auth credentials set credentials.json
wk auth add user@example.com --no-relay
wk --client <name> gmail search 'in:inbox'
```

For a self-hosted callback server and a Google Web OAuth client configured for
its callback URI, use `wk auth add user@example.com --headless --callback-server https://relay.example.com`.
For local BYO authorization from a remote terminal, use `--manual` or `--remote`.

## 6) Keyring backend
```bash
wk auth keyring           # show current backend
wk auth keyring <backend> # set backend (secret-service, keychain, file, etc.)
wk auth status            # verify
```

## 7) Service account (Workspace domain-wide delegation)
```bash
wk auth service-account set --key /path/key.json impersonate@company.com
wk auth service-account status
wk auth service-account unset
```

## 8) Recommended pattern in agents
1. Run `wk auth connections` to check for a cloud-connected Google account.
2. If needed, run `wk auth id-login --device-code` and share the verification link and code with the user.
3. Run `wk auth connect google --no-browser` and share the consent link. Confirm the account with `wk auth connections`.
4. Read operations: add `--read-only`
5. Write operations: `--dry-run` first, then without after confirmation
