package cmd

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/alecthomas/kong"

	"github.com/automagik-si/workit/internal/config"
	"github.com/automagik-si/workit/internal/mcp"
	"github.com/automagik-si/workit/internal/ui"
)

const (
	defaultMCPUpstreamClientID = "workit-mcp"
	// defaultMCPSecretsDir is where a self-hosted runtime mounts one file per secret.
	defaultMCPSecretsDir = "/run/arca-secrets"
	// maxMCPSecretFileBytes bounds how much of a secret file is ever read.
	maxMCPSecretFileBytes = 64 << 10

	artifactDirSourceFlag      = "flag"
	artifactDirSourceEnv       = "env"
	artifactDirSourceDBSibling = "db-sibling"
	artifactDirSourceTemp      = "temp"
)

// Names of the server secrets. Each one is both a file name inside the secrets
// directory and the environment variable used when that file does not exist.
//
//nolint:gosec // These are secret names, never secret values.
const (
	mcpEnvMasterKey            = "WK_MCP_MASTER_KEY"
	mcpEnvUpstreamClientSecret = "WK_MCP_WORKIT_CLIENT_SECRET"
	mcpEnvGoogleClientID       = "WK_CLIENT_ID"
	mcpEnvGoogleClientSecret   = "WK_CLIENT_SECRET"
	mcpEnvM365ClientID         = "WK_M365_CLIENT_ID"
	mcpEnvM365TenantID         = "WK_M365_TENANT_ID"
	mcpEnvGuestSignerKey       = "WK_MCP_GUEST_SIGNER_KEY"
	mcpEnvGuestSignerID        = "WK_MCP_GUEST_SIGNER_ID"
	mcpEnvGuestTrustKeys       = "WK_MCP_GUEST_TRUST_KEYS"
)

var (
	errMCPSecretTooLarge   = errors.New("secret file exceeds 64 KiB limit")
	errMCPSecretNotRegular = errors.New("secret path is not a regular file")
	errMCPSymlinkLoop      = errors.New("too many levels of symbolic links")
	errMCPAmbiguousPath    = errors.New("cannot resolve parent traversal across missing path component")
)

type MCPCmd struct {
	Serve MCPServeCmd `cmd:"" name:"serve" help:"Start the cloud-native Streamable HTTP MCP server"`
}

type decimalByteSize int64

func (d *decimalByteSize) UnmarshalText(text []byte) error {
	v, err := parseArtifactMaxTotalBytes(string(text))
	if err != nil {
		return err
	}

	*d = decimalByteSize(v)

	return nil
}

func (d *decimalByteSize) Decode(ctx *kong.DecodeContext) error {
	var raw string
	if err := ctx.Scan.PopValueInto("bytes", &raw); err != nil {
		return err
	}

	return d.UnmarshalText([]byte(raw))
}

func parseArtifactMaxTotalBytes(raw string) (int64, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, nil
	}

	v, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("must be a base-10 integer (got %q): %w", raw, err)
	}

	return v, nil
}

type MCPServeCmd struct {
	Addr                       string          `name:"addr" env:"WK_MCP_ADDR" help:"HTTP listen address" default:":8080"`
	ResourceURL                string          `name:"resource-url" env:"WK_MCP_RESOURCE_URL" help:"Canonical public MCP resource URL" default:"https://workit.automagik.si"`
	BaseURL                    string          `name:"base-url" env:"WK_MCP_BASE_URL" help:"Public base URL for OAuth endpoints and metadata (defaults to --resource-url)"`
	Issuer                     string          `name:"issuer" env:"WK_MCP_ISSUER" help:"Upstream Automagik ID OIDC issuer URL" default:"https://id.automagik.si/api/auth"`
	DBPath                     string          `name:"db-path" env:"WK_MCP_DB_PATH" help:"SQLite token store path (default: <config_dir>/mcp_tokens.db)"`
	AllowedOrigins             string          `name:"allowed-origins" env:"WK_MCP_ALLOWED_ORIGINS" help:"Comma-separated allowed browser Origin URLs"`
	AppName                    string          `name:"app-name" env:"WK_MCP_APP_NAME" help:"Application name shown on verification and legal pages" default:"Workit MCP"`
	SupportEmail               string          `name:"support-email" env:"WK_MCP_SUPPORT_EMAIL" help:"Support email shown on verification and legal pages" default:"support@automagik.dev"`
	OperatorName               string          `name:"operator-name" env:"WK_MCP_OPERATOR_NAME" help:"Operator name shown on verification and legal pages" default:"Automagik"`
	UpstreamClientID           string          `name:"upstream-client-id" env:"WK_MCP_WORKIT_CLIENT_ID" help:"Upstream Automagik ID OAuth client ID" default:"workit-mcp"`
	UpstreamClientSecret       string          `name:"upstream-client-secret" help:"Upstream Automagik ID OAuth client secret (overrides the WK_MCP_WORKIT_CLIENT_SECRET secret file and environment variable)"`
	SecretsDir                 string          `name:"secrets-dir" env:"WK_MCP_SECRETS_DIR" help:"Directory holding one file per secret, named by its key; a present file wins over the environment variable of the same name" default:"/run/arca-secrets"`
	ArtifactDir                string          `name:"artifact-dir" env:"WK_ARTIFACT_DIR" help:"Directory for ephemeral MCP artifacts (default: sibling artifacts dir of --db-path, or temp dir for in-memory DB)"`
	ArtifactMaxTotalBytes      decimalByteSize `name:"artifact-max-total-bytes" env:"WK_ARTIFACT_MAX_TOTAL_BYTES" help:"Global artifact store capacity budget in bytes across all tenants (0 uses default 96 MiB)" default:"0"`
	RequireEphemeralArtifacts  bool            `name:"require-ephemeral-artifacts" env:"WK_MCP_REQUIRE_EPHEMERAL_ARTIFACTS" help:"Require --artifact-dir/WK_ARTIFACT_DIR to be a pre-existing 0700 dedicated tmpfs mount with nodev,nosuid,noexec (Linux only)"`
	EnableClientCustody        bool            `name:"enable-client-custody" env:"WK_MCP_ENABLE_CLIENT_CUSTODY" help:"Enable Tier 1A /custody/v1/* client-custody endpoints (requires dedicated guest signer identity)"`
	CustodyEnvironment         string          `name:"custody-environment" env:"WK_MCP_CUSTODY_ENVIRONMENT" help:"Environment label bound into sealed client grants" default:"production"`
	CustodyDefaultMode         string          `name:"custody-default-mode" env:"WK_MCP_CUSTODY_DEFAULT_MODE" help:"Default credential custody mode (shared, client, or vault; defaults to shared, or client when --custody-sealed-only is set)"`
	CustodySealedOnly          bool            `name:"custody-sealed-only" env:"WK_MCP_CUSTODY_SEALED_ONLY" help:"Disable shared custody reads and writes; require sealed client or vault custody"`
	EnableBrowserVault         bool            `name:"enable-browser-vault" env:"WK_MCP_ENABLE_BROWSER_VAULT" help:"Enable Tier 1B /vault and /unlock WebAuthn Passkey-PRF browser vault endpoints (requires guest signer identity and upstream client secret)"`
	EnableDelegatedLeases      bool            `name:"enable-delegated-leases" env:"WK_MCP_ENABLE_DELEGATED_LEASES" help:"Enable Tier 2 RAM-only /leases/v1/* delegated lease endpoints (requires --enable-browser-vault and guest signer identity)"`
	EnableDelegatedLeaseWrites bool            `name:"enable-delegated-lease-writes" env:"WK_MCP_ENABLE_DELEGATED_LEASE_WRITES" help:"Enable gated single-write approvals on delegated leases for the compiled Google write catalog (requires --enable-delegated-leases and non-read-only mode)"`
	VaultRPID                  string          `name:"vault-rp-id" env:"WK_MCP_VAULT_RP_ID" help:"WebAuthn Relying Party ID for Browser Vault verification (defaults to automagik.si)"`
	UpstreamPasskeyLookupURL   string          `name:"upstream-passkey-lookup-url" env:"WK_MCP_UPSTREAM_PASSKEY_LOOKUP_URL" help:"Override upstream passkey lookup endpoint URL (defaults to <issuer-origin>/api/id/passkeys/v1/lookup)"`
	UpstreamPasskeyCounterURL  string          `name:"upstream-passkey-counter-url" env:"WK_MCP_UPSTREAM_PASSKEY_COUNTER_URL" help:"Override upstream passkey counter CAS endpoint URL (defaults to <issuer-origin>/api/id/passkeys/v1/counter)"`

	parsedByKong        bool
	artifactDirFromFlag bool
	onListen            func(net.Addr)
}

func (c *MCPServeCmd) AfterApply(kctx *kong.Context) error {
	c.parsedByKong = true
	c.artifactDirFromFlag = flagProvided(kctx, "artifact-dir")
	return nil
}

func (c *MCPServeCmd) buildConfig(flags *RootFlags) (mcp.Config, string, error) {
	secretsDir, err := c.resolveSecretsDir()
	if err != nil {
		return mcp.Config{}, "", err
	}

	secrets, err := loadMCPSecrets(secretsDir)
	if err != nil {
		return mcp.Config{}, "", err
	}

	masterKey, err := mcp.ParseMasterKey(secrets[mcpEnvMasterKey])
	if err != nil {
		return mcp.Config{}, "", usagef("WK_MCP_MASTER_KEY is required and must be a 32-byte hex or base64 key: %w", err)
	}

	addr := mcpFirstNonEmpty(c.Addr, os.Getenv("WK_MCP_ADDR"), ":8080")
	resourceURL := strings.TrimRight(mcpFirstNonEmpty(c.ResourceURL, os.Getenv("WK_MCP_RESOURCE_URL"), mcp.DefaultResourceURL), "/")
	baseURL := strings.TrimRight(mcpFirstNonEmpty(c.BaseURL, os.Getenv("WK_MCP_BASE_URL"), resourceURL), "/")
	issuer := strings.TrimRight(mcpFirstNonEmpty(c.Issuer, os.Getenv("WK_MCP_ISSUER"), mcp.DefaultUpstreamIssuer), "/")
	appName := mcpFirstNonEmpty(c.AppName, os.Getenv("WK_MCP_APP_NAME"), mcp.DefaultAppName)
	supportEmail := mcpFirstNonEmpty(c.SupportEmail, os.Getenv("WK_MCP_SUPPORT_EMAIL"), mcp.DefaultSupportEmail)
	operatorName := mcpFirstNonEmpty(c.OperatorName, os.Getenv("WK_MCP_OPERATOR_NAME"), mcp.DefaultOperatorName)
	upstreamClientID := mcpFirstNonEmpty(c.UpstreamClientID, os.Getenv("WK_MCP_WORKIT_CLIENT_ID"), defaultMCPUpstreamClientID)
	// An explicit --upstream-client-secret flag wins over the secret file and the environment.
	upstreamClientSecret := mcpFirstNonEmpty(c.UpstreamClientSecret, secrets[mcpEnvUpstreamClientSecret])
	allowedOriginsRaw := mcpFirstNonEmpty(c.AllowedOrigins, os.Getenv("WK_MCP_ALLOWED_ORIGINS"))

	dbPath := mcpFirstNonEmpty(c.DBPath, os.Getenv("WK_MCP_DB_PATH"))
	if dbPath == "" {
		dir, dirErr := config.Dir()
		if dirErr != nil {
			return mcp.Config{}, "", fmt.Errorf("resolve config dir for mcp token store: %w", dirErr)
		}
		dbPath = filepath.Join(dir, "mcp_tokens.db")
	} else if !strings.HasPrefix(strings.TrimSpace(dbPath), "file:") {
		expanded, expErr := config.ExpandPath(dbPath)
		if expErr != nil {
			return mcp.Config{}, "", fmt.Errorf("expand db-path: %w", expErr)
		}
		dbPath = expanded
	}

	diskDBPath, dbInMemory, dbErr := mcp.ResolveSQLiteDBPath(dbPath)
	if dbErr != nil {
		return mcp.Config{}, "", usagef("invalid --db-path %q: %w", dbPath, dbErr)
	}

	artifactDir, _, artifactMaxTotalBytes, requireEphemeral, err := c.resolveArtifactSettings(diskDBPath, dbInMemory)
	if err != nil {
		return mcp.Config{}, "", err
	}

	if requireEphemeral && !dbInMemory && diskDBPath != "" {
		overlap, overlapErr := pathsOverlapForEphemeralDB(artifactDir, diskDBPath)
		if overlapErr != nil {
			return mcp.Config{}, "", fmt.Errorf("check artifact-dir and db-path overlap: %w", overlapErr)
		}

		if overlap {
			return mcp.Config{}, "", usagef(
				"artifact_ephemeral_required: --db-path %q must not reside inside --artifact-dir %q when --require-ephemeral-artifacts is enabled",
				diskDBPath,
				artifactDir,
			)
		}
	}

	enableClientCustody, err := resolveBoolFlagEnv(c.EnableClientCustody, c.parsedByKong, "WK_MCP_ENABLE_CLIENT_CUSTODY")
	if err != nil {
		return mcp.Config{}, "", err
	}

	custodySealedOnly, err := resolveBoolFlagEnv(c.CustodySealedOnly, c.parsedByKong, "WK_MCP_CUSTODY_SEALED_ONLY")
	if err != nil {
		return mcp.Config{}, "", err
	}

	enableBrowserVault, err := resolveBoolFlagEnv(c.EnableBrowserVault, c.parsedByKong, "WK_MCP_ENABLE_BROWSER_VAULT")
	if err != nil {
		return mcp.Config{}, "", err
	}

	enableDelegatedLeases, err := resolveBoolFlagEnv(c.EnableDelegatedLeases, c.parsedByKong, "WK_MCP_ENABLE_DELEGATED_LEASES")
	if err != nil {
		return mcp.Config{}, "", err
	}

	enableDelegatedLeaseWrites, err := resolveBoolFlagEnv(c.EnableDelegatedLeaseWrites, c.parsedByKong, "WK_MCP_ENABLE_DELEGATED_LEASE_WRITES")
	if err != nil {
		return mcp.Config{}, "", err
	}

	custodyDefaultMode := strings.ToLower(mcpFirstNonEmpty(c.CustodyDefaultMode, os.Getenv("WK_MCP_CUSTODY_DEFAULT_MODE")))
	custodyPolicy := mcp.CustodyPolicy{
		DefaultMode: mcp.CustodyMode(custodyDefaultMode),
		SealedOnly:  custodySealedOnly,
	}
	if policyErr := custodyPolicy.Validate(); policyErr != nil {
		return mcp.Config{}, "", usagef("invalid custody policy: %w", policyErr)
	}

	readOnly := flags != nil && flags.ReadOnly

	if enableDelegatedLeaseWrites && !enableDelegatedLeases {
		return mcp.Config{}, "", usage("--enable-delegated-lease-writes requires --enable-delegated-leases")
	}

	if enableDelegatedLeaseWrites && readOnly {
		return mcp.Config{}, "", usage("--enable-delegated-lease-writes cannot be combined with --read-only")
	}

	if enableDelegatedLeases && !enableBrowserVault {
		return mcp.Config{}, "", usage("--enable-delegated-leases requires --enable-browser-vault")
	}

	if custodyPolicy.SealedOnly && !enableClientCustody && !enableBrowserVault {
		return mcp.Config{}, "", usage("--custody-sealed-only requires --enable-client-custody or --enable-browser-vault")
	}

	if custodyPolicy.EffectiveDefaultMode() == mcp.CustodyClient && !enableClientCustody {
		return mcp.Config{}, "", usage(`custody default mode "client" requires --enable-client-custody`)
	}

	if custodyPolicy.EffectiveDefaultMode() == mcp.CustodyVault && !enableBrowserVault {
		return mcp.Config{}, "", usage(`custody default mode "vault" requires --enable-browser-vault`)
	}

	if enableBrowserVault && (strings.TrimSpace(upstreamClientID) == "" || strings.TrimSpace(upstreamClientSecret) == "") {
		return mcp.Config{}, "", usage("--enable-browser-vault requires --upstream-client-id and WK_MCP_WORKIT_CLIENT_SECRET")
	}

	vaultRPID := mcpFirstNonEmpty(c.VaultRPID, os.Getenv("WK_MCP_VAULT_RP_ID"))
	if rpErr := validateVaultRPID(vaultRPID); rpErr != nil {
		return mcp.Config{}, "", rpErr
	}

	upstreamPasskeyLookupURL := mcpFirstNonEmpty(c.UpstreamPasskeyLookupURL, os.Getenv("WK_MCP_UPSTREAM_PASSKEY_LOOKUP_URL"))
	if lookupErr := validateVaultUpstreamEndpointURL("--upstream-passkey-lookup-url", upstreamPasskeyLookupURL); lookupErr != nil {
		return mcp.Config{}, "", lookupErr
	}

	upstreamPasskeyCounterURL := mcpFirstNonEmpty(c.UpstreamPasskeyCounterURL, os.Getenv("WK_MCP_UPSTREAM_PASSKEY_COUNTER_URL"))
	if counterErr := validateVaultUpstreamEndpointURL("--upstream-passkey-counter-url", upstreamPasskeyCounterURL); counterErr != nil {
		return mcp.Config{}, "", counterErr
	}

	var (
		guestSignerKey ed25519.PrivateKey
		guestSignerID  []byte
		guestTrustSet  map[string]ed25519.PublicKey
	)

	if enableClientCustody || enableBrowserVault || enableDelegatedLeases {
		guestSignerKey, err = parseGuestSignerPrivateKey(secrets[mcpEnvGuestSignerKey])
		if err != nil {
			return mcp.Config{}, "", usagef("WK_MCP_GUEST_SIGNER_KEY is required when client custody, browser vault, or delegated leases are enabled: %w", err)
		}

		guestSignerID = []byte(strings.TrimSpace(secrets[mcpEnvGuestSignerID]))
		if len(guestSignerID) == 0 {
			return mcp.Config{}, "", usage("WK_MCP_GUEST_SIGNER_ID is required when client custody, browser vault, or delegated leases are enabled")
		}

		if rawTrust := strings.TrimSpace(secrets[mcpEnvGuestTrustKeys]); rawTrust != "" {
			guestTrustSet, err = parseTrustSetSpec(rawTrust)
			if err != nil {
				return mcp.Config{}, "", usagef("invalid WK_MCP_GUEST_TRUST_KEYS: %w", err)
			}
		}
	}

	cfg := mcp.Config{
		Addr:                       addr,
		BaseURL:                    baseURL,
		ResourceURL:                resourceURL,
		UpstreamIssuer:             issuer,
		UpstreamClientID:           upstreamClientID,
		UpstreamClientSecret:       upstreamClientSecret,
		GoogleClientID:             secrets[mcpEnvGoogleClientID],
		GoogleClientSecret:         secrets[mcpEnvGoogleClientSecret],
		M365ClientID:               secrets[mcpEnvM365ClientID],
		M365TenantID:               secrets[mcpEnvM365TenantID],
		MasterKey:                  masterKey,
		CustodyPolicy:              custodyPolicy,
		EnableClientCustody:        enableClientCustody,
		EnableBrowserVault:         enableBrowserVault,
		EnableDelegatedLeases:      enableDelegatedLeases,
		EnableDelegatedLeaseWrites: enableDelegatedLeaseWrites,
		VaultRPID:                  vaultRPID,
		UpstreamPasskeyLookupURL:   upstreamPasskeyLookupURL,
		UpstreamPasskeyCounterURL:  upstreamPasskeyCounterURL,
		Environment:                mcpFirstNonEmpty(c.CustodyEnvironment, os.Getenv("WK_MCP_CUSTODY_ENVIRONMENT"), "production"),
		GuestSignerKey:             guestSignerKey,
		GuestSignerID:              guestSignerID,
		GuestTrustSet:              guestTrustSet,
		AllowedOrigins:             splitCommaList(allowedOriginsRaw),
		ReadOnly:                   readOnly,
		AppName:                    appName,
		ServerVersion:              mcpServerVersion(),
		SupportEmail:               supportEmail,
		OperatorName:               operatorName,
		ArtifactDir:                artifactDir,
		ArtifactMaxTotalBytes:      artifactMaxTotalBytes,
		RequireEphemeralArtifacts:  requireEphemeral,
	}

	return cfg, dbPath, nil
}

func (c *MCPServeCmd) resolveArtifactSettings(diskDBPath string, dbInMemory bool) (string, string, int64, bool, error) {
	maxTotalBytes := int64(c.ArtifactMaxTotalBytes)
	if !c.parsedByKong && maxTotalBytes == 0 {
		if raw := strings.TrimSpace(os.Getenv("WK_ARTIFACT_MAX_TOTAL_BYTES")); raw != "" {
			parsed, err := parseArtifactMaxTotalBytes(raw)
			if err != nil {
				return "", "", 0, false, usagef("invalid WK_ARTIFACT_MAX_TOTAL_BYTES %q: %w", raw, err)
			}
			maxTotalBytes = parsed
		}
	}

	if maxTotalBytes < 0 {
		return "", "", 0, false, usagef("--artifact-max-total-bytes must be >= 0 (got %d)", maxTotalBytes)
	}

	if maxTotalBytes == 0 {
		maxTotalBytes = mcp.DefaultArtifactMaxTotalBytes
	}

	requireEphemeral, err := resolveBoolFlagEnv(c.RequireEphemeralArtifacts, c.parsedByKong, "WK_MCP_REQUIRE_EPHEMERAL_ARTIFACTS")
	if err != nil {
		return "", "", 0, false, err
	}

	flagVal := strings.TrimSpace(c.ArtifactDir)
	envVal := strings.TrimSpace(os.Getenv("WK_ARTIFACT_DIR"))

	var (
		rawDir string
		source string
	)

	if c.parsedByKong {
		switch {
		case c.artifactDirFromFlag:
			if flagVal != "" {
				rawDir = flagVal
				source = artifactDirSourceFlag
			}
		case flagVal != "":
			rawDir = flagVal
			source = artifactDirSourceEnv
		case envVal != "":
			rawDir = envVal
			source = artifactDirSourceEnv
		}
	} else {
		switch {
		case flagVal != "":
			rawDir = flagVal
			source = artifactDirSourceFlag
		case envVal != "":
			rawDir = envVal
			source = artifactDirSourceEnv
		}
	}

	if rawDir != "" {
		expanded, err := config.ExpandPath(rawDir)
		if err != nil {
			return "", "", 0, false, fmt.Errorf("expand artifact-dir: %w", err)
		}

		absDir, err := filepath.Abs(expanded)
		if err != nil {
			return "", "", 0, false, fmt.Errorf("resolve artifact-dir: %w", err)
		}

		return filepath.Clean(absDir), source, maxTotalBytes, requireEphemeral, nil
	}

	if requireEphemeral {
		return "", "", 0, false, usagef("--require-ephemeral-artifacts requires an explicit --artifact-dir or WK_ARTIFACT_DIR")
	}

	if !dbInMemory && diskDBPath != "" {
		resolvedDB, err := resolveCanonicalWithMissingTail(diskDBPath)
		if err != nil {
			return "", "", 0, false, fmt.Errorf("resolve db-path for default artifact-dir: %w", err)
		}

		return filepath.Clean(filepath.Join(filepath.Dir(resolvedDB), "artifacts")), artifactDirSourceDBSibling, maxTotalBytes, false, nil
	}

	return "", artifactDirSourceTemp, maxTotalBytes, false, nil
}

func splitRawPathSegments(p string) []string {
	var segs []string
	start := 0

	for i := 0; i < len(p); i++ {
		if p[i] == '/' || (filepath.Separator != '/' && p[i] == filepath.Separator) {
			if i > start {
				segs = append(segs, p[start:i])
			}

			start = i + 1
		}
	}

	if start < len(p) {
		segs = append(segs, p[start:])
	}

	return segs
}

func joinPathSegment(base, seg string) string {
	if base == "" {
		return seg
	}

	last := base[len(base)-1]
	if last == filepath.Separator || last == '/' {
		return base + seg
	}

	return base + string(filepath.Separator) + seg
}

func resolveCanonicalWithMissingTail(raw string) (string, error) {
	const maxSymlinkHops = 40

	var (
		cur   string
		queue []string
	)

	if filepath.IsAbs(raw) {
		vol := filepath.VolumeName(raw)
		cur = vol + string(filepath.Separator)
		queue = splitRawPathSegments(raw[len(vol):])
	} else {
		wd, err := os.Getwd()
		if err != nil {
			return "", fmt.Errorf("resolve working directory for %q: %w", raw, err)
		}

		canonWD, evalErr := filepath.EvalSymlinks(wd)
		if evalErr != nil {
			return "", fmt.Errorf("resolve working directory symlinks for %q: %w", raw, evalErr)
		}

		cur = filepath.Clean(canonWD)
		queue = splitRawPathSegments(raw)
	}

	var (
		linkHops int
		missing  bool
		curIsDir = true
	)

	for len(queue) > 0 {
		seg := queue[0]
		queue = queue[1:]

		if seg == "" {
			continue
		}

		if seg == "." {
			if !missing && !curIsDir {
				return "", fmt.Errorf("traverse non-directory %q: %w", cur, syscall.ENOTDIR)
			}

			continue
		}

		if missing {
			if seg == ".." {
				return "", fmt.Errorf("%w: %q", errMCPAmbiguousPath, raw)
			}

			cur = joinPathSegment(cur, seg)

			continue
		}

		if !curIsDir {
			return "", fmt.Errorf("traverse non-directory %q: %w", cur, syscall.ENOTDIR)
		}

		if seg == ".." {
			cur = filepath.Dir(cur)

			continue
		}

		next := joinPathSegment(cur, seg)

		info, lstatErr := os.Lstat(next)
		if lstatErr != nil {
			if errors.Is(lstatErr, fs.ErrNotExist) {
				missing = true
				cur = next

				continue
			}

			return "", fmt.Errorf("lstat %q: %w", next, lstatErr)
		}

		if info.Mode()&os.ModeSymlink != 0 {
			linkHops++
			if linkHops > maxSymlinkHops {
				return "", fmt.Errorf("resolve symlink %q: %w", next, errMCPSymlinkLoop)
			}

			target, readErr := os.Readlink(next)
			if readErr != nil {
				return "", fmt.Errorf("read symlink %q: %w", next, readErr)
			}

			var targetSegs []string
			if filepath.IsAbs(target) {
				vol := filepath.VolumeName(target)
				cur = vol + string(filepath.Separator)
				targetSegs = splitRawPathSegments(target[len(vol):])
			} else {
				targetSegs = splitRawPathSegments(target)
			}

			curIsDir = true
			queue = append(targetSegs, queue...)

			continue
		}

		cur = next
		curIsDir = info.IsDir()
	}

	return filepath.Clean(cur), nil
}

func rawParentPath(raw string) (string, bool) {
	vol := filepath.VolumeName(raw)
	rest := raw[len(vol):]

	trimmed := strings.TrimRight(rest, "/\\")
	if trimmed == "" {
		return "", false
	}

	idx := strings.LastIndexAny(trimmed, "/\\")

	var base string
	if idx < 0 {
		base = trimmed
	} else {
		base = trimmed[idx+1:]
	}

	if base == "" || base == "." || base == ".." {
		return "", false
	}

	if idx < 0 {
		if vol != "" {
			return vol + ".", true
		}

		return ".", true
	}

	if idx == 0 {
		return vol + string(filepath.Separator), true
	}

	return vol + trimmed[:idx], true
}

func pathsOverlapForEphemeralDB(artifactDir, dbDiskPath string) (bool, error) {
	canonArt, err := resolveCanonicalWithMissingTail(artifactDir)
	if err != nil {
		return false, err
	}

	canonDB, err := resolveCanonicalWithMissingTail(dbDiskPath)
	if err != nil {
		return false, err
	}

	if isSubpathOrEqual(canonArt, canonDB) || isSubpathOrEqual(canonArt, filepath.Dir(canonDB)) {
		return true, nil
	}

	if rawParent, ok := rawParentPath(dbDiskPath); ok {
		canonParent, parentErr := resolveCanonicalWithMissingTail(rawParent)
		if parentErr != nil {
			return false, parentErr
		}

		if isSubpathOrEqual(canonArt, canonParent) {
			return true, nil
		}
	}

	return false, nil
}

func isSubpathOrEqual(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}

	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func (c *MCPServeCmd) resolveSecretsDir() (string, error) {
	raw := mcpFirstNonEmpty(c.SecretsDir, os.Getenv("WK_MCP_SECRETS_DIR"), defaultMCPSecretsDir)

	expanded, err := config.ExpandPath(raw)
	if err != nil {
		return "", fmt.Errorf("expand secrets-dir: %w", err)
	}

	return expanded, nil
}

// loadMCPSecrets resolves every server secret, file first and environment second.
func loadMCPSecrets(secretsDir string) (map[string]string, error) {
	keys := []string{
		mcpEnvMasterKey,
		mcpEnvUpstreamClientSecret,
		mcpEnvGoogleClientID,
		mcpEnvGoogleClientSecret,
		mcpEnvM365ClientID,
		mcpEnvM365TenantID,
		mcpEnvGuestSignerKey,
		mcpEnvGuestSignerID,
		mcpEnvGuestTrustKeys,
	}

	out := make(map[string]string, len(keys))

	for _, key := range keys {
		val, err := readMCPSecret(secretsDir, key)
		if err != nil {
			return nil, err
		}

		out[key] = val
	}

	return out, nil
}

// readMCPSecret returns the secret stored in <secretsDir>/<key>, or the
// environment variable named key when that file does not exist. A file that
// exists is authoritative, even when empty; one that cannot be read is an
// error, never a silent fallback. Errors name the key and never its value.
func readMCPSecret(secretsDir, key string) (string, error) {
	if strings.TrimSpace(secretsDir) == "" {
		return strings.TrimSpace(os.Getenv(key)), nil
	}

	path := filepath.Join(secretsDir, key)

	// Check the path type before opening it: opening a FIFO with no writer
	// blocks, and startup must fail instead of hanging.
	pathInfo, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return strings.TrimSpace(os.Getenv(key)), nil
		}

		return "", fmt.Errorf("stat secret file for %s: %w", key, err)
	}

	if !pathInfo.Mode().IsRegular() {
		return "", fmt.Errorf("%s: %w", key, errMCPSecretNotRegular)
	}

	f, err := os.Open(path) //nolint:gosec // Operator-chosen directory, fixed key names.
	if err != nil {
		return "", fmt.Errorf("open secret file for %s: %w", key, err)
	}

	defer func() { _ = f.Close() }()

	// Check the opened descriptor too, in case the path changed after Stat.
	info, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("stat secret file for %s: %w", key, err)
	}

	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s: %w", key, errMCPSecretNotRegular)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxMCPSecretFileBytes+1))
	if err != nil {
		return "", fmt.Errorf("read secret file for %s: %w", key, err)
	}

	if len(data) > maxMCPSecretFileBytes {
		return "", fmt.Errorf("%s: %w", key, errMCPSecretTooLarge)
	}

	return strings.TrimRightFunc(string(data), unicode.IsSpace), nil
}

func (c *MCPServeCmd) Run(ctx context.Context, flags *RootFlags) error {
	u := ui.FromContext(ctx)

	cfg, dbPath, err := c.buildConfig(flags)
	if err != nil {
		return err
	}

	secretsDir, err := c.resolveSecretsDir()
	if err != nil {
		return err
	}

	diskDBPath, dbInMemory, err := mcp.ResolveSQLiteDBPath(dbPath)
	if err != nil {
		return usagef("invalid --db-path %q: %w", dbPath, err)
	}

	_, artifactDirSource, _, _, err := c.resolveArtifactSettings(diskDBPath, dbInMemory)
	if err != nil {
		return err
	}

	if dryRunErr := dryRunExit(ctx, flags, "mcp.serve", map[string]any{
		"addr":                          cfg.Addr,
		"base_url":                      cfg.BaseURL,
		"resource_url":                  cfg.ResourceURL,
		"issuer":                        cfg.UpstreamIssuer,
		"db_path":                       dbPath,
		"secrets_dir":                   secretsDir,
		"artifact_dir":                  cfg.ArtifactDir,
		"artifact_dir_source":           artifactDirSource,
		"artifact_max_total_bytes":      cfg.ArtifactMaxTotalBytes,
		"require_ephemeral_artifacts":   cfg.RequireEphemeralArtifacts,
		"read_only":                     cfg.ReadOnly,
		"allowed_origins":               cfg.AllowedOrigins,
		"app_name":                      cfg.AppName,
		"support_email":                 cfg.SupportEmail,
		"operator_name":                 cfg.OperatorName,
		"upstream_client_id":            cfg.UpstreamClientID,
		"custody_default_mode":          string(cfg.CustodyPolicy.EffectiveDefaultMode()),
		"custody_sealed_only":           cfg.CustodyPolicy.SealedOnly,
		"custody_environment":           cfg.Environment,
		"enable_client_custody":         cfg.EnableClientCustody,
		"enable_browser_vault":          cfg.EnableBrowserVault,
		"enable_delegated_leases":       cfg.EnableDelegatedLeases,
		"enable_delegated_lease_writes": cfg.EnableDelegatedLeaseWrites,
		"vault_rp_id":                   cfg.VaultRPID,
		"upstream_passkey_lookup_url":   cfg.UpstreamPasskeyLookupURL,
		"upstream_passkey_counter_url":  cfg.UpstreamPasskeyCounterURL,
	}); dryRunErr != nil {
		return dryRunErr
	}

	// Validate the required ephemeral artifact directory BEFORE creating any
	// SQLite parent directories or opening SQLite so a rejected path never
	// creates directories or touches durable database files.
	if cfg.RequireEphemeralArtifacts {
		if verifyErr := mcp.VerifyEphemeralArtifactDir(cfg.ArtifactDir, cfg.ArtifactMaxTotalBytes); verifyErr != nil {
			return fmt.Errorf("init mcp server: %w", verifyErr)
		}
	}

	if !dbInMemory && diskDBPath != "" {
		canonDB, canonErr := resolveCanonicalWithMissingTail(diskDBPath)
		if canonErr != nil {
			return fmt.Errorf("resolve db-path dir: %w", canonErr)
		}

		if mkErr := os.MkdirAll(filepath.Dir(canonDB), 0o700); mkErr != nil {
			return fmt.Errorf("ensure db-path dir: %w", mkErr)
		}
	}

	store, err := mcp.NewSQLiteTokenStore(ctx, dbPath, cfg.MasterKey)
	if err != nil {
		return fmt.Errorf("open mcp token store: %w", err)
	}
	defer func() { _ = store.Close() }()

	cfg.TokenStore = store

	srv, err := mcp.NewServer(cfg)
	if err != nil {
		return fmt.Errorf("init mcp server: %w", err)
	}
	defer func() { _ = srv.Close() }()

	sigCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	ln, err := (&net.ListenConfig{}).Listen(sigCtx, "tcp", cfg.Addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.Addr, err)
	}

	httpSrv := &http.Server{
		Addr:              ln.Addr().String(),
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	if c.onListen != nil {
		c.onListen(ln.Addr())
	}

	if u != nil {
		u.Err().Printf("Workit MCP server listening on %s (resource=%s, issuer=%s, read_only=%t)", ln.Addr().String(), cfg.ResourceURL, cfg.UpstreamIssuer, cfg.ReadOnly)
	}

	errCh := make(chan error, 1)
	go func() {
		if serveErr := httpSrv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
			return
		}
		errCh <- nil
	}()

	select {
	case serveErr := <-errCh:
		if serveErr != nil {
			return fmt.Errorf("mcp server: %w", serveErr)
		}
		return nil
	case <-sigCtx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if shutdownErr := httpSrv.Shutdown(shutdownCtx); shutdownErr != nil {
			return fmt.Errorf("shutdown mcp server: %w", shutdownErr)
		}
		if serveErr := <-errCh; serveErr != nil {
			return fmt.Errorf("mcp server: %w", serveErr)
		}
		return nil
	}
}

func mcpServerVersion() string {
	v := strings.TrimPrefix(strings.TrimSpace(version), "v")
	if v == "" || v == buildVersionDev || strings.HasSuffix(v, "-dev") {
		return ""
	}

	return v
}

func mcpFirstNonEmpty(values ...string) string {
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func resolveBoolFlagEnv(val, parsedByKong bool, envName string) (bool, error) {
	if parsedByKong || val {
		return val, nil
	}

	raw := strings.TrimSpace(os.Getenv(envName))
	if raw == "" {
		return false, nil
	}

	parsed, err := strconv.ParseBool(raw)
	if err != nil {
		return false, usagef("invalid %s %q: %w", envName, raw, err)
	}

	return parsed, nil
}

func validateVaultUpstreamEndpointURL(flagName, raw string) error {
	if raw == "" {
		return nil
	}

	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return usagef("invalid %s: must be an https URL (or loopback http URL) with a non-empty host and no userinfo or fragment", flagName)
	}

	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		host := strings.ToLower(u.Hostname())
		if host == "127.0.0.1" || host == "localhost" || host == "::1" {
			return nil
		}

		return usagef("invalid %s: http scheme is only allowed for loopback hosts (127.0.0.1, ::1, localhost)", flagName)
	default:
		return usagef("invalid %s: scheme must be https (or loopback http)", flagName)
	}
}

func validateVaultRPID(raw string) error {
	if raw == "" {
		return nil
	}

	if strings.Contains(raw, "://") || strings.ContainsAny(raw, "/\\") {
		return usagef("invalid --vault-rp-id %q: must not contain a scheme or slash", raw)
	}

	for _, r := range raw {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return usagef("invalid --vault-rp-id %q: must not contain whitespace or control characters", raw)
		}
	}

	return nil
}

func parseGuestSignerPrivateKey(raw string) (ed25519.PrivateKey, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("empty guest signer key")
	}

	if len(trimmed) == ed25519.SeedSize*2 || len(trimmed) == ed25519.PrivateKeySize*2 {
		if decoded, err := hex.DecodeString(trimmed); err == nil {
			return ed25519PrivateKeyFromBytes(decoded)
		}
	}

	var (
		decoded    []byte
		decodedAny bool
	)

	for _, decodeFn := range []func(string) ([]byte, error){
		base64.RawURLEncoding.Strict().DecodeString,
		base64.StdEncoding.DecodeString,
		hex.DecodeString,
	} {
		candidate, err := decodeFn(trimmed)
		if err != nil {
			continue
		}

		decodedAny = true
		if len(candidate) == ed25519.SeedSize || len(candidate) == ed25519.PrivateKeySize {
			return ed25519PrivateKeyFromBytes(candidate)
		}

		if len(decoded) == 0 {
			decoded = candidate
		}
	}

	if !decodedAny {
		return nil, errors.New("guest signer key must be base64url, base64, or hex encoded")
	}

	return nil, fmt.Errorf("guest signer key must be 32-byte seed or 64-byte Ed25519 private key (got %d bytes)", len(decoded))
}

func ed25519PrivateKeyFromBytes(decoded []byte) (ed25519.PrivateKey, error) {
	switch len(decoded) {
	case ed25519.SeedSize:
		if isAllZeroSeed(decoded) {
			return nil, errors.New("guest signer key seed must not be all zeros")
		}

		return ed25519.NewKeyFromSeed(decoded), nil
	case ed25519.PrivateKeySize:
		seed := decoded[:ed25519.SeedSize]
		if isAllZeroSeed(seed) {
			return nil, errors.New("guest signer key seed must not be all zeros")
		}

		derived := ed25519.NewKeyFromSeed(seed)
		defer clear(derived)

		if subtle.ConstantTimeCompare(decoded[ed25519.SeedSize:], derived[ed25519.SeedSize:]) != 1 {
			return nil, errors.New("guest signer 64-byte Ed25519 private key is internally inconsistent")
		}

		priv := make(ed25519.PrivateKey, ed25519.PrivateKeySize)
		copy(priv, decoded)

		return priv, nil
	default:
		return nil, fmt.Errorf("guest signer key must be 32-byte seed or 64-byte Ed25519 private key (got %d bytes)", len(decoded))
	}
}

func isAllZeroSeed(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}

	return acc == 0
}
