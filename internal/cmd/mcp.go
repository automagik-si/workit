package cmd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/automagik-si/workit/internal/config"
	"github.com/automagik-si/workit/internal/mcp"
	"github.com/automagik-si/workit/internal/ui"
)

const defaultMCPUpstreamClientID = "workit-mcp"

type MCPCmd struct {
	Serve MCPServeCmd `cmd:"" name:"serve" help:"Start the cloud-native Streamable HTTP MCP server"`
}

type MCPServeCmd struct {
	Addr                 string `name:"addr" env:"WK_MCP_ADDR" help:"HTTP listen address" default:":8080"`
	ResourceURL          string `name:"resource-url" env:"WK_MCP_RESOURCE_URL" help:"Canonical public MCP resource URL" default:"https://workit.automagik.si"`
	BaseURL              string `name:"base-url" env:"WK_MCP_BASE_URL" help:"Public base URL for OAuth endpoints and metadata (defaults to --resource-url)"`
	Issuer               string `name:"issuer" env:"WK_MCP_ISSUER" help:"Upstream Automagik ID OIDC issuer URL" default:"https://id.automagik.si/api/auth"`
	DBPath               string `name:"db-path" env:"WK_MCP_DB_PATH" help:"SQLite token store path (default: <config_dir>/mcp_tokens.db)"`
	AllowedOrigins       string `name:"allowed-origins" env:"WK_MCP_ALLOWED_ORIGINS" help:"Comma-separated allowed browser Origin URLs"`
	AppName              string `name:"app-name" env:"WK_MCP_APP_NAME" help:"Application name shown on verification and legal pages" default:"Workit MCP"`
	SupportEmail         string `name:"support-email" env:"WK_MCP_SUPPORT_EMAIL" help:"Support email shown on verification and legal pages" default:"support@automagik.dev"`
	OperatorName         string `name:"operator-name" env:"WK_MCP_OPERATOR_NAME" help:"Operator name shown on verification and legal pages" default:"Automagik"`
	UpstreamClientID     string `name:"upstream-client-id" env:"WK_MCP_WORKIT_CLIENT_ID" help:"Upstream Automagik ID OAuth client ID" default:"workit-mcp"`
	UpstreamClientSecret string `name:"upstream-client-secret" env:"WK_MCP_WORKIT_CLIENT_SECRET" help:"Upstream Automagik ID OAuth client secret"`

	onListen func(net.Addr)
}

func (c *MCPServeCmd) buildConfig(flags *RootFlags) (mcp.Config, string, error) {
	masterKeyRaw := strings.TrimSpace(os.Getenv("WK_MCP_MASTER_KEY"))
	masterKey, err := mcp.ParseMasterKey(masterKeyRaw)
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
	upstreamClientSecret := mcpFirstNonEmpty(c.UpstreamClientSecret, os.Getenv("WK_MCP_WORKIT_CLIENT_SECRET"))
	allowedOriginsRaw := mcpFirstNonEmpty(c.AllowedOrigins, os.Getenv("WK_MCP_ALLOWED_ORIGINS"))

	dbPath := mcpFirstNonEmpty(c.DBPath, os.Getenv("WK_MCP_DB_PATH"))
	if dbPath == "" {
		dir, dirErr := config.EnsureDir()
		if dirErr != nil {
			return mcp.Config{}, "", fmt.Errorf("resolve config dir for mcp token store: %w", dirErr)
		}
		dbPath = filepath.Join(dir, "mcp_tokens.db")
	} else {
		expanded, expErr := config.ExpandPath(dbPath)
		if expErr != nil {
			return mcp.Config{}, "", fmt.Errorf("expand db-path: %w", expErr)
		}
		dbPath = expanded
		if mkErr := os.MkdirAll(filepath.Dir(dbPath), 0o700); mkErr != nil {
			return mcp.Config{}, "", fmt.Errorf("ensure db-path dir: %w", mkErr)
		}
	}

	readOnly := flags != nil && flags.ReadOnly

	cfg := mcp.Config{
		Addr:                 addr,
		BaseURL:              baseURL,
		ResourceURL:          resourceURL,
		UpstreamIssuer:       issuer,
		UpstreamClientID:     upstreamClientID,
		UpstreamClientSecret: upstreamClientSecret,
		GoogleClientID:       strings.TrimSpace(os.Getenv("WK_CLIENT_ID")),
		GoogleClientSecret:   strings.TrimSpace(os.Getenv("WK_CLIENT_SECRET")),
		M365ClientID:         strings.TrimSpace(os.Getenv("WK_M365_CLIENT_ID")),
		M365TenantID:         strings.TrimSpace(os.Getenv("WK_M365_TENANT_ID")),
		MasterKey:            masterKey,
		AllowedOrigins:       splitCommaList(allowedOriginsRaw),
		ReadOnly:             readOnly,
		AppName:              appName,
		SupportEmail:         supportEmail,
		OperatorName:         operatorName,
	}

	return cfg, dbPath, nil
}

func (c *MCPServeCmd) Run(ctx context.Context, flags *RootFlags) error {
	u := ui.FromContext(ctx)

	cfg, dbPath, err := c.buildConfig(flags)
	if err != nil {
		return err
	}

	if dryRunErr := dryRunExit(ctx, flags, "mcp.serve", map[string]any{
		"addr":               cfg.Addr,
		"base_url":           cfg.BaseURL,
		"resource_url":       cfg.ResourceURL,
		"issuer":             cfg.UpstreamIssuer,
		"db_path":            dbPath,
		"read_only":          cfg.ReadOnly,
		"allowed_origins":    cfg.AllowedOrigins,
		"app_name":           cfg.AppName,
		"support_email":      cfg.SupportEmail,
		"operator_name":      cfg.OperatorName,
		"upstream_client_id": cfg.UpstreamClientID,
	}); dryRunErr != nil {
		return dryRunErr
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

func mcpFirstNonEmpty(values ...string) string {
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
