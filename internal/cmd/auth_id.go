package cmd

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/automagik-si/workit/internal/automagikid"
	"github.com/automagik-si/workit/internal/outfmt"
	"github.com/automagik-si/workit/internal/secrets"
	"github.com/automagik-si/workit/internal/ui"
)

const defaultIDScopesCSV = "openid,profile,offline_access,workit:read,workit:write"

var (
	idOpenBrowser    func(context.Context, string) error
	idHTTPClient     *http.Client
	idDevicePollUnit time.Duration
)

type AuthIDLoginCmd struct {
	DeviceCode bool          `name:"device-code" help:"Use RFC 8628 device code flow instead of loopback browser auth"`
	Issuer     string        `name:"issuer" help:"Automagik ID OIDC issuer URL" default:"https://id.automagik.si/api/auth"`
	ClientID   string        `name:"client-id" help:"OAuth client ID" default:"workit-cli"`
	Resource   string        `name:"resource" help:"RFC 8707 resource URI" default:"https://workit.automagik.si"`
	Scopes     string        `name:"scopes" help:"Comma-separated OAuth scopes" default:"openid,profile,offline_access,workit:read,workit:write"`
	NoBrowser  bool          `name:"no-browser" help:"Do not open browser automatically in loopback mode"`
	Timeout    time.Duration `name:"timeout" help:"Authentication timeout" default:"5m"`
}

func (c *AuthIDLoginCmd) Run(ctx context.Context, flags *RootFlags) error {
	u := ui.FromContext(ctx)

	issuer := strings.TrimSpace(c.Issuer)
	if issuer == "" {
		issuer = automagikid.DefaultIssuer
	}

	clientID := strings.TrimSpace(c.ClientID)
	if clientID == "" {
		clientID = automagikid.DefaultCLIClientID
	}

	resource := strings.TrimSpace(c.Resource)
	if resource == "" {
		resource = automagikid.DefaultResourceURL
	}

	scopesCSV := strings.TrimSpace(c.Scopes)
	if scopesCSV == "" {
		scopesCSV = defaultIDScopesCSV
	}

	scopes := splitCommaList(scopesCSV)

	if dryRunErr := dryRunExit(ctx, flags, "auth.id-login", map[string]any{
		"device_code": c.DeviceCode,
		"issuer":      issuer,
		"client_id":   clientID,
		"resource":    resource,
		"scopes":      scopes,
		"no_browser":  c.NoBrowser,
	}); dryRunErr != nil {
		return dryRunErr
	}

	if setupErr := secrets.SetupKeyringIfNeeded(os.Stderr); setupErr != nil {
		fmt.Fprintf(os.Stderr, "Warning: keyring auto-setup failed: %v\n", setupErr)
	}

	if keychainErr := ensureKeychainAccessIfNeeded(); keychainErr != nil {
		return fmt.Errorf("keychain access: %w", keychainErr)
	}

	client := automagikid.NewCLIAuthClient()

	var (
		res automagikid.LoginResult
		err error
	)

	if c.DeviceCode {
		res, err = client.LoginDeviceCode(ctx, automagikid.DeviceLoginConfig{
			Issuer:       issuer,
			ClientID:     clientID,
			Resource:     resource,
			Scopes:       scopes,
			Timeout:      c.Timeout,
			PollUnit:     idDevicePollUnit,
			HTTPClient:   idHTTPClient,
			PromptWriter: os.Stderr,
		})
	} else {
		openFn := idOpenBrowser
		if c.NoBrowser {
			openFn = func(context.Context, string) error { return nil }
		}

		res, err = client.LoginLoopback(ctx, automagikid.LoopbackConfig{
			Issuer:       issuer,
			ClientID:     clientID,
			Resource:     resource,
			Scopes:       scopes,
			Timeout:      c.Timeout,
			HTTPClient:   idHTTPClient,
			OpenBrowser:  openFn,
			PromptWriter: os.Stderr,
		})
	}
	if err != nil {
		return err
	}

	store, err := openSecretsStore()
	if err != nil {
		return err
	}

	accountKey, err := automagikid.SaveSession(store, res)
	if err != nil {
		return err
	}

	u.Err().Println("Next, run 'wk auth connect google' or 'wk auth connect m365'.")
	expiresAt := ""
	if !res.ExpiresAt.IsZero() {
		expiresAt = res.ExpiresAt.UTC().Format(time.RFC3339)
	}

	if outfmt.IsJSON(ctx) {
		return outfmt.WriteJSON(ctx, os.Stdout, map[string]any{
			"stored":     true,
			"account":    accountKey,
			"issuer":     res.Issuer,
			"client_id":  res.ClientID,
			"resource":   res.Resource,
			"subject":    res.Subject,
			"email":      res.Email,
			"name":       res.Name,
			"scopes":     res.Scopes,
			"expires_at": expiresAt,
		})
	}

	kvs := []resultKV{
		kv("stored", true),
		kv("account", accountKey),
		kv("issuer", res.Issuer),
		kv("client_id", res.ClientID),
		kv("resource", res.Resource),
		kv("subject", res.Subject),
	}
	if res.Email != "" {
		kvs = append(kvs, kv("email", res.Email))
	}
	if len(res.Scopes) > 0 {
		kvs = append(kvs, kv("scopes", strings.Join(res.Scopes, ",")))
	}
	if expiresAt != "" {
		kvs = append(kvs, kv("expires_at", expiresAt))
	}

	return writeResult(ctx, u, kvs...)
}

type AuthIDStatusCmd struct {
	Subject string `name:"subject" help:"Filter by subject or email"`
}

type redactedIDSession struct {
	Account         string   `json:"account"`
	Issuer          string   `json:"issuer"`
	ClientID        string   `json:"client_id"`
	Resource        string   `json:"resource,omitempty"`
	Subject         string   `json:"subject"`
	Email           string   `json:"email,omitempty"`
	Name            string   `json:"name,omitempty"`
	Scopes          []string `json:"scopes,omitempty"`
	TokenType       string   `json:"token_type,omitempty"`
	HasAccessToken  bool     `json:"has_access_token"`
	HasRefreshToken bool     `json:"has_refresh_token"`
	HasIDToken      bool     `json:"has_id_token"`
	ExpiresAt       string   `json:"expires_at,omitempty"`
	UpdatedAt       string   `json:"updated_at,omitempty"`
}

func redactIDSession(s automagikid.StoredSession) redactedIDSession {
	account := strings.TrimSpace(s.Email)
	if account == "" {
		account = strings.TrimSpace(s.Subject)
	}

	expiresAt := ""
	if !s.ExpiresAt.IsZero() {
		expiresAt = s.ExpiresAt.UTC().Format(time.RFC3339)
	}

	updatedAt := ""
	if !s.UpdatedAt.IsZero() {
		updatedAt = s.UpdatedAt.UTC().Format(time.RFC3339)
	}

	return redactedIDSession{
		Account:         account,
		Issuer:          s.Issuer,
		ClientID:        s.ClientID,
		Resource:        s.Resource,
		Subject:         s.Subject,
		Email:           s.Email,
		Name:            s.Name,
		Scopes:          append([]string(nil), s.Scopes...),
		TokenType:       s.TokenType,
		HasAccessToken:  strings.TrimSpace(s.AccessToken) != "",
		HasRefreshToken: strings.TrimSpace(s.RefreshToken) != "",
		HasIDToken:      strings.TrimSpace(s.IDToken) != "",
		ExpiresAt:       expiresAt,
		UpdatedAt:       updatedAt,
	}
}

func (c *AuthIDStatusCmd) Run(ctx context.Context, _ *RootFlags) error {
	u := ui.FromContext(ctx)

	store, err := openSecretsStore()
	if err != nil {
		return err
	}

	var sessions []automagikid.StoredSession
	if target := strings.TrimSpace(c.Subject); target != "" {
		sess, getErr := automagikid.GetSession(store, target)
		if getErr != nil {
			return getErr
		}
		sessions = []automagikid.StoredSession{sess}
	} else {
		sessions, err = automagikid.ListSessions(store)
		if err != nil {
			return err
		}
	}

	redacted := make([]redactedIDSession, 0, len(sessions))
	for _, s := range sessions {
		redacted = append(redacted, redactIDSession(s))
	}

	if outfmt.IsJSON(ctx) {
		return outfmt.WriteJSON(ctx, os.Stdout, map[string]any{
			"sessions": redacted,
			"count":    len(redacted),
		})
	}

	if len(redacted) == 0 {
		u.Err().Println("No Automagik ID sessions stored")
		return nil
	}

	w, done := tableWriter(ctx)
	defer done()
	_, _ = fmt.Fprintln(w, "ACCOUNT\tSUBJECT\tEMAIL\tISSUER\tCLIENT_ID\tRESOURCE\tEXPIRES_AT\tHAS_REFRESH")
	for _, s := range redacted {
		_, _ = fmt.Fprintf(
			w,
			"%s\t%s\t%s\t%s\t%s\t%s\t%s\t%t\n",
			s.Account,
			s.Subject,
			s.Email,
			s.Issuer,
			s.ClientID,
			s.Resource,
			s.ExpiresAt,
			s.HasRefreshToken,
		)
	}

	return nil
}

type AuthIDLogoutCmd struct {
	Subject string `name:"subject" help:"Subject or email of stored Automagik ID session to remove"`
	All     bool   `name:"all" help:"Remove all stored Automagik ID sessions"`
}

func (c *AuthIDLogoutCmd) Run(ctx context.Context, flags *RootFlags) error {
	u := ui.FromContext(ctx)
	subject := strings.TrimSpace(c.Subject)

	if c.All && subject != "" {
		return usage("cannot combine --all with --subject")
	}
	if !c.All && subject == "" {
		return usage("specify --subject or --all")
	}

	action := fmt.Sprintf("remove Automagik ID session for %s", subject)
	if c.All {
		action = "remove all stored Automagik ID sessions"
	}
	if err := confirmDestructive(ctx, flags, action); err != nil {
		return err
	}

	store, err := openSecretsStore()
	if err != nil {
		return err
	}

	if c.All {
		deleted, delErr := automagikid.DeleteAllSessions(store)
		if delErr != nil {
			return delErr
		}
		return writeResult(ctx, u,
			kv("deleted", deleted > 0),
			kv("deleted_count", deleted),
			kv("all", true),
		)
	}

	if err := automagikid.DeleteSession(store, subject); err != nil {
		return err
	}

	return writeResult(ctx, u,
		kv("deleted", true),
		kv("subject", subject),
	)
}
