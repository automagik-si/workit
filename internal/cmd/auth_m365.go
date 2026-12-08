package cmd

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/automagik-si/workit/internal/msauth"
	"github.com/automagik-si/workit/internal/outfmt"
	"github.com/automagik-si/workit/internal/secrets"
	"github.com/automagik-si/workit/internal/ui"
)

const (
	m365ProviderName = "microsoft_graph"
	m365ServiceName  = "m365"
)

var (
	authorizeM365DeviceCode    = msauth.AuthorizeDeviceCode
	m365ManualAuthURLWithState = msauth.ManualAuthURLWithState
	m365ExchangeManualRedirect = msauth.ExchangeManualRedirect
)

type m365AuthURLResponse struct {
	Provider  string `json:"provider"`
	AuthURL   string `json:"auth_url"`
	State     string `json:"state"`
	ExpiresIn int    `json:"expires_in"`
}

type m365DryRunPreview struct {
	Email    string   `json:"email"`
	Provider string   `json:"provider"`
	Services []string `json:"services"`
	Scopes   []string `json:"scopes"`
	Readonly bool     `json:"readonly"`
	Mode     string   `json:"mode,omitempty"`
	Step     int      `json:"step,omitempty"`
}

func m365DryRunRequest(email string, mode string, step int, readonly bool) m365DryRunPreview {
	return m365DryRunPreview{
		Email:    strings.TrimSpace(email),
		Provider: m365ProviderName,
		Services: []string{m365ServiceName},
		Scopes:   msauth.PilotAllowedScopes(),
		Readonly: readonly,
		Mode:     mode,
		Step:     step,
	}
}

func isM365ServicesCSV(value string) bool {
	parts := strings.Split(value, ",")
	if len(parts) == 0 {
		return false
	}
	for _, part := range parts {
		if strings.ToLower(strings.TrimSpace(part)) != m365ServiceName {
			return false
		}
	}
	return true
}

func (c *AuthAddCmd) runM365(ctx context.Context, flags *RootFlags, u *ui.UI) error {
	if !c.Readonly {
		return usage("m365 auth requires explicit --readonly")
	}
	if strings.TrimSpace(c.AuthCode) != "" {
		return usage("m365 auth does not accept raw --auth-code; use browser OAuth or --remote")
	}
	if c.Step != 0 && c.Step != 1 && c.Step != 2 {
		return usage("step must be 1 or 2")
	}
	if c.Step != 0 && !c.Remote {
		return usage("--step requires --remote")
	}

	authURL := strings.TrimSpace(c.AuthURL)
	isRemote := c.Remote || c.Step != 0 || authURL != ""

	if c.Headless || c.DeviceCode {
		if isRemote || c.Manual {
			return usage("cannot combine --headless or --device-code with manual/remote auth flags")
		}
		if c.Headless && c.DeviceCode {
			return usage("cannot combine --headless with --device-code")
		}
		if c.NoPoll || strings.TrimSpace(c.CallbackServer) != "" {
			return usage("m365 headless/device-code auth uses device-code flow; --no-poll and --callback-server are not supported")
		}
		if dryRunErr := dryRunExit(ctx, flags, "auth.add.m365", m365DryRunRequest(c.Email, "device_code", 0, c.Readonly)); dryRunErr != nil {
			return dryRunErr
		}
		if keychainErr := ensureKeychainAccessIfNeeded(); keychainErr != nil {
			return fmt.Errorf("keychain access: %w", keychainErr)
		}
		result, err := authorizeM365DeviceCode(ctx, msauth.DeviceAuthorizeOptions{
			ExpectedEmail: strings.TrimSpace(c.Email),
			Readonly:      c.Readonly,
			ForceConsent:  c.ForceConsent,
			Timeout:       c.Timeout,
			PromptWriter:  os.Stderr,
		})
		if err != nil {
			return err
		}
		if normalizeEmail(result.Email) != normalizeEmail(c.Email) {
			return fmt.Errorf("authorized as %s, expected %s", result.Email, c.Email)
		}
		return storeM365Token(ctx, u, result.Email, result.RefreshToken)
	}

	if c.NoPoll || strings.TrimSpace(c.CallbackServer) != "" {
		return usage("m365 auth uses browser OAuth or --headless device-code; --no-poll and --callback-server are not supported")
	}

	if isRemote {
		return c.runM365Remote(ctx, flags, u, authURL)
	}

	if c.Manual {
		return usage("m365 manual auth requires --remote --step 1 / --step 2 --auth-url <redirect-url>")
	}

	if dryRunErr := dryRunExit(ctx, flags, "auth.add.m365", m365DryRunRequest(c.Email, "", 0, c.Readonly)); dryRunErr != nil {
		return dryRunErr
	}
	if keychainErr := ensureKeychainAccessIfNeeded(); keychainErr != nil {
		return fmt.Errorf("keychain access: %w", keychainErr)
	}
	result, err := authorizeM365(ctx, msauth.AuthorizeOptions{
		ExpectedEmail: strings.TrimSpace(c.Email),
		Readonly:      c.Readonly,
		ForceConsent:  c.ForceConsent,
		Timeout:       c.Timeout,
	})
	if err != nil {
		return err
	}
	if normalizeEmail(result.Email) != normalizeEmail(c.Email) {
		return fmt.Errorf("authorized as %s, expected %s", result.Email, c.Email)
	}
	return storeM365Token(ctx, u, result.Email, result.RefreshToken)
}

func (c *AuthAddCmd) runM365Remote(ctx context.Context, flags *RootFlags, u *ui.UI, authURL string) error {
	step := c.Step
	if step == 0 {
		if authURL != "" {
			step = 2
		} else {
			step = 1
		}
	}

	switch step {
	case 1:
		if authURL != "" {
			return usage("remote step 1 does not accept --auth-url")
		}
		if dryRunErr := dryRunExit(ctx, flags, "auth.add.m365", m365DryRunRequest(c.Email, "remote", 1, c.Readonly)); dryRunErr != nil {
			return dryRunErr
		}
		result, err := m365ManualAuthURLWithState(ctx, msauth.ManualAuthURLOptions{
			Readonly:     c.Readonly,
			ForceConsent: c.ForceConsent,
		})
		if err != nil {
			return err
		}
		if outfmt.IsJSON(ctx) {
			return outfmt.WriteJSON(ctx, os.Stdout, m365AuthURLResponse{
				Provider:  m365ProviderName,
				AuthURL:   result.URL,
				State:     result.State,
				ExpiresIn: result.ExpiresIn,
			})
		}
		u.Out().Printf("auth_url\t%s", result.URL)
		u.Out().Printf("state\t%s", result.State)
		u.Out().Printf("expires_in\t%d", result.ExpiresIn)
		u.Err().Println("Run again with --remote --step 2 --auth-url <redirect-url>")
		return nil
	case 2:
		if authURL == "" {
			return usage("remote step 2 requires --auth-url")
		}
		if dryRunErr := dryRunExit(ctx, flags, "auth.add.m365", m365DryRunRequest(c.Email, "remote", 2, c.Readonly)); dryRunErr != nil {
			return dryRunErr
		}
		if keychainErr := ensureKeychainAccessIfNeeded(); keychainErr != nil {
			return fmt.Errorf("keychain access: %w", keychainErr)
		}
		result, err := m365ExchangeManualRedirect(ctx, msauth.ExchangeManualRedirectOptions{
			AuthURL:       authURL,
			ExpectedEmail: strings.TrimSpace(c.Email),
			Readonly:      c.Readonly,
		})
		if err != nil {
			return err
		}
		if normalizeEmail(result.Email) != normalizeEmail(c.Email) {
			return fmt.Errorf("authorized as %s, expected %s", result.Email, c.Email)
		}
		return storeM365Token(ctx, u, result.Email, result.RefreshToken)
	default:
		return usage("step must be 1 or 2")
	}
}

func (c *AuthManageCmd) runM365(ctx context.Context) error {
	if !outfmt.IsJSON(ctx) && !c.PrintURL {
		return usage("m365 auth manage requires --print-url")
	}

	result, err := m365ManualAuthURL(ctx, msauth.ManualAuthURLOptions{Readonly: true, ForceConsent: c.ForceConsent})
	if err != nil {
		return err
	}
	if outfmt.IsJSON(ctx) || c.PrintURL {
		return outfmt.WriteJSON(ctx, os.Stdout, m365AuthURLResponse{
			Provider:  m365ProviderName,
			AuthURL:   result.URL,
			State:     result.State,
			ExpiresIn: result.ExpiresIn,
		})
	}
	return nil
}

func storeM365Token(ctx context.Context, u *ui.UI, email string, refreshToken string) error {
	store, err := openSecretsStore()
	if err != nil {
		return err
	}
	serviceNames := []string{m365ServiceName}
	scopes := append([]string(nil), msauth.PilotAllowedScopes()...)
	sort.Strings(scopes)
	if err := store.MergeToken(msauth.ClientName, email, secrets.Token{
		Client:       msauth.ClientName,
		Email:        email,
		Services:     serviceNames,
		Scopes:       scopes,
		RefreshToken: refreshToken,
	}); err != nil {
		return err
	}
	return writeResult(ctx, u,
		kv("stored", true),
		kv("provider", m365ProviderName),
		kv("email", email),
		kv("services", serviceNames),
		kv("client", msauth.ClientName),
	)
}
