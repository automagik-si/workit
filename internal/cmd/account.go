package cmd

import (
	"context"
	"errors"
	"os"
	"strings"

	"github.com/automagik-si/workit/internal/automagikid"
	"github.com/automagik-si/workit/internal/cloudconn"
	"github.com/automagik-si/workit/internal/config"
	"github.com/automagik-si/workit/internal/msauth"
	"github.com/automagik-si/workit/internal/secrets"
)

var openSecretsStoreForAccount = secrets.OpenDefault

func requireAccount(flags *RootFlags) (string, error) {
	client := config.DefaultClientName
	var err error
	if flags != nil {
		client, err = config.NormalizeClientNameOrDefault(flags.Client)
	}
	if err != nil {
		return "", err
	}
	var flagAccount string
	if flags != nil {
		flagAccount = flags.Account
	}
	if v := strings.TrimSpace(flagAccount); v != "" {
		if resolved, ok, err := resolveAccountAlias(v); err != nil {
			return "", err
		} else if ok {
			return resolved, nil
		}
		if shouldAutoSelectAccount(v) {
			v = ""
		}
		if v != "" {
			return v, nil
		}
	}
	if v := strings.TrimSpace(os.Getenv("WK_ACCOUNT")); v != "" {
		if resolved, ok, err := resolveAccountAlias(v); err != nil {
			return "", err
		} else if ok {
			return resolved, nil
		}
		if shouldAutoSelectAccount(v) {
			v = ""
		}
		if v != "" {
			return v, nil
		}
	}

	if store, err := openSecretsStoreForAccount(); err == nil {
		if defaultEmail, err := store.GetDefaultAccount(client); err == nil {
			defaultEmail = strings.TrimSpace(defaultEmail)
			if defaultEmail != "" {
				return defaultEmail, nil
			}
		}
		if toks, err := store.ListTokens(); err == nil {
			filtered := make([]secrets.Token, 0, len(toks))
			var oauthAccounts []string
			for _, tok := range toks {
				if strings.TrimSpace(tok.Email) == "" || tok.Client == automagikid.ClientName || tok.Client == msauth.ClientName {
					continue
				}
				oauthAccounts = append(oauthAccounts, strings.TrimSpace(tok.Email))
				if tok.Client == client {
					filtered = append(filtered, tok)
				}
			}
			if len(filtered) == 1 {
				if v := strings.TrimSpace(filtered[0].Email); v != "" {
					return v, nil
				}
			}
			if len(filtered) == 0 && len(oauthAccounts) == 1 {
				return oauthAccounts[0], nil
			}
			if len(oauthAccounts) != 0 {
				return "", usage("multiple local accounts. Specify --account or WK_ACCOUNT")
			}
		}
		if email, err := cloudconn.ResolveAccount(context.Background(), store, cloudconn.Google); !errors.Is(err, automagikid.ErrNoSession) {
			return email, err
		}
	}

	return "", usage("missing --account (or set WK_ACCOUNT, or store exactly one token)")
}

func resolveAccountAlias(value string) (string, bool, error) {
	value = strings.TrimSpace(value)
	if value == "" || strings.Contains(value, "@") || shouldAutoSelectAccount(value) {
		return "", false, nil
	}
	return config.ResolveAccountAlias(value)
}

func shouldAutoSelectAccount(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "auto", "default":
		return true
	default:
		return false
	}
}
