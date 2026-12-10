package config

// Build-time injected defaults via -ldflags.
// Example:
//
//	go build -ldflags "\
//	  -X 'github.com/automagik-si/workit/internal/config.DefaultClientID=...' \
//	  -X 'github.com/automagik-si/workit/internal/config.DefaultClientSecret=...' \
//	  -X 'github.com/automagik-si/workit/internal/config.DefaultCallbackServer=https://custom.example.com'"
var (
	DefaultClientID     string
	DefaultClientSecret string

	// DefaultM365ClientID and DefaultM365TenantID are optional Microsoft 365 OAuth defaults
	// injected into internal builds so non-technical users can log in with a browser.
	DefaultM365ClientID string
	DefaultM365TenantID string

	// DefaultCallbackServer is an optional OAuth relay for custom builds.
	// Override at build time via: -ldflags "-X github.com/automagik-si/workit/internal/config.DefaultCallbackServer=https://custom.example.com"
	DefaultCallbackServer = ""
)
