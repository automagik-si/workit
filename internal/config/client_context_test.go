package config

import (
	"context"
	"path/filepath"
	"testing"
)

func TestWithClientAndOverrideFromContext(t *testing.T) {
	t.Parallel()

	if got := ClientOverrideFromContext(nil); got != "" { //nolint:staticcheck // testing nil context handling
		t.Fatalf("expected empty override for nil context, got %q", got)
	}

	if got := ClientOverrideFromContext(context.Background()); got != "" {
		t.Fatalf("expected empty override for empty context, got %q", got)
	}

	ctx := WithClient(context.Background(), "   ")
	if got := ClientOverrideFromContext(ctx); got != "" {
		t.Fatalf("expected empty override for blank client, got %q", got)
	}

	ctx = WithClient(context.Background(), " work ")
	if got := ClientOverrideFromContext(ctx); got != "work" {
		t.Fatalf("ClientOverrideFromContext = %q, want %q", got, "work")
	}
}

func TestResolveClientAndResolveClientWithOverride(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg-config"))

	cfg := File{
		AccountClients: map[string]string{
			"alice@example.com": "org",
		},
		ClientDomains: map[string]string{
			"example.com": "domainclient",
		},
	}
	if err := WriteConfig(cfg); err != nil {
		t.Fatalf("WriteConfig: %v", err)
	}

	got, err := ResolveClient(context.Background(), "alice@example.com")
	if err != nil {
		t.Fatalf("ResolveClient: %v", err)
	}

	if got != "org" {
		t.Fatalf("ResolveClient = %q, want %q", got, "org")
	}

	ctx := WithClient(context.Background(), "Custom")

	got, err = ResolveClient(ctx, "alice@example.com")
	if err != nil {
		t.Fatalf("ResolveClient with override: %v", err)
	}

	if got != "custom" {
		t.Fatalf("ResolveClient with override = %q, want %q", got, "custom")
	}

	got, err = ResolveClientWithOverride("bob@example.com", "")
	if err != nil {
		t.Fatalf("ResolveClientWithOverride: %v", err)
	}

	if got != "domainclient" {
		t.Fatalf("ResolveClientWithOverride = %q, want %q", got, "domainclient")
	}

	got, err = ResolveClientWithOverride("bob@example.com", "Override")
	if err != nil {
		t.Fatalf("ResolveClientWithOverride explicit: %v", err)
	}

	if got != "override" {
		t.Fatalf("ResolveClientWithOverride explicit = %q, want %q", got, "override")
	}
}
