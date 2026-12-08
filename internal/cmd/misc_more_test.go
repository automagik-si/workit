package cmd

import (
	"context"
	"strings"
	"testing"

	"github.com/automagik-dev/workit/internal/outfmt"
)

func TestCompletionCmdRun(t *testing.T) {
	out := captureStdout(t, func() {
		cmd := &CompletionCmd{Shell: "bash"}
		if err := cmd.Run(context.Background()); err != nil {
			t.Fatalf("Run: %v", err)
		}
	})
	if !strings.Contains(out, "__complete") {
		t.Fatalf("expected __complete in output: %q", out)
	}
}

func TestVersionStringVariantsMore(t *testing.T) {
	origVersion := version
	origBranch := branch
	origCommit := commit
	origDate := date
	t.Cleanup(func() {
		version = origVersion
		branch = origBranch
		commit = origCommit
		date = origDate
	})

	version = "1.2.3"
	branch = ""
	commit = ""
	date = ""
	if got := VersionString(); got != "Workit 1.2.3" {
		t.Fatalf("unexpected version: %q", got)
	}

	branch = "feature/x"
	if got := VersionString(); !strings.Contains(got, "feature/x") {
		t.Fatalf("expected branch in version, got %q", got)
	}

	commit = "abc"
	if got := VersionString(); !strings.Contains(got, "abc") {
		t.Fatalf("expected commit in version, got %q", got)
	}

	date = "2026-01-09"
	if got := VersionString(); !strings.Contains(got, "2026-01-09") {
		t.Fatalf("expected date in version, got %q", got)
	}
}

func TestVersionCmdJSON(t *testing.T) {
	origVersion := version
	origBranch := branch
	origCommit := commit
	origDate := date
	t.Cleanup(func() {
		version = origVersion
		branch = origBranch
		commit = origCommit
		date = origDate
	})

	version = "1.2.3"
	branch = "dev"
	commit = "abc"
	date = "2026-01-09"

	out := captureStdout(t, func() {
		ctx := outfmt.WithMode(context.Background(), outfmt.Mode{JSON: true})
		if err := (&VersionCmd{}).Run(ctx); err != nil {
			t.Fatalf("Run: %v", err)
		}
	})
	if !strings.Contains(out, "\"version\"") || !strings.Contains(out, "\"branch\"") || !strings.Contains(out, "\"commit\"") {
		t.Fatalf("unexpected json output: %q", out)
	}
}

func TestVersionCmdText(t *testing.T) {
	out := captureStdout(t, func() {
		ctx := outfmt.WithMode(context.Background(), outfmt.Mode{})
		if err := (&VersionCmd{}).Run(ctx); err != nil {
			t.Fatalf("Run: %v", err)
		}
	})
	if strings.TrimSpace(out) == "" {
		t.Fatalf("expected version output")
	}
}
