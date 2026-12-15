package cmd

import (
	"context"
	"strings"

	"github.com/automagik-si/workit/internal/ui"
)

const revokedSessionsNote = "All MCP refresh sessions were revoked; any active short-lived 5-minute access tokens expire within ~5 minutes."

type AuthSessionsCmd struct {
	Revoke AuthSessionsRevokeCmd `cmd:"" name:"revoke" help:"Revoke all active MCP OAuth refresh sessions (existing 5-minute access tokens expire within ~5 minutes)"`
}

type AuthSessionsRevokeCmd struct {
	Server string `name:"server" help:"Workit origin (defaults to the Automagik ID resource)"`
}

func (c *AuthSessionsRevokeCmd) Run(ctx context.Context, flags *RootFlags) error {
	if err := dryRunExit(ctx, flags, "auth.sessions.revoke", map[string]string{
		"server": strings.TrimSpace(c.Server),
	}); err != nil {
		return err
	}

	client, err := openConnectionClient(ctx, c.Server)
	if err != nil {
		return err
	}

	if err := client.RevokeOAuthSessions(ctx); err != nil {
		return err
	}

	return writeResult(
		ctx,
		ui.FromContext(ctx),
		kv("revoked", true),
		kv("server", client.Server()),
		kv("note", revokedSessionsNote),
	)
}
