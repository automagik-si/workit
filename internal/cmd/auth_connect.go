package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/automagik-si/workit/internal/automagikid"
	"github.com/automagik-si/workit/internal/cloudconn"
	"github.com/automagik-si/workit/internal/googleauth"
	"github.com/automagik-si/workit/internal/outfmt"
	"github.com/automagik-si/workit/internal/ui"
)

var (
	connectPollInterval = 2 * time.Second
	connectOpenBrowser  = automagikid.OpenBrowser
)

type AuthConnectCmd struct {
	Provider  string        `arg:"" enum:"google,m365" help:"Workspace provider (google or m365)"`
	Services  string        `name:"services" help:"Google services: all or a comma-separated list (default: gmail,calendar,drive,docs,sheets,slides,contacts,tasks)"`
	Readonly  bool          `name:"readonly" help:"Request read-only provider scopes (always enabled for M365)"`
	Server    string        `name:"server" help:"Workit origin (defaults to the Automagik ID resource)"`
	NoBrowser bool          `name:"no-browser" help:"Print the consent link without opening a browser"`
	Timeout   time.Duration `name:"timeout" default:"5m" help:"Maximum time to complete the connection"`
	NoWait    bool          `name:"no-wait" help:"Return after creating the consent link"`
}

func (c *AuthConnectCmd) Run(ctx context.Context, flags *RootFlags) error {
	req, err := c.startRequest(flags != nil && flags.ReadOnly)
	if err != nil {
		return err
	}
	if dryRunErr := dryRunExit(ctx, flags, "auth.connect", req); dryRunErr != nil {
		return dryRunErr
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	client, err := openConnectionClient(ctx, c.Server)
	if err != nil {
		return err
	}

	before := make(map[string]time.Time)
	if !c.NoWait {
		list, listErr := client.List(ctx)
		if listErr != nil {
			return listErr
		}
		for _, conn := range list {
			if conn.Provider == c.Provider {
				before[conn.Account] = conn.UpdatedAt
			}
		}
	}
	started, err := client.Start(ctx, c.Provider, req)
	if err != nil {
		return err
	}

	u := ui.FromContext(ctx)
	if !c.NoWait || !outfmt.IsJSON(ctx) {
		u.Err().Printf("Open this URL to connect %s:\n%s", c.Provider, started.AuthURL)
	}
	if !c.NoBrowser {
		if openErr := connectOpenBrowser(ctx, started.AuthURL); openErr != nil {
			u.Err().Println("Could not open the browser. Open the authorization URL manually.")
		}
	}
	if c.NoWait {
		if outfmt.IsJSON(ctx) {
			return outfmt.WriteJSON(ctx, os.Stdout, started)
		}
		return nil
	}

	conn, err := waitForConnection(ctx, client, c.Provider, before)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("timed out waiting for %s connection. Check 'wk auth connections': %w", c.Provider, err)
		}
		return err
	}
	if outfmt.IsJSON(ctx) {
		return outfmt.WriteJSON(ctx, os.Stdout, conn)
	}
	return writeResult(ctx, u, kv("provider", conn.Provider), kv("account", conn.Account), kv("connected", true))
}

func (c *AuthConnectCmd) startRequest(readOnlyMode bool) (cloudconn.StartRequest, error) {
	readonly := c.Readonly || readOnlyMode
	if c.Provider == cloudconn.M365 {
		if services := strings.TrimSpace(c.Services); services != "" && !strings.EqualFold(services, cloudconn.M365) {
			return cloudconn.StartRequest{}, usage("M365 uses the fixed read-only mail and calendar scopes")
		}
		readonly = true
		return cloudconn.StartRequest{Readonly: &readonly}, nil
	}
	if c.Provider != cloudconn.Google {
		return cloudconn.StartRequest{}, usage("provider must be google or m365")
	}
	services := splitCommaList(strings.ToLower(c.Services))

	switch strings.Join(services, ",") {
	case "":
		services = []string{"gmail", "calendar", "drive", "docs", "sheets", "slides", "contacts", "tasks"}
	case literalAll, authServicesUser:
		all := googleauth.UserServices()
		services = make([]string, 0, len(all))
		for _, service := range all {
			services = append(services, string(service))
		}
	}

	for _, name := range services {
		if name == "drive_file" {
			if readonly {
				return cloudconn.StartRequest{}, usage("drive_file provides write access and cannot be combined with --readonly")
			}
		} else if _, err := googleauth.ParseService(name); err != nil {
			return cloudconn.StartRequest{}, fmt.Errorf("resolve Google connection services: %w", err)
		}
	}
	return cloudconn.StartRequest{Services: services, Readonly: &readonly}, nil
}

func openConnectionClient(ctx context.Context, server string) (*cloudconn.Client, error) {
	store, err := openSecretsStore()
	if err != nil {
		return nil, err
	}
	return cloudconn.New(ctx, store, server, idHTTPClient)
}

func waitForConnection(
	ctx context.Context, client *cloudconn.Client, provider string, before map[string]time.Time,
) (cloudconn.Connection, error) {
	tick := time.NewTicker(connectPollInterval)
	defer tick.Stop()

	for {
		list, err := client.List(ctx)
		if err != nil {
			return cloudconn.Connection{}, err
		}
		for _, conn := range list {
			previous, existed := before[conn.Account]
			if conn.Provider == provider && (!existed || conn.UpdatedAt.After(previous)) {
				return conn, nil
			}
		}
		select {
		case <-ctx.Done():
			return cloudconn.Connection{}, ctx.Err()
		case <-tick.C:
		}
	}
}

type AuthConnectionsCmd struct {
	List       AuthConnectionListCmd       `cmd:"" default:"withargs" help:"List connected accounts"`
	Disconnect AuthConnectionDisconnectCmd `cmd:"" help:"Disconnect a linked provider account"`
}

type AuthConnectionListCmd struct {
	Server string `name:"server" help:"Workit origin (defaults to the Automagik ID resource)"`
}

func (c *AuthConnectionListCmd) Run(ctx context.Context) error {
	client, err := openConnectionClient(ctx, c.Server)
	if err != nil {
		return err
	}
	list, err := client.List(ctx)
	if err != nil {
		return err
	}
	if outfmt.IsJSON(ctx) {
		return outfmt.WriteJSON(ctx, os.Stdout, map[string]any{"connections": list})
	}
	if len(list) == 0 {
		ui.FromContext(ctx).Err().Println("No connected accounts. Run 'wk auth connect google' or 'wk auth connect m365'.")
		return nil
	}
	w, done := tableWriter(ctx)
	defer done()
	_, _ = fmt.Fprintln(w, "PROVIDER\tACCOUNT\tSCOPES")
	for _, conn := range list {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\n", conn.Provider, conn.Account, strings.Join(conn.Scopes, ","))
	}
	return nil
}

type AuthConnectionDisconnectCmd struct {
	Provider string `arg:"" enum:"google,m365" help:"Workspace provider"`
	Account  string `arg:"" help:"Linked account email"`
	Server   string `name:"server" help:"Workit origin (defaults to the Automagik ID resource)"`
}

func (c *AuthConnectionDisconnectCmd) Run(ctx context.Context, flags *RootFlags) error {
	account := strings.TrimSpace(c.Account)
	if account == "" {
		return usage("a linked account is required")
	}
	if err := dryRunExit(ctx, flags, "auth.connections.disconnect", map[string]string{"provider": c.Provider, "account": account}); err != nil {
		return err
	}
	client, err := openConnectionClient(ctx, c.Server)
	if err != nil {
		return err
	}
	if err := client.Disconnect(ctx, c.Provider, account); err != nil {
		return err
	}
	return writeResult(ctx, ui.FromContext(ctx), kv("provider", c.Provider), kv("account", account), kv("disconnected", true))
}
