package cmd

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/automagik-si/workit/internal/automagikid"
	"github.com/automagik-si/workit/internal/cloudconn"
	"github.com/automagik-si/workit/internal/googleauth"
	"github.com/automagik-si/workit/internal/grantclient"
	"github.com/automagik-si/workit/internal/grantseal"
	"github.com/automagik-si/workit/internal/outfmt"
	"github.com/automagik-si/workit/internal/ui"
)

const (
	fieldGrantID  = "grant_id"
	fieldClientID = "client_id"
)

var (
	connectPollInterval     = 2 * time.Second
	connectOpenBrowser      = automagikid.OpenBrowser
	openGrantClientStore    = grantclient.OpenDefaultStore
	clientCustodyTrustSetFn = parseCustodyTrustKeysFromEnv
	clientCustodyApproveFn  = promptClientCustodyApproval
)

type AuthConnectCmd struct {
	Provider    string        `arg:"" enum:"google,m365" help:"Workspace provider (google or m365)"`
	Services    string        `name:"services" help:"Google services: all or a comma-separated list (default: gmail,calendar,drive,docs,sheets,slides,contacts,tasks)"`
	Readonly    bool          `name:"readonly" help:"Request read-only provider scopes (always enabled for M365)"`
	Custody     string        `name:"custody" enum:"shared,client" default:"shared" help:"Credential custody mode: shared (default) or client"`
	Environment string        `name:"environment" env:"WK_CUSTODY_ENVIRONMENT" default:"production" help:"Expected Workit environment label for client custody verification"`
	TrustKeys   string        `name:"trust-keys" env:"WK_CUSTODY_TRUST_KEYS" help:"Comma-separated guest verification keys (<signer_id_b64url>=<ed25519_pub_b64url>)"`
	Server      string        `name:"server" help:"Workit origin (defaults to the Automagik ID resource)"`
	NoBrowser   bool          `name:"no-browser" help:"Print the consent link without opening a browser"`
	Timeout     time.Duration `name:"timeout" default:"5m" help:"Maximum time to complete the connection"`
	NoWait      bool          `name:"no-wait" help:"Return after creating the consent link"`
}

func (c *AuthConnectCmd) Run(ctx context.Context, flags *RootFlags) error {
	custody := strings.ToLower(strings.TrimSpace(c.Custody))
	if custody == "" {
		custody = "shared"
	}

	req, err := c.startRequest(flags != nil && flags.ReadOnly)
	if err != nil {
		return err
	}

	if custody == grantseal.ModeClient {
		return c.runClientCustodyConnect(ctx, flags, req)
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

func (c *AuthConnectCmd) runClientCustodyConnect(ctx context.Context, flags *RootFlags, req cloudconn.StartRequest) error {
	// Refuse unattended --no-wait BEFORE consent or any server call.
	if c.NoWait {
		return usage("--no-wait is not supported with --custody=client; the client must stay online to claim, verify, persist, and acknowledge the sealed grant")
	}

	// Never leak key material or secrets in --dry-run output.
	const (
		fieldServices = "services"
		fieldReadonly = "readonly"
	)

	if dryRunErr := dryRunExit(ctx, flags, "auth.connect", map[string]any{
		"custody":     grantseal.ModeClient,
		"provider":    c.Provider,
		fieldServices: req.Services,
		fieldReadonly: req.Readonly,
	}); dryRunErr != nil {
		return dryRunErr
	}

	// Verify OS-backed keyring support BEFORE consent or any network request.
	grantStore, err := openGrantClientStore()
	if err != nil {
		return fmt.Errorf("client custody requires an OS-backed keyring: %w", err)
	}

	if readyErr := grantStore.VerifyStorageReady(); readyErr != nil {
		return fmt.Errorf("client custody requires an OS-backed keyring: %w", readyErr)
	}

	trustSet, err := clientCustodyTrustSetFn(c.TrustKeys)
	if err != nil {
		return err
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

	adapter, err := grantclient.NewAdapter(grantclient.AdapterConfig{
		Store:           grantStore,
		API:             client,
		TrustSet:        trustSet,
		Environment:     c.Environment,
		ResourceURL:     client.Resource(),
		ExpectedIssuer:  client.Issuer(),
		ExpectedSubject: client.Subject(),
		ApproveFunc:     clientCustodyApproveFn,
		PollInterval:    connectPollInterval,
	})
	if err != nil {
		return err
	}

	u := ui.FromContext(ctx)
	res, err := adapter.Enroll(ctx, grantclient.EnrollRequest{
		Provider: c.Provider,
		Services: req.Services,
		Readonly: req.Readonly,
		OnAuthorizeURL: func(authorizeURL string) error {
			u.Err().Printf("Open this URL to connect %s (client custody):\n%s", c.Provider, authorizeURL)
			if !c.NoBrowser {
				if openErr := connectOpenBrowser(ctx, authorizeURL); openErr != nil {
					u.Err().Println("Could not open the browser. Open the authorization URL manually.")
				}
			}

			return nil
		},
	})
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("timed out waiting for %s client-custody grant claim: %w", c.Provider, err)
		}

		return err
	}

	// Output sanitized non-secret metadata ONLY (zero seed, DEK, blob, or claim secret).
	if outfmt.IsJSON(ctx) {
		return outfmt.WriteJSON(ctx, os.Stdout, res)
	}

	return writeResult(
		ctx,
		u,
		kv("custody", res.Custody),
		kv("provider", res.Provider),
		kv("account", res.Account),
		kv("grant_id", res.GrantID),
		kv("generation", res.Generation),
		kv("connected", res.Connected),
	)
}

type AuthGrantsCmd struct {
	List    AuthGrantsListCmd    `cmd:"" default:"withargs" help:"List local client-held sealed grants"`
	Read    AuthGrantsReadCmd    `cmd:"" help:"Execute a verified read operation through MCP using a client-held sealed grant"`
	Recover AuthGrantsRecoverCmd `cmd:"" help:"Complete a pending replacement ACK after a server restart"`
	Delete  AuthGrantsDeleteCmd  `cmd:"" help:"Revoke a client-held sealed grant on the server and erase local storage"`
}

type AuthGrantsListCmd struct {
	Server string `name:"server" help:"Workit origin (defaults to the Automagik ID resource)"`
}

func (c *AuthGrantsListCmd) Run(ctx context.Context) error {
	grantStore, err := openGrantClientStore()
	if err != nil {
		return err
	}

	client, err := openConnectionClient(ctx, c.Server)
	if err != nil {
		return err
	}

	records, err := grantStore.ListRecords(client.Resource(), client.Issuer(), client.Subject())
	if err != nil {
		return err
	}

	type publicGrantSummary struct {
		GrantID    string    `json:"grant_id"`
		Provider   string    `json:"provider"`
		Account    string    `json:"account"`
		Generation uint64    `json:"generation"`
		ExpiresAt  time.Time `json:"expires_at"`
		PendingAck bool      `json:"pending_ack"`
	}

	summaries := make([]publicGrantSummary, 0, len(records))
	for _, rec := range records {
		summaries = append(summaries, publicGrantSummary{
			GrantID:    base64.RawURLEncoding.EncodeToString(rec.GrantID),
			Provider:   rec.Provider,
			Account:    rec.Account,
			Generation: rec.Generation,
			ExpiresAt:  time.Unix(int64(rec.ExpiresAt), 0).UTC(), //nolint:gosec // Validated positive UTC timestamp.
			PendingAck: rec.PendingAck,
		})
	}

	if outfmt.IsJSON(ctx) {
		return outfmt.WriteJSON(ctx, os.Stdout, map[string]any{"grants": summaries})
	}

	if len(summaries) == 0 {
		ui.FromContext(ctx).Err().Println("No local client-held sealed grants. Run 'wk auth connect google --custody=client --readonly'.")
		return nil
	}

	w, done := tableWriter(ctx)
	defer done()
	_, _ = fmt.Fprintln(w, "GRANT_ID\tPROVIDER\tACCOUNT\tGENERATION\tPENDING_ACK")
	for _, g := range summaries {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%t\n", g.GrantID, g.Provider, g.Account, g.Generation, g.PendingAck)
	}

	return nil
}

type AuthGrantsReadCmd struct {
	GrantID     string `arg:"" name:"grant-id" help:"Canonical base64url 16-byte grant ID"`
	Tool        string `name:"tool" default:"workit_read" help:"Allowed read-only MCP tool name"`
	Ops         string `name:"ops" required:"" help:"Comma-separated compiled read-only operation IDs"`
	ArgsJSON    string `name:"args-json" default:"{}" help:"JSON object of MCP tool arguments"`
	ClientID    string `name:"client-id" default:"workit-cli" help:"Authenticated client_id matching the direct Automagik ID token"`
	Environment string `name:"environment" env:"WK_CUSTODY_ENVIRONMENT" default:"production" help:"Expected Workit environment label"`
	TrustKeys   string `name:"trust-keys" env:"WK_CUSTODY_TRUST_KEYS" help:"Comma-separated guest verification keys (<signer_id_b64url>=<ed25519_pub_b64url>)"`
	Server      string `name:"server" help:"Workit origin (defaults to the Automagik ID resource)"`
}

func (c *AuthGrantsReadCmd) Run(ctx context.Context, flags *RootFlags) error {
	grantID, err := decodeStrictBase64URLCLI(c.GrantID, grantseal.IDSize)
	if err != nil {
		return usagef("invalid grant-id: %w", err)
	}

	ops := splitCommaList(c.Ops)
	if len(ops) == 0 {
		return usage("at least one compiled read operation is required in --ops")
	}

	var toolArgs map[string]any
	if unmarshalErr := json.Unmarshal([]byte(c.ArgsJSON), &toolArgs); unmarshalErr != nil {
		return usagef("invalid --args-json: %w", unmarshalErr)
	}

	if dryRunErr := dryRunExit(ctx, flags, "auth.grants.read", map[string]any{
		fieldGrantID: c.GrantID,
		"tool":       c.Tool,
		"ops":        ops,
	}); dryRunErr != nil {
		return dryRunErr
	}

	grantStore, err := openGrantClientStore()
	if err != nil {
		return err
	}

	trustSet, err := clientCustodyTrustSetFn(c.TrustKeys)
	if err != nil {
		return err
	}

	client, err := openConnectionClient(ctx, c.Server)
	if err != nil {
		return err
	}

	adapter, err := grantclient.NewAdapter(grantclient.AdapterConfig{
		Store:           grantStore,
		API:             client,
		TrustSet:        trustSet,
		Environment:     c.Environment,
		ResourceURL:     client.Resource(),
		ExpectedIssuer:  client.Issuer(),
		ExpectedSubject: client.Subject(),
		ApproveFunc:     clientCustodyApproveFn,
		PollInterval:    connectPollInterval,
	})
	if err != nil {
		return err
	}

	res, err := adapter.ExecuteRead(ctx, grantclient.ReadRequest{
		GrantID:       grantID,
		ClientID:      c.ClientID,
		ToolName:      c.Tool,
		ToolArguments: toolArgs,
		AllowedOps:    ops,
	})
	if err != nil {
		return err
	}

	var parsed any
	if err := json.Unmarshal(res.Body, &parsed); err != nil {
		return fmt.Errorf("decode MCP response: %w", err)
	}

	return outfmt.WriteJSON(ctx, os.Stdout, map[string]any{
		"grant_id":   res.GrantIDBase,
		"provider":   res.Provider,
		"account":    res.Account,
		"generation": res.Generation,
		"rotated":    res.Rotated,
		"mcp":        parsed,
	})
}

type AuthGrantsRecoverCmd struct {
	GrantID     string `arg:"" name:"grant-id" help:"Canonical base64url 16-byte grant ID"`
	ClientID    string `name:"client-id" default:"workit-cli" help:"Authenticated client_id matching the direct Automagik ID token"`
	Environment string `name:"environment" env:"WK_CUSTODY_ENVIRONMENT" default:"production" help:"Expected Workit environment label"`
	TrustKeys   string `name:"trust-keys" env:"WK_CUSTODY_TRUST_KEYS" help:"Comma-separated guest verification keys (<signer_id_b64url>=<ed25519_pub_b64url>)"`
	Server      string `name:"server" help:"Workit origin (defaults to the Automagik ID resource)"`
}

func (c *AuthGrantsRecoverCmd) Run(ctx context.Context, flags *RootFlags) error {
	grantID, err := decodeStrictBase64URLCLI(c.GrantID, grantseal.IDSize)
	if err != nil {
		return usagef("invalid grant-id: %w", err)
	}

	if dryRunErr := dryRunExit(ctx, flags, "auth.grants.recover", map[string]string{
		fieldGrantID:  c.GrantID,
		fieldClientID: c.ClientID,
	}); dryRunErr != nil {
		return dryRunErr
	}

	grantStore, err := openGrantClientStore()
	if err != nil {
		return err
	}

	trustSet, err := clientCustodyTrustSetFn(c.TrustKeys)
	if err != nil {
		return err
	}

	client, err := openConnectionClient(ctx, c.Server)
	if err != nil {
		return err
	}

	adapter, err := grantclient.NewAdapter(grantclient.AdapterConfig{
		Store:           grantStore,
		API:             client,
		TrustSet:        trustSet,
		Environment:     c.Environment,
		ResourceURL:     client.Resource(),
		ExpectedIssuer:  client.Issuer(),
		ExpectedSubject: client.Subject(),
		ApproveFunc:     clientCustodyApproveFn,
	})
	if err != nil {
		return err
	}

	rec, err := adapter.RecoverPendingAck(ctx, grantID, c.ClientID)
	if err != nil {
		return err
	}

	return writeResult(
		ctx,
		ui.FromContext(ctx),
		kv(fieldGrantID, base64.RawURLEncoding.EncodeToString(rec.GrantID)),
		kv("generation", rec.Generation),
		kv("recovered", true),
	)
}

type AuthGrantsDeleteCmd struct {
	GrantID     string `arg:"" name:"grant-id" help:"Canonical base64url 16-byte grant ID"`
	Environment string `name:"environment" env:"WK_CUSTODY_ENVIRONMENT" default:"production" help:"Expected Workit environment label"`
	TrustKeys   string `name:"trust-keys" env:"WK_CUSTODY_TRUST_KEYS" help:"Comma-separated guest verification keys (<signer_id_b64url>=<ed25519_pub_b64url>)"`
	Server      string `name:"server" help:"Workit origin (defaults to the Automagik ID resource)"`
}

func (c *AuthGrantsDeleteCmd) Run(ctx context.Context, flags *RootFlags) error {
	grantID, err := decodeStrictBase64URLCLI(c.GrantID, grantseal.IDSize)
	if err != nil {
		return usagef("invalid grant-id: %w", err)
	}

	if dryRunErr := dryRunExit(ctx, flags, "auth.grants.delete", map[string]string{
		fieldGrantID: c.GrantID,
	}); dryRunErr != nil {
		return dryRunErr
	}

	grantStore, err := openGrantClientStore()
	if err != nil {
		return err
	}

	trustSet, err := clientCustodyTrustSetFn(c.TrustKeys)
	if err != nil {
		return err
	}

	client, err := openConnectionClient(ctx, c.Server)
	if err != nil {
		return err
	}

	adapter, err := grantclient.NewAdapter(grantclient.AdapterConfig{
		Store:           grantStore,
		API:             client,
		TrustSet:        trustSet,
		Environment:     c.Environment,
		ResourceURL:     client.Resource(),
		ExpectedIssuer:  client.Issuer(),
		ExpectedSubject: client.Subject(),
		ApproveFunc:     clientCustodyApproveFn,
	})
	if err != nil {
		return err
	}

	if err := adapter.DeleteGrant(ctx, grantID); err != nil {
		return err
	}

	return writeResult(ctx, ui.FromContext(ctx), kv(fieldGrantID, c.GrantID), kv("deleted", true))
}

func parseCustodyTrustKeysFromEnv(rawFlag string) (map[string]ed25519.PublicKey, error) {
	raw := strings.TrimSpace(rawFlag)
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("WK_CUSTODY_TRUST_KEYS"))
	}

	if raw == "" {
		return nil, usage("guest verification trust keys are required via --trust-keys or WK_CUSTODY_TRUST_KEYS (<signer_id_b64url>=<ed25519_pubkey_b64url>)")
	}

	return parseTrustSetSpec(raw)
}

func parseTrustSetSpec(raw string) (map[string]ed25519.PublicKey, error) {
	entries := splitCommaList(raw)
	if len(entries) == 0 {
		return nil, usage("guest verification trust keys cannot be empty")
	}

	out := make(map[string]ed25519.PublicKey, len(entries))
	for _, entry := range entries {
		parts := strings.SplitN(entry, "=", 2)
		if len(parts) != 2 {
			return nil, usagef("invalid trust key entry %q (expected <signer_id_b64url>=<ed25519_pubkey_b64url>)", entry)
		}

		signerID, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimSpace(parts[0]))
		if err != nil || len(signerID) == 0 || len(signerID) > grantseal.MaxSignerIDBytes {
			return nil, usagef("invalid trust key signer_id in %q", entry)
		}

		pubKey, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimSpace(parts[1]))
		if err != nil || len(pubKey) != ed25519.PublicKeySize {
			return nil, usagef("invalid trust key Ed25519 public key in %q", entry)
		}

		out[string(signerID)] = ed25519.PublicKey(pubKey)
	}

	return out, nil
}

func promptClientCustodyApproval(ctx context.Context, prompt grantclient.ApprovalPrompt) error {
	u := ui.FromContext(ctx)
	u.Err().Printf(
		"Approve client-custody %s on %s (%s, account=%s, generation=%d, ops=%s)? [y/N]: ",
		prompt.Action,
		prompt.ResourceURL,
		prompt.Provider,
		prompt.Account,
		prompt.Generation,
		strings.Join(prompt.AllowedOps, ","),
	)

	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("read local approval response: %w", err)
	}

	answer := strings.ToLower(strings.TrimSpace(line))
	if answer != "y" && answer != sendAsYes {
		return grantclient.ErrApprovalDenied
	}

	return nil
}

func decodeStrictBase64URLCLI(raw string, expectedLen int) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "= \t\r\n+/") {
		return nil, fmt.Errorf("must be canonical unpadded base64url")
	}

	decoded, err := base64.RawURLEncoding.Strict().DecodeString(trimmed)
	if err != nil {
		return nil, err
	}

	if base64.RawURLEncoding.EncodeToString(decoded) != trimmed || len(decoded) != expectedLen {
		return nil, fmt.Errorf("must decode to %d bytes", expectedLen)
	}

	return decoded, nil
}
