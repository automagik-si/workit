package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/automagik-si/workit/internal/automagikid"
	"github.com/automagik-si/workit/internal/cloudconn"
	"github.com/automagik-si/workit/internal/msauth"
	"github.com/automagik-si/workit/internal/msgraph"
	"github.com/automagik-si/workit/internal/outfmt"
	"github.com/automagik-si/workit/internal/secrets"
	"github.com/automagik-si/workit/internal/ui"
)

var newM365GraphClient = func(ctx context.Context, store secrets.Store, email string) (*msgraph.Client, error) {
	return msgraph.NewClient(ctx, store, email)
}

type M365Cmd struct {
	Outlook  M365OutlookCmd  `cmd:"" help:"Microsoft Outlook read-only pilot commands"`
	Calendar M365CalendarCmd `cmd:"" help:"Microsoft Calendar read-only pilot commands"`
}

type M365OutlookCmd struct {
	Search  M365OutlookSearchCmd  `cmd:"" help:"Search Outlook messages (read-only pilot)"`
	Message M365OutlookMessageCmd `cmd:"" help:"Read Outlook messages (read-only pilot)"`
}

type M365OutlookSearchCmd struct {
	Query string `name:"query" help:"Microsoft Graph message search query"`
	Top   int    `name:"top" help:"Maximum messages to return" default:"10"`
}

type M365OutlookMessageCmd struct {
	Get M365OutlookMessageGetCmd `cmd:"" help:"Get an Outlook message by id (read-only pilot)"`
}

type M365OutlookMessageGetCmd struct {
	ID string `arg:"" name:"id" help:"Microsoft Graph message id"`
}

type M365CalendarCmd struct {
	Events   M365CalendarEventsCmd   `cmd:"" help:"List calendar events (read-only pilot)"`
	FreeBusy M365CalendarFreeBusyCmd `cmd:"" name:"freebusy" help:"Check free/busy availability (read-only pilot)"`
}

type M365CalendarEventsCmd struct {
	From string `name:"from" help:"Start time (RFC3339)"`
	To   string `name:"to" help:"End time (RFC3339)"`
	Top  int    `name:"top" help:"Maximum events to return" default:"10"`
}

type M365CalendarFreeBusyCmd struct {
	Users string `name:"users" help:"Comma-separated email addresses/resources"`
	From  string `name:"from" help:"Start time (RFC3339)"`
	To    string `name:"to" help:"End time (RFC3339)"`
}

type m365SearchJSON struct {
	Account  string                `json:"account"`
	Messages []msgraph.MailMessage `json:"messages"`
	Count    int                   `json:"count"`
}

type m365MessageJSON struct {
	Account string               `json:"account"`
	Message *msgraph.MailMessage `json:"message"`
}

type m365EventsJSON struct {
	Account string                  `json:"account"`
	Events  []msgraph.CalendarEvent `json:"events"`
	Count   int                     `json:"count"`
}

type m365FreeBusyJSON struct {
	Account   string                 `json:"account"`
	Schedules []msgraph.ScheduleInfo `json:"schedules"`
	Count     int                    `json:"count"`
}

type m365TimeRangePreview struct {
	From string `json:"from"`
	To   string `json:"to"`
	Top  int    `json:"top,omitempty"`
}

type m365FreeBusyPreview struct {
	Users []string `json:"users"`
	From  string   `json:"from"`
	To    string   `json:"to"`
}

func (c *M365OutlookSearchCmd) Run(ctx context.Context, flags *RootFlags) error {
	if err := requireM365ReadOnly(flags); err != nil {
		return err
	}

	query := strings.TrimSpace(c.Query)
	if flags.DryRun {
		return writeM365DryRunPreview(ctx, "m365.outlook.search", struct {
			Query string `json:"query"`
			Top   int    `json:"top"`
		}{Query: query, Top: c.Top})
	}

	account, client, err := openM365Client(ctx, flags)
	if err != nil {
		return err
	}

	msgs, err := client.SearchMessages(ctx, query, c.Top)
	if err != nil {
		return err
	}

	if outfmt.IsJSON(ctx) {
		return outfmt.WriteJSON(ctx, os.Stdout, m365SearchJSON{
			Account:  account,
			Messages: msgs,
			Count:    len(msgs),
		})
	}

	u := ui.FromContext(ctx)
	if len(msgs) == 0 {
		u.Err().Println("No messages")
		return nil
	}

	w, done := tableWriter(ctx)
	defer done()
	_, _ = fmt.Fprintln(w, "ID\tRECEIVED\tFROM\tSUBJECT\tREAD")
	for _, msg := range msgs {
		fromAddr := ""
		if msg.From != nil {
			fromAddr = msg.From.Address
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%t\n", msg.ID, msg.ReceivedDateTime, fromAddr, msg.Subject, msg.IsRead)
	}
	return nil
}

func (c *M365OutlookMessageGetCmd) Run(ctx context.Context, flags *RootFlags) error {
	if err := requireM365ReadOnly(flags); err != nil {
		return err
	}

	id := strings.TrimSpace(c.ID)
	if flags.DryRun {
		return writeM365DryRunPreview(ctx, "m365.outlook.message.get", map[string]any{
			"id": id,
		})
	}

	if id == "" {
		return usage("empty message id")
	}

	account, client, err := openM365Client(ctx, flags)
	if err != nil {
		return err
	}

	msg, err := client.GetMessage(ctx, id)
	if err != nil {
		return err
	}

	if outfmt.IsJSON(ctx) {
		return outfmt.WriteJSON(ctx, os.Stdout, m365MessageJSON{
			Account: account,
			Message: msg,
		})
	}

	u := ui.FromContext(ctx)
	fromAddr := ""
	if msg.From != nil {
		fromAddr = msg.From.Address
	}
	bodyText := msg.Body
	if bodyText == "" {
		bodyText = msg.BodyPreview
	}

	u.Out().Printf("id\t%s", msg.ID)
	u.Out().Printf("subject\t%s", msg.Subject)
	u.Out().Printf("from\t%s", fromAddr)
	u.Out().Printf("received_date_time\t%s", msg.ReceivedDateTime)
	u.Out().Printf("is_read\t%t", msg.IsRead)
	if bodyText != "" {
		u.Out().Printf("body\t%s", bodyText)
	}
	return nil
}

func (c *M365CalendarEventsCmd) Run(ctx context.Context, flags *RootFlags) error {
	if err := requireM365ReadOnly(flags); err != nil {
		return err
	}

	from := strings.TrimSpace(c.From)
	to := strings.TrimSpace(c.To)
	if flags.DryRun {
		return writeM365DryRunPreview(ctx, "m365.calendar.events", m365TimeRangePreview{
			From: from,
			To:   to,
			Top:  c.Top,
		})
	}

	account, client, err := openM365Client(ctx, flags)
	if err != nil {
		return err
	}

	events, err := client.ListCalendarEvents(ctx, from, to, c.Top)
	if err != nil {
		return err
	}

	if outfmt.IsJSON(ctx) {
		return outfmt.WriteJSON(ctx, os.Stdout, m365EventsJSON{
			Account: account,
			Events:  events,
			Count:   len(events),
		})
	}

	u := ui.FromContext(ctx)
	if len(events) == 0 {
		u.Err().Println("No events")
		return nil
	}

	w, done := tableWriter(ctx)
	defer done()
	_, _ = fmt.Fprintln(w, "ID\tSTART\tEND\tSUBJECT\tLOCATION")
	for _, ev := range events {
		startStr := ""
		if ev.Start != nil {
			startStr = ev.Start.DateTime
		}
		endStr := ""
		if ev.End != nil {
			endStr = ev.End.DateTime
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", ev.ID, startStr, endStr, ev.Subject, ev.Location)
	}
	return nil
}

func (c *M365CalendarFreeBusyCmd) Run(ctx context.Context, flags *RootFlags) error {
	if err := requireM365ReadOnly(flags); err != nil {
		return err
	}

	users := splitCommaList(c.Users)
	if users == nil {
		users = []string{}
	}
	from := strings.TrimSpace(c.From)
	to := strings.TrimSpace(c.To)

	if flags.DryRun {
		return writeM365DryRunPreview(ctx, "m365.calendar.freebusy", m365FreeBusyPreview{
			Users: users,
			From:  from,
			To:    to,
		})
	}

	if len(users) == 0 {
		return usage("m365 calendar freebusy requires --users")
	}
	if from == "" || to == "" {
		return usage("m365 calendar freebusy requires --from and --to")
	}

	account, client, err := openM365Client(ctx, flags)
	if err != nil {
		return err
	}

	schedules, err := client.GetFreeBusy(ctx, users, from, to)
	if err != nil {
		return err
	}

	if outfmt.IsJSON(ctx) {
		return outfmt.WriteJSON(ctx, os.Stdout, m365FreeBusyJSON{
			Account:   account,
			Schedules: schedules,
			Count:     len(schedules),
		})
	}

	u := ui.FromContext(ctx)
	if len(schedules) == 0 {
		u.Err().Println("No schedules")
		return nil
	}

	w, done := tableWriter(ctx)
	defer done()
	_, _ = fmt.Fprintln(w, "SCHEDULE\tAVAILABILITY\tITEMS\tERROR")
	for _, s := range schedules {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%d\t%s\n", s.ScheduleID, s.AvailabilityView, len(s.ScheduleItems), s.Error)
	}
	return nil
}

func requireM365ReadOnly(flags *RootFlags) error {
	if flags == nil || !flags.ReadOnly {
		return usage("m365 pilot commands require explicit --read-only")
	}
	return nil
}

func writeM365DryRunPreview(ctx context.Context, operation string, request any) error {
	u := ui.FromContext(ctx)
	return writeResult(ctx, u,
		kv("operation", operation),
		kv("provider", m365ProviderName),
		kv("mode", "read_only_pilot"),
		kv("status", "ready_for_m365_auth"),
		kv("request", request),
	)
}

func openM365Client(ctx context.Context, flags *RootFlags) (string, *msgraph.Client, error) {
	store, err := openSecretsStore()
	if err != nil {
		return "", nil, err
	}

	account, err := resolveM365Account(flags, store)
	if err != nil {
		return "", nil, err
	}

	client, err := newM365GraphClient(ctx, store, account)
	if err != nil {
		return "", nil, err
	}

	return account, client, nil
}

func resolveM365Account(flags *RootFlags, store secrets.Store) (string, error) {
	if flags != nil {
		if v := strings.TrimSpace(flags.Account); v != "" {
			if resolved, ok, err := resolveAccountAlias(v); err != nil {
				return "", err
			} else if ok {
				return resolved, nil
			}
			if !shouldAutoSelectAccount(v) {
				return v, nil
			}
		}
	}

	if v := strings.TrimSpace(os.Getenv("WK_ACCOUNT")); v != "" {
		if resolved, ok, err := resolveAccountAlias(v); err != nil {
			return "", err
		} else if ok {
			return resolved, nil
		}
		if !shouldAutoSelectAccount(v) {
			return v, nil
		}
	}

	if store != nil {
		toks, err := store.ListTokens()
		if err != nil {
			return "", err
		}
		m365Emails := make([]string, 0)
		for _, tok := range toks {
			if tok.Client == msauth.ClientName && strings.TrimSpace(tok.Email) != "" {
				m365Emails = append(m365Emails, strings.TrimSpace(tok.Email))
			}
		}
		if len(m365Emails) == 1 {
			return m365Emails[0], nil
		}
		if len(m365Emails) > 1 {
			if defaultEmail, err := store.GetDefaultAccount(msauth.ClientName); err == nil {
				defaultEmail = strings.TrimSpace(defaultEmail)
				for _, candidate := range m365Emails {
					if strings.EqualFold(candidate, defaultEmail) {
						return candidate, nil
					}
				}
			}
			return "", usage("multiple m365 accounts stored; specify --account or WK_ACCOUNT")
		}
		if account, err := cloudconn.ResolveAccount(context.Background(), store, cloudconn.M365); !errors.Is(err, automagikid.ErrNoSession) {
			return account, err
		}
	}

	return "", usage("missing m365 account: run 'wk auth add <email> --services m365 --readonly' or specify --account")
}
