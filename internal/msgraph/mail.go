package msgraph

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const mailSelectFields = "id,subject,from,receivedDateTime,bodyPreview,isRead"

// EmailAddress identifies a Microsoft Graph sender or organizer.
type EmailAddress struct {
	Name    string `json:"name,omitempty"`
	Address string `json:"address,omitempty"`
}

// MailMessage is a read-only Outlook message representation.
type MailMessage struct {
	ID               string        `json:"id"`
	Subject          string        `json:"subject"`
	From             *EmailAddress `json:"from,omitempty"`
	ReceivedDateTime string        `json:"received_date_time,omitempty"`
	BodyPreview      string        `json:"body_preview,omitempty"`
	Body             string        `json:"body,omitempty"`
	BodyContentType  string        `json:"body_content_type,omitempty"`
	IsRead           bool          `json:"is_read"`
	WebLink          string        `json:"web_link,omitempty"`
}

type graphRecipient struct {
	EmailAddress *EmailAddress `json:"emailAddress"` //nolint:tagliatelle // Microsoft Graph API schema.
}

type graphItemBody struct {
	ContentType string `json:"contentType"` //nolint:tagliatelle // Microsoft Graph API schema.
	Content     string `json:"content"`
}

type graphMessage struct {
	ID               string          `json:"id"`
	Subject          string          `json:"subject"`
	From             *graphRecipient `json:"from"`
	ReceivedDateTime string          `json:"receivedDateTime"` //nolint:tagliatelle // Microsoft Graph API schema.
	BodyPreview      string          `json:"bodyPreview"`      //nolint:tagliatelle // Microsoft Graph API schema.
	Body             *graphItemBody  `json:"body"`
	IsRead           bool            `json:"isRead"`  //nolint:tagliatelle // Microsoft Graph API schema.
	WebLink          string          `json:"webLink"` //nolint:tagliatelle // Microsoft Graph API schema.
}

type graphMessagesResponse struct {
	Value []graphMessage `json:"value"`
}

func (m graphMessage) toMailMessage() MailMessage {
	out := MailMessage{
		ID:               m.ID,
		Subject:          m.Subject,
		ReceivedDateTime: m.ReceivedDateTime,
		BodyPreview:      m.BodyPreview,
		IsRead:           m.IsRead,
		WebLink:          m.WebLink,
	}

	if m.From != nil && m.From.EmailAddress != nil {
		out.From = &EmailAddress{
			Name:    m.From.EmailAddress.Name,
			Address: m.From.EmailAddress.Address,
		}
	}

	if m.Body != nil {
		out.Body = m.Body.Content
		out.BodyContentType = m.Body.ContentType
	}

	return out
}

// SearchMessages searches (or lists when query is empty) Outlook messages via Microsoft Graph.
func (c *Client) SearchMessages(ctx context.Context, query string, top int) ([]MailMessage, error) {
	if top <= 0 {
		top = 10
	}

	params := url.Values{}
	params.Set("$top", strconv.Itoa(top))
	params.Set("$select", mailSelectFields)

	var headers map[string]string

	if trimmed := strings.TrimSpace(query); trimmed != "" {
		escaped := strings.ReplaceAll(trimmed, `\`, `\\`)
		escaped = strings.ReplaceAll(escaped, `"`, `\"`)
		params.Set("$search", `"`+escaped+`"`)
		headers = map[string]string{
			"ConsistencyLevel": "eventual",
		}
	}

	var resp graphMessagesResponse
	if err := c.doJSON(ctx, http.MethodGet, "/me/messages?"+params.Encode(), nil, headers, &resp); err != nil {
		return nil, err
	}

	out := make([]MailMessage, 0, len(resp.Value))
	for _, msg := range resp.Value {
		out = append(out, msg.toMailMessage())
	}

	return out, nil
}

// GetMessage fetches a single Outlook message by ID via Microsoft Graph.
func (c *Client) GetMessage(ctx context.Context, id string) (*MailMessage, error) {
	trimmedID := strings.TrimSpace(id)
	if trimmedID == "" {
		return nil, ErrMissingMessageID
	}

	if trimmedID == "." || trimmedID == ".." || strings.ContainsAny(trimmedID, `/\`) {
		return nil, ErrInvalidMessageID
	}

	var msg graphMessage
	if err := c.doJSON(ctx, http.MethodGet, "/me/messages/"+url.PathEscape(trimmedID), nil, nil, &msg); err != nil {
		return nil, err
	}

	converted := msg.toMailMessage()

	return &converted, nil
}

// ProbeMail runs a lightweight, metadata-only reachability check against Outlook mail,
// discarding any message identifiers or content.
func (c *Client) ProbeMail(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodGet, "/me/messages?$top=1&$select=id", nil, nil, nil)
}
