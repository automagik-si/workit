// Package gmailmime provides a pure, filesystem-free RFC 5322 / MIME email
// message composer shared by the Workit CLI and MCP server.
package gmailmime

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	contentTypePlainUTF8   = `text/plain; charset="utf-8"`
	contentTypeHTMLUTF8    = `text/html; charset="utf-8"`
	defaultAttachmentMIME  = "application/octet-stream"
	defaultMessageIDDomain = "workit.local"
	max7BitLineLength      = 998
)

var (
	// ErrMissingFrom is returned when Options.From is empty.
	ErrMissingFrom = errors.New("missing From")
	// ErrMissingTo is returned when Options.To is empty and AllowMissingTo is false.
	ErrMissingTo = errors.New("missing To")
	// ErrMissingSubject is returned when Options.Subject is empty.
	ErrMissingSubject = errors.New("missing Subject")
	// ErrHeaderNewline is returned when a header value contains CR or LF characters.
	ErrHeaderNewline = errors.New("header value contains newline")
	// ErrHeaderNUL is returned when a header value contains a NUL byte.
	ErrHeaderNUL = errors.New("header value contains NUL byte")
	// ErrInvalidHeaderName is returned when an additional header name contains invalid characters.
	ErrInvalidHeaderName = errors.New("header name contains invalid character")
)

// Attachment represents an in-memory email attachment.
type Attachment struct {
	Filename string
	MIMEType string
	Data     []byte
}

// Config controls optional validation behavior of BuildRFC822.
type Config struct {
	AllowMissingTo bool
}

// Options describes an RFC 5322 / MIME email message.
type Options struct {
	From              string
	To                []string
	Cc                []string
	Bcc               []string
	ReplyTo           string
	Subject           string
	Body              string
	BodyHTML          string
	InReplyTo         string
	References        string
	AdditionalHeaders map[string]string
	Attachments       []Attachment
}

// BuildRFC822 composes a pure in-memory RFC 5322 / MIME email payload.
func BuildRFC822(opts Options, cfg *Config) ([]byte, error) {
	if err := validateOptions(opts); err != nil {
		return nil, err
	}

	allowMissingTo := cfg != nil && cfg.AllowMissingTo

	if strings.TrimSpace(opts.From) == "" {
		return nil, ErrMissingFrom
	}

	if len(opts.To) == 0 && !allowMissingTo {
		return nil, ErrMissingTo
	}

	if strings.TrimSpace(opts.Subject) == "" {
		return nil, ErrMissingSubject
	}

	var b bytes.Buffer

	if err := writeEnvelopeHeaders(&b, opts); err != nil {
		return nil, err
	}

	plainBody := normalizeCRLF(opts.Body)
	htmlBody := normalizeCRLF(opts.BodyHTML)
	hasPlain := strings.TrimSpace(plainBody) != ""
	hasHTML := strings.TrimSpace(htmlBody) != ""

	if len(opts.Attachments) == 0 {
		if err := writeSingleOrAlternativeBody(&b, plainBody, htmlBody, hasPlain, hasHTML); err != nil {
			return nil, err
		}

		return b.Bytes(), nil
	}

	if err := writeMixedMessage(&b, plainBody, htmlBody, hasPlain, hasHTML, opts.Attachments); err != nil {
		return nil, err
	}

	return b.Bytes(), nil
}

func validateOptions(opts Options) error {
	if err := ValidateHeaderValue(opts.From); err != nil {
		return fmt.Errorf("invalid From: %w", err)
	}

	for _, list := range [][]string{opts.To, opts.Cc, opts.Bcc} {
		for _, a := range list {
			if err := ValidateHeaderValue(a); err != nil {
				return fmt.Errorf("invalid address: %w", err)
			}
		}
	}

	if err := ValidateHeaderValue(opts.ReplyTo); err != nil {
		return fmt.Errorf("invalid Reply-To: %w", err)
	}

	if err := ValidateHeaderValue(opts.Subject); err != nil {
		return fmt.Errorf("invalid Subject: %w", err)
	}

	if err := ValidateHeaderValue(opts.InReplyTo); err != nil {
		return fmt.Errorf("invalid In-Reply-To: %w", err)
	}

	if err := ValidateHeaderValue(opts.References); err != nil {
		return fmt.Errorf("invalid References: %w", err)
	}

	if len(opts.AdditionalHeaders) > 0 {
		keys := make([]string, 0, len(opts.AdditionalHeaders))
		for k := range opts.AdditionalHeaders {
			keys = append(keys, k)
		}

		sort.Strings(keys)

		for _, k := range keys {
			if err := ValidateHeaderName(k); err != nil {
				return fmt.Errorf("invalid header name %q: %w", k, err)
			}

			if err := ValidateHeaderValue(opts.AdditionalHeaders[k]); err != nil {
				return fmt.Errorf("invalid header %s: %w", k, err)
			}
		}
	}

	for _, a := range opts.Attachments {
		if err := ValidateHeaderValue(a.Filename); err != nil {
			return fmt.Errorf("invalid attachment filename: %w", err)
		}

		if err := ValidateHeaderValue(a.MIMEType); err != nil {
			return fmt.Errorf("invalid attachment MIME type: %w", err)
		}
	}

	return nil
}

func writeEnvelopeHeaders(b *bytes.Buffer, opts Options) error {
	writeHeader(b, "From", formatAddressHeader(opts.From))

	if len(opts.To) > 0 {
		writeHeader(b, "To", formatAddressHeaders(opts.To))
	}

	if len(opts.Cc) > 0 {
		writeHeader(b, "Cc", formatAddressHeaders(opts.Cc))
	}

	if len(opts.Bcc) > 0 {
		writeHeader(b, "Bcc", formatAddressHeaders(opts.Bcc))
	}

	if strings.TrimSpace(opts.ReplyTo) != "" {
		writeHeader(b, "Reply-To", formatAddressHeader(opts.ReplyTo))
	}

	writeHeader(b, "Subject", encodeHeaderIfNeeded(opts.Subject))
	writeHeader(b, "Date", time.Now().Format(time.RFC1123Z))

	if !hasHeader(opts.AdditionalHeaders, "Message-ID") {
		messageID, err := randomMessageID(opts.From)
		if err != nil {
			return err
		}

		writeHeader(b, "Message-ID", messageID)
	}

	writeHeader(b, "MIME-Version", "1.0")

	if strings.TrimSpace(opts.InReplyTo) != "" {
		writeHeader(b, "In-Reply-To", strings.TrimSpace(opts.InReplyTo))
	}

	if strings.TrimSpace(opts.References) != "" {
		writeHeader(b, "References", strings.TrimSpace(opts.References))
	}

	if len(opts.AdditionalHeaders) > 0 {
		keys := make([]string, 0, len(opts.AdditionalHeaders))
		for k := range opts.AdditionalHeaders {
			keys = append(keys, k)
		}

		sort.Strings(keys)

		for _, k := range keys {
			v := opts.AdditionalHeaders[k]
			if strings.TrimSpace(v) == "" {
				continue
			}

			writeHeader(b, k, v)
		}
	}

	return nil
}

func writeSingleOrAlternativeBody(
	b *bytes.Buffer,
	plainBody string,
	htmlBody string,
	hasPlain bool,
	hasHTML bool,
) error {
	switch {
	case hasPlain && hasHTML:
		altBoundary, err := randomBoundary()
		if err != nil {
			return err
		}

		writeHeader(b, "Content-Type", fmt.Sprintf("multipart/alternative; boundary=%q", altBoundary))
		b.WriteString("\r\n")

		if err := writeTextPart(b, altBoundary, contentTypePlainUTF8, plainBody); err != nil {
			return err
		}

		if err := writeTextPart(b, altBoundary, contentTypeHTMLUTF8, htmlBody); err != nil {
			return err
		}

		_, _ = fmt.Fprintf(b, "--%s--\r\n", altBoundary)

		return nil
	case hasHTML && !hasPlain:
		encoding, encoded, err := encodeTextBody(htmlBody)
		if err != nil {
			return err
		}

		writeHeader(b, "Content-Type", contentTypeHTMLUTF8)
		writeHeader(b, "Content-Transfer-Encoding", encoding)
		b.WriteString("\r\n")
		writeBodyWithTrailingCRLF(b, encoded)

		return nil
	default:
		encoding, encoded, err := encodeTextBody(plainBody)
		if err != nil {
			return err
		}

		writeHeader(b, "Content-Type", contentTypePlainUTF8)
		writeHeader(b, "Content-Transfer-Encoding", encoding)
		b.WriteString("\r\n")
		writeBodyWithTrailingCRLF(b, encoded)

		return nil
	}
}

func writeMixedMessage(
	b *bytes.Buffer,
	plainBody string,
	htmlBody string,
	hasPlain bool,
	hasHTML bool,
	attachments []Attachment,
) error {
	mixedBoundary, err := randomBoundary()
	if err != nil {
		return err
	}

	writeHeader(b, "Content-Type", fmt.Sprintf("multipart/mixed; boundary=%q", mixedBoundary))
	b.WriteString("\r\n")

	// Body part
	_, _ = fmt.Fprintf(b, "--%s\r\n", mixedBoundary)

	switch {
	case hasPlain && hasHTML:
		altBoundary, altErr := randomBoundary()
		if altErr != nil {
			return altErr
		}

		_, _ = fmt.Fprintf(b, "Content-Type: multipart/alternative; boundary=%q\r\n\r\n", altBoundary)

		if err := writeTextPart(b, altBoundary, contentTypePlainUTF8, plainBody); err != nil {
			return err
		}

		if err := writeTextPart(b, altBoundary, contentTypeHTMLUTF8, htmlBody); err != nil {
			return err
		}

		_, _ = fmt.Fprintf(b, "--%s--\r\n", altBoundary)
	case hasHTML && !hasPlain:
		encoding, encoded, encErr := encodeTextBody(htmlBody)
		if encErr != nil {
			return encErr
		}

		writeHeader(b, "Content-Type", contentTypeHTMLUTF8)
		writeHeader(b, "Content-Transfer-Encoding", encoding)
		b.WriteString("\r\n")
		writeBodyWithTrailingCRLF(b, encoded)
	default:
		encoding, encoded, encErr := encodeTextBody(plainBody)
		if encErr != nil {
			return encErr
		}

		writeHeader(b, "Content-Type", contentTypePlainUTF8)
		writeHeader(b, "Content-Transfer-Encoding", encoding)
		b.WriteString("\r\n")
		writeBodyWithTrailingCRLF(b, encoded)
	}

	// Attachments
	for _, a := range attachments {
		mimeType := strings.TrimSpace(a.MIMEType)
		if mimeType == "" {
			mimeType = defaultAttachmentMIME
		}

		_, _ = fmt.Fprintf(b, "\r\n--%s\r\n", mixedBoundary)
		_, _ = fmt.Fprintf(b, "Content-Type: %s\r\n", mimeType)
		b.WriteString("Content-Transfer-Encoding: base64\r\n")
		_, _ = fmt.Fprintf(b, "Content-Disposition: attachment; %s\r\n\r\n", contentDispositionFilename(a.Filename))
		b.WriteString(wrapBase64(a.Data))
		b.WriteString("\r\n")
	}

	_, _ = fmt.Fprintf(b, "--%s--\r\n", mixedBoundary)

	return nil
}

// ValidateHeaderValue rejects CR, LF, and NUL bytes to prevent RFC 5322 header injection.
func ValidateHeaderValue(v string) error {
	if strings.ContainsAny(v, "\r\n") {
		return ErrHeaderNewline
	}

	if strings.IndexByte(v, 0) >= 0 {
		return ErrHeaderNUL
	}

	return nil
}

// ValidateHeaderName validates an RFC 5322 field name (non-empty printable US-ASCII 0x21..0x7E excluding ':').
func ValidateHeaderName(name string) error {
	if name == "" {
		return ErrInvalidHeaderName
	}

	for i := 0; i < len(name); i++ {
		c := name[i]
		if c < 0x21 || c > 0x7e || c == ':' {
			return ErrInvalidHeaderName
		}
	}

	return nil
}

func writeHeader(b *bytes.Buffer, name, value string) {
	b.WriteString(name)
	b.WriteString(": ")
	b.WriteString(value)
	b.WriteString("\r\n")
}

func formatMailAddress(addr *mail.Address) string {
	if addr == nil {
		return ""
	}

	if strings.TrimSpace(addr.Name) == "" {
		formatted := (&mail.Address{Address: addr.Address}).String()
		if strings.HasPrefix(formatted, "<") && strings.HasSuffix(formatted, ">") {
			return formatted[1 : len(formatted)-1]
		}

		return formatted
	}

	return addr.String()
}

func formatAddressHeader(value string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return trimmed
	}

	addr, err := mail.ParseAddress(trimmed)
	if err != nil {
		return trimmed
	}

	return formatMailAddress(addr)
}

func formatAddressHeaders(values []string) string {
	parts := make([]string, 0, len(values))
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" {
			continue
		}

		parts = append(parts, trimmed)
	}

	if len(parts) == 0 {
		return ""
	}

	// Prefer parsing the full comma-separated list so callers can pass either
	// repeated flags or a single comma-separated string.
	if addrs, err := mail.ParseAddressList(strings.Join(parts, ", ")); err == nil {
		formatted := make([]string, 0, len(addrs))
		for _, addr := range addrs {
			formatted = append(formatted, formatMailAddress(addr))
		}

		return strings.Join(formatted, ", ")
	}

	// Fallback: per-part parsing; keep unparseable parts unchanged.
	formatted := make([]string, 0, len(parts))
	for _, p := range parts {
		formatted = append(formatted, formatAddressHeader(p))
	}

	return strings.Join(formatted, ", ")
}

func wrapBase64(b []byte) string {
	s := base64.StdEncoding.EncodeToString(b)

	const width = 76

	var out strings.Builder
	for len(s) > width {
		out.WriteString(s[:width])
		out.WriteString("\r\n")
		s = s[width:]
	}

	if len(s) > 0 {
		out.WriteString(s)
	}

	return out.String()
}

func writeBodyWithTrailingCRLF(b *bytes.Buffer, body string) {
	b.WriteString(body)

	if !strings.HasSuffix(body, "\r\n") {
		b.WriteString("\r\n")
	}
}

func writeTextPart(b *bytes.Buffer, boundary string, contentType string, body string) error {
	encoding, encoded, err := encodeTextBody(body)
	if err != nil {
		return err
	}

	_, _ = fmt.Fprintf(b, "--%s\r\n", boundary)
	writeHeader(b, "Content-Type", contentType)
	writeHeader(b, "Content-Transfer-Encoding", encoding)
	b.WriteString("\r\n")
	writeBodyWithTrailingCRLF(b, encoded)

	return nil
}

func needsQuotedPrintable(body string) bool {
	lineLen := 0

	for i := 0; i < len(body); i++ {
		c := body[i]
		if c == 0 || c > 0x7f {
			return true
		}

		if c == '\r' || c == '\n' {
			lineLen = 0

			continue
		}

		lineLen++
		if lineLen > max7BitLineLength {
			return true
		}
	}

	return false
}

func encodeTextBody(body string) (string, string, error) {
	if !needsQuotedPrintable(body) {
		return "7bit", body, nil
	}

	var encoded bytes.Buffer

	w := quotedprintable.NewWriter(&encoded)
	if _, err := io.WriteString(w, body); err != nil {
		return "", "", fmt.Errorf("encode quoted-printable body: %w", err)
	}

	if err := w.Close(); err != nil {
		return "", "", fmt.Errorf("close quoted-printable writer: %w", err)
	}

	return "quoted-printable", encoded.String(), nil
}

func randomBoundary() (string, error) {
	var b [18]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate boundary: %w", err)
	}

	return "workit_" + base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func hasHeader(headers map[string]string, name string) bool {
	for k, v := range headers {
		if strings.EqualFold(k, name) && strings.TrimSpace(v) != "" {
			return true
		}
	}

	return false
}

func randomMessageID(from string) (string, error) {
	domain := defaultMessageIDDomain

	if addr, err := mail.ParseAddress(strings.TrimSpace(from)); err == nil && addr != nil {
		if at := strings.LastIndex(addr.Address, "@"); at != -1 && at+1 < len(addr.Address) {
			domain = strings.TrimSpace(addr.Address[at+1:])
		}
	} else if at := strings.LastIndex(from, "@"); at != -1 && at+1 < len(from) {
		domain = strings.TrimSpace(from[at+1:])
		domain = strings.Trim(domain, " >")
	}

	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate message-id: %w", err)
	}

	local := base64.RawURLEncoding.EncodeToString(b[:])

	return fmt.Sprintf("<%s@%s>", local, domain), nil
}

func encodeHeaderIfNeeded(v string) string {
	if isASCII(v) {
		return v
	}

	return mime.QEncoding.Encode("utf-8", v)
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}

	return true
}

func normalizeCRLF(s string) string {
	// Normalize to CRLF for RFC 5322 / MIME messages.
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")

	return strings.ReplaceAll(s, "\n", "\r\n")
}

func contentDispositionFilename(filename string) string {
	filename = strings.TrimSpace(filename)
	if filename == "" {
		return `filename="attachment"`
	}

	if isASCII(filename) {
		return fmt.Sprintf("filename=%q", filename)
	}

	// RFC 5987 / RFC 2231 style.
	return "filename*=UTF-8''" + rfc5987Encode(filename)
}

func rfc5987Encode(s string) string {
	// url.QueryEscape uses '+' for spaces; RFC 5987 wants %20.
	esc := url.QueryEscape(s)

	return strings.ReplaceAll(esc, "+", "%20")
}
