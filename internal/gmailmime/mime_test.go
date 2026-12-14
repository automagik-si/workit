package gmailmime

import (
	"errors"
	"regexp"
	"strings"
	"testing"
)

func TestBuildRFC822_PlainAndHeaders(t *testing.T) {
	raw, err := BuildRFC822(Options{
		From:       "alice@example.com",
		To:         []string{"bob@example.com"},
		Cc:         []string{"carol@example.com, Dave <dave@example.com>"},
		Bcc:        []string{"audit@example.com"},
		ReplyTo:    "reply@example.com",
		Subject:    "Quarterly Review",
		Body:       "Line 1\nLine 2",
		InReplyTo:  "<parent@example.com>",
		References: "<root@example.com> <parent@example.com>",
		AdditionalHeaders: map[string]string{
			"X-Custom": "val-1",
		},
	}, nil)
	if err != nil {
		t.Fatalf("BuildRFC822: %v", err)
	}

	s := string(raw)
	for _, want := range []string{
		"From: alice@example.com\r\n",
		"To: bob@example.com\r\n",
		"Cc: carol@example.com, \"Dave\" <dave@example.com>\r\n",
		"Bcc: audit@example.com\r\n",
		"Reply-To: reply@example.com\r\n",
		"Subject: Quarterly Review\r\n",
		"\r\nMessage-ID: <",
		"MIME-Version: 1.0\r\n",
		"In-Reply-To: <parent@example.com>\r\n",
		"References: <root@example.com> <parent@example.com>\r\n",
		"X-Custom: val-1\r\n",
		"Content-Type: text/plain; charset=\"utf-8\"\r\n",
		"\r\n\r\nLine 1\r\nLine 2\r\n",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in message:\n%s", want, s)
		}
	}
}

func TestBuildRFC822_UnicodeSubjectAndDisplayNames(t *testing.T) {
	raw, err := BuildRFC822(Options{
		From:    "Alice Müller <alice@example.com>",
		To:      []string{"José Silva <jose@example.com>, plain@example.com"},
		Subject: "Grüße — Q4 résumé",
		Body:    "Olá!",
	}, nil)
	if err != nil {
		t.Fatalf("BuildRFC822: %v", err)
	}

	s := string(raw)
	if !strings.Contains(strings.ToLower(s), "from: =?utf-8?") {
		t.Fatalf("expected RFC 2047 encoded From header: %q", s)
	}

	if !strings.Contains(s, "<alice@example.com>") {
		t.Fatalf("expected email in From header: %q", s)
	}

	if !strings.Contains(strings.ToLower(s), "to: =?utf-8?") {
		t.Fatalf("expected RFC 2047 encoded To header: %q", s)
	}

	if !strings.Contains(s, "plain@example.com") {
		t.Fatalf("expected plain recipient preserved: %q", s)
	}

	if !strings.Contains(strings.ToLower(s), "subject: =?utf-8?") {
		t.Fatalf("expected RFC 2047 encoded Subject header: %q", s)
	}
}

func TestBuildRFC822_HeaderInjectionRejected(t *testing.T) {
	cases := []struct {
		name string
		opts Options
	}{
		{
			name: "From CRLF",
			opts: Options{From: "a@example.com\r\nBcc: evil@example.com", To: []string{"b@example.com"}, Subject: "Hi"},
		},
		{
			name: "To LF",
			opts: Options{From: "a@example.com", To: []string{"b@example.com\nX-Evil: 1"}, Subject: "Hi"},
		},
		{
			name: "Cc CR",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, Cc: []string{"c@example.com\rX-Evil: 1"}, Subject: "Hi"},
		},
		{
			name: "ReplyTo CRLF",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, ReplyTo: "r@example.com\r\nBcc: evil@example.com", Subject: "Hi"},
		},
		{
			name: "Subject CRLF",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi\r\nBcc: evil@example.com"},
		},
		{
			name: "InReplyTo CRLF",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi", InReplyTo: "<id>\r\nX-Bad: 1"},
		},
		{
			name: "References CRLF",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi", References: "<id>\nX-Bad: 1"},
		},
		{
			name: "AdditionalHeader value CRLF",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi", AdditionalHeaders: map[string]string{"X-Test": "ok\r\nInjected: 1"}},
		},
		{
			name: "AdditionalHeader name colon",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi", AdditionalHeaders: map[string]string{"X-Bad:Name": "val"}},
		},
		{
			name: "Attachment filename CRLF",
			opts: Options{
				From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi", Body: "body",
				Attachments: []Attachment{{Filename: "a.txt\r\nX-Evil: 1", Data: []byte("hi")}},
			},
		},
		{
			name: "Attachment MIME type CRLF",
			opts: Options{
				From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi", Body: "body",
				Attachments: []Attachment{{Filename: "a.txt", MIMEType: "text/plain\r\nX-Evil: 1", Data: []byte("hi")}},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := BuildRFC822(tc.opts, nil); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestBuildRFC822_MissingFieldsAndAllowMissingTo(t *testing.T) {
	if _, err := BuildRFC822(Options{To: []string{"b@example.com"}, Subject: "Hi"}, nil); !errors.Is(err, ErrMissingFrom) {
		t.Fatalf("expected ErrMissingFrom, got %v", err)
	}

	if _, err := BuildRFC822(Options{From: "a@example.com", Subject: "Hi"}, nil); !errors.Is(err, ErrMissingTo) {
		t.Fatalf("expected ErrMissingTo, got %v", err)
	}

	if _, err := BuildRFC822(Options{From: "a@example.com", To: []string{"b@example.com"}}, nil); !errors.Is(err, ErrMissingSubject) {
		t.Fatalf("expected ErrMissingSubject, got %v", err)
	}

	raw, err := BuildRFC822(Options{From: "a@example.com", Subject: "Draft", Body: "WIP"}, &Config{AllowMissingTo: true})
	if err != nil {
		t.Fatalf("BuildRFC822 allow missing To: %v", err)
	}

	if strings.Contains(string(raw), "\r\nTo:") {
		t.Fatalf("expected no To header: %s", raw)
	}
}

func TestBuildRFC822_MultipartAlternativeAndAttachments(t *testing.T) {
	raw, err := BuildRFC822(Options{
		From:     "a@example.com",
		To:       []string{"b@example.com"},
		Subject:  "Report",
		Body:     "Plain version",
		BodyHTML: "<p>HTML version</p>",
		Attachments: []Attachment{
			{Filename: "notes.txt", MIMEType: "text/plain", Data: []byte("hello world")},
			{Filename: "Grüße.unknownext", Data: []byte("binary")},
		},
	}, nil)
	if err != nil {
		t.Fatalf("BuildRFC822: %v", err)
	}

	s := string(raw)
	for _, want := range []string{
		"Content-Type: multipart/mixed;",
		"Content-Type: multipart/alternative;",
		"Content-Type: text/plain; charset=\"utf-8\"",
		"Content-Type: text/html; charset=\"utf-8\"",
		"Content-Disposition: attachment; filename=\"notes.txt\"",
		"Content-Type: application/octet-stream",
		"Content-Disposition: attachment; filename*=UTF-8''",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in message:\n%s", want, s)
		}
	}
}

func TestBuildRFC822_HTMLOnly(t *testing.T) {
	raw, err := BuildRFC822(Options{
		From:     "a@example.com",
		To:       []string{"b@example.com"},
		Subject:  "HTML",
		BodyHTML: "<p>Hello</p>",
	}, nil)
	if err != nil {
		t.Fatalf("BuildRFC822: %v", err)
	}

	s := string(raw)
	if !strings.Contains(s, "Content-Type: text/html; charset=\"utf-8\"") {
		t.Fatalf("expected text/html content-type: %q", s)
	}

	if strings.Contains(s, "multipart/alternative") {
		t.Fatalf("unexpected multipart/alternative: %q", s)
	}
}

func TestHelpers(t *testing.T) {
	if err := ValidateHeaderValue("clean header"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if err := ValidateHeaderValue("bad\r\nheader"); !errors.Is(err, ErrHeaderNewline) {
		t.Fatalf("expected ErrHeaderNewline, got %v", err)
	}

	if got := encodeHeaderIfNeeded("Hello"); got != "Hello" {
		t.Fatalf("unexpected: %q", got)
	}

	if got := encodeHeaderIfNeeded("Grüße"); !strings.Contains(strings.ToLower(got), "=?utf-8?") {
		t.Fatalf("expected encoded-word, got: %q", got)
	}

	if got := contentDispositionFilename(""); got != `filename="attachment"` {
		t.Fatalf("unexpected default filename: %q", got)
	}

	if got := contentDispositionFilename("a.txt"); got != `filename="a.txt"` {
		t.Fatalf("unexpected ascii filename: %q", got)
	}

	if got := contentDispositionFilename("Grüße.txt"); !strings.HasPrefix(got, "filename*=UTF-8''") {
		t.Fatalf("unexpected utf-8 filename: %q", got)
	}

	if got := normalizeCRLF("a\nb\r\nc\rd"); got != "a\r\nb\r\nc\r\nd" {
		t.Fatalf("unexpected normalizeCRLF: %q", got)
	}

	if hasHeader(nil, "Message-ID") || !hasHeader(map[string]string{"message-id": "x"}, "Message-ID") {
		t.Fatalf("unexpected hasHeader result")
	}

	id, err := randomMessageID("Alice <a@example.com>")
	if err != nil || !regexp.MustCompile(`^<[A-Za-z0-9_-]+@example\.com>$`).MatchString(id) {
		t.Fatalf("unexpected message id: %q (%v)", id, err)
	}

	id, err = randomMessageID("not-an-email")
	if err != nil || !regexp.MustCompile(`^<[A-Za-z0-9_-]+@workit\.local>$`).MatchString(id) {
		t.Fatalf("unexpected fallback message id: %q (%v)", id, err)
	}

	if got := formatAddressHeader("not an email"); got != "not an email" {
		t.Fatalf("unexpected unparseable formatAddressHeader: %q", got)
	}

	if got := formatAddressHeaders([]string{"a@b.com", "", "b@c.com"}); got != "a@b.com, b@c.com" {
		t.Fatalf("unexpected formatAddressHeaders: %q", got)
	}

	if out := wrapBase64(make([]byte, 80)); !strings.Contains(out, "\r\n") {
		t.Fatalf("expected wrapped base64")
	}
}
