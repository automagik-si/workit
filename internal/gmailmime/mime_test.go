package gmailmime

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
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
			name: "Bcc CRLF",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, Bcc: []string{"bcc@example.com\r\nX-Evil: 1"}, Subject: "Hi"},
		},
		{
			name: "Bcc NUL",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, Bcc: []string{"bcc\x00@example.com"}, Subject: "Hi"},
		},
		{
			name: "From NUL",
			opts: Options{From: "a\x00@example.com", To: []string{"b@example.com"}, Subject: "Hi"},
		},
		{
			name: "From trailing CRLF only",
			opts: Options{From: "\r\n", To: []string{"b@example.com"}, Subject: "Hi"},
		},
		{
			name: "To NUL",
			opts: Options{From: "a@example.com", To: []string{"b\x00@example.com"}, Subject: "Hi"},
		},
		{
			name: "Cc NUL",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, Cc: []string{"c\x00@example.com"}, Subject: "Hi"},
		},
		{
			name: "ReplyTo CRLF",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, ReplyTo: "r@example.com\r\nBcc: evil@example.com", Subject: "Hi"},
		},
		{
			name: "ReplyTo whitespace-only CRLF",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, ReplyTo: "\r\n", Subject: "Hi"},
		},
		{
			name: "ReplyTo NUL",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, ReplyTo: "r\x00@example.com", Subject: "Hi"},
		},
		{
			name: "Subject CRLF",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi\r\nBcc: evil@example.com"},
		},
		{
			name: "Subject whitespace-only LF",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, Subject: "\n"},
		},
		{
			name: "Subject NUL",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi\x00there"},
		},
		{
			name: "InReplyTo CRLF",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi", InReplyTo: "<id>\r\nX-Bad: 1"},
		},
		{
			name: "InReplyTo whitespace-only CRLF",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi", InReplyTo: " \r\n "},
		},
		{
			name: "InReplyTo NUL",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi", InReplyTo: "<id\x00>"},
		},
		{
			name: "References CRLF",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi", References: "<id>\nX-Bad: 1"},
		},
		{
			name: "References whitespace-only LF",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi", References: "\n"},
		},
		{
			name: "References NUL",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi", References: "<id\x00>"},
		},
		{
			name: "AdditionalHeader value CRLF",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi", AdditionalHeaders: map[string]string{"X-Test": "ok\r\nInjected: 1"}},
		},
		{
			name: "AdditionalHeader value whitespace-only CRLF",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi", AdditionalHeaders: map[string]string{"X-Test": "\r\n"}},
		},
		{
			name: "AdditionalHeader value NUL",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi", AdditionalHeaders: map[string]string{"X-Test": "ok\x00bad"}},
		},
		{
			name: "AdditionalHeader name colon",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi", AdditionalHeaders: map[string]string{"X-Bad:Name": "val"}},
		},
		{
			name: "AdditionalHeader name empty",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi", AdditionalHeaders: map[string]string{"": "val"}},
		},
		{
			name: "AdditionalHeader name space",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi", AdditionalHeaders: map[string]string{"X Bad": "val"}},
		},
		{
			name: "AdditionalHeader name tab",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi", AdditionalHeaders: map[string]string{"X\tBad": "val"}},
		},
		{
			name: "AdditionalHeader name NUL",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi", AdditionalHeaders: map[string]string{"X\x00Bad": "val"}},
		},
		{
			name: "AdditionalHeader name non-ASCII",
			opts: Options{From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi", AdditionalHeaders: map[string]string{"X-Café": "val"}},
		},
		{
			name: "Attachment filename CRLF",
			opts: Options{
				From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi", Body: "body",
				Attachments: []Attachment{{Filename: "a.txt\r\nX-Evil: 1", Data: []byte("hi")}},
			},
		},
		{
			name: "Attachment filename NUL",
			opts: Options{
				From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi", Body: "body",
				Attachments: []Attachment{{Filename: "a\x00.txt", Data: []byte("hi")}},
			},
		},
		{
			name: "Attachment MIME type CRLF",
			opts: Options{
				From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi", Body: "body",
				Attachments: []Attachment{{Filename: "a.txt", MIMEType: "text/plain\r\nX-Evil: 1", Data: []byte("hi")}},
			},
		},
		{
			name: "Attachment MIME type whitespace-only CRLF",
			opts: Options{
				From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi", Body: "body",
				Attachments: []Attachment{{Filename: "a.txt", MIMEType: "\r\n", Data: []byte("hi")}},
			},
		},
		{
			name: "Attachment MIME type NUL",
			opts: Options{
				From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi", Body: "body",
				Attachments: []Attachment{{Filename: "a.txt", MIMEType: "text/plain\x00", Data: []byte("hi")}},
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

func TestBuildRFC822_QuotedLocalPartRoundTrip(t *testing.T) {
	raw, err := BuildRFC822(Options{
		From:    `"Case Study"@example.com`,
		To:      []string{`"Case Study"@example.com, Dave <"Lead Owner"@example.com>`},
		Cc:      []string{`"Case Study"@example.com, Alice Müller <"Team Lead"@example.com>`},
		ReplyTo: `"Case Study"@example.com`,
		Subject: "Quoted Local Parts",
		Body:    "Hello",
	}, nil)
	if err != nil {
		t.Fatalf("BuildRFC822: %v", err)
	}

	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("mail.ReadMessage: %v\nraw:\n%s", err, raw)
	}

	fromAddrs, err := msg.Header.AddressList("From")
	if err != nil || len(fromAddrs) != 1 || fromAddrs[0].Address != "Case Study@example.com" || fromAddrs[0].Name != "" {
		t.Fatalf("unexpected From round-trip: %+v (err=%v, raw=%q)", fromAddrs, err, msg.Header.Get("From"))
	}

	if gotFrom := msg.Header.Get("From"); gotFrom != `"Case Study"@example.com` {
		t.Fatalf("expected unwrapped quoted From address, got %q", gotFrom)
	}

	toAddrs, err := msg.Header.AddressList("To")
	if err != nil || len(toAddrs) != 2 {
		t.Fatalf("unexpected To round-trip: %+v (err=%v, raw=%q)", toAddrs, err, msg.Header.Get("To"))
	}

	if toAddrs[0].Address != "Case Study@example.com" || toAddrs[0].Name != "" {
		t.Fatalf("unexpected To[0]: %+v", toAddrs[0])
	}

	if toAddrs[1].Address != "Lead Owner@example.com" || toAddrs[1].Name != "Dave" {
		t.Fatalf("unexpected To[1]: %+v", toAddrs[1])
	}

	ccAddrs, err := msg.Header.AddressList("Cc")
	if err != nil || len(ccAddrs) != 2 {
		t.Fatalf("unexpected Cc round-trip: %+v (err=%v, raw=%q)", ccAddrs, err, msg.Header.Get("Cc"))
	}

	if ccAddrs[0].Address != "Case Study@example.com" || ccAddrs[0].Name != "" {
		t.Fatalf("unexpected Cc[0]: %+v", ccAddrs[0])
	}

	if ccAddrs[1].Address != "Team Lead@example.com" || ccAddrs[1].Name != "Alice Müller" {
		t.Fatalf("unexpected Cc[1]: %+v", ccAddrs[1])
	}

	replyAddrs, err := msg.Header.AddressList("Reply-To")
	if err != nil || len(replyAddrs) != 1 || replyAddrs[0].Address != "Case Study@example.com" {
		t.Fatalf("unexpected Reply-To round-trip: %+v (err=%v)", replyAddrs, err)
	}
}

func TestBuildRFC822_AttachmentBlankMIMETypeDefaultsToOctetStream(t *testing.T) {
	raw, err := BuildRFC822(Options{
		From:    "a@example.com",
		To:      []string{"b@example.com"},
		Subject: "Filesystem-free MIME",
		Body:    "Hello",
		Attachments: []Attachment{
			{Filename: "notes.txt", Data: []byte("plain text")},
		},
	}, nil)
	if err != nil {
		t.Fatalf("BuildRFC822: %v", err)
	}

	s := string(raw)
	if !strings.Contains(s, "Content-Type: application/octet-stream\r\n") {
		t.Fatalf("expected blank MIMEType to default to application/octet-stream without OS lookup:\n%s", s)
	}
}

func TestBuildRFC822_BlankMessageIDOverrideStillAutoGenerates(t *testing.T) {
	raw, err := BuildRFC822(Options{
		From:    "a@example.com",
		To:      []string{"b@example.com"},
		Subject: "Message ID",
		Body:    "Hello",
		AdditionalHeaders: map[string]string{
			"Message-ID": "   ",
		},
	}, nil)
	if err != nil {
		t.Fatalf("BuildRFC822: %v", err)
	}

	s := string(raw)
	if !regexp.MustCompile(`\r\nMessage-ID: <[A-Za-z0-9_-]+@example\.com>\r\n`).MatchString(s) {
		t.Fatalf("expected auto-generated Message-ID when override is blank:\n%s", s)
	}
}

func TestBuildRFC822_UnicodeBodyQuotedPrintableRoundTrip(t *testing.T) {
	const (
		unicodePlain = "Olá! café — 100€\nLinha 2"
		unicodeHTML  = "<p>Olá! café — 100€</p>"
	)

	decodeQP := func(t *testing.T, r io.Reader) string {
		t.Helper()

		data, err := io.ReadAll(quotedprintable.NewReader(r))
		if err != nil {
			t.Fatalf("decode quoted-printable: %v", err)
		}

		return string(data)
	}

	t.Run("plain-only", func(t *testing.T) {
		raw, err := BuildRFC822(Options{
			From:    "a@example.com",
			To:      []string{"b@example.com"},
			Subject: "UTF-8 Plain",
			Body:    unicodePlain,
		}, nil)
		if err != nil {
			t.Fatalf("BuildRFC822: %v", err)
		}

		msg, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("mail.ReadMessage: %v", err)
		}

		if got := msg.Header.Get("Content-Transfer-Encoding"); got != "quoted-printable" {
			t.Fatalf("expected quoted-printable, got %q", got)
		}

		got := decodeQP(t, msg.Body)
		if got != "Olá! café — 100€\r\nLinha 2\r\n" {
			t.Fatalf("unexpected decoded plain body: %q", got)
		}
	})

	t.Run("html-only", func(t *testing.T) {
		raw, err := BuildRFC822(Options{
			From:     "a@example.com",
			To:       []string{"b@example.com"},
			Subject:  "UTF-8 HTML",
			BodyHTML: unicodeHTML,
		}, nil)
		if err != nil {
			t.Fatalf("BuildRFC822: %v", err)
		}

		msg, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("mail.ReadMessage: %v", err)
		}

		if got := msg.Header.Get("Content-Transfer-Encoding"); got != "quoted-printable" {
			t.Fatalf("expected quoted-printable, got %q", got)
		}

		got := decodeQP(t, msg.Body)
		if got != "<p>Olá! café — 100€</p>\r\n" {
			t.Fatalf("unexpected decoded html body: %q", got)
		}
	})

	t.Run("multipart-alternative", func(t *testing.T) {
		raw, err := BuildRFC822(Options{
			From:     "a@example.com",
			To:       []string{"b@example.com"},
			Subject:  "UTF-8 Alternative",
			Body:     unicodePlain,
			BodyHTML: unicodeHTML,
		}, nil)
		if err != nil {
			t.Fatalf("BuildRFC822: %v", err)
		}

		msg, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("mail.ReadMessage: %v", err)
		}

		mediaType, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
		if err != nil || mediaType != "multipart/alternative" {
			t.Fatalf("expected multipart/alternative, got %q (%v)", mediaType, err)
		}

		mr := multipart.NewReader(msg.Body, params["boundary"])

		p1, err := mr.NextRawPart()
		if err != nil {
			t.Fatalf("NextRawPart plain: %v", err)
		}

		if got := p1.Header.Get("Content-Transfer-Encoding"); got != "quoted-printable" {
			t.Fatalf("expected plain part quoted-printable, got %q", got)
		}

		if got := decodeQP(t, p1); got != "Olá! café — 100€\r\nLinha 2" {
			t.Fatalf("unexpected decoded alternative plain body: %q", got)
		}

		p2, err := mr.NextRawPart()
		if err != nil {
			t.Fatalf("NextRawPart html: %v", err)
		}

		if got := p2.Header.Get("Content-Transfer-Encoding"); got != "quoted-printable" {
			t.Fatalf("expected html part quoted-printable, got %q", got)
		}

		if got := decodeQP(t, p2); got != "<p>Olá! café — 100€</p>" {
			t.Fatalf("unexpected decoded alternative html body: %q", got)
		}
	})

	t.Run("multipart-mixed-plain", func(t *testing.T) {
		raw, err := BuildRFC822(Options{
			From:        "a@example.com",
			To:          []string{"b@example.com"},
			Subject:     "UTF-8 Mixed Plain",
			Body:        unicodePlain,
			Attachments: []Attachment{{Filename: "a.bin", Data: []byte("abc")}},
		}, nil)
		if err != nil {
			t.Fatalf("BuildRFC822: %v", err)
		}

		msg, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("mail.ReadMessage: %v", err)
		}

		mediaType, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
		if err != nil || mediaType != "multipart/mixed" {
			t.Fatalf("expected multipart/mixed, got %q (%v)", mediaType, err)
		}

		mr := multipart.NewReader(msg.Body, params["boundary"])

		p1, err := mr.NextRawPart()
		if err != nil {
			t.Fatalf("NextRawPart mixed plain: %v", err)
		}

		if got := p1.Header.Get("Content-Transfer-Encoding"); got != "quoted-printable" {
			t.Fatalf("expected mixed plain part quoted-printable, got %q", got)
		}

		if got := decodeQP(t, p1); got != "Olá! café — 100€\r\nLinha 2\r\n" {
			t.Fatalf("unexpected decoded mixed plain body: %q", got)
		}
	})

	t.Run("multipart-mixed-html", func(t *testing.T) {
		raw, err := BuildRFC822(Options{
			From:        "a@example.com",
			To:          []string{"b@example.com"},
			Subject:     "UTF-8 Mixed HTML",
			BodyHTML:    unicodeHTML,
			Attachments: []Attachment{{Filename: "a.bin", Data: []byte("abc")}},
		}, nil)
		if err != nil {
			t.Fatalf("BuildRFC822: %v", err)
		}

		msg, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("mail.ReadMessage: %v", err)
		}

		_, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
		if err != nil {
			t.Fatalf("ParseMediaType: %v", err)
		}

		mr := multipart.NewReader(msg.Body, params["boundary"])

		p1, err := mr.NextRawPart()
		if err != nil {
			t.Fatalf("NextRawPart mixed html: %v", err)
		}

		if got := p1.Header.Get("Content-Transfer-Encoding"); got != "quoted-printable" {
			t.Fatalf("expected mixed html part quoted-printable, got %q", got)
		}

		if got := decodeQP(t, p1); got != "<p>Olá! café — 100€</p>\r\n" {
			t.Fatalf("unexpected decoded mixed html body: %q", got)
		}
	})

	t.Run("multipart-mixed-alternative", func(t *testing.T) {
		raw, err := BuildRFC822(Options{
			From:        "a@example.com",
			To:          []string{"b@example.com"},
			Subject:     "UTF-8 Mixed Alt",
			Body:        unicodePlain,
			BodyHTML:    unicodeHTML,
			Attachments: []Attachment{{Filename: "a.bin", Data: []byte("abc")}},
		}, nil)
		if err != nil {
			t.Fatalf("BuildRFC822: %v", err)
		}

		msg, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("mail.ReadMessage: %v", err)
		}

		_, mixedParams, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
		if err != nil {
			t.Fatalf("ParseMediaType mixed: %v", err)
		}

		mixedReader := multipart.NewReader(msg.Body, mixedParams["boundary"])

		altPart, err := mixedReader.NextRawPart()
		if err != nil {
			t.Fatalf("NextRawPart alt: %v", err)
		}

		_, altParams, err := mime.ParseMediaType(altPart.Header.Get("Content-Type"))
		if err != nil {
			t.Fatalf("ParseMediaType alt: %v", err)
		}

		altReader := multipart.NewReader(altPart, altParams["boundary"])

		p1, err := altReader.NextRawPart()
		if err != nil {
			t.Fatalf("NextRawPart alt plain: %v", err)
		}

		if got := p1.Header.Get("Content-Transfer-Encoding"); got != "quoted-printable" {
			t.Fatalf("expected mixed alt plain part quoted-printable, got %q", got)
		}

		if got := decodeQP(t, p1); got != "Olá! café — 100€\r\nLinha 2" {
			t.Fatalf("unexpected decoded mixed alt plain body: %q", got)
		}

		p2, err := altReader.NextRawPart()
		if err != nil {
			t.Fatalf("NextRawPart alt html: %v", err)
		}

		if got := p2.Header.Get("Content-Transfer-Encoding"); got != "quoted-printable" {
			t.Fatalf("expected mixed alt html part quoted-printable, got %q", got)
		}

		if got := decodeQP(t, p2); got != "<p>Olá! café — 100€</p>" {
			t.Fatalf("unexpected decoded mixed alt html body: %q", got)
		}
	})

	t.Run("long-ascii-line-uses-quoted-printable", func(t *testing.T) {
		longLine := strings.Repeat("a", max7BitLineLength+10)

		raw, err := BuildRFC822(Options{
			From:    "a@example.com",
			To:      []string{"b@example.com"},
			Subject: "Long Line",
			Body:    longLine,
		}, nil)
		if err != nil {
			t.Fatalf("BuildRFC822: %v", err)
		}

		msg, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("mail.ReadMessage: %v", err)
		}

		if got := msg.Header.Get("Content-Transfer-Encoding"); got != "quoted-printable" {
			t.Fatalf("expected quoted-printable for long ASCII line, got %q", got)
		}

		if got := decodeQP(t, msg.Body); got != longLine+"\r\n" {
			t.Fatalf("long line round-trip mismatch: got len %d, want %d", len(got), len(longLine)+2)
		}
	})
}

func TestHelpers(t *testing.T) {
	if err := ValidateHeaderValue("clean header"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if err := ValidateHeaderValue("bad\r\nheader"); !errors.Is(err, ErrHeaderNewline) {
		t.Fatalf("expected ErrHeaderNewline, got %v", err)
	}

	if err := ValidateHeaderValue("bad\x00header"); !errors.Is(err, ErrHeaderNUL) {
		t.Fatalf("expected ErrHeaderNUL, got %v", err)
	}

	if err := ValidateHeaderName("X-Custom-Header"); err != nil {
		t.Fatalf("unexpected ValidateHeaderName error: %v", err)
	}

	for _, bad := range []string{"", "X Bad", "X\tBad", "X:Bad", "X\rBad", "X\nBad", "X\x00Bad", "X-Café"} {
		if err := ValidateHeaderName(bad); !errors.Is(err, ErrInvalidHeaderName) {
			t.Fatalf("expected ErrInvalidHeaderName for %q, got %v", bad, err)
		}
	}

	if got := encodeHeaderIfNeeded("Hello"); got != "Hello" {
		t.Fatalf("unexpected: %q", got)
	}

	if got := encodeHeaderIfNeeded("Grüße"); got == "Grüße" || !strings.Contains(strings.ToLower(got), "=?utf-8?") {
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

	if got := normalizeCRLF(""); got != "" {
		t.Fatalf("unexpected empty normalizeCRLF: %q", got)
	}

	if got := normalizeCRLF("a\nb\r\nc\rd"); got != "a\r\nb\r\nc\r\nd" {
		t.Fatalf("unexpected normalizeCRLF: %q", got)
	}

	if hasHeader(nil, "Message-ID") {
		t.Fatalf("expected false for nil headers")
	}

	if hasHeader(map[string]string{}, "Message-ID") {
		t.Fatalf("expected false for empty headers")
	}

	if hasHeader(map[string]string{"Message-ID": "   "}, "Message-ID") {
		t.Fatalf("expected false for blank header value")
	}

	if !hasHeader(map[string]string{"message-id": "x"}, "Message-ID") {
		t.Fatalf("expected true for case-insensitive lookup")
	}

	if !hasHeader(map[string]string{"Message-Id": "x"}, "message-id") {
		t.Fatalf("expected true for reverse-case lookup")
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

	mixed := formatAddressHeaders([]string{"Alice <a@b.com>", "c@d.com", "Sérgio Bastos <s@b.com>"})

	mixedParts := strings.SplitN(mixed, ", ", 3)
	if len(mixedParts) != 3 {
		t.Fatalf("expected 3 comma-separated parts, got %d: %q", len(mixedParts), mixed)
	}

	if !strings.Contains(mixedParts[0], "Alice") || !strings.Contains(mixedParts[0], "a@b.com") {
		t.Fatalf("unexpected first part: %q", mixedParts[0])
	}

	if mixedParts[1] != "c@d.com" {
		t.Fatalf("expected plain address c@d.com, got: %q", mixedParts[1])
	}

	if !strings.Contains(strings.ToLower(mixedParts[2]), "=?utf-8?") || !strings.Contains(mixedParts[2], "s@b.com") {
		t.Fatalf("expected RFC 2047 encoded name with s@b.com in third part, got: %q", mixedParts[2])
	}

	twoNamed := formatAddressHeaders([]string{"Alice <a@b.com>, Bob <b@c.com>"})

	twoParts := strings.SplitN(twoNamed, ", ", 2)
	if len(twoParts) != 2 || !strings.Contains(twoParts[0], "a@b.com") || !strings.Contains(twoParts[1], "b@c.com") {
		t.Fatalf("expected two named recipients, got %q", twoNamed)
	}

	if out := wrapBase64(make([]byte, 80)); !strings.Contains(out, "\r\n") {
		t.Fatalf("expected wrapped base64")
	}
}
