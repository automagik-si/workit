package cmd

import (
	"mime"
	"os"
	"path/filepath"
	"strings"

	"github.com/automagik-si/workit/internal/gmailmime"
)

type mailAttachment struct {
	Path     string
	Filename string
	MIMEType string
	Data     []byte
}

type rfc822Config struct {
	allowMissingTo bool
}

type mailOptions struct {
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
	Attachments       []mailAttachment
}

func buildRFC822(opts mailOptions, cfg *rfc822Config) ([]byte, error) {
	atts := make([]gmailmime.Attachment, 0, len(opts.Attachments))
	for _, a := range opts.Attachments {
		filename := a.Filename
		if filename == "" && a.Path != "" {
			filename = filepath.Base(a.Path)
		}

		data := a.Data
		if len(data) == 0 && a.Path != "" {
			readData, err := os.ReadFile(a.Path)
			if err != nil {
				return nil, err
			}

			data = readData
		}

		mimeType := a.MIMEType
		if mimeType == "" && a.Path != "" {
			mimeType = mime.TypeByExtension(strings.ToLower(filepath.Ext(filename)))
		}

		atts = append(atts, gmailmime.Attachment{
			Filename: filename,
			MIMEType: mimeType,
			Data:     data,
		})
	}

	var mimeCfg *gmailmime.Config
	if cfg != nil {
		mimeCfg = &gmailmime.Config{AllowMissingTo: cfg.allowMissingTo}
	}

	return gmailmime.BuildRFC822(gmailmime.Options{
		From:              opts.From,
		To:                opts.To,
		Cc:                opts.Cc,
		Bcc:               opts.Bcc,
		ReplyTo:           opts.ReplyTo,
		Subject:           opts.Subject,
		Body:              opts.Body,
		BodyHTML:          opts.BodyHTML,
		InReplyTo:         opts.InReplyTo,
		References:        opts.References,
		AdditionalHeaders: opts.AdditionalHeaders,
		Attachments:       atts,
	}, mimeCfg)
}
