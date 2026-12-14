package mcp

import (
	"bytes"
	"encoding/base64"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"strings"

	"google.golang.org/api/gmail/v1"
)

type gmailDecodedAttachment struct {
	Filename     string `json:"filename"`
	MimeType     string `json:"mime_type"`
	Size         int64  `json:"size"`
	AttachmentID string `json:"attachment_id,omitempty"`
	PartID       string `json:"part_id,omitempty"`
}

type gmailDecodedMessage struct {
	ID          string                   `json:"id,omitempty"`
	ThreadID    string                   `json:"thread_id,omitempty"`
	Snippet     string                   `json:"snippet,omitempty"`
	Headers     map[string]string        `json:"headers"`
	TextPlain   string                   `json:"text_plain"`
	TextHTML    string                   `json:"text_html"`
	Attachments []gmailDecodedAttachment `json:"attachments"`
}

type gmailDecodedThread struct {
	Messages []gmailDecodedMessage `json:"messages"`
}

// decodeGmailSDKMessage decodes a typed google.golang.org/api/gmail/v1 Message
// without discarding quoted reply text.
func decodeGmailSDKMessage(msg *gmail.Message) gmailDecodedMessage {
	out := gmailDecodedMessage{
		Headers:     make(map[string]string),
		Attachments: make([]gmailDecodedAttachment, 0),
	}
	if msg == nil {
		return out
	}

	out.ID = msg.Id
	out.ThreadID = msg.ThreadId
	out.Snippet = msg.Snippet

	if msg.Payload != nil {
		var plainParts []string
		var htmlParts []string
		walkGmailSDKPart(msg.Payload, out.Headers, &plainParts, &htmlParts, &out.Attachments, true)
		out.TextPlain = strings.Join(plainParts, "\n")
		out.TextHTML = strings.Join(htmlParts, "\n")

		return out
	}

	if strings.TrimSpace(msg.Raw) != "" {
		decodeGmailRawRFC822(msg.Raw, &out)
	}

	return out
}

func walkGmailSDKPart(
	part *gmail.MessagePart,
	headers map[string]string,
	plainParts *[]string,
	htmlParts *[]string,
	attachments *[]gmailDecodedAttachment,
	isRoot bool,
) {
	if part == nil {
		return
	}

	if isRoot {
		for _, h := range part.Headers {
			key := strings.ToLower(strings.TrimSpace(h.Name))
			if key == "" {
				continue
			}

			if _, exists := headers[key]; !exists {
				headers[key] = h.Value
			}
		}
	}

	mimeType := normalizeMediaType(part.MimeType)
	filename := strings.TrimSpace(part.Filename)
	attachmentID := ""
	size := int64(0)
	bodyData := ""

	if part.Body != nil {
		attachmentID = strings.TrimSpace(part.Body.AttachmentId)
		size = part.Body.Size
		bodyData = part.Body.Data
	}

	isAttachment := filename != "" || attachmentID != ""
	if isAttachment {
		*attachments = append(*attachments, gmailDecodedAttachment{
			Filename:     filename,
			MimeType:     mimeType,
			Size:         size,
			AttachmentID: attachmentID,
			PartID:       part.PartId,
		})
	}

	if !isAttachment && bodyData != "" {
		if decoded, ok := decodeBase64URLString(bodyData); ok {
			switch mimeType {
			case defaultGoogleExportDoc, "":
				*plainParts = append(*plainParts, decoded)
			case "text/html":
				*htmlParts = append(*htmlParts, decoded)
			}
		}
	}

	for _, child := range part.Parts {
		walkGmailSDKPart(child, headers, plainParts, htmlParts, attachments, false)
	}
}

// decodeGmailMapMessage decodes a generic JSON object returned by
// gmail.users.messages.get. Returns (decoded, true) when payload or raw exists.
func decodeGmailMapMessage(data map[string]any) (*gmailDecodedMessage, bool) {
	if data == nil {
		return nil, false
	}

	payload, hasPayload := data["payload"].(map[string]any)
	rawStr, _ := data["raw"].(string)

	if !hasPayload && strings.TrimSpace(rawStr) == "" {
		return nil, false
	}

	out := gmailDecodedMessage{
		Headers:     make(map[string]string),
		Attachments: make([]gmailDecodedAttachment, 0),
	}

	if id, ok := data["id"].(string); ok {
		out.ID = id
	}

	if tid, ok := data["threadId"].(string); ok {
		out.ThreadID = tid
	}

	if snip, ok := data["snippet"].(string); ok {
		out.Snippet = snip
	}

	if hasPayload {
		var plainParts []string
		var htmlParts []string
		walkGmailMapPart(payload, out.Headers, &plainParts, &htmlParts, &out.Attachments, true)
		out.TextPlain = strings.Join(plainParts, "\n")
		out.TextHTML = strings.Join(htmlParts, "\n")

		return &out, true
	}

	decodeGmailRawRFC822(rawStr, &out)

	return &out, true
}

// decodeGmailMapThread decodes a generic JSON object returned by
// gmail.users.threads.get. Returns (decoded, true) when at least one message decoded.
func decodeGmailMapThread(data map[string]any) (*gmailDecodedThread, bool) {
	if data == nil {
		return nil, false
	}

	rawMsgs, ok := data["messages"].([]any)
	if !ok || len(rawMsgs) == 0 {
		return nil, false
	}

	decodedMsgs := make([]gmailDecodedMessage, 0, len(rawMsgs))

	for _, item := range rawMsgs {
		msgMap, ok := item.(map[string]any)
		if !ok {
			continue
		}

		if dec, ok := decodeGmailMapMessage(msgMap); ok && dec != nil {
			decodedMsgs = append(decodedMsgs, *dec)
		}
	}

	if len(decodedMsgs) == 0 {
		return nil, false
	}

	return &gmailDecodedThread{Messages: decodedMsgs}, true
}

func walkGmailMapPart(
	part map[string]any,
	headers map[string]string,
	plainParts *[]string,
	htmlParts *[]string,
	attachments *[]gmailDecodedAttachment,
	isRoot bool,
) {
	if part == nil {
		return
	}

	if isRoot {
		if rawHeaders, ok := part["headers"].([]any); ok {
			for _, h := range rawHeaders {
				hm, ok := h.(map[string]any)
				if !ok {
					continue
				}

				name, _ := hm["name"].(string)
				val, _ := hm["value"].(string)
				key := strings.ToLower(strings.TrimSpace(name))

				if key == "" {
					continue
				}

				if _, exists := headers[key]; !exists {
					headers[key] = val
				}
			}
		}
	}

	rawMime, _ := part["mimeType"].(string)
	mimeType := normalizeMediaType(rawMime)
	rawFilename, _ := part["filename"].(string)
	filename := strings.TrimSpace(rawFilename)
	partID, _ := part["partId"].(string)

	attachmentID := ""
	size := int64(0)
	bodyData := ""

	if bodyMap, ok := part["body"].(map[string]any); ok {
		if aid, ok := bodyMap["attachmentId"].(string); ok {
			attachmentID = strings.TrimSpace(aid)
		}

		if d, ok := bodyMap["data"].(string); ok {
			bodyData = d
		}

		size = anyToInt64(bodyMap["size"])
	}

	isAttachment := filename != "" || attachmentID != ""
	if isAttachment {
		*attachments = append(*attachments, gmailDecodedAttachment{
			Filename:     filename,
			MimeType:     mimeType,
			Size:         size,
			AttachmentID: attachmentID,
			PartID:       partID,
		})
	}

	if !isAttachment && bodyData != "" {
		if decoded, ok := decodeBase64URLString(bodyData); ok {
			switch mimeType {
			case defaultGoogleExportDoc, "":
				*plainParts = append(*plainParts, decoded)
			case "text/html":
				*htmlParts = append(*htmlParts, decoded)
			}
		}
	}

	if subParts, ok := part["parts"].([]any); ok {
		for _, child := range subParts {
			if childMap, ok := child.(map[string]any); ok {
				walkGmailMapPart(childMap, headers, plainParts, htmlParts, attachments, false)
			}
		}
	}
}

func decodeGmailRawRFC822(rawEncoded string, out *gmailDecodedMessage) {
	rawText, ok := decodeBase64URLString(rawEncoded)
	if !ok || rawText == "" {
		return
	}

	parsed, err := mail.ReadMessage(strings.NewReader(rawText))
	if err != nil {
		out.TextPlain = rawText
		return
	}

	for name, vals := range parsed.Header {
		key := strings.ToLower(strings.TrimSpace(name))
		if key != "" && len(vals) > 0 {
			if _, exists := out.Headers[key]; !exists {
				out.Headers[key] = vals[0]
			}
		}
	}

	var plainParts []string
	var htmlParts []string
	parseRFC822Entity(parsed.Header.Get("Content-Type"), parsed.Header.Get("Content-Transfer-Encoding"), parsed.Header.Get("Content-Disposition"), parsed.Body, &plainParts, &htmlParts, &out.Attachments)
	out.TextPlain = strings.Join(plainParts, "\n")
	out.TextHTML = strings.Join(htmlParts, "\n")
}

func parseRFC822Entity(
	contentType string,
	transferEncoding string,
	contentDisposition string,
	body io.Reader,
	plainParts *[]string,
	htmlParts *[]string,
	attachments *[]gmailDecodedAttachment,
) {
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		mediaType = defaultGoogleExportDoc
	}

	mediaType = strings.ToLower(strings.TrimSpace(mediaType))

	if strings.HasPrefix(mediaType, "multipart/") {
		boundary := params["boundary"]
		if boundary == "" {
			return
		}

		mr := multipart.NewReader(body, boundary)

		for {
			part, nextErr := mr.NextPart()
			if nextErr != nil {
				break
			}

			parseRFC822Entity(
				part.Header.Get("Content-Type"),
				part.Header.Get("Content-Transfer-Encoding"),
				part.Header.Get("Content-Disposition"),
				part,
				plainParts,
				htmlParts,
				attachments,
			)
			_ = part.Close()
		}

		return
	}

	rawBytes, err := io.ReadAll(io.LimitReader(body, maxReadResponseBytes))
	if err != nil {
		return
	}

	decodedBytes := decodeTransferEncoding(rawBytes, transferEncoding)

	dispType, dispParams, _ := mime.ParseMediaType(contentDisposition)
	filename := strings.TrimSpace(dispParams["filename"])

	if filename == "" {
		filename = strings.TrimSpace(params["name"])
	}

	if strings.EqualFold(dispType, "attachment") || filename != "" {
		*attachments = append(*attachments, gmailDecodedAttachment{
			Filename: filename,
			MimeType: mediaType,
			Size:     int64(len(decodedBytes)),
		})

		return
	}

	switch mediaType {
	case defaultGoogleExportDoc, "":
		*plainParts = append(*plainParts, string(decodedBytes))
	case "text/html":
		*htmlParts = append(*htmlParts, string(decodedBytes))
	}
}

func decodeTransferEncoding(raw []byte, encoding string) []byte {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "base64":
		cleaned := strings.Join(strings.Fields(string(raw)), "")
		if b, err := base64.StdEncoding.DecodeString(cleaned); err == nil {
			return b
		}

		if b, err := base64.RawStdEncoding.DecodeString(cleaned); err == nil {
			return b
		}
	case "quoted-printable":
		if b, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(raw))); err == nil {
			return b
		}
	}

	return raw
}

func decodeBase64URLString(raw string) (string, bool) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return "", false
	}

	cleaned = strings.NewReplacer("\r", "", "\n", "", " ", "").Replace(cleaned)

	if b, err := base64.RawURLEncoding.DecodeString(cleaned); err == nil {
		return string(b), true
	}

	if b, err := base64.URLEncoding.DecodeString(cleaned); err == nil {
		return string(b), true
	}

	if b, err := base64.StdEncoding.DecodeString(cleaned); err == nil {
		return string(b), true
	}

	return "", false
}

func normalizeMediaType(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}

	if mt, _, err := mime.ParseMediaType(trimmed); err == nil {
		return strings.ToLower(strings.TrimSpace(mt))
	}

	return strings.ToLower(trimmed)
}

func anyToInt64(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case int64:
		return n
	case int:
		return int64(n)
	default:
		return 0
	}
}
