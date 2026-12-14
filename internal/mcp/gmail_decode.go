package mcp

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/htmlindex"
	"golang.org/x/text/encoding/ianaindex"
	"golang.org/x/text/transform"
	"google.golang.org/api/gmail/v1"
)

const (
	maxDecodedBodyBytes       = maxReadResponseBytes // 512 KiB shared message-wide text budget
	maxMIMEDepth              = 8
	maxMIMEBoundaryLen        = 70
	mediaTypeTextHTML         = "text/html"
	mediaTypeRFC822           = "message/rfc822"
	mediaTypeMultipartPrefix  = "multipart/"
	mimeDispositionAttachment = "attachment"
	headerContentType         = "content-type"
	headerContentDisposition  = "content-disposition"
	headerFrom                = "from"
	headerSubject             = "subject"
	partLabelRoot             = "root"
	partJoinSeparator         = "\n"
	maxRawAttachmentScanBytes = 1 << 20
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
	Truncated   bool                     `json:"truncated,omitempty"`
	Warnings    []string                 `json:"warnings,omitempty"`

	sha256Hex string
	bytesRead int
	capBytes  int
}

type gmailDecodedThread struct {
	Messages  []gmailDecodedMessage `json:"messages"`
	Truncated bool                  `json:"truncated,omitempty"`
	Warnings  []string              `json:"warnings,omitempty"`

	sha256Hex string
	bytesRead int
	capBytes  int
}

type mimeDecodeBudget struct {
	limit     int
	used      int
	truncated bool
	hasher    hash.Hash
	bytesRead int
}

func newMIMEDecodeBudget(limit int) *mimeDecodeBudget {
	if limit <= 0 {
		limit = maxDecodedBodyBytes
	}

	return &mimeDecodeBudget{
		limit:  limit,
		hasher: sha256.New(),
	}
}

func (b *mimeDecodeBudget) remaining() int {
	if b.truncated || b.used >= b.limit {
		return 0
	}

	return b.limit - b.used
}

func (b *mimeDecodeBudget) rawTransferCap() int64 {
	// Allow headroom for base64 (4/3), quoted-printable (up to ~3.2x), and UTF-16 (2x)
	// while bounding pathological whitespace or soft-linebreak streams.
	return int64(b.limit)*4 + 4096
}

func (b *mimeDecodeBudget) recordBytesRead(p []byte) {
	if len(p) == 0 {
		return
	}

	_, _ = b.hasher.Write(p)
	b.bytesRead += len(p)
}

func (b *mimeDecodeBudget) sha256Hex() string {
	return hex.EncodeToString(b.hasher.Sum(nil))
}

func (b *mimeDecodeBudget) consumeStringWithSeparator(text, sep string) string {
	if text == "" {
		return ""
	}

	if b.truncated {
		return ""
	}

	if sep != "" {
		b.recordBytesRead([]byte(sep))
	}

	b.recordBytesRead([]byte(text))

	rem := b.remaining()
	if rem <= len(sep) {
		b.truncated = true
		return ""
	}

	textRem := rem - len(sep)
	if len(text) <= textRem {
		b.used += len(sep) + len(text)
		return text
	}

	b.truncated = true

	trimmed := string(trimUTF8PrefixBytes([]byte(text[:textRem])))
	if trimmed == "" {
		return ""
	}

	b.used += len(sep) + len(trimmed)

	return trimmed
}

type mimeDecodeState struct {
	budget      *mimeDecodeBudget
	plainParts  []string
	htmlParts   []string
	attachments []gmailDecodedAttachment
	warnings    []string
}

func newMIMEDecodeState(budget *mimeDecodeBudget) *mimeDecodeState {
	if budget == nil {
		budget = newMIMEDecodeBudget(maxDecodedBodyBytes)
	}

	return &mimeDecodeState{
		budget:      budget,
		attachments: make([]gmailDecodedAttachment, 0),
	}
}

func (s *mimeDecodeState) addWarning(msg string) {
	if msg == "" {
		return
	}

	s.warnings = append(s.warnings, msg)
}

func (s *mimeDecodeState) appendPlainString(text string) {
	if text == "" {
		return
	}

	sep := ""
	if len(s.plainParts) > 0 {
		sep = partJoinSeparator
	}

	if kept := s.budget.consumeStringWithSeparator(text, sep); kept != "" {
		s.plainParts = append(s.plainParts, kept)
	}
}

func (s *mimeDecodeState) appendPlainPart(body io.Reader, transferEncoding, rawCharset, partLabel string) {
	sep := ""
	if len(s.plainParts) > 0 {
		sep = partJoinSeparator
	}

	if text, ok := s.readTextPart(body, transferEncoding, rawCharset, partLabel, sep); ok && text != "" {
		s.plainParts = append(s.plainParts, text)
	}
}

func (s *mimeDecodeState) appendHTMLPart(body io.Reader, transferEncoding, rawCharset, partLabel string) {
	sep := ""
	if len(s.htmlParts) > 0 {
		sep = partJoinSeparator
	}

	if text, ok := s.readTextPart(body, transferEncoding, rawCharset, partLabel, sep); ok && text != "" {
		s.htmlParts = append(s.htmlParts, text)
	}
}

func (s *mimeDecodeState) finalize(out *gmailDecodedMessage) {
	out.TextPlain = strings.Join(s.plainParts, partJoinSeparator)
	out.TextHTML = strings.Join(s.htmlParts, partJoinSeparator)
	out.Attachments = s.attachments
	out.Truncated = s.budget.truncated
	out.Warnings = s.warnings
	out.sha256Hex = s.budget.sha256Hex()
	out.bytesRead = s.budget.bytesRead
	out.capBytes = s.budget.limit
}

// decodeGmailSDKMessage decodes a typed google.golang.org/api/gmail/v1 Message
// without discarding quoted reply text.
func decodeGmailSDKMessage(msg *gmail.Message) gmailDecodedMessage {
	return decodeGmailSDKMessageWithLimit(msg, maxDecodedBodyBytes)
}

func decodeGmailSDKMessageWithLimit(msg *gmail.Message, maxBytes int) gmailDecodedMessage {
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

	state := newMIMEDecodeState(newMIMEDecodeBudget(maxBytes))

	if msg.Payload != nil {
		walkGmailSDKPart(msg.Payload, out.Headers, state, true, false, "", 0, partLabelRoot)
		state.finalize(&out)

		return out
	}

	if strings.TrimSpace(msg.Raw) != "" {
		decodeGmailRawRFC822(msg.Raw, &out, state)
		state.finalize(&out)
	}

	return out
}

func walkGmailSDKPart(
	part *gmail.MessagePart,
	rootHeaders map[string]string,
	state *mimeDecodeState,
	isRoot bool,
	emitForwardedHeaders bool,
	parentHeaderBlock string,
	depth int,
	fallbackLabel string,
) {
	if part == nil {
		return
	}

	partLabel := strings.TrimSpace(part.PartId)
	if partLabel == "" {
		partLabel = fallbackLabel
	}

	if depth > maxMIMEDepth {
		state.addWarning(fmt.Sprintf("MIME nesting depth exceeded max (%d) on part %s", maxMIMEDepth, partLabel))
		state.budget.truncated = true

		return
	}

	partHeaders := gmailSDKPartHeaders(part.Headers)

	if isRoot {
		for k, v := range partHeaders {
			if _, exists := rootHeaders[k]; !exists {
				rootHeaders[k] = v
			}
		}
	}

	mimeType := normalizeMediaType(part.MimeType)
	if mimeType == "" {
		mimeType = normalizeMediaType(partHeaders[headerContentType])
	}

	dispType, dispFilename := extractContentDisposition(partHeaders[headerContentDisposition], partHeaders[headerContentType])

	filename := strings.TrimSpace(part.Filename)
	if filename == "" {
		filename = dispFilename
	}

	attachmentID := ""
	size := int64(0)
	bodyData := ""

	if part.Body != nil {
		attachmentID = strings.TrimSpace(part.Body.AttachmentId)
		size = part.Body.Size
		bodyData = part.Body.Data
	}

	isAttachment := filename != "" || attachmentID != "" || strings.EqualFold(dispType, mimeDispositionAttachment)
	if isAttachment {
		state.attachments = append(state.attachments, gmailDecodedAttachment{
			Filename:     filename,
			MimeType:     mimeType,
			Size:         size,
			AttachmentID: attachmentID,
			PartID:       part.PartId,
		})

		return
	}

	if mimeType == mediaTypeRFC822 {
		if depth >= maxMIMEDepth {
			state.addWarning(fmt.Sprintf("MIME nesting depth exceeded max (%d) on part %s", maxMIMEDepth, partLabel))
			state.budget.truncated = true

			return
		}

		forwardedBlock := formatForwardedHeaders(partHeaders)

		emittedBlock := parentHeaderBlock
		if forwardedBlock != "" && forwardedBlock != parentHeaderBlock {
			state.appendPlainString(forwardedBlock)
			emittedBlock = forwardedBlock
		}

		if bodyData != "" {
			parseEncapsulatedRFC822(newBase64URLReader(bodyData), partLabel, depth+1, emittedBlock, state)
			return
		}

		for i, child := range part.Parts {
			childLabel := childPartLabel(partLabel, i)
			walkGmailSDKPart(child, rootHeaders, state, false, true, emittedBlock, depth+1, childLabel)
		}

		return
	}

	if emitForwardedHeaders {
		if headerBlock := formatForwardedHeaders(partHeaders); headerBlock != "" && headerBlock != parentHeaderBlock {
			state.appendPlainString(headerBlock)
		}
	}

	if bodyData != "" {
		charset := extractPartCharset(partHeaders[headerContentType], part.MimeType)

		switch mimeType {
		case defaultGoogleExportDoc, "":
			state.appendPlainPart(newBase64URLReader(bodyData), "", charset, partLabel)
		case mediaTypeTextHTML:
			state.appendHTMLPart(newBase64URLReader(bodyData), "", charset, partLabel)
		}
	}

	for i, child := range part.Parts {
		childLabel := childPartLabel(partLabel, i)
		walkGmailSDKPart(child, rootHeaders, state, false, false, "", depth+1, childLabel)
	}
}

// decodeGmailMapMessage decodes a generic JSON object returned by
// gmail.users.messages.get. Returns (decoded, true) when payload or raw exists.
func decodeGmailMapMessage(data map[string]any) (*gmailDecodedMessage, bool) {
	return decodeGmailMapMessageWithBudget(data, newMIMEDecodeBudget(maxDecodedBodyBytes))
}

func decodeGmailMapMessageWithBudget(data map[string]any, budget *mimeDecodeBudget) (*gmailDecodedMessage, bool) {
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

	state := newMIMEDecodeState(budget)

	if hasPayload {
		walkGmailMapPart(payload, out.Headers, state, true, false, "", 0, partLabelRoot)
		state.finalize(&out)

		return &out, true
	}

	decodeGmailRawRFC822(rawStr, &out, state)
	state.finalize(&out)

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

	budget := newMIMEDecodeBudget(maxDecodedBodyBytes)
	decodedMsgs := make([]gmailDecodedMessage, 0, len(rawMsgs))
	var threadWarnings []string

	for _, item := range rawMsgs {
		msgMap, ok := item.(map[string]any)
		if !ok {
			continue
		}

		if dec, ok := decodeGmailMapMessageWithBudget(msgMap, budget); ok && dec != nil {
			decodedMsgs = append(decodedMsgs, *dec)
			threadWarnings = append(threadWarnings, dec.Warnings...)
		}
	}

	if len(decodedMsgs) == 0 {
		return nil, false
	}

	return &gmailDecodedThread{
		Messages:  decodedMsgs,
		Truncated: budget.truncated,
		Warnings:  threadWarnings,
		sha256Hex: budget.sha256Hex(),
		bytesRead: budget.bytesRead,
		capBytes:  budget.limit,
	}, true
}

func walkGmailMapPart(
	part map[string]any,
	rootHeaders map[string]string,
	state *mimeDecodeState,
	isRoot bool,
	emitForwardedHeaders bool,
	parentHeaderBlock string,
	depth int,
	fallbackLabel string,
) {
	if part == nil {
		return
	}

	partID, _ := part["partId"].(string)

	partLabel := strings.TrimSpace(partID)
	if partLabel == "" {
		partLabel = fallbackLabel
	}

	if depth > maxMIMEDepth {
		state.addWarning(fmt.Sprintf("MIME nesting depth exceeded max (%d) on part %s", maxMIMEDepth, partLabel))
		state.budget.truncated = true

		return
	}

	partHeaders := gmailMapPartHeaders(part["headers"])

	if isRoot {
		for k, v := range partHeaders {
			if _, exists := rootHeaders[k]; !exists {
				rootHeaders[k] = v
			}
		}
	}

	rawMime, _ := part["mimeType"].(string)

	mimeType := normalizeMediaType(rawMime)
	if mimeType == "" {
		mimeType = normalizeMediaType(partHeaders[headerContentType])
	}

	dispType, dispFilename := extractContentDisposition(partHeaders[headerContentDisposition], partHeaders[headerContentType])

	rawFilename, _ := part["filename"].(string)

	filename := strings.TrimSpace(rawFilename)
	if filename == "" {
		filename = dispFilename
	}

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

	isAttachment := filename != "" || attachmentID != "" || strings.EqualFold(dispType, mimeDispositionAttachment)
	if isAttachment {
		state.attachments = append(state.attachments, gmailDecodedAttachment{
			Filename:     filename,
			MimeType:     mimeType,
			Size:         size,
			AttachmentID: attachmentID,
			PartID:       partID,
		})

		return
	}

	if mimeType == mediaTypeRFC822 {
		if depth >= maxMIMEDepth {
			state.addWarning(fmt.Sprintf("MIME nesting depth exceeded max (%d) on part %s", maxMIMEDepth, partLabel))
			state.budget.truncated = true

			return
		}

		forwardedBlock := formatForwardedHeaders(partHeaders)

		emittedBlock := parentHeaderBlock
		if forwardedBlock != "" && forwardedBlock != parentHeaderBlock {
			state.appendPlainString(forwardedBlock)
			emittedBlock = forwardedBlock
		}

		if bodyData != "" {
			parseEncapsulatedRFC822(newBase64URLReader(bodyData), partLabel, depth+1, emittedBlock, state)
			return
		}

		if subParts, ok := part["parts"].([]any); ok {
			for i, child := range subParts {
				if childMap, ok := child.(map[string]any); ok {
					walkGmailMapPart(childMap, rootHeaders, state, false, true, emittedBlock, depth+1, childPartLabel(partLabel, i))
				}
			}
		}

		return
	}

	if emitForwardedHeaders {
		if headerBlock := formatForwardedHeaders(partHeaders); headerBlock != "" && headerBlock != parentHeaderBlock {
			state.appendPlainString(headerBlock)
		}
	}

	if bodyData != "" {
		charset := extractPartCharset(partHeaders[headerContentType], rawMime)

		switch mimeType {
		case defaultGoogleExportDoc, "":
			state.appendPlainPart(newBase64URLReader(bodyData), "", charset, partLabel)
		case mediaTypeTextHTML:
			state.appendHTMLPart(newBase64URLReader(bodyData), "", charset, partLabel)
		}
	}

	if subParts, ok := part["parts"].([]any); ok {
		for i, child := range subParts {
			if childMap, ok := child.(map[string]any); ok {
				walkGmailMapPart(childMap, rootHeaders, state, false, false, "", depth+1, childPartLabel(partLabel, i))
			}
		}
	}
}

func decodeGmailRawRFC822(rawEncoded string, out *gmailDecodedMessage, state *mimeDecodeState) {
	if strings.TrimSpace(rawEncoded) == "" {
		return
	}

	parsed, err := mail.ReadMessage(newBase64URLReader(rawEncoded))
	if err != nil {
		// Fall back to bounded plain text decode if raw payload has no RFC 822 headers.
		state.appendPlainPart(newBase64URLReader(rawEncoded), "", "", partLabelRoot)

		return
	}

	for name, vals := range parsed.Header {
		key := strings.ToLower(strings.TrimSpace(name))
		if key != "" && len(vals) > 0 {
			if _, exists := out.Headers[key]; !exists {
				out.Headers[key] = decodeRFC2047Header(vals[0])
			}
		}
	}

	parseRFC822Entity(
		parsed.Header.Get("Content-Type"),
		parsed.Header.Get("Content-Transfer-Encoding"),
		parsed.Header.Get("Content-Disposition"),
		parsed.Body,
		partLabelRoot,
		0,
		state,
	)
}

func parseEncapsulatedRFC822(raw io.Reader, partLabel string, depth int, parentHeaderBlock string, state *mimeDecodeState) {
	if depth > maxMIMEDepth {
		state.addWarning(fmt.Sprintf("MIME nesting depth exceeded max (%d) on part %s", maxMIMEDepth, partLabel))
		state.budget.truncated = true

		return
	}

	parsed, err := mail.ReadMessage(raw)
	if err != nil {
		state.addWarning(fmt.Sprintf("failed to parse inline message/rfc822 on part %s: %v", partLabel, err))
		state.budget.truncated = true

		return
	}

	encapHeaders := make(map[string]string, len(parsed.Header))
	for name, vals := range parsed.Header {
		key := strings.ToLower(strings.TrimSpace(name))
		if key != "" && len(vals) > 0 {
			if _, exists := encapHeaders[key]; !exists {
				encapHeaders[key] = vals[0]
			}
		}
	}

	if headerBlock := formatForwardedHeaders(encapHeaders); headerBlock != "" && headerBlock != parentHeaderBlock {
		state.appendPlainString(headerBlock)
	}

	parseRFC822Entity(
		parsed.Header.Get("Content-Type"),
		parsed.Header.Get("Content-Transfer-Encoding"),
		parsed.Header.Get("Content-Disposition"),
		parsed.Body,
		partLabel,
		depth,
		state,
	)
}

func parseRFC822Entity(
	contentType string,
	transferEncoding string,
	contentDisposition string,
	body io.Reader,
	partLabel string,
	depth int,
	state *mimeDecodeState,
) {
	if depth > maxMIMEDepth {
		state.addWarning(fmt.Sprintf("MIME nesting depth exceeded max (%d) on part %s", maxMIMEDepth, partLabel))
		state.budget.truncated = true

		return
	}

	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(contentType)), mediaTypeMultipartPrefix) {
			state.addWarning(fmt.Sprintf("invalid multipart content-type on part %s: %v", partLabel, err))
			state.budget.truncated = true

			return
		}

		mediaType = defaultGoogleExportDoc
		params = nil
	}

	mediaType = strings.ToLower(strings.TrimSpace(mediaType))

	if strings.HasPrefix(mediaType, mediaTypeMultipartPrefix) {
		rawBoundary := params["boundary"]
		if rawBoundary == "" {
			state.addWarning(fmt.Sprintf("multipart part %s missing boundary parameter", partLabel))
			state.budget.truncated = true

			return
		}

		if !isValidMIMEBoundary(rawBoundary) {
			state.addWarning(fmt.Sprintf("multipart part %s has invalid boundary parameter", partLabel))
			state.budget.truncated = true

			return
		}

		if depth >= maxMIMEDepth {
			state.addWarning(fmt.Sprintf("MIME nesting depth exceeded max (%d) on part %s", maxMIMEDepth, partLabel))
			state.budget.truncated = true

			return
		}

		tracker := newMultipartClosingTracker(body, rawBoundary)
		mr := multipart.NewReader(tracker, rawBoundary)

		for idx := 0; ; idx++ {
			part, nextErr := mr.NextPart()
			if nextErr != nil {
				// mime/multipart wraps io.EOF on truncated streams; only bare io.EOF signals clean completion.
				switch {
				case nextErr != io.EOF:
					state.addWarning(fmt.Sprintf("failed to parse multipart part %s: %v", childPartLabel(partLabel, idx), nextErr))
					state.budget.truncated = true
				case idx == 0:
					state.addWarning(fmt.Sprintf("multipart part %s contains no body parts", partLabel))
					state.budget.truncated = true
				case !tracker.sawClosingDelimiter():
					state.addWarning(fmt.Sprintf("multipart part %s missing closing boundary", partLabel))
					state.budget.truncated = true
				}

				break
			}

			parseRFC822Entity(
				part.Header.Get("Content-Type"),
				part.Header.Get("Content-Transfer-Encoding"),
				part.Header.Get("Content-Disposition"),
				part,
				childPartLabel(partLabel, idx),
				depth+1,
				state,
			)
			_ = part.Close()
		}

		return
	}

	dispType, filename := extractContentDisposition(contentDisposition, contentType)

	if strings.EqualFold(dispType, mimeDispositionAttachment) || filename != "" {
		attReader, _ := wrapTransferDecoder(body, transferEncoding, maxRawAttachmentScanBytes)

		n, copyErr := io.Copy(io.Discard, io.LimitReader(attReader, maxRawAttachmentScanBytes))
		if copyErr != nil {
			state.addWarning(fmt.Sprintf("failed to read attachment part %s: %v", partLabel, copyErr))
			state.budget.truncated = true
		}

		state.attachments = append(state.attachments, gmailDecodedAttachment{
			Filename: filename,
			MimeType: mediaType,
			Size:     n,
		})

		return
	}

	if mediaType == mediaTypeRFC822 {
		if depth >= maxMIMEDepth {
			state.addWarning(fmt.Sprintf("MIME nesting depth exceeded max (%d) on part %s", maxMIMEDepth, partLabel))
			state.budget.truncated = true

			return
		}

		decReader, rawCap := wrapTransferDecoder(body, transferEncoding, state.budget.rawTransferCap())
		parseEncapsulatedRFC822(decReader, partLabel, depth+1, "", state)

		if rawCap != nil && rawCap.exceeded {
			state.budget.truncated = true
		}

		return
	}

	charset := ""
	if params != nil {
		charset = params["charset"]
	}

	switch mediaType {
	case defaultGoogleExportDoc, "":
		state.appendPlainPart(body, transferEncoding, charset, partLabel)
	case mediaTypeTextHTML:
		state.appendHTMLPart(body, transferEncoding, charset, partLabel)
	}
}

func (s *mimeDecodeState) readTextPart(
	body io.Reader,
	transferEncoding string,
	rawCharset string,
	partLabel string,
	sep string,
) (string, bool) {
	if s.budget.truncated {
		return "", false
	}

	decReader, rawCap := wrapTransferDecoder(body, transferEncoding, s.budget.rawTransferCap())

	enc, supported := resolveMIMECharset(rawCharset)
	if !supported {
		s.addWarning(fmt.Sprintf("unsupported charset %q on part %s", strings.TrimSpace(rawCharset), partLabel))
	}

	utf8Reader := decReader
	if enc != nil {
		utf8Reader = transform.NewReader(decReader, enc.NewDecoder())
	}

	rem := s.budget.remaining()
	sepLen := len(sep)
	textRem := max(0, rem-sepLen)

	buf, err := io.ReadAll(io.LimitReader(utf8Reader, int64(textRem)+1))
	if rawCap != nil && rawCap.exceeded {
		if sepLen > 0 && len(buf) > 0 {
			s.budget.recordBytesRead([]byte(sep))
		}

		s.budget.recordBytesRead(buf)
		s.budget.truncated = true

		return "", false
	}

	if len(buf) > textRem {
		if sepLen > 0 {
			s.budget.recordBytesRead([]byte(sep))
		}

		s.budget.recordBytesRead(buf)
		s.budget.truncated = true

		if textRem == 0 {
			return "", false
		}

		trimmed := trimUTF8PrefixBytes(buf[:textRem])
		if !supported {
			trimmed = []byte(strings.ToValidUTF8(string(trimmed), "\uFFFD"))
			if len(trimmed) > textRem {
				trimmed = trimUTF8PrefixBytes(trimmed[:textRem])
			}
		}

		if len(trimmed) == 0 {
			return "", false
		}

		s.budget.used += sepLen + len(trimmed)

		return string(trimmed), true
	}

	if err != nil {
		if sepLen > 0 && len(buf) > 0 {
			s.budget.recordBytesRead([]byte(sep))
		}

		s.budget.recordBytesRead(buf)
		s.addWarning(fmt.Sprintf("failed to decode part %s: %v", partLabel, err))
		s.budget.truncated = true

		return "", false
	}

	if len(buf) == 0 {
		return "", true
	}

	if !supported {
		valid := strings.ToValidUTF8(string(buf), "\uFFFD")
		if len(valid) > textRem {
			if sepLen > 0 {
				s.budget.recordBytesRead([]byte(sep))
			}

			s.budget.recordBytesRead([]byte(valid))
			s.budget.truncated = true

			if textRem == 0 {
				return "", false
			}

			trimmed := trimUTF8PrefixBytes([]byte(valid[:textRem]))
			if len(trimmed) == 0 {
				return "", false
			}

			s.budget.used += sepLen + len(trimmed)

			return string(trimmed), true
		}

		buf = []byte(valid)
	}

	if sepLen > 0 {
		s.budget.recordBytesRead([]byte(sep))
	}

	s.budget.recordBytesRead(buf)
	s.budget.used += sepLen + len(buf)

	return string(buf), true
}

func resolveMIMECharset(rawCharset string) (encoding.Encoding, bool) {
	norm := strings.ToLower(strings.TrimSpace(rawCharset))
	if norm == "" || norm == "utf-8" || norm == "utf8" || norm == "us-ascii" || norm == "ascii" {
		return nil, true
	}

	if enc, err := ianaindex.MIME.Encoding(norm); err == nil && enc != nil {
		return enc, true
	}

	if enc, err := ianaindex.IANA.Encoding(norm); err == nil && enc != nil {
		return enc, true
	}

	if enc, err := htmlindex.Get(norm); err == nil && enc != nil {
		return enc, true
	}

	return nil, false
}

func decodeRFC2047Header(raw string) string {
	if !strings.Contains(raw, "=?") {
		return raw
	}

	dec := mime.WordDecoder{
		CharsetReader: func(charset string, input io.Reader) (io.Reader, error) {
			enc, ok := resolveMIMECharset(charset)
			if !ok || enc == nil {
				return input, nil
			}

			return transform.NewReader(input, enc.NewDecoder()), nil
		},
	}

	decoded, err := dec.DecodeHeader(raw)
	if err != nil {
		return raw
	}

	return decoded
}

func formatForwardedHeaders(headers map[string]string) string {
	ordered := []struct {
		key   string
		label string
	}{
		{headerFrom, "From"},
		{"to", "To"},
		{"cc", "Cc"},
		{"date", "Date"},
		{headerSubject, "Subject"},
	}

	lines := make([]string, 0, len(ordered))

	for _, item := range ordered {
		if val := strings.TrimSpace(headers[item.key]); val != "" {
			lines = append(lines, item.label+": "+decodeRFC2047Header(val))
		}
	}

	if len(lines) == 0 {
		return ""
	}

	return "--- Forwarded message ---\n" + strings.Join(lines, "\n")
}

func extractPartCharset(contentTypeHeader, fallbackMimeType string) string {
	if strings.TrimSpace(contentTypeHeader) != "" {
		if _, params, err := mime.ParseMediaType(contentTypeHeader); err == nil {
			if cs := strings.TrimSpace(params["charset"]); cs != "" {
				return cs
			}
		}
	}

	if strings.TrimSpace(fallbackMimeType) != "" {
		if _, params, err := mime.ParseMediaType(fallbackMimeType); err == nil {
			if cs := strings.TrimSpace(params["charset"]); cs != "" {
				return cs
			}
		}
	}

	return ""
}

func extractContentDisposition(contentDisposition, contentType string) (string, string) {
	dispType := ""
	filename := ""

	if strings.TrimSpace(contentDisposition) != "" {
		if dt, dispParams, err := mime.ParseMediaType(contentDisposition); err == nil {
			dispType = strings.TrimSpace(dt)
			filename = strings.TrimSpace(dispParams["filename"])
		}
	}

	if filename == "" && strings.TrimSpace(contentType) != "" {
		if _, ctParams, err := mime.ParseMediaType(contentType); err == nil {
			filename = strings.TrimSpace(ctParams["name"])
		}
	}

	return dispType, filename
}

func gmailSDKPartHeaders(headers []*gmail.MessagePartHeader) map[string]string {
	out := make(map[string]string, len(headers))

	for _, h := range headers {
		if h == nil {
			continue
		}

		key := strings.ToLower(strings.TrimSpace(h.Name))
		if key == "" {
			continue
		}

		if _, exists := out[key]; !exists {
			out[key] = h.Value
		}
	}

	return out
}

func gmailMapPartHeaders(raw any) map[string]string {
	rawHeaders, ok := raw.([]any)
	if !ok {
		return map[string]string{}
	}

	out := make(map[string]string, len(rawHeaders))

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

		if _, exists := out[key]; !exists {
			out[key] = val
		}
	}

	return out
}

func childPartLabel(parent string, idx int) string {
	idxStr := strconv.Itoa(idx)
	if parent == "" || parent == partLabelRoot {
		return idxStr
	}

	return parent + "." + idxStr
}

type multipartLineState uint8

const (
	multipartLineMatching multipartLineState = iota
	multipartLineOpeningTrailingLWSP
	multipartLineOpeningAfterCR
	multipartLineClosingTrailingLWSP
	multipartLineClosingAfterCR
	multipartLineSkip
)

// isValidMIMEBoundary validates a multipart boundary per RFC 2046 section 5.1.1:
// 1..70 ASCII bchars, with the final byte restricted to bcharsnospace.
func isValidMIMEBoundary(b string) bool {
	if len(b) == 0 || len(b) > maxMIMEBoundaryLen {
		return false
	}

	if b[len(b)-1] == ' ' {
		return false
	}

	for i := range len(b) {
		c := b[i]
		if (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') {
			continue
		}

		switch c {
		case '\'', '(', ')', '+', '_', ',', '-', '.', '/', ':', '=', '?', ' ':
			continue
		default:
			return false
		}
	}

	return true
}

// multipartClosingTracker wraps a multipart body reader with O(1) memory line
// tracking to detect whether a valid closing delimiter (--<boundary>--) was
// actually observed after an opening delimiter using the same newline convention.
type multipartClosingTracker struct {
	r           io.Reader
	opening     string
	closing     string
	state       multipartLineState
	matchIdx    int
	prevCR      bool
	sawOpening  bool
	requireCRLF bool
	sawClosing  bool
	sawEOF      bool
}

func newMultipartClosingTracker(r io.Reader, boundary string) *multipartClosingTracker {
	opening := "--" + boundary

	return &multipartClosingTracker{
		r:       r,
		opening: opening,
		closing: opening + "--",
	}
}

func (t *multipartClosingTracker) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if n > 0 {
		t.consume(p[:n])
	}

	if err != nil {
		if errors.Is(err, io.EOF) {
			t.sawEOF = true

			return n, io.EOF
		}

		return n, fmt.Errorf("read multipart stream: %w", err)
	}

	return n, nil
}

func (t *multipartClosingTracker) startNextLine() {
	t.matchIdx = 0

	if !t.sawOpening || !t.requireCRLF || t.prevCR {
		t.state = multipartLineMatching
	} else {
		t.state = multipartLineSkip
	}
}

func (t *multipartClosingTracker) consume(data []byte) {
	if t.sawClosing {
		return
	}

	for _, b := range data {
		t.consumeByte(b)
		t.prevCR = b == '\r'

		if t.sawClosing {
			return
		}
	}
}

func (t *multipartClosingTracker) consumeByte(b byte) {
	switch t.state {
	case multipartLineMatching:
		target := t.opening
		if t.sawOpening {
			target = t.closing
		}

		switch b {
		case target[t.matchIdx]:
			t.matchIdx++
			if t.matchIdx == len(target) {
				if t.sawOpening {
					t.state = multipartLineClosingTrailingLWSP
				} else {
					t.state = multipartLineOpeningTrailingLWSP
				}
			}
		case '\n':
			t.startNextLine()
		default:
			t.state = multipartLineSkip
		}
	case multipartLineOpeningTrailingLWSP:
		switch b {
		case ' ', '\t':
		case '\r':
			t.state = multipartLineOpeningAfterCR
		case '\n':
			t.sawOpening = true
			t.requireCRLF = false
			t.startNextLine()
		default:
			t.state = multipartLineSkip
		}
	case multipartLineOpeningAfterCR:
		if b == '\n' {
			t.sawOpening = true
			t.requireCRLF = true
			t.startNextLine()
		} else {
			t.state = multipartLineSkip
		}
	case multipartLineClosingTrailingLWSP:
		switch b {
		case ' ', '\t':
		case '\r':
			t.state = multipartLineClosingAfterCR
		case '\n':
			t.sawClosing = true
			t.startNextLine()
		default:
			t.state = multipartLineSkip
		}
	case multipartLineClosingAfterCR:
		if b == '\n' {
			t.sawClosing = true
			t.startNextLine()
		} else {
			t.state = multipartLineSkip
		}
	case multipartLineSkip:
		if b == '\n' {
			t.startNextLine()
		}
	}
}

func (t *multipartClosingTracker) sawClosingDelimiter() bool {
	return t.sawClosing || (t.sawEOF && t.state == multipartLineClosingTrailingLWSP)
}

type rawCapReader struct {
	r        io.Reader
	limit    int64
	read     int64
	exceeded bool
}

func (c *rawCapReader) Read(p []byte) (int, error) {
	if c.exceeded {
		return 0, io.EOF
	}

	allow := (c.limit + 1) - c.read
	if allow <= 0 {
		c.exceeded = true
		return 0, io.EOF
	}

	if int64(len(p)) > allow {
		p = p[:allow]
	}

	n, err := c.r.Read(p)
	c.read += int64(n)

	if c.read > c.limit {
		c.exceeded = true
		return 0, io.EOF
	}

	if err != nil {
		if errors.Is(err, io.EOF) {
			return n, io.EOF
		}

		return n, fmt.Errorf("read bounded mime stream: %w", err)
	}

	return n, nil
}

type base64StreamCleaner struct {
	r   io.Reader
	eof bool
	buf [1024]byte
}

func (c *base64StreamCleaner) Read(p []byte) (int, error) {
	if c.eof {
		return 0, io.EOF
	}

	if len(p) == 0 {
		return 0, nil
	}

	for {
		maxRead := min(len(p), len(c.buf))
		n, err := c.r.Read(c.buf[:maxRead])

		written := 0

		for i := range n {
			b := c.buf[i]
			if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
				continue
			}

			if b == '=' {
				c.eof = true
				break
			}

			p[written] = b
			written++
		}

		if written > 0 {
			if c.eof || errors.Is(err, io.EOF) {
				return written, io.EOF
			}

			if err != nil {
				return written, fmt.Errorf("read base64 mime stream: %w", err)
			}

			return written, nil
		}

		if c.eof {
			return 0, io.EOF
		}

		if err != nil {
			if errors.Is(err, io.EOF) {
				return 0, io.EOF
			}

			return 0, fmt.Errorf("read base64 mime stream: %w", err)
		}
	}
}

func wrapTransferDecoder(body io.Reader, transferEncoding string, rawLimit int64) (io.Reader, *rawCapReader) {
	rawCap := &rawCapReader{r: body, limit: rawLimit}

	switch strings.ToLower(strings.TrimSpace(transferEncoding)) {
	case "base64":
		return base64.NewDecoder(base64.RawStdEncoding, &base64StreamCleaner{r: rawCap}), rawCap
	case "quoted-printable":
		return quotedprintable.NewReader(rawCap), rawCap
	default:
		return rawCap, rawCap
	}
}

func newBase64URLReader(raw string) io.Reader {
	enc := base64.RawURLEncoding
	if strings.ContainsAny(raw, "+/") {
		enc = base64.RawStdEncoding
	}

	return base64.NewDecoder(enc, &base64StreamCleaner{r: strings.NewReader(raw)})
}

func trimUTF8PrefixBytes(b []byte) []byte {
	for len(b) > 0 && !utf8.Valid(b[max(0, len(b)-utf8.UTFMax):]) {
		r, size := utf8.DecodeLastRune(b)
		if r == utf8.RuneError && size == 1 {
			b = b[:len(b)-1]
			continue
		}

		break
	}

	return b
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

func buildGmailDecodedArtifactRef(decoded gmailDecodedMessage, sourceOp, argsSummary string) artifactRef {
	shaHex := decoded.sha256Hex
	if shaHex == "" {
		sum := sha256.Sum256([]byte(decoded.TextPlain + "\n" + decoded.TextHTML))
		shaHex = hex.EncodeToString(sum[:])
	}

	bytesRead := decoded.bytesRead
	if bytesRead == 0 {
		bytesRead = len(decoded.TextPlain) + len(decoded.TextHTML)
	}

	capBytes := decoded.capBytes
	if capBytes == 0 {
		capBytes = maxDecodedBodyBytes
	}

	return artifactRef{
		Schema:            artifactRefSchema,
		SHA256:            shaHex,
		SizeBytesRead:     bytesRead,
		ExceededCapBytes:  capBytes,
		MimeType:          defaultGoogleExportDoc,
		SourceOp:          sourceOp,
		SourceArgsSummary: argsSummary,
	}
}

func gmailDecodeIncompleteHint(kind string, warnings []string) string {
	if len(warnings) > 0 {
		return fmt.Sprintf("decoded Gmail %s was truncated or incomplete: %s", kind, strings.Join(warnings, "; "))
	}

	return fmt.Sprintf("decoded Gmail %s exceeded 512 KiB budget", kind)
}

func buildGmailThreadArtifactRef(decoded gmailDecodedThread, sourceOp, argsSummary string) artifactRef {
	shaHex := decoded.sha256Hex
	if shaHex == "" {
		sum := sha256.Sum256([]byte(sourceOp + ":" + argsSummary))
		shaHex = hex.EncodeToString(sum[:])
	}

	capBytes := decoded.capBytes
	if capBytes == 0 {
		capBytes = maxDecodedBodyBytes
	}

	return artifactRef{
		Schema:            artifactRefSchema,
		SHA256:            shaHex,
		SizeBytesRead:     decoded.bytesRead,
		ExceededCapBytes:  capBytes,
		MimeType:          defaultGoogleExportDoc,
		SourceOp:          sourceOp,
		SourceArgsSummary: argsSummary,
	}
}
