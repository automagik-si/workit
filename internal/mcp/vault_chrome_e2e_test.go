package mcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const chromeBinaryPath = "/usr/bin/google-chrome"

var (
	errTestWSUpgradeStatus = errors.New("unexpected ws upgrade status")
	errTestWSAccept        = errors.New("mismatched Sec-WebSocket-Accept")
	errTestCDPError        = errors.New("cdp command failed")
)

type capturedBrowserHTTP struct {
	Method      string
	Path        string
	RawQuery    string
	RequestURI  string
	Status      int
	Origins     []string
	Referer     string
	ReqHeaders  http.Header
	RespHeaders http.Header
	Body        string
	RespBody    string
}

type statusCaptureWriter struct {
	http.ResponseWriter
	status  int
	respBuf bytes.Buffer
}

func (w *statusCaptureWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCaptureWriter) Write(p []byte) (int, error) {
	_, _ = w.respBuf.Write(p)

	n, err := w.ResponseWriter.Write(p)
	if err != nil {
		return n, fmt.Errorf("write captured response: %w", err)
	}

	return n, nil
}

// minimalLoopbackWS is a zero-dependency RFC 6455 loopback client for talking to Chrome DevTools Protocol in tests.
type minimalLoopbackWS struct {
	conn net.Conn
	br   *bufio.Reader
	mu   sync.Mutex
}

func dialLoopbackCDP(ctx context.Context, rawURL string) (*minimalLoopbackWS, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parse cdp ws url: %w", err)
	}

	var d net.Dialer

	conn, err := d.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return nil, fmt.Errorf("dial cdp ws: %w", err)
	}

	keyRaw := make([]byte, 16)
	if _, err = io.ReadFull(rand.Reader, keyRaw); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read ws key: %w", err)
	}

	wsKey := base64.StdEncoding.EncodeToString(keyRaw)
	reqStr := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		u.RequestURI(), u.Host, wsKey,
	)

	if _, err = conn.Write([]byte(reqStr)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("write ws handshake: %w", err)
	}

	br := bufio.NewReader(conn)

	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read ws handshake response: %w", err)
	}

	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: %d", errTestWSUpgradeStatus, resp.StatusCode)
	}

	h := sha1.Sum([]byte(wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	wantAccept := base64.StdEncoding.EncodeToString(h[:])

	if resp.Header.Get("Sec-WebSocket-Accept") != wantAccept {
		_ = conn.Close()
		return nil, errTestWSAccept
	}

	return &minimalLoopbackWS{conn: conn, br: br}, nil
}

func (c *minimalLoopbackWS) Close() error {
	if err := c.conn.Close(); err != nil {
		return fmt.Errorf("close ws conn: %w", err)
	}

	return nil
}

func (c *minimalLoopbackWS) WriteText(payload []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	var hdr bytes.Buffer
	hdr.WriteByte(0x81) // FIN | text

	n := len(payload)
	switch {
	case n < 126:
		hdr.WriteByte(byte(0x80 | n))
	case n <= 65535:
		hdr.WriteByte(0x80 | 126)

		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(n))
		hdr.Write(b[:])
	default:
		hdr.WriteByte(0x80 | 127)

		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(n))
		hdr.Write(b[:])
	}

	var mask [4]byte
	if _, err := io.ReadFull(rand.Reader, mask[:]); err != nil {
		return fmt.Errorf("read ws mask: %w", err)
	}

	hdr.Write(mask[:])

	masked := make([]byte, n)
	for i := range payload {
		masked[i] = payload[i] ^ mask[i%4]
	}

	if _, err := c.conn.Write(hdr.Bytes()); err != nil {
		return fmt.Errorf("write ws frame header: %w", err)
	}

	if _, err := c.conn.Write(masked); err != nil {
		return fmt.Errorf("write ws frame payload: %w", err)
	}

	return nil
}

func (c *minimalLoopbackWS) ReadText(deadline time.Time) ([]byte, error) {
	if err := c.conn.SetReadDeadline(deadline); err != nil {
		return nil, fmt.Errorf("set ws read deadline: %w", err)
	}

	var out bytes.Buffer

	for {
		var h [2]byte
		if _, err := io.ReadFull(c.br, h[:]); err != nil {
			return nil, fmt.Errorf("read ws header: %w", err)
		}

		fin := (h[0] & 0x80) != 0
		opcode := h[0] & 0x0f
		masked := (h[1] & 0x80) != 0
		plen := uint64(h[1] & 0x7f)

		switch plen {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return nil, fmt.Errorf("read ws ext16 len: %w", err)
			}

			plen = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return nil, fmt.Errorf("read ws ext64 len: %w", err)
			}

			plen = binary.BigEndian.Uint64(ext[:])
		}

		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(c.br, mask[:]); err != nil {
				return nil, fmt.Errorf("read ws mask: %w", err)
			}
		}

		data := make([]byte, plen)
		if _, err := io.ReadFull(c.br, data); err != nil {
			return nil, fmt.Errorf("read ws payload: %w", err)
		}

		if masked {
			for i := range data {
				data[i] ^= mask[i%4]
			}
		}

		if opcode == 0x8 {
			return nil, io.EOF
		}

		if opcode == 0x9 || opcode == 0xa {
			continue
		}

		out.Write(data)

		if fin {
			return out.Bytes(), nil
		}
	}
}

type cdpConsoleError struct {
	Kind      string
	Source    string
	Level     string
	Text      string
	URL       string
	PostLogin bool
	Raw       string
}

type cdpTestSession struct {
	ws          *minimalLoopbackWS
	nextID      int
	postLogin   bool
	consoleErrs []cdpConsoleError
	cspErrs     []string
}

func (s *cdpTestSession) call(method string, params map[string]any) (json.RawMessage, error) {
	s.nextID++
	reqID := s.nextID

	reqBody, err := json.Marshal(map[string]any{
		"id":     reqID,
		"method": method,
		"params": params,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal cdp request %s: %w", method, err)
	}

	if err = s.ws.WriteText(reqBody); err != nil {
		return nil, err
	}

	deadline := time.Now().Add(20 * time.Second)
	for {
		raw, rErr := s.ws.ReadText(deadline)
		if rErr != nil {
			return nil, fmt.Errorf("cdp %s read: %w", method, rErr)
		}

		var msg struct {
			ID     int             `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
			Result json.RawMessage `json:"result"`
			Error  *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if uErr := json.Unmarshal(raw, &msg); uErr != nil {
			continue
		}

		if msg.ID == 0 {
			s.recordEvent(msg.Method, msg.Params)
			continue
		}

		if msg.ID != reqID {
			continue
		}

		if msg.Error != nil {
			return nil, fmt.Errorf("%w: %s (%d): %s", errTestCDPError, method, msg.Error.Code, msg.Error.Message)
		}

		return msg.Result, nil
	}
}

func (s *cdpTestSession) recordEvent(method string, params json.RawMessage) {
	switch method {
	case "Runtime.exceptionThrown":
		s.consoleErrs = append(s.consoleErrs, cdpConsoleError{
			Kind:      method,
			PostLogin: s.postLogin,
			Raw:       string(params),
		})
	case "Runtime.consoleAPICalled":
		var ev struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(params, &ev) == nil && ev.Type == "error" {
			s.consoleErrs = append(s.consoleErrs, cdpConsoleError{
				Kind:      method,
				Level:     ev.Type,
				PostLogin: s.postLogin,
				Raw:       string(params),
			})
		}
	case "Log.entryAdded":
		var ev struct {
			Entry struct {
				Source string `json:"source"`
				Level  string `json:"level"`
				Text   string `json:"text"`
				URL    string `json:"url"`
			} `json:"entry"`
		}
		if json.Unmarshal(params, &ev) == nil {
			if strings.Contains(strings.ToLower(ev.Entry.Text), "content security policy") || ev.Entry.Source == "security" {
				s.cspErrs = append(s.cspErrs, ev.Entry.Text)
			} else if ev.Entry.Level == "error" {
				s.consoleErrs = append(s.consoleErrs, cdpConsoleError{
					Kind:      method,
					Source:    ev.Entry.Source,
					Level:     ev.Entry.Level,
					Text:      ev.Entry.Text,
					URL:       ev.Entry.URL,
					PostLogin: s.postLogin,
					Raw:       string(params),
				})
			}
		}
	}
}

func isExpectedPreLoginSessionProbe401(entry cdpConsoleError, resourceURL string) bool {
	return !entry.PostLogin &&
		entry.Kind == "Log.entryAdded" &&
		entry.Source == "network" &&
		entry.Level == "error" &&
		entry.URL == resourceURL+"/vault/v1/session" &&
		strings.Contains(entry.Text, "status of 401")
}

func unexpectedChromeConsoleErrors(entries []cdpConsoleError, resourceURL string) []cdpConsoleError {
	var unexpected []cdpConsoleError

	for _, entry := range entries {
		if isExpectedPreLoginSessionProbe401(entry, resourceURL) {
			continue
		}

		unexpected = append(unexpected, entry)
	}

	return unexpected
}

func assertNoUnexpectedChromeConsoleErrors(t *testing.T, cdp *cdpTestSession, resourceURL string) {
	t.Helper()

	wantProbeURL := resourceURL + "/vault/v1/session"
	if unexpected := unexpectedChromeConsoleErrors(cdp.consoleErrs, resourceURL); len(unexpected) > 0 {
		t.Fatalf("unexpected Chrome console/JS errors (only pre-login status of 401 on %s is permitted): %+v", wantProbeURL, unexpected)
	}
}

func TestVaultChromePreLoginConsoleErrorFilter(t *testing.T) {
	t.Parallel()

	const resourceURL = "http://localhost:18443"
	probeURL := resourceURL + "/vault/v1/session"

	validPreLogin401 := cdpConsoleError{
		Kind:      "Log.entryAdded",
		Source:    "network",
		Level:     "error",
		Text:      "Failed to load resource: the server responded with a status of 401 (Unauthorized)",
		URL:       probeURL,
		PostLogin: false,
	}
	if unexpected := unexpectedChromeConsoleErrors([]cdpConsoleError{validPreLogin401}, resourceURL); len(unexpected) != 0 {
		t.Fatalf("expected valid pre-login 401 probe to be exempted, got unexpected: %+v", unexpected)
	}

	disguised500 := cdpConsoleError{
		Kind:      "Log.entryAdded",
		Source:    "network",
		Level:     "error",
		Text:      "Failed to load resource: the server responded with a status of 500 (trace 401)",
		URL:       probeURL,
		PostLogin: false,
	}
	if unexpected := unexpectedChromeConsoleErrors([]cdpConsoleError{disguised500}, resourceURL); len(unexpected) != 1 {
		t.Fatalf("status of 500 (trace 401) must NOT be exempted, got unexpected=%+v", unexpected)
	}

	postLogin401 := validPreLogin401
	postLogin401.PostLogin = true

	if unexpected := unexpectedChromeConsoleErrors([]cdpConsoleError{postLogin401}, resourceURL); len(unexpected) != 1 {
		t.Fatalf("post-login 401 must NOT be exempted, got unexpected=%+v", unexpected)
	}

	wrongURL401 := validPreLogin401
	wrongURL401.URL = resourceURL + "/vault/v1/create"

	if unexpected := unexpectedChromeConsoleErrors([]cdpConsoleError{wrongURL401}, resourceURL); len(unexpected) != 1 {
		t.Fatalf("401 on non-session URL must NOT be exempted, got unexpected=%+v", unexpected)
	}

	wrongSource401 := validPreLogin401
	wrongSource401.Source = "javascript"

	if unexpected := unexpectedChromeConsoleErrors([]cdpConsoleError{wrongSource401}, resourceURL); len(unexpected) != 1 {
		t.Fatalf("non-network 401 console error must NOT be exempted, got unexpected=%+v", unexpected)
	}
}

func auditCapturedChromeHTTP(
	t *testing.T,
	reqs []capturedBrowserHTTP,
	resourceURL string,
	needles []encodedCanaryNeedle,
	isBrowserMutation func(req capturedBrowserHTTP) bool,
) (int, []capturedForensicHTTP) {
	t.Helper()

	mutationCount := 0
	forensicTranscript := make([]capturedForensicHTTP, 0, len(reqs))

	for _, req := range reqs {
		if isBrowserMutation != nil && isBrowserMutation(req) {
			mutationCount++

			if len(req.Origins) != 1 || req.Origins[0] != resourceURL {
				t.Fatalf("real Chrome %s %s sent Origin=%v, want [%s] (must NOT be Origin: null!)", req.Method, req.Path, req.Origins, resourceURL)
			}

			if req.Referer != "" {
				t.Fatalf("real Chrome %s %s sent non-empty Referer=%q", req.Method, req.Path, req.Referer)
			}
		}

		reqHdrBytes := serializeForensicHeaders(req.ReqHeaders)
		respHdrBytes := serializeForensicHeaders(req.RespHeaders)
		auditFields := []struct {
			name string
			data []byte
		}{
			{name: "request_uri", data: []byte(req.RequestURI)},
			{name: "raw_query", data: []byte(req.RawQuery)},
			{name: "req_headers", data: reqHdrBytes},
			{name: "resp_headers", data: respHdrBytes},
			{name: "req_body", data: []byte(req.Body)},
			{name: "resp_body", data: []byte(req.RespBody)},
		}

		for _, field := range auditFields {
			fieldStr := string(field.data)
			for _, forbidden := range []string{"clientExtensionResults", `"prf"`} {
				if strings.Contains(fieldStr, forbidden) {
					t.Fatalf("HTTP %s %s (%s) leaked forbidden WebAuthn PRF field %q", req.Method, req.Path, field.name, forbidden)
				}
			}

			if leaks := scanBytesForCanaries(req.Method+" "+req.Path+":"+field.name, field.data, needles, nil); len(leaks) > 0 {
				t.Fatalf("HTTP %s %s (%s) leaked encoded canary: %+v", req.Method, req.Path, field.name, leaks)
			}
		}

		forensicTranscript = append(forensicTranscript, capturedForensicHTTP{
			Leg:         rgLegClientServer,
			Method:      req.Method,
			URL:         resourceURL + req.RequestURI,
			Path:        req.Path,
			RawQuery:    req.RawQuery,
			ReqHeaders:  req.ReqHeaders.Clone(),
			ReqBody:     []byte(req.Body),
			RespStatus:  req.Status,
			RespHeaders: req.RespHeaders.Clone(),
			RespBody:    []byte(req.RespBody),
		})
	}

	return mutationCount, forensicTranscript
}

type chromeSentinelVisibilityAudit struct {
	Visible              bool     `json:"visible"`
	AncestorsChecked     int      `json:"ancestorsChecked"`
	InvisibleAncestors   []string `json:"invisibleAncestors"`
	InnerTextHasSentinel bool     `json:"innerTextHasSentinel"`
	InnerTextHasBody     bool     `json:"innerTextHasBody"`
	FontSizePx           float64  `json:"fontSizePx"`
	TextNodeFound        bool     `json:"textNodeFound"`
	SentinelOffsetInText int      `json:"sentinelOffsetInText"`
	RangeRectCount       int      `json:"rangeRectCount"`
	RangeWidth           float64  `json:"rangeWidth"`
	RangeHeight          float64  `json:"rangeHeight"`
	AllRectsPositive     bool     `json:"allRectsPositive"`
	AllRectsInViewport   bool     `json:"allRectsInViewport"`
	AllRectsUnclipped    bool     `json:"allRectsUnclipped"`
	ClippingAncestors    int      `json:"clippingAncestors"`
	FailureReasons       []string `json:"failureReasons"`
}

func verifyChromeSentinelVisibility(
	t *testing.T,
	cdp *cdpTestSession,
	elementID string,
	sentinel string,
	canonicalBody string,
) chromeSentinelVisibilityAudit {
	t.Helper()

	var audit chromeSentinelVisibilityAudit
	cdp.evalJSON(t, fmt.Sprintf(`(() => {
		const el = document.getElementById(%q);
		if (!el) throw new Error("#" + %q + " missing");
		const sentinel = %q;
		const canonicalBody = %q;
		const tol = 1.0;

		const invisibleAncestors = [];
		const failureReasons = [];
		let ancestorsChecked = 0;
		let cur = el;
		while (cur) {
			ancestorsChecked += 1;
			const cs = window.getComputedStyle(cur);
			const rect = cur.getBoundingClientRect();
			const rects = cur.getClientRects();
			const opacity = parseFloat(cs.opacity);
			const fontSize = parseFloat(cs.fontSize);
			if (cs.display === "none" || cs.visibility !== "visible" || !(opacity > 0) ||
				rects.length === 0 || !(rect.width > 0 && rect.height > 0) || !(fontSize > 0)) {
				invisibleAncestors.push(
					cur.tagName + (cur.id ? "#" + cur.id : "") +
					": display=" + cs.display + " visibility=" + cs.visibility +
					" opacity=" + cs.opacity + " rects=" + rects.length +
					" box=" + rect.width + "x" + rect.height + " font=" + cs.fontSize
				);
			}
			if (cur === document.body) break;
			cur = cur.parentElement;
		}
		if (invisibleAncestors.length > 0) {
			failureReasons.push("invisible_ancestors:" + invisibleAncestors.join(";"));
		}

		const elStyle = window.getComputedStyle(el);
		const fontSizePx = parseFloat(elStyle.fontSize) || 0;
		const innerText = el.innerText || "";
		const innerTextHasSentinel = innerText.includes(sentinel);
		const innerTextHasBody = canonicalBody === "" || innerText.includes(canonicalBody);
		if (!innerTextHasSentinel) failureReasons.push("innerText_missing_sentinel");
		if (!innerTextHasBody) failureReasons.push("innerText_missing_body");

		const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
		let foundNode = null;
		let foundOffset = -1;
		while (walker.nextNode()) {
			const tn = walker.currentNode;
			const val = tn.nodeValue || "";
			const idx = val.indexOf(sentinel);
			if (idx >= 0) {
				foundNode = tn;
				foundOffset = idx;
				break;
			}
		}

		let rangeRectCount = 0;
		let rangeWidth = 0;
		let rangeHeight = 0;
		let allRectsPositive = false;
		let allRectsInViewport = false;
		let allRectsUnclipped = false;
		let clippingAncestors = 0;

		if (!foundNode) {
			failureReasons.push("text_node_not_found");
		} else {
			const range = document.createRange();
			range.setStart(foundNode, foundOffset);
			range.setEnd(foundNode, foundOffset + sentinel.length);

			const isClipOverflow = (v) => v === "hidden" || v === "clip" || v === "scroll" || v === "auto";
			const isScrollableOverflow = (v) => v === "scroll" || v === "auto";

			// Scroll the Range center into every scrollable container first, then into the viewport.
			let scrollNode = el;
			while (scrollNode && scrollNode !== document.documentElement && scrollNode !== document.body) {
				const scs = window.getComputedStyle(scrollNode);
				const rBox0 = range.getBoundingClientRect();
				const sBox = scrollNode.getBoundingClientRect();
				if (isScrollableOverflow(scs.overflowY) && scrollNode.scrollHeight > scrollNode.clientHeight) {
					scrollNode.scrollTop += (rBox0.top + rBox0.height / 2) - (sBox.top + sBox.height / 2);
				}
				if (isScrollableOverflow(scs.overflowX) && scrollNode.scrollWidth > scrollNode.clientWidth) {
					scrollNode.scrollLeft += (rBox0.left + rBox0.width / 2) - (sBox.left + sBox.width / 2);
				}
				scrollNode = scrollNode.parentElement;
			}

			const rBoxPreScroll = range.getBoundingClientRect();
			window.scrollBy(
				(rBoxPreScroll.left + rBoxPreScroll.width / 2) - window.innerWidth / 2,
				(rBoxPreScroll.top + rBoxPreScroll.height / 2) - window.innerHeight / 2
			);

			const rRects = Array.from(range.getClientRects());
			rangeRectCount = rRects.length;
			const rBox = range.getBoundingClientRect();
			rangeWidth = rBox.width;
			rangeHeight = rBox.height;

			// Compute the intersection of the viewport and EVERY clipping container from el up to documentElement.
			let clipLeft = 0;
			let clipTop = 0;
			let clipRight = window.innerWidth;
			let clipBottom = window.innerHeight;

			let clipNode = el;
			while (clipNode) {
				const ccs = window.getComputedStyle(clipNode);
				const clipsX = isClipOverflow(ccs.overflow) || isClipOverflow(ccs.overflowX);
				const clipsY = isClipOverflow(ccs.overflow) || isClipOverflow(ccs.overflowY);
				if (clipsX || clipsY) {
					clippingAncestors += 1;
					if (clipNode === document.documentElement) {
						if (clipsX) {
							clipLeft = Math.max(clipLeft, 0);
							clipRight = Math.min(clipRight, document.documentElement.clientWidth);
						}
						if (clipsY) {
							clipTop = Math.max(clipTop, 0);
							clipBottom = Math.min(clipBottom, document.documentElement.clientHeight);
						}
					} else {
						const box = clipNode.getBoundingClientRect();
						const isInline = ccs.display === "inline";
						if (clipsX) {
							const cLeft = isInline ? box.left : (box.left + clipNode.clientLeft);
							const cRight = isInline ? box.right : (cLeft + clipNode.clientWidth);
							clipLeft = Math.max(clipLeft, cLeft);
							clipRight = Math.min(clipRight, cRight);
						}
						if (clipsY) {
							const cTop = isInline ? box.top : (box.top + clipNode.clientTop);
							const cBottom = isInline ? box.bottom : (cTop + clipNode.clientHeight);
							clipTop = Math.max(clipTop, cTop);
							clipBottom = Math.min(clipBottom, cBottom);
						}
					}
				}
				if (clipNode === document.documentElement) break;
				clipNode = clipNode.parentElement;
			}

			if (rRects.length === 0) {
				failureReasons.push("empty_client_rects");
			} else {
				allRectsPositive = true;
				allRectsInViewport = true;
				allRectsUnclipped = clipRight > clipLeft && clipBottom > clipTop;
				if (!allRectsUnclipped) {
					failureReasons.push("empty_clip_intersection:x=[" + clipLeft.toFixed(1) + "," + clipRight.toFixed(1) + "],y=[" + clipTop.toFixed(1) + "," + clipBottom.toFixed(1) + "]");
				}
				for (let i = 0; i < rRects.length; i++) {
					const r = rRects[i];
					if (!(r.width > 0 && r.height > 0)) {
						allRectsPositive = false;
						failureReasons.push("zero_rect[" + i + "]:" + r.width + "x" + r.height);
					}
					if (r.left < -tol || r.top < -tol || r.right > window.innerWidth + tol || r.bottom > window.innerHeight + tol) {
						allRectsInViewport = false;
						failureReasons.push(
							"outside_viewport[" + i + "]:(" + r.left.toFixed(1) + "," + r.top.toFixed(1) + "," + r.right.toFixed(1) + "," + r.bottom.toFixed(1) +
							")_vp=(" + window.innerWidth + "x" + window.innerHeight + ")"
						);
					}
					if (r.left < clipLeft - tol || r.top < clipTop - tol || r.right > clipRight + tol || r.bottom > clipBottom + tol) {
						allRectsUnclipped = false;
						failureReasons.push(
							"clipped_by_ancestor[" + i + "]:(" + r.left.toFixed(1) + "," + r.top.toFixed(1) + "," + r.right.toFixed(1) + "," + r.bottom.toFixed(1) +
							")_clip=(" + clipLeft.toFixed(1) + "," + clipTop.toFixed(1) + "," + clipRight.toFixed(1) + "," + clipBottom.toFixed(1) + ")"
						);
					}
				}
			}
		}

		const visible =
			ancestorsChecked >= 2 &&
			invisibleAncestors.length === 0 &&
			fontSizePx > 0 &&
			innerTextHasSentinel &&
			innerTextHasBody &&
			Boolean(foundNode) &&
			rangeRectCount > 0 &&
			rangeWidth > 0 &&
			rangeHeight > 0 &&
			allRectsPositive &&
			allRectsInViewport &&
			allRectsUnclipped;

		return {
			visible,
			ancestorsChecked,
			invisibleAncestors,
			innerTextHasSentinel,
			innerTextHasBody,
			fontSizePx,
			textNodeFound: Boolean(foundNode),
			sentinelOffsetInText: foundOffset,
			rangeRectCount,
			rangeWidth,
			rangeHeight,
			allRectsPositive,
			allRectsInViewport,
			allRectsUnclipped,
			clippingAncestors,
			failureReasons,
		};
	})()`, elementID, elementID, sentinel, canonicalBody), &audit)

	return audit
}

func assertZeroWebStorage(t *testing.T, cdp *cdpTestSession, phase string) {
	t.Helper()

	var storageState struct {
		LocalLen   int `json:"localLen"`
		SessionLen int `json:"sessionLen"`
	}
	cdp.evalJSON(t, `({ localLen: window.localStorage.length, sessionLen: window.sessionStorage.length })`, &storageState)

	if storageState.LocalLen != 0 || storageState.SessionLen != 0 {
		t.Fatalf("[%s] expected zero web storage, got %+v", phase, storageState)
	}
}

func (s *cdpTestSession) evalJSON(t *testing.T, expr string, dst any) {
	t.Helper()

	resRaw, err := s.call("Runtime.evaluate", map[string]any{
		"expression":    expr,
		"awaitPromise":  true,
		"returnByValue": true,
	})
	if err != nil {
		t.Fatalf("CDP Runtime.evaluate failed: %v", err)
	}

	var envelope struct {
		Result struct {
			Value json.RawMessage `json:"value"`
		} `json:"result"`
		ExceptionDetails *struct {
			Text string `json:"text"`
		} `json:"exceptionDetails"`
	}
	if uErr := json.Unmarshal(resRaw, &envelope); uErr != nil {
		t.Fatalf("unmarshal CDP evaluate result: %v (raw=%s)", uErr, string(resRaw))
	}

	if envelope.ExceptionDetails != nil {
		t.Fatalf("JS exception in Chrome: %s (raw=%s)", envelope.ExceptionDetails.Text, string(resRaw))
	}

	if dst != nil && len(envelope.Result.Value) > 0 {
		if uErr := json.Unmarshal(envelope.Result.Value, dst); uErr != nil {
			t.Fatalf("unmarshal JS value: %v (val=%s)", uErr, string(envelope.Result.Value))
		}
	}
}

func TestVaultBrowserE2E_RealHeadlessChromeLoopback(t *testing.T) {
	if _, err := os.Stat(chromeBinaryPath); err != nil {
		t.Skipf("headless Chrome binary %s not present: %v", chromeBinaryPath, err)
	}

	ctx := t.Context()

	// Use the exact deterministic local/interop guest signer matching internal/grantseal/testdata/v1/vectors.json
	// ("guest-v1-signer-01") so the REAL committed bundle verifies receipts & offers WITHOUT any trust override!
	guestSeed, err := hex.DecodeString("5152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f70")
	if err != nil {
		t.Fatal(err)
	}
	guestPriv := ed25519.NewKeyFromSeed(guestSeed)
	guestPub := guestPriv.Public().(ed25519.PublicKey)
	guestID := []byte("guest-v1-signer-01")

	var refreshCalls atomic.Int64

	mockGoogle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.URL.Path == "/google/token":
			_ = r.ParseForm()
			if r.FormValue("grant_type") == "authorization_code" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "chrome-google-at-1",
					"refresh_token": "chrome-google-rt-1",
					"expires_in":    3600,
					"scope":         "https://www.googleapis.com/auth/gmail.readonly",
					"token_type":    "Bearer",
				})

				return
			}

			callNum := refreshCalls.Add(1)
			if callNum == 1 && r.FormValue("refresh_token") == "chrome-google-rt-1" {
				// Trigger Tier 1B rotation on read #1 (generation 1 -> generation 2)!
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "chrome-google-at-2",
					"refresh_token": "chrome-google-rt-2",
					"expires_in":    3600,
					"scope":         "https://www.googleapis.com/auth/gmail.readonly",
					"token_type":    "Bearer",
				})

				return
			}

			if r.FormValue("refresh_token") != "chrome-google-rt-2" {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}

			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "chrome-google-at-3",
				"expires_in":   3600,
				"scope":        "https://www.googleapis.com/auth/gmail.readonly",
				"token_type":   "Bearer",
			})
		case r.URL.Path == "/google/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]any{"email": "chrome-e2e@example.test"})
		case strings.Contains(r.URL.Path, "/gmail/v1/users/me/messages"):
			msgID := "chrome-msg-1"
			if strings.Contains(r.Header.Get("Authorization"), "chrome-google-at-3") {
				msgID = "chrome-msg-2"
			}

			_ = json.NewEncoder(w).Encode(map[string]any{"messages": []map[string]any{{"id": msgID}}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(mockGoogle.Close)

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	resourceURL := fmt.Sprintf("http://localhost:%d", port)

	masterKey := bytes.Repeat([]byte{0x3c}, masterKeyLen)

	store, err := NewSQLiteTokenStore(ctx, filepath.Join(t.TempDir(), "chrome-e2e.db"), masterKey)
	if err != nil {
		_ = ln.Close()

		t.Fatal(err)
	}

	t.Cleanup(func() { _ = store.Close() })

	nowFn := time.Now
	planeA := newMockPlaneAIDServer(t, resourceURL, nowFn)
	planeA.overrideRPID = "localhost"

	srv, err := NewServer(Config{
		BaseURL:                   resourceURL,
		ResourceURL:               resourceURL,
		Environment:               "staging",
		UpstreamIssuer:            planeA.issuer,
		UpstreamAuthURL:           planeA.issuer + "/oauth2/authorize",
		UpstreamTokenURL:          planeA.issuer + "/oauth2/token",
		UpstreamJWKSURL:           planeA.issuer + "/jwks",
		UpstreamClientID:          planeA.clientID,
		UpstreamClientSecret:      planeA.clientAuth,
		UpstreamPasskeyLookupURL:  planeA.httpServer.URL + "/api/id/passkeys/v1/lookup",
		UpstreamPasskeyCounterURL: planeA.httpServer.URL + "/api/id/passkeys/v1/counter",
		MasterKey:                 masterKey,
		TokenStore:                store,
		EnableBrowserVault:        true,
		VaultRPID:                 "localhost",
		GuestSignerKey:            guestPriv,
		GuestSignerID:             guestID,
		GuestTrustSet:             map[string]ed25519.PublicKey{string(guestID): guestPub},
		GoogleClientID:            "gid-chrome",
		GoogleClientSecret:        "test",
		GoogleAuthURL:             mockGoogle.URL + "/google/auth",
		GoogleTokenURL:            mockGoogle.URL + "/google/token",
		GoogleUserinfoURL:         mockGoogle.URL + "/google/userinfo",
		GoogleAPIEndpoint:         mockGoogle.URL,
		HTTPClient:                planeA.httpServer.Client(),
		Now:                       nowFn,
	})
	if err != nil {
		_ = ln.Close()

		t.Fatal(err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	var (
		capMu        sync.Mutex
		capturedReqs []capturedBrowserHTTP
	)

	recordingHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var bodyCopy []byte
		if r.Body != nil {
			bodyCopy, _ = io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(bodyCopy))
		}

		cw := &statusCaptureWriter{ResponseWriter: w, status: http.StatusOK}
		srv.Handler().ServeHTTP(cw, r)

		capMu.Lock()

		capturedReqs = append(capturedReqs, capturedBrowserHTTP{
			Method:      r.Method,
			Path:        r.URL.Path,
			RawQuery:    r.URL.RawQuery,
			RequestURI:  r.URL.RequestURI(),
			Status:      cw.status,
			Origins:     append([]string(nil), r.Header.Values("Origin")...),
			Referer:     r.Header.Get("Referer"),
			ReqHeaders:  r.Header.Clone(),
			RespHeaders: cw.Header().Clone(),
			Body:        string(bodyCopy),
			RespBody:    cw.respBuf.String(),
		})
		capMu.Unlock()
	})

	httpSrv := &http.Server{Handler: recordingHandler, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = httpSrv.Serve(ln) }()

	t.Cleanup(func() { _ = httpSrv.Close() })

	sub := "user-chrome-e2e"
	sessCookie, _ := loginTestVaultBrowserSession(ctx, t, srv, planeA, sub, "/vault")

	// Launch real headless Google Chrome on about:blank, attach CDP, then navigate cleanly to /vault.
	profileDir := t.TempDir()
	chromeCmd := exec.CommandContext(
		ctx,
		chromeBinaryPath,
		"--headless=new",
		"--no-sandbox",
		"--disable-gpu",
		"--remote-debugging-port=0",
		"--user-data-dir="+profileDir,
		"about:blank",
	)

	keepChromeTempInProfile(chromeCmd, profileDir)

	chromeCmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if startErr := chromeCmd.Start(); startErr != nil {
		t.Fatalf("start headless Chrome: %v", startErr)
	}

	t.Cleanup(func() {
		if chromeCmd.Process != nil {
			_ = syscall.Kill(-chromeCmd.Process.Pid, syscall.SIGKILL)
			_ = chromeCmd.Wait()
		}
	})

	var debugPort string

	portFile := filepath.Join(profileDir, "DevToolsActivePort")
	for range 100 {
		if b, rErr := os.ReadFile(portFile); rErr == nil {
			lines := strings.Split(strings.TrimSpace(string(b)), "\n")
			if len(lines) > 0 && lines[0] != "" {
				debugPort = strings.TrimSpace(lines[0])
				break
			}
		}

		time.Sleep(50 * time.Millisecond)
	}

	if debugPort == "" {
		t.Fatal("headless Chrome did not publish DevToolsActivePort")
	}

	var pageWSURL string

	for range 50 {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+debugPort+"/json/list", nil)

		resp, gErr := http.DefaultClient.Do(req)
		if gErr == nil {
			var targets []struct {
				Type                 string `json:"type"`
				WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&targets)
			_ = resp.Body.Close()

			for _, tgt := range targets {
				if tgt.Type == "page" && tgt.WebSocketDebuggerURL != "" {
					pageWSURL = tgt.WebSocketDebuggerURL
					break
				}
			}

			if pageWSURL != "" {
				break
			}
		}

		time.Sleep(50 * time.Millisecond)
	}

	if pageWSURL == "" {
		t.Fatal("failed to discover Chrome page CDP websocket URL")
	}

	ws, err := dialLoopbackCDP(ctx, pageWSURL)
	if err != nil {
		t.Fatalf("dial CDP websocket: %v", err)
	}

	t.Cleanup(func() { _ = ws.Close() })

	cdp := &cdpTestSession{ws: ws}
	if _, err = cdp.call("Runtime.enable", nil); err != nil {
		t.Fatal(err)
	}

	if _, err = cdp.call("Log.enable", nil); err != nil {
		t.Fatal(err)
	}

	if _, err = cdp.call("Page.enable", nil); err != nil {
		t.Fatal(err)
	}

	if _, err = cdp.call("Network.enable", nil); err != nil {
		t.Fatal(err)
	}

	if _, err = cdp.call("WebAuthn.enable", nil); err != nil {
		t.Fatal(err)
	}

	if _, err = cdp.call("WebAuthn.addVirtualAuthenticator", map[string]any{
		"options": map[string]any{
			"protocol":                    "ctap2",
			"ctap2Version":                "ctap2_1",
			"transport":                   "internal",
			"hasResidentKey":              true,
			"hasUserVerification":         true,
			"hasPrf":                      true,
			"isUserVerified":              true,
			"automaticPresenceSimulation": true,
		},
	}); err != nil {
		t.Fatalf("WebAuthn.addVirtualAuthenticator: %v", err)
	}

	if _, err = cdp.call("Page.navigate", map[string]any{"url": resourceURL + "/vault"}); err != nil {
		t.Fatalf("Page.navigate: %v", err)
	}

	// Poll until /vault finishes loading and exposes secure localhost WebAuthn APIs.
	for attempt := range 80 {
		raw, evalErr := cdp.call("Runtime.evaluate", map[string]any{
			"expression":    fmt.Sprintf(`window.location.origin === %q && document.readyState === "complete" && window.isSecureContext && Boolean(navigator.credentials)`, resourceURL),
			"returnByValue": true,
		})
		if evalErr == nil && strings.Contains(string(raw), `"value":true`) {
			break
		}

		if attempt == 79 {
			t.Fatalf("timeout waiting for %s/vault to load in Chrome (last err=%v raw=%s)", resourceURL, evalErr, string(raw))
		}

		time.Sleep(50 * time.Millisecond)
	}

	// Create TWO distinct real WebAuthn PRF credentials!
	var createdCreds []struct {
		RawIDB64 string `json:"rawIdB64"`
		SPKIB64  string `json:"spkiB64"`
		PRF      bool   `json:"prf"`
	}
	cdp.evalJSON(t, `(async () => {
		const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
		const out = [];
		for (const uid of [1, 2]) {
			const c = await navigator.credentials.create({
				publicKey: {
					challenge: new Uint8Array(32).fill(uid),
					rp: { name: "Workit Local", id: "localhost" },
					user: { id: new Uint8Array(4).fill(uid), name: "u" + uid, displayName: "u" + uid },
					pubKeyCredParams: [{ type: "public-key", alg: -7 }],
					authenticatorSelection: { residentKey: "required", userVerification: "required" },
					extensions: { prf: {} },
				},
			});
			const ext = c.getClientExtensionResults();
			out.push({
				rawIdB64: b64(c.rawId),
				spkiB64: b64(c.response.getPublicKey()),
				prf: Boolean(ext && ext.prf && ext.prf.enabled),
			});
		}
		return out;
	})()`, &createdCreds)

	if len(createdCreds) != 2 || !createdCreds[0].PRF || !createdCreds[1].PRF {
		t.Fatalf("expected 2 real Chrome PRF credentials, got %+v", createdCreds)
	}

	credIDs := make([]string, 2)

	for i, cc := range createdCreds {
		rawID, decErr := base64.StdEncoding.DecodeString(cc.RawIDB64)
		if decErr != nil {
			t.Fatal(decErr)
		}

		spki, decErr := base64.StdEncoding.DecodeString(cc.SPKIB64)
		if decErr != nil {
			t.Fatal(decErr)
		}

		pubAny, pErr := x509.ParsePKIXPublicKey(spki)
		if pErr != nil {
			t.Fatal(pErr)
		}

		ecPub, ok := pubAny.(*ecdsa.PublicKey)
		if !ok {
			t.Fatalf("expected ECDSA P-256 key, got %T", pubAny)
		}
		cose := encodeTestCOSEEC2(t, ecPub, vaultCOSEAlgES256, vaultCOSECrvP256, 32)
		credIDs[i] = planeA.registerPasskeyWithDeviceType(sub, rawID, cose, 0, true, "singleDevice", false)
	}

	// Set the real HttpOnly SameSite=Strict session cookie in Chrome and reload /vault!
	if _, err = cdp.call("Network.setCookie", map[string]any{
		"name":     sessCookie.Name,
		"value":    sessCookie.Value,
		"url":      resourceURL,
		"path":     "/",
		"httpOnly": true,
		"sameSite": "Strict",
	}); err != nil {
		t.Fatalf("Network.setCookie: %v", err)
	}

	// Preserve ALL console errors from initial page load; only the exact pre-login 401
	// session probe on /vault/v1/session is permitted by assertNoUnexpectedChromeConsoleErrors.
	cdp.postLogin = true

	if _, err = cdp.call("Page.reload", map[string]any{"ignoreCache": true}); err != nil {
		t.Fatalf("Page.reload: %v", err)
	}

	for attempt := range 80 {
		raw, evalErr := cdp.call("Runtime.evaluate", map[string]any{
			"expression":    `document.readyState === "complete" && Boolean(document.getElementById("vault-meta"))`,
			"returnByValue": true,
		})
		if evalErr == nil && strings.Contains(string(raw), `"value":true`) {
			break
		}

		if attempt == 79 {
			t.Fatalf("timeout waiting for reloaded /vault DOM (last err=%v raw=%s)", evalErr, string(raw))
		}

		time.Sleep(50 * time.Millisecond)
	}

	waitForText := func(id, substr string) {
		t.Helper()

		var txt string
		cdp.evalJSON(t, fmt.Sprintf(`(async () => {
			const deadline = Date.now() + 10000;
			while (Date.now() < deadline) {
				const el = document.getElementById(%q);
				if (el && el.textContent && el.textContent.includes(%q)) return el.textContent;
				await new Promise((r) => setTimeout(r, 50));
			}
			const errEl = document.getElementById("vault-error");
			const stEl = document.getElementById("vault-status");
			const el = document.getElementById(%q);
			throw new Error("timeout waiting for #" + %q + " to contain " + %q + "; got=" + (el ? el.textContent : "<null>") + " status=" + (stEl ? stEl.textContent : "") + " error=" + (errEl ? errEl.textContent : ""));
		})()`, id, substr, id, id, substr), &txt)
	}

	// 1. Served /vault HTML + CSP3 bundle initialized cleanly and populated credential dropdown!
	waitForText("vault-meta", "No vault enrolled yet")

	// 2. Create Vault via real DOM button -> verify recovery code display + spooler warning -> test mismatch block -> valid commit!
	var generatedCode string
	cdp.evalJSON(t, `(async () => {
		document.getElementById("vault-create-btn").click();
		const deadline = Date.now() + 10000;
		while (Date.now() < deadline) {
			const code = document.getElementById("vault-recovery-display").textContent;
			if (code && code.split("-").length === 13) return code;
			await new Promise((r) => setTimeout(r, 50));
		}
		throw new Error("timeout waiting for recovery code display; err=" + document.getElementById("vault-error").textContent);
	})()`, &generatedCode)

	waitForText("vault-recovery-print-view", "spooler")

	// Mismatched recovery re-entry MUST block commit!
	cdp.evalJSON(t, `(() => {
		document.getElementById("vault-recovery-confirm").value = "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA";
		document.getElementById("vault-recovery-confirm-btn").click();
		return true;
	})()`, nil)
	waitForText("vault-error", "does not match")

	capMu.Lock()
	for _, r := range capturedReqs {
		if r.Path == "/vault/v1/create" {
			capMu.Unlock()
			t.Fatal("POST /vault/v1/create was sent despite mismatched recovery confirmation")
		}
	}
	capMu.Unlock()

	// Valid recovery re-entry commits vault!
	cdp.evalJSON(t, fmt.Sprintf(`(() => {
		document.getElementById("vault-recovery-confirm").value = %q;
		document.getElementById("vault-recovery-confirm-btn").click();
		return true;
	})()`, generatedCode), nil)
	waitForText("vault-status", "Vault created and unlocked")

	// 3. Lock -> Unlock DIRECTLY via served page button WITHOUT manual reload!
	cdp.evalJSON(t, `(() => { document.getElementById("vault-lock-btn").click(); return true; })()`, nil)
	waitForText("vault-status", "Vault locked.")
	cdp.evalJSON(t, `(() => { document.getElementById("vault-unlock-btn").click(); return true; })()`, nil)
	waitForText("vault-status", "Vault unlocked (epoch 1)")

	// 4. Add 2nd real Chrome PRF passkey slot (performs TWO fresh real Chrome WebAuthn PRF assertions!).
	cdp.evalJSON(t, fmt.Sprintf(`(() => {
		document.getElementById("vault-add-slot-select").value = %q;
		document.getElementById("vault-add-slot-btn").click();
		return true;
	})()`, credIDs[1]), nil)
	waitForText("vault-status", "Added passkey slot (rev 2)")

	// 5. Connect Google via real UI -> complete provider callback -> Lock -> Returning-tab ACK (pinned trust set!) -> Execute!
	var authHref string
	cdp.evalJSON(t, `(async () => {
		document.getElementById("vault-connect-google-btn").click();
		const deadline = Date.now() + 10000;
		while (Date.now() < deadline) {
			const href = document.getElementById("vault-authorize-link").getAttribute("href");
			if (href && href.startsWith("/connections/google/begin")) return href;
			await new Promise((r) => setTimeout(r, 50));
		}
		throw new Error("timeout waiting for authorize link; err=" + document.getElementById("vault-error").textContent);
	})()`, &authHref)

	cbRec, _ := runConnectionConsentFlow(ctx, t, srv, ProviderGoogle, resourceURL+authHref, "code-chrome-e2e")
	if cbRec.Code != http.StatusOK {
		t.Fatalf("google consent callback = %d, body = %s", cbRec.Code, cbRec.Body.String())
	}

	// Lock and click ACK directly -> triggers session reload + unlock + pinned-trust-set receipt verify + ACK!
	cdp.evalJSON(t, `(() => { document.getElementById("vault-lock-btn").click(); return true; })()`, nil)
	waitForText("vault-status", "Vault locked.")
	cdp.evalJSON(t, `(() => { document.getElementById("vault-ack-grant-btn").click(); return true; })()`, nil)
	waitForText("vault-status", "Grant acknowledged (gen 1)")
	waitForText("vault-grants-list", "current, gen 1, rev 2")
	assertZeroWebStorage(t, cdp, "post-grant-enroll")

	// Interactive compiled read #1 via real Chrome UI (triggers Tier 1B rotation gen 1 -> gen 2, rev 2 -> rev 4)!
	cdp.evalJSON(t, `(() => {
		document.getElementById("vault-exec-op-select").value = "gmail_search";
		document.getElementById("vault-exec-args-input").value = '{"query":"in:inbox"}';
		document.getElementById("vault-exec-approve-check").checked = true;
		document.getElementById("vault-exec-btn").click();
		return true;
	})()`, nil)
	waitForText("vault-exec-output", "chrome-msg-1")
	waitForText("vault-grants-list", "gen 2, rev 4")

	// Interactive compiled read #2 after rotation (stale gen 1 body invalidated -> auto fresh unlock -> succeeds on gen 2)!
	cdp.evalJSON(t, `(() => {
		document.getElementById("vault-exec-op-select").value = "gmail_search";
		document.getElementById("vault-exec-args-input").value = '{"query":"in:inbox"}';
		document.getElementById("vault-exec-approve-check").checked = true;
		document.getElementById("vault-exec-btn").click();
		return true;
	})()`, nil)
	waitForText("vault-exec-output", "chrome-msg-2")
	waitForText("vault-grants-list", "gen 2, rev 6")

	// Confirmed grant delete right after read (uses reconciled gen 2 / rev 6 -> succeeds with 204)!
	cdp.evalJSON(t, `(() => {
		document.getElementById("vault-delete-grant-confirm").checked = true;
		document.getElementById("vault-delete-grant-btn").click();
		return true;
	})()`, nil)
	waitForText("vault-status", "Vault grant deleted")
	waitForText("vault-grants-list", "No vault grants enrolled")

	remainingHeads, err := store.ListGrantsByOwner(ctx, TenantKey{Issuer: planeA.issuer, Subject: sub})
	if err != nil {
		t.Fatal(err)
	}

	if len(remainingHeads) != 0 {
		t.Fatalf("expected 0 remaining grant heads after Chrome delete, got %d", len(remainingHeads))
	}

	// Verify ZERO web storage, ZERO service workers, ZERO CSP errors, ZERO console errors!
	var storageState struct {
		LocalLen   int `json:"localLen"`
		SessionLen int `json:"sessionLen"`
	}
	cdp.evalJSON(t, `({ localLen: window.localStorage.length, sessionLen: window.sessionStorage.length })`, &storageState)

	if storageState.LocalLen != 0 || storageState.SessionLen != 0 {
		t.Fatalf("expected zero web storage, got %+v", storageState)
	}

	if len(cdp.cspErrs) > 0 {
		t.Fatalf("unexpected Chrome CSP violations: %v", cdp.cspErrs)
	}

	assertNoUnexpectedChromeConsoleErrors(t, cdp, resourceURL)

	// Verify REAL Chrome HTTP headers & multi-encoding zero secret leakage across ALL captured requests/responses!
	capMu.Lock()

	reqsSnapshot := append([]capturedBrowserHTTP(nil), capturedReqs...)
	capMu.Unlock()

	ungroupedRecovery := strings.ReplaceAll(generatedCode, "-", "")
	browserCanaries := []forensicCanarySpec{
		{Name: "chromeGoogleRT1", Provider: ProviderGoogle, Raw: []byte("chrome-google-rt-1")},
		{Name: "chromeGoogleRT2", Provider: ProviderGoogle, Raw: []byte("chrome-google-rt-2")},
		{Name: "chromeGoogleAT1", Provider: ProviderGoogle, Raw: []byte("chrome-google-at-1")},
		{Name: "chromeGoogleAT2", Provider: ProviderGoogle, Raw: []byte("chrome-google-at-2")},
		{Name: "chromeGoogleAT3", Provider: ProviderGoogle, Raw: []byte("chrome-google-at-3")},
		{Name: "chromeRecoveryCode", Raw: []byte(generatedCode), ExtraStrings: []string{ungroupedRecovery}},
	}
	browserNeedles := buildMultiEncodingNeedles(browserCanaries)

	postCount, _ := auditCapturedChromeHTTP(t, reqsSnapshot, resourceURL, browserNeedles, func(req capturedBrowserHTTP) bool {
		return (req.Method == http.MethodPost || req.Method == http.MethodDelete) && strings.HasPrefix(req.Path, "/vault/")
	})

	var unlockCount, executeCount int
	var sawCreate, sawAddSlot, sawAck, sawDeleteGrant bool

	for _, req := range reqsSnapshot {
		switch {
		case req.Path == "/vault/v1/create":
			sawCreate = true
		case req.Path == "/vault/v1/unlock":
			unlockCount++
		case req.Path == "/vault/v1/slots/add":
			sawAddSlot = true
		case req.Path == "/vault/v1/grants/ack":
			sawAck = true
		case req.Path == "/vault/v1/execute":
			executeCount++
		case req.Method == http.MethodDelete && strings.HasPrefix(req.Path, "/vault/v1/grants/"):
			if req.Status != http.StatusNoContent {
				t.Fatalf("DELETE %s returned status %d, want 204", req.Path, req.Status)
			}

			sawDeleteGrant = true
		}
	}

	if postCount == 0 || !sawCreate || unlockCount < 3 || !sawAddSlot || !sawAck || executeCount < 2 || !sawDeleteGrant {
		t.Fatalf("missing expected real Chrome mutations: postCount=%d create=%v unlockCount=%d addSlot=%v ack=%v executeCount=%d deleteGrant=%v",
			postCount, sawCreate, unlockCount, sawAddSlot, sawAck, executeCount, sawDeleteGrant)
	}
}

// keepChromeTempInProfile makes Chrome put its lock folder inside the profile,
// so that it goes with it. The relative TMPDIR keeps Chrome's socket path short
// (at most 107 characters), however long the profile's own path is.
func keepChromeTempInProfile(cmd *exec.Cmd, profileDir string) {
	cmd.Dir = profileDir

	cmd.Env = append(os.Environ(), "TMPDIR=.")
}

func startHeadlessChromeWithPRF(ctx context.Context, t *testing.T) *cdpTestSession {
	t.Helper()

	profileDir := t.TempDir()
	chromeCmd := exec.CommandContext(
		ctx,
		chromeBinaryPath,
		"--headless=new",
		"--no-sandbox",
		"--disable-gpu",
		"--remote-debugging-port=0",
		"--user-data-dir="+profileDir,
		"about:blank",
	)

	keepChromeTempInProfile(chromeCmd, profileDir)

	chromeCmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if startErr := chromeCmd.Start(); startErr != nil {
		t.Fatalf("start headless Chrome: %v", startErr)
	}

	t.Cleanup(func() {
		if chromeCmd.Process != nil {
			_ = syscall.Kill(-chromeCmd.Process.Pid, syscall.SIGKILL)
			_ = chromeCmd.Wait()
		}
	})

	var debugPort string

	portFile := filepath.Join(profileDir, "DevToolsActivePort")
	for range 100 {
		if b, rErr := os.ReadFile(portFile); rErr == nil {
			lines := strings.Split(strings.TrimSpace(string(b)), "\n")
			if len(lines) > 0 && lines[0] != "" {
				debugPort = strings.TrimSpace(lines[0])
				break
			}
		}

		time.Sleep(50 * time.Millisecond)
	}

	if debugPort == "" {
		t.Fatal("headless Chrome did not publish DevToolsActivePort")
	}

	var pageWSURL string

	for range 50 {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+debugPort+"/json/list", nil)

		resp, gErr := http.DefaultClient.Do(req)
		if gErr == nil {
			var targets []struct {
				Type                 string `json:"type"`
				WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&targets)
			_ = resp.Body.Close()

			for _, tgt := range targets {
				if tgt.Type == "page" && tgt.WebSocketDebuggerURL != "" {
					pageWSURL = tgt.WebSocketDebuggerURL
					break
				}
			}

			if pageWSURL != "" {
				break
			}
		}

		time.Sleep(50 * time.Millisecond)
	}

	if pageWSURL == "" {
		t.Fatal("failed to discover Chrome page CDP websocket URL")
	}

	ws, err := dialLoopbackCDP(ctx, pageWSURL)
	if err != nil {
		t.Fatalf("dial CDP websocket: %v", err)
	}

	t.Cleanup(func() { _ = ws.Close() })

	cdp := &cdpTestSession{ws: ws}
	for _, method := range []string{"Runtime.enable", "Log.enable", "Page.enable", "Network.enable", "WebAuthn.enable"} {
		if _, err = cdp.call(method, nil); err != nil {
			t.Fatalf("CDP %s: %v", method, err)
		}
	}

	if _, err = cdp.call("WebAuthn.addVirtualAuthenticator", map[string]any{
		"options": map[string]any{
			"protocol":                    "ctap2",
			"ctap2Version":                "ctap2_1",
			"transport":                   "internal",
			"hasResidentKey":              true,
			"hasUserVerification":         true,
			"hasPrf":                      true,
			"isUserVerified":              true,
			"automaticPresenceSimulation": true,
		},
	}); err != nil {
		t.Fatalf("WebAuthn.addVirtualAuthenticator: %v", err)
	}

	return cdp
}

func TestVaultDelegatedLeasesAndSingleWrite_RealHeadlessChromeLoopback(t *testing.T) {
	if _, err := os.Stat(chromeBinaryPath); err != nil {
		t.Skipf("headless Chrome binary %s not present: %v", chromeBinaryPath, err)
	}

	ctx := t.Context()
	startTime := time.Now()
	slogRecorder := newForensicRecorder(t)

	const (
		chromeVaultGoogleRT   = "CANARY_CHROME_VAULT_GOOGLE_RT_01"
		chromeLeasedAccessTok = "CANARY_CHROME_LEASE_AT_01"
		chromeGoogleAccount   = "chrome-lease@example.test"
		chromeWriteSentinel   = "SENTINEL_UNTRUNCATED_PAST_3000_BYTES_CHROME_E2E"
		sub                   = "user-chrome-lease-e2e"
	)

	// Exact deterministic local/interop guest signer ("guest-v1-signer-01") pinned in committed vault.js!
	guestSeed, err := hex.DecodeString("5152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f70")
	if err != nil {
		t.Fatal(err)
	}

	guestPriv := ed25519.NewKeyFromSeed(guestSeed)
	guestPub := guestPriv.Public().(ed25519.PublicKey)
	guestID := []byte("guest-v1-signer-01")

	var (
		gmailReadCalls   atomic.Int64
		sheetsWriteCalls atomic.Int64
		sheetsMu         sync.Mutex
		lastSheetsMethod string
		lastSheetsURL    string
		lastSheetsPath   string
		lastSheetsQuery  string
		lastSheetsAuth   string
		lastSheetsBody   string
	)

	mockGoogle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.URL.Path == "/google/token":
			_ = r.ParseForm()
			if r.FormValue("grant_type") == "authorization_code" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "chrome-lease-init-at",
					"refresh_token": chromeVaultGoogleRT,
					"expires_in":    3600,
					"scope":         "https://www.googleapis.com/auth/gmail.modify https://www.googleapis.com/auth/drive.file",
					"token_type":    "Bearer",
				})

				return
			}

			if r.FormValue("refresh_token") != chromeVaultGoogleRT {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}

			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": chromeLeasedAccessTok,
				"expires_in":   3600,
				"scope":        "https://www.googleapis.com/auth/gmail.modify https://www.googleapis.com/auth/drive.file",
				"token_type":   "Bearer",
			})
		case r.URL.Path == "/google/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]any{"email": chromeGoogleAccount})
		case strings.Contains(r.URL.Path, "/gmail/v1/users/me/messages"):
			if r.Header.Get("Authorization") != "Bearer "+chromeLeasedAccessTok {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 401, "message": "invalid_token"}})

				return
			}

			gmailReadCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"messages": []map[string]any{{"id": "chrome-lease-msg-42", "threadId": "chrome-thr-42"}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(mockGoogle.Close)

	sheetsWriteTransport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		var bodyBytes []byte
		if req.Body != nil {
			bodyBytes, _ = io.ReadAll(req.Body)
			_ = req.Body.Close()
		}

		sheetsWriteCalls.Add(1)

		sheetsMu.Lock()
		lastSheetsMethod = req.Method
		lastSheetsURL = req.URL.String()
		lastSheetsPath = req.URL.Path
		lastSheetsQuery = req.URL.RawQuery
		lastSheetsAuth = req.Header.Get("Authorization")
		lastSheetsBody = string(bodyBytes)
		sheetsMu.Unlock()

		return jsonHTTPResponse(http.StatusOK, map[string]any{
			"spreadsheetId":  "sheet-chrome-e2e-1",
			"updatedRange":   "Sheet1!A1:A2",
			"updatedRows":    2,
			"updatedColumns": 1,
			"updatedCells":   2,
		}), nil
	})

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	port := ln.Addr().(*net.TCPAddr).Port
	resourceURL := fmt.Sprintf("http://localhost:%d", port)
	masterKey := bytes.Repeat([]byte{0x4c}, masterKeyLen)
	workDir := t.TempDir()
	dbPath := filepath.Join(workDir, "chrome-lease-e2e.db")
	artifactDir := filepath.Join(workDir, "artifacts")

	nowFn := time.Now
	planeA := newMockPlaneAIDServer(t, resourceURL, nowFn)
	planeA.overrideRPID = "localhost"

	buildServer := func(st *SQLiteTokenStore) *Server {
		t.Helper()

		s, sErr := NewServer(Config{
			BaseURL:                    resourceURL,
			ResourceURL:                resourceURL,
			Environment:                "staging",
			UpstreamIssuer:             planeA.issuer,
			UpstreamAuthURL:            planeA.issuer + "/oauth2/authorize",
			UpstreamTokenURL:           planeA.issuer + "/oauth2/token",
			UpstreamJWKSURL:            planeA.issuer + "/jwks",
			UpstreamClientID:           planeA.clientID,
			UpstreamClientSecret:       planeA.clientAuth,
			UpstreamPasskeyLookupURL:   planeA.httpServer.URL + "/api/id/passkeys/v1/lookup",
			UpstreamPasskeyCounterURL:  planeA.httpServer.URL + "/api/id/passkeys/v1/counter",
			MasterKey:                  masterKey,
			TokenStore:                 st,
			CustodyPolicy:              CustodyPolicy{DefaultMode: CustodyVault, SealedOnly: true},
			EnableBrowserVault:         true,
			EnableDelegatedLeases:      true,
			EnableDelegatedLeaseWrites: true,
			VaultRPID:                  "localhost",
			GuestSignerKey:             guestPriv,
			GuestSignerID:              guestID,
			GuestTrustSet:              map[string]ed25519.PublicKey{string(guestID): guestPub},
			GoogleClientID:             "gid-chrome-lease",
			GoogleClientSecret:         "test",
			GoogleAuthURL:              mockGoogle.URL + "/google/auth",
			GoogleTokenURL:             mockGoogle.URL + "/google/token",
			GoogleUserinfoURL:          mockGoogle.URL + "/google/userinfo",
			GoogleAPIEndpoint:          mockGoogle.URL,
			HTTPClient:                 planeA.httpServer.Client(),
			ArtifactDir:                artifactDir,
			Now:                        nowFn,
		})
		if sErr != nil {
			t.Fatalf("NewServer: %v", sErr)
		}

		s.tools.providers.googleWriteBaseTransport = sheetsWriteTransport

		return s
	}

	store, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
	if err != nil {
		_ = ln.Close()

		t.Fatal(err)
	}

	closeStore := registerCleanupCloseOnce(t, store)

	srv := buildServer(store)
	closeSrv := registerCleanupCloseOnce(t, srv)

	var activeSrv atomic.Pointer[Server]
	activeSrv.Store(srv)

	var (
		capMu        sync.Mutex
		capturedReqs []capturedBrowserHTTP
	)

	recordingHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var bodyCopy []byte
		if r.Body != nil {
			bodyCopy, _ = io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(bodyCopy))
		}

		cw := &statusCaptureWriter{ResponseWriter: w, status: http.StatusOK}
		activeSrv.Load().Handler().ServeHTTP(cw, r)

		capMu.Lock()

		capturedReqs = append(capturedReqs, capturedBrowserHTTP{
			Method:      r.Method,
			Path:        r.URL.Path,
			RawQuery:    r.URL.RawQuery,
			RequestURI:  r.URL.RequestURI(),
			Status:      cw.status,
			Origins:     append([]string(nil), r.Header.Values("Origin")...),
			Referer:     r.Header.Get("Referer"),
			ReqHeaders:  r.Header.Clone(),
			RespHeaders: cw.Header().Clone(),
			Body:        string(bodyCopy),
			RespBody:    cw.respBuf.String(),
		})
		capMu.Unlock()
	})

	httpSrv := &http.Server{Handler: recordingHandler, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = httpSrv.Serve(ln) }()

	t.Cleanup(func() { _ = httpSrv.Close() })

	sessCookie, _ := loginTestVaultBrowserSession(ctx, t, srv, planeA, sub, "/vault")

	cdp := startHeadlessChromeWithPRF(ctx, t)

	if _, err = cdp.call("Page.navigate", map[string]any{"url": resourceURL + "/vault"}); err != nil {
		t.Fatalf("Page.navigate(/vault): %v", err)
	}

	for attempt := range 80 {
		raw, evalErr := cdp.call("Runtime.evaluate", map[string]any{
			"expression":    fmt.Sprintf(`window.location.origin === %q && document.readyState === "complete" && window.isSecureContext && Boolean(navigator.credentials)`, resourceURL),
			"returnByValue": true,
		})
		if evalErr == nil && strings.Contains(string(raw), `"value":true`) {
			break
		}

		if attempt == 79 {
			t.Fatalf("timeout waiting for %s/vault in Chrome (err=%v raw=%s)", resourceURL, evalErr, string(raw))
		}

		time.Sleep(50 * time.Millisecond)
	}

	// Create real WebAuthn PRF passkey credential in Chrome and register with Plane A.
	var createdCred struct {
		RawIDB64 string `json:"rawIdB64"`
		SPKIB64  string `json:"spkiB64"`
		PRF      bool   `json:"prf"`
	}
	cdp.evalJSON(t, `(async () => {
		const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
		const c = await navigator.credentials.create({
			publicKey: {
				challenge: new Uint8Array(32).fill(7),
				rp: { name: "Workit Local", id: "localhost" },
				user: { id: new Uint8Array(4).fill(7), name: "u7", displayName: "u7" },
				pubKeyCredParams: [{ type: "public-key", alg: -7 }],
				authenticatorSelection: { residentKey: "required", userVerification: "required" },
				extensions: { prf: {} },
			},
		});
		const ext = c.getClientExtensionResults();
		return {
			rawIdB64: b64(c.rawId),
			spkiB64: b64(c.response.getPublicKey()),
			prf: Boolean(ext && ext.prf && ext.prf.enabled),
		};
	})()`, &createdCred)

	if !createdCred.PRF {
		t.Fatalf("expected Chrome virtual authenticator PRF support, got %+v", createdCred)
	}

	rawID, err := base64.StdEncoding.DecodeString(createdCred.RawIDB64)
	if err != nil {
		t.Fatal(err)
	}

	spki, err := base64.StdEncoding.DecodeString(createdCred.SPKIB64)
	if err != nil {
		t.Fatal(err)
	}

	pubAny, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		t.Fatal(err)
	}

	ecPub, ok := pubAny.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("expected ECDSA P-256 key, got %T", pubAny)
	}

	cose := encodeTestCOSEEC2(t, ecPub, vaultCOSEAlgES256, vaultCOSECrvP256, 32)
	planeA.registerPasskeyWithDeviceType(sub, rawID, cose, 0, true, "singleDevice", false)

	// Set real HttpOnly SameSite=Strict session cookie in Chrome and reload /vault.
	if _, err = cdp.call("Network.setCookie", map[string]any{
		"name":     sessCookie.Name,
		"value":    sessCookie.Value,
		"url":      resourceURL,
		"path":     "/",
		"httpOnly": true,
		"sameSite": "Strict",
	}); err != nil {
		t.Fatalf("Network.setCookie: %v", err)
	}

	// Preserve ALL console errors from initial page load; only the exact pre-login 401
	// session probe on /vault/v1/session is permitted by assertNoUnexpectedChromeConsoleErrors.
	cdp.postLogin = true

	if _, err = cdp.call("Page.reload", map[string]any{"ignoreCache": true}); err != nil {
		t.Fatalf("Page.reload: %v", err)
	}

	waitForDOMReady := func(expr string) {
		t.Helper()

		for attempt := range 80 {
			raw, evalErr := cdp.call("Runtime.evaluate", map[string]any{
				"expression":    expr,
				"returnByValue": true,
			})
			if evalErr == nil && strings.Contains(string(raw), `"value":true`) {
				return
			}

			if attempt == 79 {
				t.Fatalf("timeout waiting for DOM predicate %s (err=%v raw=%s)", expr, evalErr, string(raw))
			}

			time.Sleep(50 * time.Millisecond)
		}
	}

	waitForText := func(id, substr string) string {
		t.Helper()

		var txt string
		cdp.evalJSON(t, fmt.Sprintf(`(async () => {
			const deadline = Date.now() + 12000;
			while (Date.now() < deadline) {
				const el = document.getElementById(%q);
				if (el && el.textContent && el.textContent.includes(%q)) return el.textContent;
				await new Promise((r) => setTimeout(r, 50));
			}
			const errEl = document.getElementById("vault-error");
			const stEl = document.getElementById("vault-status");
			const el = document.getElementById(%q);
			throw new Error("timeout waiting for #" + %q + " to contain " + %q + "; got=" + (el ? el.textContent : "<null>") + " status=" + (stEl ? stEl.textContent : "") + " error=" + (errEl ? errEl.textContent : ""));
		})()`, id, substr, id, id, substr), &txt)

		return txt
	}

	waitForDOMReady(`document.readyState === "complete" && Boolean(document.getElementById("vault-meta"))`)

	// Step A: Create Browser Vault with Passkey 1 (PRF) + confirm recovery code via real DOM!
	waitForText("vault-meta", "No vault enrolled yet")

	var generatedCode string
	cdp.evalJSON(t, `(async () => {
		document.getElementById("vault-create-btn").click();
		const deadline = Date.now() + 10000;
		while (Date.now() < deadline) {
			const code = document.getElementById("vault-recovery-display").textContent;
			if (code && code.split("-").length === 13) return code;
			await new Promise((r) => setTimeout(r, 50));
		}
		throw new Error("timeout waiting for recovery code; err=" + document.getElementById("vault-error").textContent);
	})()`, &generatedCode)

	cdp.evalJSON(t, fmt.Sprintf(`(() => {
		document.getElementById("vault-recovery-confirm").value = %q;
		document.getElementById("vault-recovery-confirm-btn").click();
		return true;
	})()`, generatedCode), nil)
	waitForText("vault-status", "Vault created and unlocked")
	assertZeroWebStorage(t, cdp, "post-vault-create")

	// Start Google vault grant with Gmail read + Sheets write scopes via real same-origin Chrome WebAuthn UV ceremony!
	var googleAuthURL string
	cdp.evalJSON(t, `(async () => {
		const b64uEnc = (buf) => {
			const bytes = new Uint8Array(buf);
			let bin = "";
			for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
			return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
		};
		const b64uDec = (s) => {
			const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
			const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
			const out = new Uint8Array(bin.length);
			for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
			return out;
		};
		const sessResp = await fetch("/vault/v1/session", { credentials: "same-origin", referrerPolicy: "no-referrer" });
		if (!sessResp.ok) throw new Error("session status " + sessResp.status);
		const sess = await sessResp.json();
		const csrf = sess.csrf_token;
		const post = async (path, payload) => {
			const resp = await fetch(path, {
				method: "POST",
				credentials: "same-origin",
				referrerPolicy: "no-referrer",
				headers: { "Content-Type": "application/json", "X-Workit-Vault-CSRF": csrf },
				body: JSON.stringify(payload),
			});
			const data = await resp.json();
			if (!resp.ok) throw new Error(path + " HTTP " + resp.status + ": " + JSON.stringify(data));
			return data;
		};
		const ch = await post("/vault/v1/challenge", { action: "vault_connect", epoch: 1, revision: 1 });
		const assertion = await navigator.credentials.get({
			publicKey: {
				challenge: b64uDec(ch.challenge),
				rpId: ch.rp_id || "localhost",
				userVerification: "required",
			},
		});
		const verifyBody = {
			challenge_id: ch.challenge_id,
			raw_id: b64uEnc(assertion.rawId),
			client_data_json: b64uEnc(assertion.response.clientDataJSON),
			authenticator_data: b64uEnc(assertion.response.authenticatorData),
			signature: b64uEnc(assertion.response.signature),
		};
		if (assertion.response.userHandle && assertion.response.userHandle.byteLength > 0) {
			verifyBody.user_handle = b64uEnc(assertion.response.userHandle);
		}
		const permit = await post("/vault/v1/verify", verifyBody);
		const started = await post("/vault/v1/grants/start", {
			permit_id: permit.permit_id,
			expected_epoch: 1,
			expected_revision: 1,
			provider: "google",
			services: ["gmail", "drive_file"],
			readonly: false,
		});
		return started.authorize_url;
	})()`, &googleAuthURL)

	cbRec, _ := runConnectionConsentFlow(ctx, t, srv, ProviderGoogle, googleAuthURL, "code-chrome-lease-e2e")
	if cbRec.Code != http.StatusOK {
		t.Fatalf("Google consent callback = %d, body = %s", cbRec.Code, cbRec.Body.String())
	}

	// Lock & ACK via the REAL Chrome UI (#vault-ack-grant-btn -> WebAuthn PRF unlock + receipt verify + ACK)!
	cdp.evalJSON(t, `(() => { document.getElementById("vault-lock-btn").click(); return true; })()`, nil)
	waitForText("vault-status", "Vault locked.")
	cdp.evalJSON(t, `(() => { document.getElementById("vault-ack-grant-btn").click(); return true; })()`, nil)
	waitForText("vault-status", "Grant acknowledged (gen 1)")
	waitForText("vault-grants-list", "current, gen 1, rev 2")
	assertZeroWebStorage(t, cdp, "post-grant-enroll")

	// Helper to issue a broker OAuth session via the REAL loopback MCP AS /oauth/* endpoints!
	loopbackHTTP := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	issueLoopbackBrokerJWT := func(clientName string, scopes []string) (string, string) {
		t.Helper()

		redirectURI := "http://127.0.0.1:49158/cb"
		regPayload, _ := json.Marshal(map[string]any{
			"client_name":                clientName,
			"redirect_uris":              []string{redirectURI},
			"grant_types":                []string{"authorization_code", "refresh_token"},
			"response_types":             []string{"code"},
			"token_endpoint_auth_method": "none",
			"scope":                      strings.Join(scopes, " "),
		})
		regReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, resourceURL+"/oauth/register", bytes.NewReader(regPayload))
		regReq.Header.Set("Content-Type", "application/json")

		regResp, rErr := loopbackHTTP.Do(regReq)
		if rErr != nil {
			t.Fatalf("POST /oauth/register: %v", rErr)
		}

		regRaw, _ := io.ReadAll(regResp.Body)
		_ = regResp.Body.Close()

		if regResp.StatusCode != http.StatusCreated {
			t.Fatalf("POST /oauth/register = %d (%s)", regResp.StatusCode, string(regRaw))
		}

		var reg struct {
			ClientID string `json:"client_id"`
		}
		_ = json.Unmarshal(regRaw, &reg)

		verifier := "chrome-pkce-verifier-" + clientName + "-0123456789abcdef0123456789"
		chalSum := sha256Sum32([]byte(verifier))
		challenge := base64.RawURLEncoding.EncodeToString(chalSum[:])

		authQ := url.Values{
			"response_type":         {"code"},
			"client_id":             {reg.ClientID},
			"redirect_uri":          {redirectURI},
			"scope":                 {strings.Join(scopes, " ")},
			"state":                 {"st-" + clientName},
			"code_challenge":        {challenge},
			"code_challenge_method": {"S256"},
			"resource":              {resourceURL},
		}

		getAuthReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, resourceURL+"/oauth/authorize?"+authQ.Encode(), nil)

		getAuthResp, gaErr := loopbackHTTP.Do(getAuthReq)
		if gaErr != nil {
			t.Fatalf("GET /oauth/authorize: %v", gaErr)
		}

		getAuthRaw, _ := io.ReadAll(getAuthResp.Body)
		_ = getAuthResp.Body.Close()

		csrfCookie := findCookie(getAuthResp.Cookies(), oauthCSRFCookieName)
		if getAuthResp.StatusCode != http.StatusOK || csrfCookie == nil {
			t.Fatalf("GET /oauth/authorize = %d csrf=%v (%s)", getAuthResp.StatusCode, csrfCookie != nil, string(getAuthRaw))
		}

		consentForm := url.Values{
			"consent_token": {extractHTMLInputValue(t, string(getAuthRaw), "consent_token")},
			"csrf_token":    {extractHTMLInputValue(t, string(getAuthRaw), "csrf_token")},
			"decision":      {"approve"},
		}
		postAuthReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, resourceURL+"/oauth/authorize", strings.NewReader(consentForm.Encode()))
		postAuthReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		postAuthReq.AddCookie(csrfCookie)

		postAuthResp, paErr := loopbackHTTP.Do(postAuthReq)
		if paErr != nil {
			t.Fatalf("POST /oauth/authorize: %v", paErr)
		}

		_ = postAuthResp.Body.Close()
		if postAuthResp.StatusCode != http.StatusFound {
			t.Fatalf("POST /oauth/authorize = %d", postAuthResp.StatusCode)
		}

		upLoc, _ := url.Parse(postAuthResp.Header.Get("Location"))
		cbURL := fmt.Sprintf(
			"%s/oauth/callback?code=%s&state=%s&iss=%s",
			resourceURL,
			url.QueryEscape("code:"+sub+"|"+upLoc.Query().Get("nonce")),
			url.QueryEscape(upLoc.Query().Get("state")),
			url.QueryEscape(planeA.issuer),
		)

		cbReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, cbURL, nil)

		cbResp, cbErr := loopbackHTTP.Do(cbReq)
		if cbErr != nil {
			t.Fatalf("GET /oauth/callback: %v", cbErr)
		}

		_ = cbResp.Body.Close()
		if cbResp.StatusCode != http.StatusFound {
			t.Fatalf("GET /oauth/callback = %d", cbResp.StatusCode)
		}

		clientLoc, _ := url.Parse(cbResp.Header.Get("Location"))
		tokForm := url.Values{
			"grant_type":    {"authorization_code"},
			"client_id":     {reg.ClientID},
			"code":          {clientLoc.Query().Get("code")},
			"redirect_uri":  {redirectURI},
			"code_verifier": {verifier},
		}
		tokReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, resourceURL+"/oauth/token", strings.NewReader(tokForm.Encode()))
		tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		tokResp, tErr := loopbackHTTP.Do(tokReq)
		if tErr != nil {
			t.Fatalf("POST /oauth/token: %v", tErr)
		}

		tokRaw, _ := io.ReadAll(tokResp.Body)
		_ = tokResp.Body.Close()

		if tokResp.StatusCode != http.StatusOK {
			t.Fatalf("POST /oauth/token = %d (%s)", tokResp.StatusCode, string(tokRaw))
		}

		var tok struct {
			AccessToken string `json:"access_token"`
		}
		_ = json.Unmarshal(tokRaw, &tok)

		parts := strings.Split(tok.AccessToken, ".")
		payloadBytes, _ := base64.RawURLEncoding.DecodeString(parts[1])

		var claims struct {
			SID string `json:"sid"`
		}
		_ = json.Unmarshal(payloadBytes, &claims)

		return tok.AccessToken, claims.SID
	}

	postLoopbackJSON := func(path, bearer string, body any) (int, []byte) {
		t.Helper()

		raw, _ := json.Marshal(body)
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, resourceURL+path, bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("Content-Type", "application/json")

		resp, rErr := loopbackHTTP.Do(req)
		if rErr != nil {
			t.Fatalf("POST %s: %v", path, rErr)
		}

		respBytes, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		return resp.StatusCode, respBytes
	}

	loopbackMCPInit := func(bearer string) string {
		t.Helper()

		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, resourceURL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")

		resp, rErr := loopbackHTTP.Do(req)
		if rErr != nil {
			t.Fatalf("MCP initialize: %v", rErr)
		}

		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("MCP initialize = %d (%s)", resp.StatusCode, string(raw))
		}

		return resp.Header.Get(headerMCPSessionID)
	}

	loopbackMCPCall := func(bearer, sessID, toolName string, args any) (int, jsonRPCResponse, []byte) {
		t.Helper()

		argsJSON, _ := json.Marshal(args)
		payload, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      2,
			"method":  "tools/call",
			"params": map[string]any{
				"name":      toolName,
				"arguments": json.RawMessage(argsJSON),
			},
		})
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, resourceURL+"/mcp", bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		req.Header.Set(headerMCPSessionID, sessID)

		resp, rErr := loopbackHTTP.Do(req)
		if rErr != nil {
			t.Fatalf("MCP tools/call(%s): %v", toolName, rErr)
		}

		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		var rpc jsonRPCResponse
		_ = json.Unmarshal(raw, &rpc)

		return resp.StatusCode, rpc, raw
	}

	// Step B: Tier 2 Read-Only Delegated Lease via real Chrome /unlock UI!
	roBrokerJWT, roFamID := issueLoopbackBrokerJWT("chrome-e2e-ro-client", []string{scopeRead, scopeWrite})

	roStatus, roPropBytes := postLoopbackJSON("/leases/v1/proposals", roBrokerJWT, map[string]any{
		"provider":    "google",
		"account":     chromeGoogleAccount,
		"allowed_ops": []string{"gmail.users.messages.list"},
		"duration_s":  600,
		"max_calls":   5,
	})
	if roStatus != http.StatusCreated {
		t.Fatalf("POST /leases/v1/proposals(ro) = %d (%s)", roStatus, string(roPropBytes))
	}

	var roProp leaseProposalCreateHTTPResponse
	if uErr := json.Unmarshal(roPropBytes, &roProp); uErr != nil || roProp.PairingRef == "" {
		t.Fatalf("decode roProp: %v (%s)", uErr, string(roPropBytes))
	}

	// Navigate real headless Chrome to /unlock!
	if _, err = cdp.call("Page.navigate", map[string]any{"url": resourceURL + "/unlock"}); err != nil {
		t.Fatalf("Page.navigate(/unlock): %v", err)
	}

	waitForDOMReady(`window.location.pathname === "/unlock" && document.readyState === "complete" && Boolean(document.querySelector('[data-vault-mode="unlock"]')) && Boolean(document.getElementById("lease-pairing-ref-input"))`)
	waitForText("vault-meta", "Vault epoch 1")

	// Enter pairing_ref and click Review lease request (#lease-lookup-btn)!
	cdp.evalJSON(t, fmt.Sprintf(`(() => {
		const inp = document.getElementById("lease-pairing-ref-input");
		inp.value = %q;
		inp.dispatchEvent(new Event("input", { bubbles: true }));
		document.getElementById("lease-lookup-btn").click();
		return true;
	})()`, roProp.PairingRef), nil)

	roSummaryText := waitForText("lease-proposal-summary", "gmail.users.messages.list")
	for _, wantSubstr := range []string{
		"Provider: google",
		"Account: " + chromeGoogleAccount,
		"Allowed ops: gmail.users.messages.list",
		"Max duration: 600s",
		"Max calls: 5",
		"Broker family (sid): " + roFamID,
	} {
		if !strings.Contains(roSummaryText, wantSubstr) {
			t.Fatalf("/unlock RO review panel missing %q; full text:\n%s", wantSubstr, roSummaryText)
		}
	}

	// Check explicit confirmation and click Approve (#lease-approve-btn -> WebAuthn PRF unlock + UV + X-Wing HPKE)!
	cdp.evalJSON(t, `(() => {
		document.getElementById("lease-approve-confirm").checked = true;
		document.getElementById("lease-approve-btn").click();
		return true;
	})()`, nil)
	waitForText("vault-status", "Delegated lease approved and active in RAM")
	waitForText("lease-active-list", chromeGoogleAccount)
	assertZeroWebStorage(t, cdp, "post-read-lease-approve")

	// Call workit_read (gmail.users.messages.list) via MCP JSON-RPC using the broker bearer token!
	roSessID := loopbackMCPInit(roBrokerJWT)

	roCallCode, roCallRPC, roCallRaw := loopbackMCPCall(roBrokerJWT, roSessID, toolNameWorkitRead, map[string]any{
		"account": chromeGoogleAccount,
		"calls": []map[string]any{
			{"id": "c1", "op": "gmail.users.messages.list", "args": map[string]any{"maxResults": 5}},
		},
	})
	if roCallCode != http.StatusOK || roCallRPC.Error != nil || !strings.Contains(string(roCallRaw), "chrome-lease-msg-42") {
		t.Fatalf("workit_read via Chrome-approved RO lease = (%d, %+v, %s)", roCallCode, roCallRPC.Error, string(roCallRaw))
	}

	if gmailReadCalls.Load() != 1 {
		t.Fatalf("expected 1 Gmail read call, got %d", gmailReadCalls.Load())
	}

	// Step C: Tier 2 Gated Single-Write Delegated Lease with > 2,048-Byte Untruncated Payload (~3,200 bytes) via /unlock!
	writeBrokerJWT, writeFamID := issueLoopbackBrokerJWT("chrome-e2e-write-client", []string{scopeRead, scopeWrite})

	pad3100 := strings.Repeat("w", 3100)
	writeArgs := map[string]any{
		"spreadsheetId":    "sheet-chrome-e2e-1",
		"range":            "Sheet1!A1:A2",
		"valueInputOption": "RAW",
	}
	writeBodyObj := map[string]any{
		"values": []any{
			[]any{pad3100},
			[]any{chromeWriteSentinel},
		},
	}

	wStatus, wPropBytes := postLoopbackJSON("/leases/v1/proposals", writeBrokerJWT, map[string]any{
		"provider":    "google",
		"account":     chromeGoogleAccount,
		"allowed_ops": []string{"sheets.spreadsheets.values.update"},
		"duration_s":  600,
		"write_request": map[string]any{
			"op":   "sheets.spreadsheets.values.update",
			"args": writeArgs,
			"body": writeBodyObj,
		},
	})
	if wStatus != http.StatusCreated {
		t.Fatalf("POST /leases/v1/proposals(write) = %d (%s)", wStatus, string(wPropBytes))
	}

	var wProp leaseProposalCreateHTTPResponse
	if uErr := json.Unmarshal(wPropBytes, &wProp); uErr != nil || wProp.WritePreview == nil {
		t.Fatalf("decode write proposal: %v (%s)", uErr, string(wPropBytes))
	}

	if wProp.WritePreview.BodyBytes <= 3100 || len(wProp.WritePreview.CanonicalBody) != wProp.WritePreview.BodyBytes {
		t.Fatalf("expected canonical_body > 3100 bytes, got body_bytes=%d len=%d", wProp.WritePreview.BodyBytes, len(wProp.WritePreview.CanonicalBody))
	}

	sentinelOffset := strings.Index(wProp.WritePreview.CanonicalBody, chromeWriteSentinel)
	if sentinelOffset <= 3000 {
		t.Fatalf("expected trailing sentinel past byte 3000, got offset %d", sentinelOffset)
	}

	// Look up the > 3,100-byte write proposal in real Chrome on /unlock!
	cdp.evalJSON(t, fmt.Sprintf(`(() => {
		const inp = document.getElementById("lease-pairing-ref-input");
		inp.value = %q;
		inp.dispatchEvent(new Event("input", { bubbles: true }));
		document.getElementById("lease-lookup-btn").click();
		return true;
	})()`, wProp.PairingRef), nil)

	writeSummaryText := waitForText("lease-proposal-summary", chromeWriteSentinel)

	// Verify DOM inspection proves ZERO truncation + full cryptographic SHA-256 & url_template/params verification passed!
	var domAudit struct {
		SummaryText string `json:"summaryText"`
		ErrorText   string `json:"errorText"`
		StatusText  string `json:"statusText"`
	}
	cdp.evalJSON(t, `({
		summaryText: document.getElementById("lease-proposal-summary").textContent || "",
		errorText: document.getElementById("vault-error").textContent || "",
		statusText: document.getElementById("vault-status").textContent || "",
	})`, &domAudit)

	if domAudit.ErrorText != "" {
		t.Fatalf("unexpected /unlock write review error: %q", domAudit.ErrorText)
	}

	if !strings.Contains(domAudit.SummaryText, wProp.WritePreview.CanonicalBody) {
		t.Fatalf("/unlock review panel truncated or altered canonical_body (want exact %d bytes including %q)", len(wProp.WritePreview.CanonicalBody), chromeWriteSentinel)
	}

	for _, wantSubstr := range []string{
		"Mode: EXPLICIT SINGLE GOOGLE WRITE APPROVAL (max 1 call)",
		"Broker family (sid): " + writeFamID,
		"Compiled Op ID: sheets.spreadsheets.values.update",
		"HTTP Method: PUT",
		"Body Size: " + fmt.Sprintf("%d bytes", wProp.WritePreview.BodyBytes),
		"Body SHA-256: " + wProp.WritePreview.BodySHA256,
		"Target SHA-256: " + wProp.WritePreview.TargetSHA256,
		"Preview SHA-256: " + wProp.WritePreview.PreviewSHA256,
		chromeWriteSentinel,
	} {
		if !strings.Contains(writeSummaryText, wantSubstr) {
			t.Fatalf("/unlock write review panel missing %q", wantSubstr)
		}
	}

	// Retained clipped negative control BEFORE clicking Approve:
	// Force #lease-proposal-summary into a clipped 1px box, assert our visibility verifier FAILS (detects clipping),
	// then restore the unmodified layout and assert the EXACT same verifier PASSES with EVERY Range rect inside
	// both the viewport and EVERY clipping ancestor!
	cdp.evalJSON(t, `(() => {
		const el = document.getElementById("lease-proposal-summary");
		if (!el) throw new Error("#lease-proposal-summary missing");
		el.style.height = "1px";
		el.style.overflow = "clip";
		const cs = window.getComputedStyle(el);
		if (cs.height !== "1px" || cs.overflow !== "clip") {
			throw new Error("failed to apply clipped negative control style: height=" + cs.height + " overflow=" + cs.overflow);
		}
		return true;
	})()`, nil)

	clippedNegativeAudit := verifyChromeSentinelVisibility(t, cdp, "lease-proposal-summary", chromeWriteSentinel, wProp.WritePreview.CanonicalBody)
	if clippedNegativeAudit.Visible || clippedNegativeAudit.AllRectsUnclipped {
		t.Fatalf("clipped negative control unexpectedly passed visibility verifier: %+v", clippedNegativeAudit)
	}

	cdp.evalJSON(t, `(() => {
		const el = document.getElementById("lease-proposal-summary");
		if (!el) throw new Error("#lease-proposal-summary missing");
		el.style.height = "";
		el.style.overflow = "";
		return true;
	})()`, nil)

	renderAudit := verifyChromeSentinelVisibility(t, cdp, "lease-proposal-summary", chromeWriteSentinel, wProp.WritePreview.CanonicalBody)
	if !renderAudit.Visible || renderAudit.AncestorsChecked < 2 || len(renderAudit.InvisibleAncestors) > 0 ||
		renderAudit.FontSizePx <= 0 || !renderAudit.InnerTextHasSentinel || !renderAudit.InnerTextHasBody ||
		!renderAudit.TextNodeFound || renderAudit.SentinelOffsetInText <= 3000 ||
		renderAudit.RangeRectCount == 0 || !renderAudit.AllRectsPositive ||
		!renderAudit.AllRectsInViewport || !renderAudit.AllRectsUnclipped ||
		renderAudit.RangeWidth <= 0 || renderAudit.RangeHeight <= 0 {
		t.Fatalf("DOM Range rendered visibility check for trailing sentinel failed: %+v", renderAudit)
	}

	// Check explicit confirmation and click Approve (#lease-approve-btn -> browser-side SHA-256/template verify before opening W + WebAuthn UV + X-Wing HPKE)!
	cdp.evalJSON(t, `(() => {
		document.getElementById("lease-approve-confirm").checked = true;
		document.getElementById("lease-approve-btn").click();
		return true;
	})()`, nil)
	waitForText("vault-status", "Delegated lease approved and active in RAM")
	assertZeroWebStorage(t, cdp, "post-write-lease-approve")

	// Execute workit_apply(dry_run: true) -> succeeds, 0 upstream Sheets write requests!
	writeSessID := loopbackMCPInit(writeBrokerJWT)

	dryCode, dryRPC, _ := loopbackMCPCall(writeBrokerJWT, writeSessID, toolNameWorkitApply, map[string]any{
		"op":      "sheets.spreadsheets.values.update",
		"args":    writeArgs,
		"body":    writeBodyObj,
		"dry_run": true,
	})
	if dryCode != http.StatusOK {
		t.Fatalf("workit_apply(dry_run=true) HTTP = %d", dryCode)
	}

	dryTR, dryPayload := decodeApplyToolResult(t, dryRPC)
	if dryTR.IsError || dryPayload["authorized"] != true || dryPayload["dry_run"] != true {
		t.Fatalf("workit_apply(dry_run=true) failed: isError=%v payload=%v", dryTR.IsError, dryPayload)
	}

	if sheetsWriteCalls.Load() != 0 {
		t.Fatalf("dry_run dispatched %d Sheets write calls, want 0", sheetsWriteCalls.Load())
	}

	// Execute workit_apply(dry_run: false) -> 1 upstream Sheets write with exact > 3,100-byte canonical body!
	liveCode, liveRPC, _ := loopbackMCPCall(writeBrokerJWT, writeSessID, toolNameWorkitApply, map[string]any{
		"op":      "sheets.spreadsheets.values.update",
		"args":    writeArgs,
		"body":    writeBodyObj,
		"dry_run": false,
	})
	if liveCode != http.StatusOK {
		t.Fatalf("workit_apply(dry_run=false) HTTP = %d", liveCode)
	}

	liveTR, livePayload := decodeApplyToolResult(t, liveRPC)
	if liveTR.IsError || livePayload["outcome"] != outcomeApplied {
		t.Fatalf("workit_apply(dry_run=false) failed: isError=%v payload=%v", liveTR.IsError, livePayload)
	}

	if sheetsWriteCalls.Load() != 1 {
		t.Fatalf("expected 1 Sheets write call, got %d", sheetsWriteCalls.Load())
	}

	sheetsMu.Lock()
	gotMethod := lastSheetsMethod
	gotURL := lastSheetsURL
	gotPath := lastSheetsPath
	gotQuery := lastSheetsQuery
	gotAuth := lastSheetsAuth
	gotBody := lastSheetsBody
	sheetsMu.Unlock()

	wantTargetURL := "https://" + wProp.WritePreview.Target

	wantTargetParsed, parseErr := url.Parse(wantTargetURL)
	if parseErr != nil {
		t.Fatalf("parse approved write target URL %q: %v", wantTargetURL, parseErr)
	}

	gotTargetSum := sha256.Sum256([]byte(gotMethod + " " + gotURL))
	gotTargetSHA := hex.EncodeToString(gotTargetSum[:])

	if gotMethod != http.MethodPut || gotMethod != wProp.WritePreview.HTTPMethod {
		t.Fatalf("captured Sheets write method = %q, want %q (preview=%q)", gotMethod, http.MethodPut, wProp.WritePreview.HTTPMethod)
	}

	if gotURL != wantTargetURL || gotPath != wantTargetParsed.Path || gotQuery != wantTargetParsed.RawQuery || gotTargetSHA != wProp.WritePreview.TargetSHA256 {
		t.Fatalf("captured Sheets write target mismatch: got(url=%q path=%q query=%q sha=%s) want(url=%q path=%q query=%q sha=%s)",
			gotURL, gotPath, gotQuery, gotTargetSHA,
			wantTargetURL, wantTargetParsed.Path, wantTargetParsed.RawQuery, wProp.WritePreview.TargetSHA256)
	}

	if gotAuth != "Bearer "+chromeLeasedAccessTok || gotBody != wProp.WritePreview.CanonicalBody {
		t.Fatalf("captured Sheets write auth/body mismatch: auth_match=%v body_len=%d want_len=%d",
			gotAuth == "Bearer "+chromeLeasedAccessTok, len(gotBody), len(wProp.WritePreview.CanonicalBody))
	}

	if !strings.Contains(gotBody, chromeWriteSentinel) || strings.Index(gotBody, chromeWriteSentinel) <= 3000 {
		t.Fatalf("captured Sheets write body missing trailing sentinel past byte 3000")
	}

	// Second workit_apply(dry_run: false) MUST be rejected (single-write lease consumed/evicted, Sheets count still 1)!
	replayCode, replayRPC, _ := loopbackMCPCall(writeBrokerJWT, writeSessID, toolNameWorkitApply, map[string]any{
		"op":      "sheets.spreadsheets.values.update",
		"args":    writeArgs,
		"body":    writeBodyObj,
		"dry_run": false,
	})
	if replayCode != http.StatusOK {
		t.Fatalf("replay workit_apply HTTP = %d", replayCode)
	}

	replayTR, replayPayload := decodeApplyToolResult(t, replayRPC)
	assertApplyErrorCode(t, replayTR, replayPayload, errCodeLeaseUnlockRequired, outcomeNotSent)

	if sheetsWriteCalls.Load() != 1 {
		t.Fatalf("replay workit_apply dispatched extra write (total=%d), want 1", sheetsWriteCalls.Load())
	}

	// Step D: Cold Server Restart + Full Post-Restart Security, Browser Hygiene, & HTTP Audit!
	// Cold server restart (closeSrv() + closeStore() + reopen SQLite + fresh NewServer):
	// Active read-only lease (roFamID) MUST be invalidated and next MCP call MUST yield unlock_required!
	closeSrv()
	closeStore()

	store2, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
	if err != nil {
		t.Fatalf("reopen SQLite after Chrome E2E restart: %v", err)
	}

	_ = registerCleanupCloseOnce(t, store2)

	srv2 := buildServer(store2)
	_ = registerCleanupCloseOnce(t, srv2)

	activeSrv.Store(srv2)

	tenant := TenantKey{Issuer: planeA.issuer, Subject: sub}
	if activeAfterRestart := srv2.leases.ListOwnerLeases(tenant); len(activeAfterRestart) != 0 {
		t.Fatalf("cold restart restored %d leases in RAM, want 0", len(activeAfterRestart))
	}

	bootEvents, err := store2.ListLeaseEvents(ctx, 0)
	if err != nil {
		t.Fatalf("ListLeaseEvents after Chrome E2E restart: %v", err)
	}

	sawInterrupted := false

	for _, ev := range bootEvents {
		if ev.Event == LeaseEventInterrupted && ev.Reason == leaseReasonBootAbort {
			sawInterrupted = true
		}
	}

	if !sawInterrupted {
		t.Fatalf("expected interrupted lease audit event after Chrome E2E restart, got %+v", bootEvents)
	}

	roSess2 := loopbackMCPInit(roBrokerJWT)

	postRestartCode, postRestartRPC, _ := loopbackMCPCall(roBrokerJWT, roSess2, toolNameWorkitRead, map[string]any{
		"account": chromeGoogleAccount,
		"calls": []map[string]any{
			{"id": "c2", "op": "gmail.users.messages.list", "args": map[string]any{"maxResults": 5}},
		},
	})
	if postRestartCode != http.StatusOK || postRestartRPC.Error == nil || !strings.Contains(postRestartRPC.Error.Message, errCodeLeaseUnlockRequired) {
		t.Fatalf("post-restart MCP workit_read = (%d, %+v), want unlock_required", postRestartCode, postRestartRPC)
	}

	if gmailReadCalls.Load() != 1 {
		t.Fatalf("post-restart call triggered extra Gmail read (total=%d), want 1", gmailReadCalls.Load())
	}

	assertZeroWebStorage(t, cdp, "post-restart")

	if len(cdp.cspErrs) > 0 {
		t.Fatalf("unexpected Chrome CSP violations: %v", cdp.cspErrs)
	}

	assertNoUnexpectedChromeConsoleErrors(t, cdp, resourceURL)

	// Inspect ALL captured browser & loopback HTTP requests & responses (INCLUDING post-restart exchanges!)
	// across query string, RequestURI, ALL request headers, ALL response headers, request body, and response body.
	capMu.Lock()

	reqsSnapshot := append([]capturedBrowserHTTP(nil), capturedReqs...)
	capMu.Unlock()

	ungroupedRecovery := strings.ReplaceAll(generatedCode, "-", "")
	chromeCanaries := []forensicCanarySpec{
		{Name: "chromeVaultGoogleRT", Provider: ProviderGoogle, Raw: []byte(chromeVaultGoogleRT)},
		{Name: "chromeLeasedAccessTok", Provider: ProviderGoogle, Raw: []byte(chromeLeasedAccessTok)},
		{Name: "chromeRecoveryCode", Raw: []byte(generatedCode), ExtraStrings: []string{ungroupedRecovery}},
	}
	chromeNeedles := buildMultiEncodingNeedles(chromeCanaries)

	browserMutationCount, forensicTranscript := auditCapturedChromeHTTP(t, reqsSnapshot, resourceURL, chromeNeedles, func(req capturedBrowserHTTP) bool {
		return (req.Method == http.MethodPost || req.Method == http.MethodDelete) &&
			(strings.HasPrefix(req.Path, "/vault/") ||
				req.Path == "/leases/v1/proposals/lookup" ||
				req.Path == "/leases/v1/proposals/offer" ||
				req.Path == "/leases/v1/approve")
	})

	var (
		sawCreate         bool
		sawGrantStart     bool
		sawGrantAck       bool
		lookupCount       int
		leaseOfferCount   int
		leaseApproveCount int
	)

	for _, req := range reqsSnapshot {
		switch req.Path {
		case "/vault/v1/create":
			sawCreate = true
		case "/vault/v1/grants/start":
			sawGrantStart = true
		case "/vault/v1/grants/ack":
			sawGrantAck = true
		case "/leases/v1/proposals/lookup":
			lookupCount++
		case "/leases/v1/proposals/offer":
			leaseOfferCount++
		case "/leases/v1/approve":
			leaseApproveCount++
		}
	}

	if browserMutationCount == 0 || !sawCreate || !sawGrantStart || !sawGrantAck ||
		lookupCount < 2 || leaseOfferCount < 2 || leaseApproveCount < 2 {
		t.Fatalf("missing expected real Chrome lease/vault calls: mutations=%d create=%v start=%v ack=%v lookup=%d offer=%d approve=%d",
			browserMutationCount, sawCreate, sawGrantStart, sawGrantAck, lookupCount, leaseOfferCount, leaseApproveCount)
	}

	// Run independent forensic inventory + active server-key unwrap attack on the real Chrome-created SQLite DB,
	// captured default slog output, and COMPLETE client-server HTTP transcript (including post-restart exchanges)!
	chromeVaultRec, err := store2.GetVaultByOwner(ctx, tenant)
	if err != nil {
		t.Fatalf("GetVaultByOwner after Chrome E2E: %v", err)
	}

	chromeForensic := runForensicInventory(t, forensicInventoryInput{
		Label:          "real_chrome_delegated_lease_e2e",
		DBPath:         dbPath,
		ArtifactDirs:   []string{artifactDir},
		LogBytes:       slogRecorder.snapshotLogs(),
		HTTPTranscript: forensicTranscript,
		ServerKeys: forensicServerKeys{
			MasterKey:       masterKey,
			GuestSignerPriv: guestPriv,
			GuestSignerPub:  guestPub,
			GuestSignerID:   guestID,
			VaultContexts: []forensicVaultContext{{
				Environment: "staging",
				ResourceURL: resourceURL,
				Issuer:      planeA.issuer,
				Subject:     sub,
				RPID:        "localhost",
				VaultID:     chromeVaultRec.VaultID,
				Epoch:       uint64(chromeVaultRec.Epoch),
				RecipientPK: chromeVaultRec.RecipientPK,
			}},
		},
		Canaries: chromeCanaries,
	})
	if len(chromeForensic.DecryptedProviderTokens) != 0 || len(chromeForensic.Leaks) != 0 ||
		chromeForensic.TotalWrapAttackAttempts == 0 || chromeForensic.WrapAttackSuccesses != 0 {
		t.Fatalf("real Chrome SQLite forensic check failed: decrypted=%d leaks=%+v unwrap=(%d/%d)",
			len(chromeForensic.DecryptedProviderTokens), chromeForensic.Leaks,
			chromeForensic.TotalWrapAttackAttempts, chromeForensic.WrapAttackSuccesses)
	}

	t.Logf("Chrome delegated-lease + single-write E2E passed in %s (canonical_body=%dB, sentinel_offset=%d, browser_mutations=%d, lookups=%d, offers=%d, approves=%d, unwrap_attempts=%d)",
		time.Since(startTime).Round(time.Millisecond),
		wProp.WritePreview.BodyBytes,
		sentinelOffset,
		browserMutationCount,
		lookupCount,
		leaseOfferCount,
		leaseApproveCount,
		chromeForensic.TotalWrapAttackAttempts,
	)
}

func sha256Sum32(b []byte) [32]byte {
	return sha256.Sum256(b)
}
