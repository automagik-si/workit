package mcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha1"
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
	Method  string
	Path    string
	Status  int
	Origins []string
	Referer string
	Body    string
}

type statusCaptureWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusCaptureWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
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

type cdpTestSession struct {
	ws          *minimalLoopbackWS
	nextID      int
	consoleErrs []string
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
		s.consoleErrs = append(s.consoleErrs, string(params))
	case "Runtime.consoleAPICalled":
		var ev struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(params, &ev) == nil && ev.Type == "error" {
			s.consoleErrs = append(s.consoleErrs, string(params))
		}
	case "Log.entryAdded":
		var ev struct {
			Entry struct {
				Source string `json:"source"`
				Level  string `json:"level"`
				Text   string `json:"text"`
			} `json:"entry"`
		}
		if json.Unmarshal(params, &ev) == nil {
			if strings.Contains(strings.ToLower(ev.Entry.Text), "content security policy") || ev.Entry.Source == "security" {
				s.cspErrs = append(s.cspErrs, ev.Entry.Text)
			} else if ev.Entry.Level == "error" {
				s.consoleErrs = append(s.consoleErrs, ev.Entry.Text)
			}
		}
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
			Method:  r.Method,
			Path:    r.URL.Path,
			Status:  cw.status,
			Origins: append([]string(nil), r.Header.Values("Origin")...),
			Referer: r.Header.Get("Referer"),
			Body:    string(bodyCopy),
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

	// Clear expected pre-login 401 session-check log before entering the authenticated vault session;
	// keep cspErrs accumulated across the entire run.
	cdp.consoleErrs = nil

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

	if len(cdp.consoleErrs) > 0 {
		t.Fatalf("unexpected Chrome console/JS errors: %v", cdp.consoleErrs)
	}

	// Verify REAL Chrome HTTP headers & zero secret leakage across ALL captured server requests!
	capMu.Lock()
	defer capMu.Unlock()

	var postCount, unlockCount, executeCount int
	var sawCreate, sawAddSlot, sawAck, sawDeleteGrant bool

	for _, req := range capturedReqs {
		if req.Method == http.MethodPost || req.Method == http.MethodDelete {
			if strings.HasPrefix(req.Path, "/vault/") {
				postCount++

				if len(req.Origins) != 1 || req.Origins[0] != resourceURL {
					t.Fatalf("real Chrome %s %s sent Origin=%v, want [%s] (must NOT be Origin: null!)", req.Method, req.Path, req.Origins, resourceURL)
				}

				if req.Referer != "" {
					t.Fatalf("real Chrome %s %s sent non-empty Referer=%q", req.Method, req.Path, req.Referer)
				}
			}
		}

		if strings.Contains(req.Body, generatedCode) || strings.Contains(req.Body, strings.ReplaceAll(generatedCode, "-", "")) {
			t.Fatalf("network request %s %s leaked raw recovery code", req.Method, req.Path)
		}

		if strings.Contains(req.Body, "clientExtensionResults") || strings.Contains(req.Body, `"prf"`) {
			t.Fatalf("network request %s %s leaked WebAuthn PRF/extension data", req.Method, req.Path)
		}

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
