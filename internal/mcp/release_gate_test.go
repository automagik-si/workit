package mcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/sha512"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/automagik-si/workit/internal/grantseal"
)

// rgClock provides a deterministic, thread-safe relative clock with zero hardcoded dates.
type rgClock struct {
	mu  sync.Mutex
	now time.Time
}

func newRGClock() *rgClock {
	return &rgClock{now: time.Now().UTC().Truncate(time.Second)}
}

func (c *rgClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.now
}

func (c *rgClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type rgHTTPLeg string

const (
	rgLegClientServer   rgHTTPLeg = "client_server"
	rgLegServerUpstream rgHTTPLeg = "server_upstream"
)

type capturedForensicHTTP struct {
	Leg         rgHTTPLeg
	Method      string
	URL         string
	Path        string
	RawQuery    string
	ReqHeaders  http.Header
	ReqBody     []byte
	RespStatus  int
	RespHeaders http.Header
	RespBody    []byte
}

func registerCleanupCloseOnce(tb testing.TB, closer interface{ Close() error }) func() {
	tb.Helper()

	var once sync.Once
	fn := func() {
		once.Do(func() {
			if closer != nil {
				_ = closer.Close()
			}
		})
	}
	tb.Cleanup(fn)

	return fn
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	n, err := b.buf.Write(p)
	if err != nil {
		return n, fmt.Errorf("write sync buffer: %w", err)
	}

	return n, nil
}

func (b *syncBuffer) BytesClone() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()

	return bytes.Clone(b.buf.Bytes())
}

type forensicRecorder struct {
	mu          sync.Mutex
	logBuf      syncBuffer
	logger      *slog.Logger
	transcripts []capturedForensicHTTP
}

// newForensicRecorder installs a synchronized JSON slog.Handler as the process
// default logger so ALL application slog records (not just test HTTP summaries)
// are captured and scanned. Tests using newForensicRecorder must NOT call t.Parallel().
func newForensicRecorder(tb testing.TB) *forensicRecorder {
	tb.Helper()

	r := &forensicRecorder{}
	r.logger = slog.New(slog.NewJSONHandler(&r.logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	prev := slog.Default()

	slog.SetDefault(r.logger)
	tb.Cleanup(func() {
		slog.SetDefault(prev)
	})

	return r
}

func (r *forensicRecorder) record(entry capturedForensicHTTP) {
	r.mu.Lock()
	r.transcripts = append(r.transcripts, entry)
	r.mu.Unlock()

	// Emit a realistic structured server log line for every HTTP interaction.
	// Deliberately log method, path, status, and error bodies (4xx/5xx) so any secret
	// accidentally echoed into error responses or URLs is guaranteed to surface in logs.
	attrs := []any{
		slog.String("leg", string(entry.Leg)),
		slog.String("method", entry.Method),
		slog.String("path", entry.Path),
		slog.Int("status", entry.RespStatus),
	}
	if entry.RawQuery != "" {
		attrs = append(attrs, slog.String("query", entry.RawQuery))
	}

	if entry.RespStatus >= http.StatusBadRequest && len(entry.RespBody) > 0 {
		attrs = append(attrs, slog.String("error_body", string(entry.RespBody)))
	}

	r.logger.Info("http_exchange", attrs...)
}

func (r *forensicRecorder) snapshotLogs() []byte {
	return r.logBuf.BytesClone()
}

func (r *forensicRecorder) snapshotTranscripts() []capturedForensicHTTP {
	r.mu.Lock()
	defer r.mu.Unlock()

	out := make([]capturedForensicHTTP, len(r.transcripts))
	copy(out, r.transcripts)

	return out
}

func (r *forensicRecorder) wrapServerHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var reqBody []byte
		if req.Body != nil {
			reqBody, _ = io.ReadAll(req.Body)
			req.Body = io.NopCloser(bytes.NewReader(reqBody))
		}

		rec := httptest.NewRecorder()
		next.ServeHTTP(rec, req)

		for k, vals := range rec.Header() {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}

		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())

		r.record(capturedForensicHTTP{
			Leg:         rgLegClientServer,
			Method:      req.Method,
			URL:         req.URL.String(),
			Path:        req.URL.Path,
			RawQuery:    req.URL.RawQuery,
			ReqHeaders:  req.Header.Clone(),
			ReqBody:     bytes.Clone(reqBody),
			RespStatus:  rec.Code,
			RespHeaders: rec.Header().Clone(),
			RespBody:    bytes.Clone(rec.Body.Bytes()),
		})
	})
}

func (r *forensicRecorder) wrapUpstreamTransport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}

	return roundTripFunc(func(req *http.Request) (*http.Response, error) {
		var reqBody []byte
		if req.Body != nil {
			reqBody, _ = io.ReadAll(req.Body)
			_ = req.Body.Close()
			req.Body = io.NopCloser(bytes.NewReader(reqBody))
		}

		resp, err := base.RoundTrip(req)
		if err != nil {
			r.record(capturedForensicHTTP{
				Leg:        rgLegServerUpstream,
				Method:     req.Method,
				URL:        req.URL.String(),
				Path:       req.URL.Path,
				RawQuery:   req.URL.RawQuery,
				ReqHeaders: req.Header.Clone(),
				ReqBody:    bytes.Clone(reqBody),
				RespStatus: 0,
				RespBody:   []byte(err.Error()),
			})

			return nil, fmt.Errorf("upstream roundtrip: %w", err)
		}

		var respBody []byte
		if resp.Body != nil {
			respBody, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			resp.Body = io.NopCloser(bytes.NewReader(respBody))
		}

		r.record(capturedForensicHTTP{
			Leg:         rgLegServerUpstream,
			Method:      req.Method,
			URL:         req.URL.String(),
			Path:        req.URL.Path,
			RawQuery:    req.URL.RawQuery,
			ReqHeaders:  req.Header.Clone(),
			ReqBody:     bytes.Clone(reqBody),
			RespStatus:  resp.StatusCode,
			RespHeaders: resp.Header.Clone(),
			RespBody:    bytes.Clone(respBody),
		})

		return resp, nil
	})
}

type forensicCanarySpec struct {
	Name                   string
	Provider               Provider
	Raw                    []byte
	ExtraStrings           []string
	AllowInProviderTokens  bool
	AllowUpstreamTokenPath bool
	AllowUpstreamAPI       bool
}

type forensicAllowedOriginPaths struct {
	Origin        string
	ExactPaths    []string
	SlashSubtrees []string
}

type forensicUpstreamEndpoint struct {
	Provider     Provider
	TokenOrigin  string
	TokenPath    string
	APIEndpoints []forensicAllowedOriginPaths
}

type forensicVaultContext struct {
	Environment string
	ResourceURL string
	Issuer      string
	Subject     string
	RPID        string
	VaultID     []byte
	Epoch       uint64
	RecipientPK []byte
}

type forensicServerKeys struct {
	MasterKey        []byte
	LegacyMasterKey  []byte
	BrokerSigningKey ed25519.PrivateKey
	GuestSignerPriv  ed25519.PrivateKey
	GuestSignerPub   ed25519.PublicKey
	GuestSignerID    []byte
	VaultContexts    []forensicVaultContext
}

type forensicInventoryInput struct {
	Label             string
	DBPath            string
	BackupPaths       []string
	ArtifactDirs      []string
	LogBytes          []byte
	HTTPTranscript    []capturedForensicHTTP
	UpstreamEndpoints []forensicUpstreamEndpoint
	ServerKeys        forensicServerKeys
	Canaries          []forensicCanarySpec
	ExtraSealedBlobs  [][]byte
}

type decryptedProviderTokenRow struct {
	DBSource     string
	Issuer       string
	Subject      string
	Provider     Provider
	Account      string
	RefreshToken string
}

type forensicLeakFinding struct {
	Canary   string
	Surface  string
	Encoding string
}

type forensicDBAudit struct {
	Source                  string
	TableRowCounts          map[string]int64
	IntegrityCheck          string
	ForeignKeyViolations    int
	DecryptedProviderTokens []decryptedProviderTokenRow
	GrantHeadCount          int
	VaultCount              int
	VaultSlotCount          int
	VaultGrantCount         int
	LeaseEventCount         int
	WrapAttackAttempts      int
	WrapAttackSuccesses     int
}

type forensicInventoryReport struct {
	Label                   string
	DBAudits                []forensicDBAudit
	DecryptedProviderTokens []decryptedProviderTokenRow
	CandidateCount          int
	TotalWrapAttackAttempts int
	WrapAttackSuccesses     int
	Leaks                   []forensicLeakFinding
	AuditErrors             []string
}

type encodedCanaryNeedle struct {
	canary   forensicCanarySpec
	encoding string
	pattern  []byte
}

func buildMultiEncodingNeedles(canaries []forensicCanarySpec) []encodedCanaryNeedle {
	needles := make([]encodedCanaryNeedle, 0, len(canaries)*8)

	for _, c := range canaries {
		if len(c.Raw) == 0 {
			continue
		}

		seen := make(map[string]struct{}, 10)
		add := func(enc string, b []byte) {
			if len(b) < 6 {
				return
			}

			key := string(b)
			if _, dup := seen[key]; dup {
				return
			}

			seen[key] = struct{}{}

			needles = append(needles, encodedCanaryNeedle{
				canary:   c,
				encoding: enc,
				pattern:  bytes.Clone(b),
			})
		}

		add("raw", c.Raw)
		add("base64_std", []byte(base64.StdEncoding.EncodeToString(c.Raw)))
		add("base64_raw_std", []byte(base64.RawStdEncoding.EncodeToString(c.Raw)))
		add("base64_raw_url", []byte(base64.RawURLEncoding.EncodeToString(c.Raw)))
		add("hex_lower", []byte(hex.EncodeToString(c.Raw)))
		add("hex_upper", []byte(strings.ToUpper(hex.EncodeToString(c.Raw))))

		if isPrintableASCII(c.Raw) {
			escaped := url.QueryEscape(string(c.Raw))
			add("url_escaped", []byte(escaped))
		}

		for i, extra := range c.ExtraStrings {
			if extra == "" {
				continue
			}

			add(fmt.Sprintf("extra_%d_raw", i), []byte(extra))
			add(fmt.Sprintf("extra_%d_b64url", i), []byte(base64.RawURLEncoding.EncodeToString([]byte(extra))))
			add(fmt.Sprintf("extra_%d_url", i), []byte(url.QueryEscape(extra)))
		}
	}

	return needles
}

func isPrintableASCII(b []byte) bool {
	for _, ch := range b {
		if ch < 0x20 || ch > 0x7e {
			return false
		}
	}

	return len(b) > 0
}

func scanBytesForCanaries(surface string, data []byte, needles []encodedCanaryNeedle, filter func(forensicCanarySpec) bool) []forensicLeakFinding {
	if len(data) == 0 {
		return nil
	}

	var findings []forensicLeakFinding

	for _, n := range needles {
		if filter != nil && !filter(n.canary) {
			continue
		}

		if bytes.Contains(data, n.pattern) {
			findings = append(findings, forensicLeakFinding{
				Canary:   n.canary.Name,
				Surface:  surface,
				Encoding: n.encoding,
			})
		}
	}

	return findings
}

func extractCandidateKeysFromBytes(raw []byte, addKey32 func([]byte), includeRawChunks bool) {
	if len(raw) == 0 {
		return
	}

	if len(raw) == 32 {
		addKey32(raw)
	}

	if includeRawChunks && len(raw) >= 32 {
		const maxArtifactChunkScanBytes = 4 << 20 // 4 MiB safety cap

		limit := min(len(raw), maxArtifactChunkScanBytes)
		for off := 0; off+32 <= limit; off += 32 {
			addKey32(raw[off : off+32])
		}

		addKey32(raw[len(raw)-32:])
	}

	tryDecodeToken := func(tok []byte) {
		if len(tok) == 32 {
			addKey32(tok)
		}

		if len(tok) < 42 || len(tok) > 88 {
			return
		}

		s := string(tok)
		if len(s) == 64 {
			if dec, err := hex.DecodeString(s); err == nil && len(dec) == 32 {
				addKey32(dec)
			}
		}

		if dec, err := base64.RawURLEncoding.DecodeString(s); err == nil && len(dec) == 32 {
			addKey32(dec)
		}

		if dec, err := base64.StdEncoding.DecodeString(s); err == nil && len(dec) == 32 {
			addKey32(dec)
		}

		if dec, err := base64.RawStdEncoding.DecodeString(s); err == nil && len(dec) == 32 {
			addKey32(dec)
		}

		if dec, err := base64.URLEncoding.DecodeString(s); err == nil && len(dec) == 32 {
			addKey32(dec)
		}
	}

	isDelim := func(b byte) bool {
		switch b {
		case ' ', '\t', '\r', '\n', '"', '\'', ',', ';', ':', '=', '&', '?', '{', '}', '[', ']', '(', ')':
			return true
		default:
			return false
		}
	}

	start := 0

	for i := 0; i <= len(raw); i++ {
		if i == len(raw) || isDelim(raw[i]) {
			if i > start {
				tryDecodeToken(raw[start:i])
			}

			start = i + 1
		}
	}
}

func collectServerCandidateKeys(
	tb testing.TB,
	keys forensicServerKeys,
	dbBlobs [][]byte,
	artifactBlobs [][]byte,
	logBytes []byte,
	transcripts []capturedForensicHTTP,
) [][]byte {
	tb.Helper()

	seen := make(map[[32]byte]struct{}, 512)
	out := make([][]byte, 0, 512)

	addKey32 := func(b []byte) {
		if len(b) != 32 {
			return
		}

		var arr [32]byte
		copy(arr[:], b)

		if _, exists := seen[arr]; exists {
			return
		}

		seen[arr] = struct{}{}

		out = append(out, bytes.Clone(b))
	}

	addWithDigests := func(b []byte) {
		if len(b) == 0 {
			return
		}

		if len(b) == 32 {
			addKey32(b)
		}

		h256 := sha256.Sum256(b)
		addKey32(h256[:])

		h384 := sha512.Sum384(b)
		addKey32(h384[:32])
	}

	// 1. All explicit server keys & derived subkeys across every registered domain.
	for _, mk := range [][]byte{keys.MasterKey, keys.LegacyMasterKey} {
		if len(mk) != masterKeyLen {
			continue
		}

		addWithDigests(mk)

		for _, domain := range serviceMasterSubkeyDomains {
			sub, err := deriveSubkey(mk, domain)
			if err != nil {
				tb.Fatalf("deriveSubkey(%q): %v", domain, err)
			}

			addWithDigests(sub)
		}
	}

	if len(keys.BrokerSigningKey) == ed25519.PrivateKeySize {
		addWithDigests(keys.BrokerSigningKey.Seed())
		addWithDigests(keys.BrokerSigningKey)

		if pub, ok := keys.BrokerSigningKey.Public().(ed25519.PublicKey); ok {
			addWithDigests(pub)
		}
	}

	if len(keys.GuestSignerPriv) == ed25519.PrivateKeySize {
		addWithDigests(keys.GuestSignerPriv.Seed())
		addWithDigests(keys.GuestSignerPriv)
	}

	addWithDigests(keys.GuestSignerPub)
	addWithDigests(keys.GuestSignerID)

	// 2. Every salt, tag, hash, or metadata byte slice stored across ALL captured DBs.
	for _, blob := range dbBlobs {
		addWithDigests(blob)

		// Also try HKDF-SHA384 and HKDF-SHA256 derivations from master & guest signer keys with DB salts.
		if len(blob) == 32 {
			for _, ikm := range [][]byte{keys.MasterKey, keys.LegacyMasterKey} {
				if len(ikm) != 32 {
					continue
				}

				if k, err := hkdf.Key(sha512.New384, ikm, blob, "workit/vmk-wrap/v1", 32); err == nil {
					addKey32(k)
				}

				if k, err := hkdf.Key(sha512.New384, ikm, blob, "workit/vault-seed/v1", 32); err == nil {
					addKey32(k)
				}

				if k, err := hkdf.Key(sha256.New, ikm, blob, "", 32); err == nil {
					addKey32(k)
				}
			}

			if len(keys.GuestSignerPriv) == ed25519.PrivateKeySize {
				if k, err := hkdf.Key(sha512.New384, keys.GuestSignerPriv.Seed(), blob, "workit/vmk-wrap/v1", 32); err == nil {
					addKey32(k)
				}
			}
		}
	}

	// 3. Raw 32-byte chunks & decoded hex/base64/base64url 32-byte tokens from scanned artifact files.
	for _, raw := range artifactBlobs {
		addWithDigests(raw)
		extractCandidateKeysFromBytes(raw, addKey32, true)
	}

	// 4. Digests & extracted 32-byte tokens from captured slog logs and HTTP traffic.
	if len(logBytes) > 0 {
		addWithDigests(logBytes)
		extractCandidateKeysFromBytes(logBytes, addKey32, false)

		for _, line := range bytes.Split(logBytes, []byte("\n")) {
			if len(line) > 0 {
				addWithDigests(line)
			}
		}
	}

	for _, tr := range transcripts {
		if tr.Leg != rgLegClientServer {
			continue
		}

		addWithDigests(tr.ReqBody)
		addWithDigests(tr.RespBody)
		extractCandidateKeysFromBytes([]byte(tr.RawQuery), addKey32, false)
		extractCandidateKeysFromBytes(tr.ReqBody, addKey32, false)
		extractCandidateKeysFromBytes(tr.RespBody, addKey32, false)

		for _, hdrs := range []http.Header{tr.ReqHeaders, tr.RespHeaders} {
			for _, vals := range hdrs {
				for _, v := range vals {
					extractCandidateKeysFromBytes([]byte(v), addKey32, false)
				}
			}
		}
	}

	return out
}

func openForensicSQLiteCopy(ctx context.Context, tb testing.TB, srcDBPath string) (*sql.DB, []byte, []byte, []byte) {
	tb.Helper()

	dbRaw, err := os.ReadFile(srcDBPath)
	if err != nil {
		tb.Fatalf("forensic read sqlite db %s: %v", srcDBPath, err)
	}

	snapDir := tb.TempDir()
	snapDB := filepath.Join(snapDir, "forensic_copy.db")

	if writeErr := os.WriteFile(snapDB, dbRaw, 0o600); writeErr != nil {
		tb.Fatalf("forensic write sqlite copy: %v", writeErr)
	}

	var walRaw, shmRaw []byte

	if b, walErr := os.ReadFile(srcDBPath + "-wal"); walErr == nil {
		walRaw = b
		if writeErr := os.WriteFile(snapDB+"-wal", walRaw, 0o600); writeErr != nil {
			tb.Fatalf("forensic write wal copy: %v", writeErr)
		}
	} else if !errors.Is(walErr, os.ErrNotExist) {
		tb.Fatalf("forensic read wal %s-wal: %v", srcDBPath, walErr)
	}

	if b, shmErr := os.ReadFile(srcDBPath + "-shm"); shmErr == nil {
		shmRaw = b
	} else if !errors.Is(shmErr, os.ErrNotExist) {
		tb.Fatalf("forensic read shm %s-shm: %v", srcDBPath, shmErr)
	}

	// Open an independent sql.DB (not SQLiteTokenStore) and enforce read-only queries after WAL replay.
	db, err := sql.Open("sqlite", withSQLiteForeignKeysDSN(snapDB))
	if err != nil {
		tb.Fatalf("forensic sql.Open(%s): %v", snapDB, err)
	}

	db.SetMaxOpenConns(1)

	// Touch sqlite_master once so WAL is replayed into the isolated snapshot copy, then lock query_only=ON.
	var tblCount int
	if probeErr := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master`).Scan(&tblCount); probeErr != nil {
		_ = db.Close()

		tb.Fatalf("forensic sqlite_master probe(%s): %v", srcDBPath, probeErr)
	}

	if _, pragmaErr := db.ExecContext(ctx, `PRAGMA query_only = ON;`); pragmaErr != nil {
		_ = db.Close()

		tb.Fatalf("forensic PRAGMA query_only=ON(%s): %v", srcDBPath, pragmaErr)
	}

	return db, dbRaw, walRaw, shmRaw
}

func encodeForensicVaultContextV(vc forensicVaultContext) ([]byte, error) {
	pubDigest := sha256.Sum256(vc.RecipientPK)

	var epochBuf [8]byte
	for i := range 8 {
		epochBuf[7-i] = byte(vc.Epoch >> (8 * i))
	}

	encoded, err := grantseal.EncodeFields(
		[]byte(vc.Environment),
		[]byte(vc.ResourceURL),
		[]byte(vc.Issuer),
		[]byte(vc.Subject),
		[]byte(vc.RPID),
		vc.VaultID,
		epochBuf[:],
		pubDigest[:],
	)
	if err != nil {
		return nil, fmt.Errorf("encode vault context V: %w", err)
	}

	return encoded, nil
}

func serializeForensicHeaders(h http.Header) []byte {
	if len(h) == 0 {
		return nil
	}

	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}

	sort.Strings(keys)

	var buf bytes.Buffer

	for _, k := range keys {
		for _, v := range h[k] {
			buf.WriteString(k)
			buf.WriteString(": ")
			buf.WriteString(v)
			buf.WriteByte('\n')
		}
	}

	return buf.Bytes()
}

func auditTokenEndpointReqForm(surface string, reqBody []byte, provider Provider, needles []encodedCanaryNeedle) []forensicLeakFinding {
	if len(reqBody) == 0 {
		return nil
	}

	var (
		findings        []forensicLeakFinding
		sawRefreshToken bool
	)

	for _, seg := range strings.Split(string(reqBody), "&") {
		rawKey, rawVal, hasEq := strings.Cut(seg, "=")
		if hasEq && rawKey == "refresh_token" && !sawRefreshToken {
			sawRefreshToken = true

			decodedVal, err := url.QueryUnescape(rawVal)
			if err == nil {
				filter := func(c forensicCanarySpec) bool {
					return !(c.Provider == provider && c.AllowUpstreamTokenPath && decodedVal == string(c.Raw))
				}
				findings = append(findings, scanBytesForCanaries(surface+":form_refresh_token", []byte(seg), needles, filter)...)
				findings = append(findings, scanBytesForCanaries(surface+":form_refresh_token_decoded", []byte(decodedVal), needles, filter)...)

				continue
			}
		}

		findings = append(findings, scanBytesForCanaries(surface+":form_field", []byte(seg), needles, nil)...)
		if decoded, err := url.QueryUnescape(seg); err == nil && decoded != seg {
			findings = append(findings, scanBytesForCanaries(surface+":form_field_decoded", []byte(decoded), needles, nil)...)
		}
	}

	return findings
}

func auditTokenEndpointRespJSON(surface string, respBody []byte, provider Provider, needles []encodedCanaryNeedle) []forensicLeakFinding {
	if len(bytes.TrimSpace(respBody)) == 0 {
		return nil
	}

	dec := json.NewDecoder(bytes.NewReader(respBody))

	tok, err := dec.Token()
	if err != nil {
		return scanBytesForCanaries(surface+":non_json", respBody, needles, nil)
	}

	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return scanBytesForCanaries(surface+":non_object_json", respBody, needles, nil)
	}

	seenKeys := make(map[string]struct{}, 8)
	var findings []forensicLeakFinding

	for dec.More() {
		keyTok, kErr := dec.Token()
		if kErr != nil {
			return scanBytesForCanaries(surface+":malformed_json_key", respBody, needles, nil)
		}

		key, isStr := keyTok.(string)
		if !isStr {
			return scanBytesForCanaries(surface+":non_string_json_key", respBody, needles, nil)
		}

		if _, dup := seenKeys[key]; dup {
			return scanBytesForCanaries(surface+":duplicate_json_key", respBody, needles, nil)
		}

		seenKeys[key] = struct{}{}

		var rawVal json.RawMessage
		if vErr := dec.Decode(&rawVal); vErr != nil {
			return scanBytesForCanaries(surface+":malformed_json_val", respBody, needles, nil)
		}

		findings = append(findings, scanBytesForCanaries(surface+":json_key:"+key, []byte(key), needles, nil)...)

		switch key {
		case "refresh_token":
			var strVal string
			if json.Unmarshal(rawVal, &strVal) == nil {
				filter := func(c forensicCanarySpec) bool {
					return !(c.Provider == provider && c.AllowUpstreamTokenPath && strVal == string(c.Raw))
				}
				findings = append(findings, scanBytesForCanaries(surface+":json_refresh_token", rawVal, needles, filter)...)
				findings = append(findings, scanBytesForCanaries(surface+":json_refresh_token_val", []byte(strVal), needles, filter)...)

				continue
			}
		case "access_token":
			var strVal string
			if json.Unmarshal(rawVal, &strVal) == nil {
				filter := func(c forensicCanarySpec) bool {
					return !(c.Provider == provider && c.AllowUpstreamAPI && strVal == string(c.Raw))
				}
				findings = append(findings, scanBytesForCanaries(surface+":json_access_token", rawVal, needles, filter)...)
				findings = append(findings, scanBytesForCanaries(surface+":json_access_token_val", []byte(strVal), needles, filter)...)

				continue
			}
		}

		findings = append(findings, scanBytesForCanaries(surface+":json_field:"+key, rawVal, needles, nil)...)
	}

	endTok, endErr := dec.Token()
	if endErr != nil {
		return scanBytesForCanaries(surface+":unterminated_json", respBody, needles, nil)
	}

	if endDelim, isDelim := endTok.(json.Delim); !isDelim || endDelim != '}' {
		return scanBytesForCanaries(surface+":bad_end_json", respBody, needles, nil)
	}

	if _, trailErr := dec.Token(); !errors.Is(trailErr, io.EOF) {
		return scanBytesForCanaries(surface+":trailing_json", respBody, needles, nil)
	}

	return findings
}

func matchesAllowedEndpoint(rawURL, expectedOrigin string, exactPaths, slashSubtrees []string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil {
		return false
	}

	exp, err := url.Parse(expectedOrigin)
	if err != nil || exp.Scheme == "" || exp.Host == "" || (exp.Path != "" && exp.Path != "/") {
		return false
	}

	if !strings.EqualFold(u.Scheme, exp.Scheme) || !strings.EqualFold(u.Host, exp.Host) {
		return false
	}

	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}

	for _, exact := range exactPaths {
		if exact != "" && u.Path == exact {
			return true
		}
	}

	for _, prefix := range slashSubtrees {
		p := strings.TrimSuffix(prefix, "/")
		if p != "" && strings.HasPrefix(u.Path, p+"/") {
			return true
		}
	}

	return false
}

func auditForensicHTTPTranscript(
	idx int,
	tr capturedForensicHTTP,
	endpoints []forensicUpstreamEndpoint,
	needles []encodedCanaryNeedle,
) []forensicLeakFinding {
	surface := fmt.Sprintf("http[%d]:%s:%s:%s", idx, tr.Leg, tr.Method, tr.Path)

	var findings []forensicLeakFinding

	if tr.Leg == rgLegClientServer {
		// Client/browser <-> Workit leg MUST NEVER contain ANY raw refresh token,
		// leased access token, VMK, PRF secret, recovery code, X-Wing seed, or DEK!
		findings = append(findings, scanBytesForCanaries(surface+":url", []byte(tr.URL), needles, nil)...)
		findings = append(findings, scanBytesForCanaries(surface+":query", []byte(tr.RawQuery), needles, nil)...)
		findings = append(findings, scanBytesForCanaries(surface+":req_headers", serializeForensicHeaders(tr.ReqHeaders), needles, nil)...)
		findings = append(findings, scanBytesForCanaries(surface+":req_body", tr.ReqBody, needles, nil)...)
		findings = append(findings, scanBytesForCanaries(surface+":resp_headers", serializeForensicHeaders(tr.RespHeaders), needles, nil)...)
		findings = append(findings, scanBytesForCanaries(surface+":resp_body", tr.RespBody, needles, nil)...)

		return findings
	}

	if tr.Leg != rgLegServerUpstream {
		return findings
	}

	var tokenProvider, apiProvider Provider
	for _, ep := range endpoints {
		if tokenProvider == "" && tr.Method == http.MethodPost && ep.TokenOrigin != "" && ep.TokenPath != "" &&
			matchesAllowedEndpoint(tr.URL, ep.TokenOrigin, []string{ep.TokenPath}, nil) {
			tokenProvider = ep.Provider
		}

		if apiProvider == "" {
			for _, allowed := range ep.APIEndpoints {
				if matchesAllowedEndpoint(tr.URL, allowed.Origin, allowed.ExactPaths, allowed.SlashSubtrees) {
					apiProvider = ep.Provider
					break
				}
			}
		}
	}

	// URL and query string NEVER carry secrets on any upstream endpoint.
	findings = append(findings, scanBytesForCanaries(surface+":url", []byte(tr.URL), needles, nil)...)
	findings = append(findings, scanBytesForCanaries(surface+":query", []byte(tr.RawQuery), needles, nil)...)

	// Request headers: exempt ONLY exact `Authorization: Bearer <provider AT>` on matching provider API endpoint.
	reqHeaderKeys := make([]string, 0, len(tr.ReqHeaders))
	for k := range tr.ReqHeaders {
		reqHeaderKeys = append(reqHeaderKeys, k)
	}

	sort.Strings(reqHeaderKeys)

	for _, k := range reqHeaderKeys {
		vals := tr.ReqHeaders[k]
		if apiProvider != "" && strings.EqualFold(k, "Authorization") && len(vals) == 1 {
			val := vals[0]
			filter := func(c forensicCanarySpec) bool {
				return !(c.Provider == apiProvider && c.AllowUpstreamAPI && val == "Bearer "+string(c.Raw))
			}
			findings = append(findings, scanBytesForCanaries(surface+":req_header:Authorization", []byte(val), needles, filter)...)

			continue
		}

		for _, v := range vals {
			findings = append(findings, scanBytesForCanaries(surface+":req_header:"+k, []byte(k+": "+v), needles, nil)...)
		}
	}

	// Request body: exempt ONLY exact form parameter `refresh_token=<provider RT>` on matching provider token endpoint.
	if tokenProvider != "" {
		findings = append(findings, auditTokenEndpointReqForm(surface+":req_body", tr.ReqBody, tokenProvider, needles)...)
	} else {
		findings = append(findings, scanBytesForCanaries(surface+":req_body", tr.ReqBody, needles, nil)...)
	}

	// Response headers NEVER carry secrets on any upstream endpoint.
	findings = append(findings, scanBytesForCanaries(surface+":resp_headers", serializeForensicHeaders(tr.RespHeaders), needles, nil)...)

	// Response body: exempt ONLY JSON fields `"refresh_token"` and `"access_token"` on matching provider token endpoint.
	if tokenProvider != "" {
		findings = append(findings, auditTokenEndpointRespJSON(surface+":resp_body", tr.RespBody, tokenProvider, needles)...)
	} else {
		findings = append(findings, scanBytesForCanaries(surface+":resp_body", tr.RespBody, needles, nil)...)
	}

	return findings
}

func runForensicInventory(tb testing.TB, in forensicInventoryInput) forensicInventoryReport {
	tb.Helper()

	return runForensicInventoryWithContext(tb.Context(), tb, in)
}

func runForensicInventoryWithContext(ctx context.Context, tb testing.TB, in forensicInventoryInput) forensicInventoryReport {
	tb.Helper()

	needles := buildMultiEncodingNeedles(in.Canaries)

	report := forensicInventoryReport{
		Label: in.Label,
	}

	// Build list of all SQLite DB sources to inspect (live DB + backups/restored DBs).
	type dbTarget struct {
		source string
		path   string
	}

	dbTargets := make([]dbTarget, 0, 1+len(in.BackupPaths))
	if in.DBPath != "" {
		dbTargets = append(dbTargets, dbTarget{source: "live:" + filepath.Base(in.DBPath), path: in.DBPath})
	}

	for i, bp := range in.BackupPaths {
		if bp != "" {
			dbTargets = append(dbTargets, dbTarget{source: fmt.Sprintf("backup_%d:%s", i, filepath.Base(bp)), path: bp})
		}
	}

	// Derive all server decryption subkeys upfront.
	tokenStoreKeys := make([][]byte, 0, 2)
	oauthClientKeys := make([][]byte, 0, 2)
	oauthCodeKeys := make([][]byte, 0, 2)
	oauthRefreshKeys := make([][]byte, 0, 2)

	for _, mk := range [][]byte{in.ServerKeys.MasterKey, in.ServerKeys.LegacyMasterKey} {
		if len(mk) != masterKeyLen {
			continue
		}

		kTok, _ := deriveSubkey(mk, subkeyDomainTokenStore)
		kCli, _ := deriveSubkey(mk, subkeyDomainOAuthClients)
		kCode, _ := deriveSubkey(mk, subkeyDomainOAuthAuthCodes)
		kRef, _ := deriveSubkey(mk, subkeyDomainOAuthRefreshTokens)

		tokenStoreKeys = append(tokenStoreKeys, kTok)
		oauthClientKeys = append(oauthClientKeys, kCli)
		oauthCodeKeys = append(oauthCodeKeys, kCode)
		oauthRefreshKeys = append(oauthRefreshKeys, kRef)
	}

	// Precompute vault context V byte slices and expected owner_tag HMACs for every known vault context.
	type vaultContextEntry struct {
		ctx         forensicVaultContext
		vBytes      []byte
		recipientPK []byte
		ownerTag    []byte
		recPKHash   [grantseal.DigestSize]byte
	}

	var grantOwnerTagKey []byte

	if len(in.ServerKeys.MasterKey) == masterKeyLen {
		var okErr error

		grantOwnerTagKey, okErr = deriveSubkey(in.ServerKeys.MasterKey, subkeyDomainGrantOwnerTag)
		if okErr != nil {
			tb.Fatalf("[%s] deriveSubkey(%q): %v", in.Label, subkeyDomainGrantOwnerTag, okErr)
		}
	}

	vaultCtxByKey := make(map[string]vaultContextEntry, len(in.ServerKeys.VaultContexts))
	for _, vc := range in.ServerKeys.VaultContexts {
		vBytes, vErr := encodeForensicVaultContextV(vc)
		if vErr != nil {
			tb.Fatalf("[%s] encodeForensicVaultContextV(%x:%d): %v", in.Label, vc.VaultID, vc.Epoch, vErr)
		}

		if len(grantOwnerTagKey) == 0 {
			tb.Fatalf("[%s] VaultContexts supplied without valid MasterKey to verify owner_tag", in.Label)
		}

		expectedOwnerTag, oErr := computeGrantOwnerTag(grantOwnerTagKey, TenantKey{
			Issuer:  vc.Issuer,
			Subject: vc.Subject,
		})
		if oErr != nil {
			tb.Fatalf("[%s] computeGrantOwnerTag(%q, %q): %v", in.Label, vc.Issuer, vc.Subject, oErr)
		}

		key := fmt.Sprintf("%x:%d", vc.VaultID, vc.Epoch)
		vaultCtxByKey[key] = vaultContextEntry{
			ctx:         vc,
			vBytes:      vBytes,
			recipientPK: bytes.Clone(vc.RecipientPK),
			ownerTag:    expectedOwnerTag,
			recPKHash:   sha256.Sum256(vc.RecipientPK),
		}
	}

	// Analysis 4 (Artifacts): Walk every artifact directory FIRST so file bytes are both
	// scanned for canaries AND fed into the unified unwrap candidate pool.
	var artifactBlobs [][]byte

	for _, dir := range in.ArtifactDirs {
		if dir == "" {
			continue
		}

		walkErr := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return nil
				}

				return err
			}

			if d.IsDir() {
				return nil
			}

			raw, rErr := os.ReadFile(path)
			if rErr != nil {
				return fmt.Errorf("read artifact %s: %w", path, rErr)
			}

			artifactBlobs = append(artifactBlobs, raw)
			report.Leaks = append(report.Leaks, scanBytesForCanaries("artifact:"+filepath.Base(path), raw, needles, nil)...)

			return nil
		})
		if walkErr != nil {
			tb.Fatalf("[%s] walk artifact dir %s: %v", in.Label, dir, walkErr)
		}
	}

	type vaultRow struct {
		dbIdx       int
		source      string
		vaultID     []byte
		ownerTag    []byte
		epoch       int64
		recipientPK []byte
		seedSalt    []byte
		wrappedSeed []byte
	}

	type slotRow struct {
		dbIdx      int
		source     string
		vaultID    []byte
		kind       VaultSlotKind
		slotID     []byte
		epoch      int64
		prfInput   []byte
		salt       []byte
		wrappedVMK []byte
	}

	type sealedBlobTarget struct {
		dbIdx  int
		source string
		blob   []byte
	}

	type vaultGrantRow struct {
		dbIdx      int
		source     string
		grantID    []byte
		vaultID    []byte
		generation int64
		binding    grantseal.GrantBinding
	}

	var (
		allDBMetadataBlobs [][]byte
		allVaultRows       []vaultRow
		allSlotRows        []slotRow
		allVaultGrantRows  []vaultGrantRow
		allSealedBlobs     []sealedBlobTarget
		vaultRowByDBAndID  = make(map[string]vaultRow)
	)

	// Phase 1: Inspect every SQLite DB source independently and collect all rows & metadata.
	for dbIdx, tgt := range dbTargets {
		db, dbRaw, walRaw, shmRaw := openForensicSQLiteCopy(ctx, tb, tgt.path)

		// Analysis 4 (Disk): Multi-encoding raw byte scan of .db, -wal, -shm.
		report.Leaks = append(report.Leaks, scanBytesForCanaries(tgt.source+":db_raw", dbRaw, needles, nil)...)
		report.Leaks = append(report.Leaks, scanBytesForCanaries(tgt.source+":wal_raw", walRaw, needles, nil)...)
		report.Leaks = append(report.Leaks, scanBytesForCanaries(tgt.source+":shm_raw", shmRaw, needles, nil)...)

		audit := forensicDBAudit{
			Source:         tgt.source,
			TableRowCounts: make(map[string]int64),
		}

		// Analysis 1: Complete SQLite Schema & Table Enumeration (sqlite_master) + integrity + FK checks.
		var integrityStatus string
		if err := db.QueryRowContext(ctx, `PRAGMA integrity_check;`).Scan(&integrityStatus); err != nil {
			_ = db.Close()

			tb.Fatalf("[%s/%s] PRAGMA integrity_check: %v", in.Label, tgt.source, err)
		}

		audit.IntegrityCheck = integrityStatus
		if integrityStatus != "ok" {
			_ = db.Close()

			tb.Fatalf("[%s/%s] PRAGMA integrity_check = %q, want \"ok\"", in.Label, tgt.source, integrityStatus)
		}

		func() {
			fkRows, fkErr := db.QueryContext(ctx, `PRAGMA foreign_key_check;`)
			if fkErr != nil {
				_ = db.Close()

				tb.Fatalf("[%s/%s] PRAGMA foreign_key_check: %v", in.Label, tgt.source, fkErr)
			}
			defer func() { _ = fkRows.Close() }()

			for fkRows.Next() {
				audit.ForeignKeyViolations++
			}

			if fkIterErr := fkRows.Err(); fkIterErr != nil {
				_ = db.Close()

				tb.Fatalf("[%s/%s] iterate foreign_key_check: %v", in.Label, tgt.source, fkIterErr)
			}
		}()

		if audit.ForeignKeyViolations != 0 {
			_ = db.Close()

			tb.Fatalf("[%s/%s] PRAGMA foreign_key_check found %d violations", in.Label, tgt.source, audit.ForeignKeyViolations)
		}

		var tableNames []string

		func() {
			tblRows, tblErr := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
			if tblErr != nil {
				_ = db.Close()

				tb.Fatalf("[%s/%s] enumerate sqlite_master: %v", in.Label, tgt.source, tblErr)
			}
			defer func() { _ = tblRows.Close() }()

			for tblRows.Next() {
				var name string
				if scanErr := tblRows.Scan(&name); scanErr != nil {
					_ = db.Close()

					tb.Fatalf("[%s/%s] scan table name: %v", in.Label, tgt.source, scanErr)
				}

				tableNames = append(tableNames, name)
			}

			if tblIterErr := tblRows.Err(); tblIterErr != nil {
				_ = db.Close()

				tb.Fatalf("[%s/%s] iterate sqlite_master: %v", in.Label, tgt.source, tblIterErr)
			}
		}()

		for _, tbl := range tableNames {
			var cnt int64
			if err := db.QueryRowContext(ctx, fmt.Sprintf(`SELECT COUNT(*) FROM "%s"`, tbl)).Scan(&cnt); err != nil {
				_ = db.Close()

				tb.Fatalf("[%s/%s] count rows in %s: %v", in.Label, tgt.source, tbl, err)
			}

			audit.TableRowCounts[tbl] = cnt
		}

		// Verify structural column invariants on mcp_grant_heads (strictly digests/metadata, never token/blob columns).
		if _, hasGH := audit.TableRowCounts["mcp_grant_heads"]; hasGH {
			func() {
				colRows, colErr := db.QueryContext(ctx, `PRAGMA table_info(mcp_grant_heads)`)
				if colErr != nil {
					_ = db.Close()

					tb.Fatalf("[%s/%s] table_info(mcp_grant_heads): %v", in.Label, tgt.source, colErr)
				}
				defer func() { _ = colRows.Close() }()

				for colRows.Next() {
					var (
						cid     int
						colName string
						colType string
						notNull int
						dflt    sql.NullString
						pk      int
					)
					if scanErr := colRows.Scan(&cid, &colName, &colType, &notNull, &dflt, &pk); scanErr != nil {
						_ = db.Close()

						tb.Fatalf("[%s/%s] scan table_info(mcp_grant_heads): %v", in.Label, tgt.source, scanErr)
					}

					if _, allowed := expectedGrantHeadColumns[colName]; !allowed {
						_ = db.Close()

						tb.Fatalf("[%s/%s] unexpected column %q in mcp_grant_heads", in.Label, tgt.source, colName)
					}
				}

				if colIterErr := colRows.Err(); colIterErr != nil {
					_ = db.Close()

					tb.Fatalf("[%s/%s] iterate table_info(mcp_grant_heads): %v", in.Label, tgt.source, colIterErr)
				}
			}()
		}

		// Analysis 2: Active decryption of every mcp_provider_tokens row using WK_MCP_MASTER_KEY!
		func() {
			ptRows, ptErr := db.QueryContext(ctx, `SELECT issuer, subject, provider, account, refresh_token_ct FROM mcp_provider_tokens`)
			if ptErr != nil {
				_ = db.Close()

				tb.Fatalf("[%s/%s] query mcp_provider_tokens: %v", in.Label, tgt.source, ptErr)
			}
			defer func() { _ = ptRows.Close() }()

			for ptRows.Next() {
				var (
					issuer   string
					subject  string
					provider string
					account  string
					ct       []byte
				)
				if scanErr := ptRows.Scan(&issuer, &subject, &provider, &account, &ct); scanErr != nil {
					_ = db.Close()

					tb.Fatalf("[%s/%s] scan mcp_provider_tokens: %v", in.Label, tgt.source, scanErr)
				}

				aad := credentialAAD(TenantKey{Issuer: issuer, Subject: subject}, Provider(provider), account)

				var (
					plain  []byte
					decErr error
				)

				for _, k := range tokenStoreKeys {
					plain, decErr = decryptWithAAD(k, aad, ct)
					if decErr == nil {
						break
					}
				}

				if decErr != nil {
					_ = db.Close()

					tb.Fatalf("[%s/%s] active decrypt mcp_provider_tokens(%s/%s/%s) failed: %v", in.Label, tgt.source, subject, provider, account, decErr)
				}

				row := decryptedProviderTokenRow{
					DBSource:     tgt.source,
					Issuer:       issuer,
					Subject:      subject,
					Provider:     Provider(provider),
					Account:      account,
					RefreshToken: string(plain),
				}
				audit.DecryptedProviderTokens = append(audit.DecryptedProviderTokens, row)
				report.DecryptedProviderTokens = append(report.DecryptedProviderTokens, row)

				// Flag any canary that is NOT explicitly allowed in legacy mcp_provider_tokens.
				report.Leaks = append(report.Leaks, scanBytesForCanaries(
					tgt.source+":mcp_provider_tokens_decrypted",
					plain,
					needles,
					func(c forensicCanarySpec) bool { return !c.AllowInProviderTokens },
				)...)
			}

			if ptIterErr := ptRows.Err(); ptIterErr != nil {
				_ = db.Close()

				tb.Fatalf("[%s/%s] iterate mcp_provider_tokens: %v", in.Label, tgt.source, ptIterErr)
			}
		}()

		// Actively decrypt ALL OAuth state tables (clients, auth codes, refresh tokens) using derived subkeys!
		// NEVER silently ignore a row that fails authentication/decryption.
		auditOAuthTable := func(table, query string, keys [][]byte, aadFn func(k1, k2 string) []byte) {
			tb.Helper()

			rows, qErr := db.QueryContext(ctx, query)
			if qErr != nil {
				_ = db.Close()

				tb.Fatalf("[%s/%s] query %s: %v", in.Label, tgt.source, table, qErr)
			}
			defer func() { _ = rows.Close() }()

			for rows.Next() {
				var (
					k1 string
					k2 string
					ct []byte
				)
				if scanErr := rows.Scan(&k1, &k2, &ct); scanErr != nil {
					_ = db.Close()

					tb.Fatalf("[%s/%s] scan %s: %v", in.Label, tgt.source, table, scanErr)
				}

				aad := aadFn(k1, k2)

				var (
					decrypted bool
					lastErr   error
				)

				for _, k := range keys {
					plain, decErr := decryptWithAAD(k, aad, ct)
					if decErr == nil {
						decrypted = true

						report.Leaks = append(report.Leaks, scanBytesForCanaries(tgt.source+":"+table+"_decrypted", plain, needles, nil)...)

						break
					}

					lastErr = decErr
				}

				if !decrypted {
					report.AuditErrors = append(report.AuditErrors, fmt.Sprintf("[%s/%s] active decrypt %s(%q,%q) failed: %v", in.Label, tgt.source, table, k1, k2, lastErr))
				}
			}

			if iterErr := rows.Err(); iterErr != nil {
				_ = db.Close()

				tb.Fatalf("[%s/%s] iterate %s: %v", in.Label, tgt.source, table, iterErr)
			}
		}

		auditOAuthTable("mcp_oauth_clients", `SELECT client_id, '', ciphertext FROM mcp_oauth_clients`, oauthClientKeys, func(k1, _ string) []byte {
			return oauthClientAAD(k1)
		})
		auditOAuthTable("mcp_oauth_auth_codes", `SELECT code_hash, '', ciphertext FROM mcp_oauth_auth_codes`, oauthCodeKeys, func(k1, _ string) []byte {
			return oauthAuthCodeAAD(k1)
		})
		auditOAuthTable("mcp_oauth_refresh_tokens", `SELECT token_hash, family_id, ciphertext FROM mcp_oauth_refresh_tokens`, oauthRefreshKeys, oauthRefreshTokenAAD)

		// Scan every mcp_lease_events row (all columns + hex encodings).
		func() {
			leRows, leErr := db.QueryContext(ctx, `SELECT at_s, lease_tag, owner_tag, family_tag, client_tag, provider, ops, expires_at, calls, event, reason FROM mcp_lease_events`)
			if leErr != nil {
				_ = db.Close()

				tb.Fatalf("[%s/%s] query mcp_lease_events: %v", in.Label, tgt.source, leErr)
			}
			defer func() { _ = leRows.Close() }()

			for leRows.Next() {
				var (
					atS       int64
					leaseTag  []byte
					ownerTag  []byte
					familyTag []byte
					clientTag []byte
					provider  string
					ops       string
					expiresAt int64
					calls     int64
					event     string
					reason    string
				)
				if scanErr := leRows.Scan(&atS, &leaseTag, &ownerTag, &familyTag, &clientTag, &provider, &ops, &expiresAt, &calls, &event, &reason); scanErr != nil {
					_ = db.Close()

					tb.Fatalf("[%s/%s] scan mcp_lease_events: %v", in.Label, tgt.source, scanErr)
				}

				audit.LeaseEventCount++

				if len(leaseTag) != leaseAuditTagLen || len(ownerTag) != leaseAuditTagLen ||
					len(familyTag) != leaseAuditTagLen || len(clientTag) != leaseAuditTagLen {
					_ = db.Close()

					tb.Fatalf("[%s/%s] mcp_lease_events row has non-32-byte pseudonymous tag", in.Label, tgt.source)
				}

				var rowBuf bytes.Buffer
				fmt.Fprintf(&rowBuf, "%d|%s|%s|%d|%d|%s|%s|", atS, provider, ops, expiresAt, calls, event, reason)
				rowBuf.Write(leaseTag)
				rowBuf.Write(ownerTag)
				rowBuf.Write(familyTag)
				rowBuf.Write(clientTag)
				rowBuf.WriteString(hex.EncodeToString(leaseTag))
				rowBuf.WriteString(hex.EncodeToString(ownerTag))
				rowBuf.WriteString(hex.EncodeToString(familyTag))
				rowBuf.WriteString(hex.EncodeToString(clientTag))

				report.Leaks = append(report.Leaks, scanBytesForCanaries(tgt.source+":mcp_lease_events", rowBuf.Bytes(), needles, nil)...)
			}

			if leIterErr := leRows.Err(); leIterErr != nil {
				_ = db.Close()

				tb.Fatalf("[%s/%s] iterate mcp_lease_events: %v", in.Label, tgt.source, leIterErr)
			}
		}()

		// Inspect mcp_grant_heads structurally & harvest digests into the unified candidate pool.
		func() {
			ghRows, ghErr := db.QueryContext(ctx, `SELECT grant_id, owner_tag, account_tag, provider, mode, vault_id, epoch, recipient_hash, generation, blob_hash, binding_hash FROM mcp_grant_heads`)
			if ghErr != nil {
				_ = db.Close()

				tb.Fatalf("[%s/%s] query mcp_grant_heads: %v", in.Label, tgt.source, ghErr)
			}
			defer func() { _ = ghRows.Close() }()

			for ghRows.Next() {
				var (
					grantID       []byte
					ownerTag      []byte
					accountTag    []byte
					provider      string
					mode          string
					vaultID       []byte
					epoch         int64
					recipientHash []byte
					generation    int64
					blobHash      []byte
					bindingHash   []byte
				)
				if scanErr := ghRows.Scan(&grantID, &ownerTag, &accountTag, &provider, &mode, &vaultID, &epoch, &recipientHash, &generation, &blobHash, &bindingHash); scanErr != nil {
					_ = db.Close()

					tb.Fatalf("[%s/%s] scan mcp_grant_heads: %v", in.Label, tgt.source, scanErr)
				}

				audit.GrantHeadCount++

				if len(grantID) != grantIDLen || len(ownerTag) != grantTagLen || len(accountTag) != grantTagLen ||
					len(recipientHash) != grantHashLen || len(blobHash) != grantHashLen || len(bindingHash) != grantHashLen {
					_ = db.Close()

					tb.Fatalf("[%s/%s] mcp_grant_heads structural length violation (mode=%s provider=%s gen=%d)", in.Label, tgt.source, mode, provider, generation)
				}

				allDBMetadataBlobs = append(allDBMetadataBlobs, grantID, ownerTag, accountTag, vaultID, recipientHash, blobHash, bindingHash)
			}

			if ghIterErr := ghRows.Err(); ghIterErr != nil {
				_ = db.Close()

				tb.Fatalf("[%s/%s] iterate mcp_grant_heads: %v", in.Label, tgt.source, ghIterErr)
			}
		}()

		func() {
			vRows, vErr := db.QueryContext(ctx, `SELECT vault_id, owner_tag, epoch, recipient_pk, seed_salt, wrapped_seed FROM mcp_vaults`)
			if vErr != nil {
				_ = db.Close()

				tb.Fatalf("[%s/%s] query mcp_vaults: %v", in.Label, tgt.source, vErr)
			}
			defer func() { _ = vRows.Close() }()

			for vRows.Next() {
				vr := vaultRow{dbIdx: dbIdx, source: tgt.source}
				if scanErr := vRows.Scan(&vr.vaultID, &vr.ownerTag, &vr.epoch, &vr.recipientPK, &vr.seedSalt, &vr.wrappedSeed); scanErr != nil {
					_ = db.Close()

					tb.Fatalf("[%s/%s] scan mcp_vaults: %v", in.Label, tgt.source, scanErr)
				}

				audit.VaultCount++

				if len(vr.vaultID) != vaultIDLen || len(vr.ownerTag) != grantTagLen || len(vr.recipientPK) != vaultRecipientPKLen ||
					len(vr.seedSalt) != vaultSaltLen || len(vr.wrappedSeed) != vaultWrappedKeyLen {
					_ = db.Close()

					tb.Fatalf("[%s/%s] mcp_vaults structural length violation", in.Label, tgt.source)
				}

				allDBMetadataBlobs = append(allDBMetadataBlobs, vr.vaultID, vr.ownerTag, vr.seedSalt, vr.recipientPK)
				allVaultRows = append(allVaultRows, vr)
				vaultRowByDBAndID[fmt.Sprintf("%d:%x", dbIdx, vr.vaultID)] = vr
			}

			if vIterErr := vRows.Err(); vIterErr != nil {
				_ = db.Close()

				tb.Fatalf("[%s/%s] iterate mcp_vaults: %v", in.Label, tgt.source, vIterErr)
			}
		}()

		func() {
			sRows, sErr := db.QueryContext(ctx, `SELECT vault_id, kind, slot_id, epoch, prf_input, salt, wrapped_vmk FROM mcp_vault_slots`)
			if sErr != nil {
				_ = db.Close()

				tb.Fatalf("[%s/%s] query mcp_vault_slots: %v", in.Label, tgt.source, sErr)
			}
			defer func() { _ = sRows.Close() }()

			for sRows.Next() {
				var (
					sr      = slotRow{dbIdx: dbIdx, source: tgt.source}
					kindStr string
				)
				if scanErr := sRows.Scan(&sr.vaultID, &kindStr, &sr.slotID, &sr.epoch, &sr.prfInput, &sr.salt, &sr.wrappedVMK); scanErr != nil {
					_ = db.Close()

					tb.Fatalf("[%s/%s] scan mcp_vault_slots: %v", in.Label, tgt.source, scanErr)
				}

				sr.kind = VaultSlotKind(kindStr)
				audit.VaultSlotCount++

				if len(sr.vaultID) != vaultIDLen || len(sr.salt) != vaultSaltLen || len(sr.wrappedVMK) != vaultWrappedKeyLen {
					_ = db.Close()

					tb.Fatalf("[%s/%s] mcp_vault_slots structural length violation (kind=%s)", in.Label, tgt.source, sr.kind)
				}

				if sr.kind == VaultSlotPasskey && len(sr.prfInput) != vaultPRFInputLen {
					_ = db.Close()

					tb.Fatalf("[%s/%s] passkey slot prf_input len = %d, want %d", in.Label, tgt.source, len(sr.prfInput), vaultPRFInputLen)
				}

				if sr.kind == VaultSlotRecovery && len(sr.prfInput) != 0 {
					_ = db.Close()

					tb.Fatalf("[%s/%s] recovery slot must have NULL prf_input", in.Label, tgt.source)
				}

				allDBMetadataBlobs = append(allDBMetadataBlobs, sr.slotID, sr.prfInput, sr.salt)
				allSlotRows = append(allSlotRows, sr)
			}

			if sIterErr := sRows.Err(); sIterErr != nil {
				_ = db.Close()

				tb.Fatalf("[%s/%s] iterate mcp_vault_slots: %v", in.Label, tgt.source, sIterErr)
			}
		}()

		func() {
			vgRows, vgErr := db.QueryContext(ctx, `SELECT grant_id, vault_id, generation, blob, signer_id, receipt FROM mcp_vault_grants`)
			if vgErr != nil {
				_ = db.Close()

				tb.Fatalf("[%s/%s] query mcp_vault_grants: %v", in.Label, tgt.source, vgErr)
			}
			defer func() { _ = vgRows.Close() }()

			for vgRows.Next() {
				var (
					grantID    []byte
					vaultID    []byte
					generation int64
					blob       []byte
					signerID   []byte
					receipt    []byte
				)
				if scanErr := vgRows.Scan(&grantID, &vaultID, &generation, &blob, &signerID, &receipt); scanErr != nil {
					_ = db.Close()

					tb.Fatalf("[%s/%s] scan mcp_vault_grants: %v", in.Label, tgt.source, scanErr)
				}

				audit.VaultGrantCount++

				if len(grantID) != grantIDLen || len(vaultID) != vaultIDLen || len(receipt) != vaultReceiptLen || generation <= 0 {
					_ = db.Close()

					tb.Fatalf("[%s/%s] mcp_vault_grants structural length violation", in.Label, tgt.source)
				}

				binding, _, inspErr := grantseal.InspectGrant(blob)
				if inspErr != nil || binding.Mode != grantseal.ModeVault {
					_ = db.Close()

					tb.Fatalf("[%s/%s] mcp_vault_grants blob failed InspectGrant: mode=%q err=%v", in.Label, tgt.source, binding.Mode, inspErr)
				}

				allDBMetadataBlobs = append(allDBMetadataBlobs, grantID, vaultID, signerID, receipt)
				allVaultGrantRows = append(allVaultGrantRows, vaultGrantRow{
					dbIdx:      dbIdx,
					source:     tgt.source,
					grantID:    grantID,
					vaultID:    vaultID,
					generation: generation,
					binding:    binding,
				})
				allSealedBlobs = append(allSealedBlobs, sealedBlobTarget{dbIdx: dbIdx, source: tgt.source, blob: blob})
			}

			if vgIterErr := vgRows.Err(); vgIterErr != nil {
				_ = db.Close()

				tb.Fatalf("[%s/%s] iterate mcp_vault_grants: %v", in.Label, tgt.source, vgIterErr)
			}
		}()

		_ = db.Close()

		report.DBAudits = append(report.DBAudits, audit)
	}

	// Include every ExtraSealedBlobs (e.g., Tier 1A client blobs) so they are tested against the
	// FULL unified server candidate pool combining ALL captured DBs, artifacts, logs, and HTTP!
	for i, blob := range in.ExtraSealedBlobs {
		if len(blob) > 0 {
			allSealedBlobs = append(allSealedBlobs, sealedBlobTarget{
				dbIdx:  -1,
				source: fmt.Sprintf("extra_blob_%d", i),
				blob:   blob,
			})
		}
	}

	// Phase 2: Build ONE unified, deduplicated 32-byte server-accessible candidate pool across ALL
	// captures (all DBs, WAL/backups, artifact files, slog logs, and HTTP transcripts).
	candidates := collectServerCandidateKeys(tb, in.ServerKeys, allDBMetadataBlobs, artifactBlobs, in.LogBytes, in.HTTPTranscript)
	report.CandidateCount = len(candidates)

	// Active attack 3A: attempt to unwrap every mcp_vault_slots.wrapped_vmk using ALL server candidates!
	// Require an exact matching vault context V + owner_tag binding for every slot row (never fall back to nil AAD).
	for _, sr := range allSlotRows {
		ctxEntry, ok := vaultCtxByKey[fmt.Sprintf("%x:%d", sr.vaultID, sr.epoch)]
		if !ok || len(ctxEntry.vBytes) == 0 {
			report.AuditErrors = append(report.AuditErrors, fmt.Sprintf("[%s/%s] missing exact vault context V for mcp_vault_slots(kind=%s vault_id=%x epoch=%d)", in.Label, sr.source, sr.kind, sr.vaultID, sr.epoch))
			continue
		}

		vr, hasVault := vaultRowByDBAndID[fmt.Sprintf("%d:%x", sr.dbIdx, sr.vaultID)]
		if !hasVault || vr.epoch != sr.epoch || !bytes.Equal(vr.recipientPK, ctxEntry.recipientPK) || !bytes.Equal(vr.ownerTag, ctxEntry.ownerTag) {
			report.AuditErrors = append(report.AuditErrors, fmt.Sprintf("[%s/%s] owner_tag or vault context mismatch for mcp_vault_slots(kind=%s vault_id=%x epoch=%d)", in.Label, sr.source, sr.kind, sr.vaultID, sr.epoch))
			continue
		}

		var inputField []byte
		if sr.kind == VaultSlotPasskey {
			inputField = sr.prfInput
		}

		xBytes, encErr := grantseal.EncodeFields([]byte("workit/vmk-wrap/v1"), ctxEntry.vBytes, []byte(sr.kind), sr.slotID, inputField, sr.salt)
		if encErr != nil {
			report.AuditErrors = append(report.AuditErrors, fmt.Sprintf("[%s/%s] encode vmk wrap AAD: %v", in.Label, sr.source, encErr))
			continue
		}

		for _, cand := range candidates {
			report.DBAudits[sr.dbIdx].WrapAttackAttempts++
			report.TotalWrapAttackAttempts++

			if _, err := testUnwrapVaultVMK(ctxEntry.vBytes, sr.kind, sr.slotID, sr.prfInput, sr.salt, sr.wrappedVMK, cand); err == nil {
				report.DBAudits[sr.dbIdx].WrapAttackSuccesses++
				report.WrapAttackSuccesses++
				report.AuditErrors = append(report.AuditErrors, fmt.Sprintf("[%s/%s] CRITICAL: server-accessible key unwrapped mcp_vault_slots(%s) VMK", in.Label, sr.source, sr.kind))
			}

			report.DBAudits[sr.dbIdx].WrapAttackAttempts++
			report.TotalWrapAttackAttempts++

			if _, err := decryptWithAAD(cand, xBytes, sr.wrappedVMK); err == nil {
				report.DBAudits[sr.dbIdx].WrapAttackSuccesses++
				report.WrapAttackSuccesses++
				report.AuditErrors = append(report.AuditErrors, fmt.Sprintf("[%s/%s] CRITICAL: raw AES-GCM server key unwrapped mcp_vault_slots(%s) VMK (with AAD)", in.Label, sr.source, sr.kind))
			}

			report.DBAudits[sr.dbIdx].WrapAttackAttempts++
			report.TotalWrapAttackAttempts++

			if _, err := decryptWithAAD(cand, nil, sr.wrappedVMK); err == nil {
				report.DBAudits[sr.dbIdx].WrapAttackSuccesses++
				report.WrapAttackSuccesses++
				report.AuditErrors = append(report.AuditErrors, fmt.Sprintf("[%s/%s] CRITICAL: raw AES-GCM server key unwrapped mcp_vault_slots(%s) VMK (nil AAD)", in.Label, sr.source, sr.kind))
			}
		}
	}

	// Active attack 3B: attempt to unwrap every mcp_vaults.wrapped_seed using ALL server candidates!
	// Require an exact matching vault context V (including recipient_pk AND owner_tag HMAC) for every vault row.
	for _, vr := range allVaultRows {
		ctxEntry, ok := vaultCtxByKey[fmt.Sprintf("%x:%d", vr.vaultID, vr.epoch)]
		if !ok || len(ctxEntry.vBytes) == 0 || !bytes.Equal(ctxEntry.recipientPK, vr.recipientPK) {
			report.AuditErrors = append(report.AuditErrors, fmt.Sprintf("[%s/%s] missing or mismatched vault context V for mcp_vaults(vault_id=%x epoch=%d)", in.Label, vr.source, vr.vaultID, vr.epoch))
			continue
		}

		if !bytes.Equal(vr.ownerTag, ctxEntry.ownerTag) {
			report.AuditErrors = append(report.AuditErrors, fmt.Sprintf("[%s/%s] owner_tag mismatch for mcp_vaults(vault_id=%x epoch=%d)", in.Label, vr.source, vr.vaultID, vr.epoch))
			continue
		}

		yBytes, encErr := grantseal.EncodeFields([]byte("workit/vault-seed/v1"), ctxEntry.vBytes, vr.seedSalt)
		if encErr != nil {
			report.AuditErrors = append(report.AuditErrors, fmt.Sprintf("[%s/%s] encode vault seed AAD: %v", in.Label, vr.source, encErr))
			continue
		}

		for _, cand := range candidates {
			report.DBAudits[vr.dbIdx].WrapAttackAttempts++
			report.TotalWrapAttackAttempts++

			if _, err := testUnwrapVaultSeed(ctxEntry.vBytes, vr.seedSalt, vr.wrappedSeed, cand); err == nil {
				report.DBAudits[vr.dbIdx].WrapAttackSuccesses++
				report.WrapAttackSuccesses++
				report.AuditErrors = append(report.AuditErrors, fmt.Sprintf("[%s/%s] CRITICAL: server-accessible key unwrapped mcp_vaults wrapped_seed", in.Label, vr.source))
			}

			report.DBAudits[vr.dbIdx].WrapAttackAttempts++
			report.TotalWrapAttackAttempts++

			if _, err := decryptWithAAD(cand, yBytes, vr.wrappedSeed); err == nil {
				report.DBAudits[vr.dbIdx].WrapAttackSuccesses++
				report.WrapAttackSuccesses++
				report.AuditErrors = append(report.AuditErrors, fmt.Sprintf("[%s/%s] CRITICAL: raw AES-GCM server key unwrapped mcp_vaults wrapped_seed (with AAD)", in.Label, vr.source))
			}

			report.DBAudits[vr.dbIdx].WrapAttackAttempts++
			report.TotalWrapAttackAttempts++

			if _, err := decryptWithAAD(cand, nil, vr.wrappedSeed); err == nil {
				report.DBAudits[vr.dbIdx].WrapAttackSuccesses++
				report.WrapAttackSuccesses++
				report.AuditErrors = append(report.AuditErrors, fmt.Sprintf("[%s/%s] CRITICAL: raw AES-GCM server key unwrapped mcp_vaults wrapped_seed (nil AAD)", in.Label, vr.source))
			}
		}
	}

	// Verify every mcp_vault_grants row binds consistently to its parent mcp_vaults row (including owner_tag)
	// and exact supplied VaultContext fields before running active unwrap attacks!
	for _, vgr := range allVaultGrantRows {
		ctxEntry, ok := vaultCtxByKey[fmt.Sprintf("%x:%d", vgr.vaultID, vgr.binding.Epoch)]
		if !ok || len(ctxEntry.vBytes) == 0 {
			report.AuditErrors = append(report.AuditErrors, fmt.Sprintf("[%s/%s] missing exact vault context V for mcp_vault_grants(vault_id=%x epoch=%d)", in.Label, vgr.source, vgr.vaultID, vgr.binding.Epoch))
			continue
		}

		vr, hasVault := vaultRowByDBAndID[fmt.Sprintf("%d:%x", vgr.dbIdx, vgr.vaultID)]
		if !hasVault || !bytes.Equal(vr.ownerTag, ctxEntry.ownerTag) || !bytes.Equal(vr.recipientPK, ctxEntry.recipientPK) {
			report.AuditErrors = append(report.AuditErrors, fmt.Sprintf("[%s/%s] owner_tag or parent vault mismatch for mcp_vault_grants(vault_id=%x epoch=%d)", in.Label, vgr.source, vgr.vaultID, vgr.binding.Epoch))
			continue
		}

		if !bytes.Equal(vgr.binding.VaultID, vgr.vaultID) ||
			!bytes.Equal(vgr.binding.GrantID, vgr.grantID) ||
			vgr.binding.Generation != uint64(vgr.generation) ||
			vgr.binding.Environment != ctxEntry.ctx.Environment ||
			vgr.binding.ResourceURL != ctxEntry.ctx.ResourceURL ||
			vgr.binding.Issuer != ctxEntry.ctx.Issuer ||
			vgr.binding.Subject != ctxEntry.ctx.Subject ||
			vgr.binding.OwnerPublicKeyHash != ctxEntry.recPKHash {
			report.AuditErrors = append(report.AuditErrors, fmt.Sprintf("[%s/%s] grant binding context mismatch for mcp_vault_grants(vault_id=%x grant_id=%x)", in.Label, vgr.source, vgr.vaultID, vgr.grantID))
		}
	}

	// Active attack 3C: attempt to open EVERY sealed grant blob (DB mcp_vault_grants + ExtraSealedBlobs)
	// via BOTH direct DEK attack (OpenGrantWithDEK) AND UNBOUNDED X-Wing seed guess (DeriveKeyPair + OpenGrantDEK)!
	// Pre-derive ALL unique X-Wing keypairs ONCE per forensic inventory run (zero candidate cap!).
	if len(allSealedBlobs) > 0 {
		xwingPrivs := make([]grantseal.PrivateKey, 0, len(candidates))
		for _, cand := range candidates {
			if priv, _, dErr := grantseal.DeriveKeyPair(cand); dErr == nil {
				xwingPrivs = append(xwingPrivs, priv)
			}
		}

		for _, tgt := range allSealedBlobs {
			for _, cand := range candidates {
				if tgt.dbIdx >= 0 {
					report.DBAudits[tgt.dbIdx].WrapAttackAttempts++
				}

				report.TotalWrapAttackAttempts++

				if _, _, err := grantseal.OpenGrantWithDEK(cand, tgt.blob); err == nil {
					if tgt.dbIdx >= 0 {
						report.DBAudits[tgt.dbIdx].WrapAttackSuccesses++
					}

					report.WrapAttackSuccesses++
					report.AuditErrors = append(report.AuditErrors, fmt.Sprintf("[%s/%s] CRITICAL: server-accessible key opened sealed grant blob D as DEK", in.Label, tgt.source))
				}
			}

			for _, priv := range xwingPrivs {
				if tgt.dbIdx >= 0 {
					report.DBAudits[tgt.dbIdx].WrapAttackAttempts++
				}

				report.TotalWrapAttackAttempts++

				if _, _, oErr := grantseal.OpenGrantDEK(priv, tgt.blob); oErr == nil {
					if tgt.dbIdx >= 0 {
						report.DBAudits[tgt.dbIdx].WrapAttackSuccesses++
					}

					report.WrapAttackSuccesses++
					report.AuditErrors = append(report.AuditErrors, fmt.Sprintf("[%s/%s] CRITICAL: server-accessible seed opened sealed grant blob W via X-Wing", in.Label, tgt.source))
				}
			}
		}
	}

	// Analysis 4 (Logs): Scan structured slog JSON output buffer (including direct default slog output).
	report.Leaks = append(report.Leaks, scanBytesForCanaries("slog_json", in.LogBytes, needles, nil)...)

	// Analysis 4 (HTTP Transcripts): Surgical scoping by provider + destination + direction + exact protocol field!
	for idx, tr := range in.HTTPTranscript {
		report.Leaks = append(report.Leaks, auditForensicHTTPTranscript(idx, tr, in.UpstreamEndpoints, needles)...)
	}

	if len(report.AuditErrors) > 0 {
		tb.Fatalf("[%s] forensic inventory failed with %d audit error(s): %s", in.Label, len(report.AuditErrors), strings.Join(report.AuditErrors, "; "))
	}

	if report.WrapAttackSuccesses > 0 {
		tb.Fatalf("[%s] forensic inventory detected %d active unwrap success(es)", in.Label, report.WrapAttackSuccesses)
	}

	if len(report.Leaks) > 0 {
		tb.Fatalf("[%s] forensic inventory detected %d canary leak(s): %+v", in.Label, len(report.Leaks), report.Leaks)
	}

	return report
}

func vacuumIntoBackup(ctx context.Context, t *testing.T, store *SQLiteTokenStore, backupPath string) {
	t.Helper()

	escaped := strings.ReplaceAll(backupPath, "'", "''")
	if _, err := store.DB().ExecContext(ctx, fmt.Sprintf(`VACUUM INTO '%s'`, escaped)); err != nil {
		t.Fatalf("VACUUM INTO %s: %v", backupPath, err)
	}
}

func copySQLiteWithWAL(t *testing.T, srcDBPath, dstDBPath string) {
	t.Helper()

	dbBytes, err := os.ReadFile(srcDBPath)
	if err != nil {
		t.Fatalf("read sqlite db %s: %v", srcDBPath, err)
	}

	if writeErr := os.WriteFile(dstDBPath, dbBytes, 0o600); writeErr != nil {
		t.Fatalf("write sqlite copy %s: %v", dstDBPath, writeErr)
	}

	if walBytes, walErr := os.ReadFile(srcDBPath + "-wal"); walErr == nil {
		if writeErr := os.WriteFile(dstDBPath+"-wal", walBytes, 0o600); writeErr != nil {
			t.Fatalf("write sqlite wal copy %s-wal: %v", dstDBPath, writeErr)
		}
	} else if !errors.Is(walErr, os.ErrNotExist) {
		t.Fatalf("read sqlite wal %s-wal: %v", srcDBPath, walErr)
	}
}

func encodeTestRecoveryCode32(raw []byte) (string, string) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

	var (
		bits  uint
		value uint
		out   strings.Builder
	)

	for _, b := range raw {
		value = (value << 8) | uint(b)
		bits += 8

		for bits >= 5 {
			bits -= 5
			out.WriteByte(alphabet[(value>>bits)&0x1f])
		}
	}

	if bits > 0 {
		out.WriteByte(alphabet[(value<<(5-bits))&0x1f])
	}

	canonical := out.String()
	groups := make([]string, 0, 13)

	for i := 0; i < len(canonical); i += 4 {
		end := min(i+4, len(canonical))
		groups = append(groups, canonical[i:end])
	}

	return canonical, strings.Join(groups, "-")
}

func issueRGDirectToken(t *testing.T, planeA *mockPlaneAIDServer, resourceURL, sub, clientID string, now time.Time, scopes []string) string {
	t.Helper()

	claims := map[string]any{
		"iss":   planeA.issuer,
		"sub":   sub,
		"aud":   resourceURL,
		"scope": strings.Join(scopes, " "),
		"iat":   now.Unix(),
		"exp":   now.Add(15 * time.Minute).Unix(),
		"jti":   fmt.Sprintf("jti-rg-%s-%d", sub, now.UnixNano()),
	}
	if clientID != "" {
		claims["client_id"] = clientID
	}

	tok, err := signEdDSAJWT(
		planeA.priv,
		map[string]any{"alg": jwtAlgEdDSA, "typ": "at+jwt", "kid": planeA.kid},
		claims,
	)
	if err != nil {
		t.Fatalf("sign direct EdDSA JWT: %v", err)
	}

	return tok
}

func doRGHTTP(ctx context.Context, handler http.Handler, method, path string, body []byte, headers map[string]string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}

	req := httptest.NewRequestWithContext(ctx, method, path, bodyReader)
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	for _, c := range cookies {
		req.AddCookie(c)
	}

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	return rec
}

func runRGConsentFlow(ctx context.Context, t *testing.T, handler http.Handler, provider Provider, beginURL, authCode string) *httptest.ResponseRecorder {
	t.Helper()

	parsedBegin, err := url.Parse(beginURL)
	if err != nil {
		t.Fatalf("parse begin URL %q: %v", beginURL, err)
	}

	beginRec := doRGHTTP(ctx, handler, http.MethodGet, parsedBegin.RequestURI(), nil, nil)
	if beginRec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, body = %s", parsedBegin.RequestURI(), beginRec.Code, beginRec.Body.String())
	}

	csrfCookie := findCookie(beginRec.Result().Cookies(), connCSRFCookieName)

	bindCookie := findCookie(beginRec.Result().Cookies(), connBindCookieName)
	if csrfCookie == nil || bindCookie == nil {
		t.Fatalf("missing csrf/bind cookies from GET %s (csrf=%v bind=%v)", parsedBegin.RequestURI(), csrfCookie != nil, bindCookie != nil)
	}

	form := url.Values{
		"ticket":     {parsedBegin.Query().Get("ticket")},
		"csrf_token": {csrfCookie.Value},
		"decision":   {"approve"},
	}
	postRec := doRGHTTP(
		ctx,
		handler,
		http.MethodPost,
		fmt.Sprintf("/connections/%s/begin", provider),
		[]byte(form.Encode()),
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
		bindCookie,
		csrfCookie,
	)

	if postRec.Code != http.StatusSeeOther && postRec.Code != http.StatusFound {
		t.Fatalf("POST /connections/%s/begin = %d, body = %s", provider, postRec.Code, postRec.Body.String())
	}

	if updatedBind := findCookie(postRec.Result().Cookies(), connBindCookieName); updatedBind != nil {
		bindCookie = updatedBind
	}

	authRedirect, err := url.Parse(postRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse provider redirect: %v", err)
	}

	state := authRedirect.Query().Get("state")
	if state == "" {
		t.Fatalf("missing OAuth state in redirect %q", postRec.Header().Get("Location"))
	}

	cbPath := fmt.Sprintf("/connections/%s/callback?code=%s&state=%s", provider, url.QueryEscape(authCode), url.QueryEscape(state))

	return doRGHTTP(ctx, handler, http.MethodGet, cbPath, nil, nil, bindCookie)
}

func doRGMCPInit(ctx context.Context, t *testing.T, handler http.Handler, bearer string) string {
	t.Helper()

	rec := doRGHTTP(ctx, handler, http.MethodPost, "/mcp", []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`), map[string]string{
		"Authorization": "Bearer " + bearer,
		"Content-Type":  "application/json",
		"Accept":        "application/json",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("MCP initialize = %d, body = %s", rec.Code, rec.Body.String())
	}

	return rec.Header().Get(headerMCPSessionID)
}

func doRGMCPCall(ctx context.Context, handler http.Handler, bearer, sessionID, toolName string, args any) (int, jsonRPCResponse, []byte) {
	argsJSON, _ := json.Marshal(args)
	body, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      toolName,
			"arguments": json.RawMessage(argsJSON),
		},
	})

	hdrs := map[string]string{
		"Authorization":    "Bearer " + bearer,
		"Content-Type":     "application/json",
		"Accept":           "application/json",
		headerMCPSessionID: sessionID,
	}

	rec := doRGHTTP(ctx, handler, http.MethodPost, "/mcp", body, hdrs)

	var resp jsonRPCResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)

	return rec.Code, resp, rec.Body.Bytes()
}

func issueRGBrokerFamilyViaOAuthAS(
	ctx context.Context,
	t *testing.T,
	handler http.Handler,
	planeA *mockPlaneAIDServer,
	clientName string,
	scopes []string,
) (string, string) {
	t.Helper()

	const (
		resourceURL = "https://workit.example.test"
		sub         = "rg-vault-user-1"
		redirectURI = "http://127.0.0.1:49155/cb"
	)

	regBody, _ := json.Marshal(map[string]any{
		"client_name":                clientName,
		"redirect_uris":              []string{redirectURI},
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
		"scope":                      strings.Join(scopes, " "),
	})

	regRec := doRGHTTP(ctx, handler, http.MethodPost, "/oauth/register", regBody, map[string]string{
		"Content-Type": "application/json",
	})
	if regRec.Code != http.StatusCreated {
		t.Fatalf("POST /oauth/register = %d, body = %s", regRec.Code, regRec.Body.String())
	}

	var regResp struct {
		ClientID string `json:"client_id"`
	}
	if decErr := json.Unmarshal(regRec.Body.Bytes(), &regResp); decErr != nil || regResp.ClientID == "" {
		t.Fatalf("decode /oauth/register: %v (body=%s)", decErr, regRec.Body.String())
	}

	verifier := "rg-pkce-verifier-" + clientName + "-0123456789abcdef0123456789abcdef"
	challengeSum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeSum[:])

	authQuery := url.Values{
		"response_type":         {"code"},
		"client_id":             {regResp.ClientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {strings.Join(scopes, " ")},
		"state":                 {"st-" + clientName},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"resource":              {resourceURL},
	}

	getAuthRec := doRGHTTP(ctx, handler, http.MethodGet, "/oauth/authorize?"+authQuery.Encode(), nil, nil)
	if getAuthRec.Code != http.StatusOK {
		t.Fatalf("GET /oauth/authorize = %d, body = %s", getAuthRec.Code, getAuthRec.Body.String())
	}

	csrfCookie := findCookie(getAuthRec.Result().Cookies(), oauthCSRFCookieName)
	if csrfCookie == nil {
		t.Fatalf("missing %s cookie on /oauth/authorize", oauthCSRFCookieName)
	}

	consentForm := url.Values{
		"consent_token": {extractHTMLInputValue(t, getAuthRec.Body.String(), "consent_token")},
		"csrf_token":    {extractHTMLInputValue(t, getAuthRec.Body.String(), "csrf_token")},
		"decision":      {"approve"},
	}

	postAuthRec := doRGHTTP(ctx, handler, http.MethodPost, "/oauth/authorize", []byte(consentForm.Encode()), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	}, csrfCookie)
	if postAuthRec.Code != http.StatusFound {
		t.Fatalf("POST /oauth/authorize = %d, body = %s", postAuthRec.Code, postAuthRec.Body.String())
	}

	upLoc, parseErr := url.Parse(postAuthRec.Header().Get("Location"))
	if parseErr != nil {
		t.Fatalf("parse upstream authorize redirect: %v", parseErr)
	}

	upState := upLoc.Query().Get("state")
	upNonce := upLoc.Query().Get("nonce")

	cbPath := fmt.Sprintf(
		"/oauth/callback?code=%s&state=%s&iss=%s",
		url.QueryEscape("code:"+sub+"|"+upNonce),
		url.QueryEscape(upState),
		url.QueryEscape(planeA.issuer),
	)

	cbRec := doRGHTTP(ctx, handler, http.MethodGet, cbPath, nil, nil)
	if cbRec.Code != http.StatusFound {
		t.Fatalf("GET /oauth/callback = %d, body = %s", cbRec.Code, cbRec.Body.String())
	}

	clientLoc, locErr := url.Parse(cbRec.Header().Get("Location"))
	if locErr != nil {
		t.Fatalf("parse downstream callback redirect: %v", locErr)
	}

	downstreamCode := clientLoc.Query().Get("code")
	if downstreamCode == "" {
		t.Fatalf("missing downstream code in %q", cbRec.Header().Get("Location"))
	}

	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {regResp.ClientID},
		"code":          {downstreamCode},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}

	tokRec := doRGHTTP(ctx, handler, http.MethodPost, "/oauth/token", []byte(tokForm.Encode()), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if tokRec.Code != http.StatusOK {
		t.Fatalf("POST /oauth/token = %d, body = %s", tokRec.Code, tokRec.Body.String())
	}

	var tokResp struct {
		AccessToken string `json:"access_token"`
	}
	if decErr := json.Unmarshal(tokRec.Body.Bytes(), &tokResp); decErr != nil || tokResp.AccessToken == "" {
		t.Fatalf("decode /oauth/token: %v (body=%s)", decErr, tokRec.Body.String())
	}

	// Extract sid from JWT payload so tests can assert family binding across reboot.
	parts := strings.Split(tokResp.AccessToken, ".")
	if len(parts) != 3 {
		t.Fatalf("unexpected JWT parts: %d", len(parts))
	}

	payloadBytes, decB64Err := base64.RawURLEncoding.DecodeString(parts[1])
	if decB64Err != nil {
		t.Fatalf("decode JWT payload: %v", decB64Err)
	}

	var claims struct {
		SID string `json:"sid"`
	}
	if decErr := json.Unmarshal(payloadBytes, &claims); decErr != nil || claims.SID == "" {
		t.Fatalf("extract sid from broker JWT: %v (%s)", decErr, string(payloadBytes))
	}

	return tokResp.AccessToken, claims.SID
}

func assertMCPToolDenied(tb testing.TB, label string, rpc jsonRPCResponse, raw []byte) {
	tb.Helper()

	if rpc.Error != nil {
		if rpc.Error.Code == 0 || strings.TrimSpace(rpc.Error.Message) == "" {
			tb.Fatalf("%s: JSON-RPC error missing code/message: %+v (raw=%s)", label, rpc.Error, string(raw))
		}

		return
	}

	if rpc.Result == nil {
		tb.Fatalf("%s: expected JSON-RPC error or MCP isError=true result, got empty response: %s", label, string(raw))
	}

	resRaw, err := json.Marshal(rpc.Result)
	if err != nil {
		tb.Fatalf("%s: marshal rpc.Result: %v (raw=%s)", label, err, string(raw))
	}

	var tr mcpToolResult
	if err := json.Unmarshal(resRaw, &tr); err != nil {
		tb.Fatalf("%s: unmarshal mcpToolResult: %v (raw=%s)", label, err, string(raw))
	}

	if !tr.IsError {
		tb.Fatalf("%s: expected MCP tool denial (isError=true), got success response: %s", label, string(raw))
	}

	if len(tr.Content) == 0 || strings.TrimSpace(tr.Content[0].Text) == "" {
		tb.Fatalf("%s: MCP tool error missing reason text: %+v", label, tr)
	}
}

// TestRFCv3Phase2_CommonReleaseGate_SyntheticGrantInventoryAndColdRestart
// implements the RFC v3 Phase 2 Common Release Gate forensic inventory and
// lifecycle verification across:
//   - Subtest 1: Positive Control (legacy shared custody mode)
//   - Subtest 2: Tier 1A client-held PQ sealed custody (Google + M365 rotation + errors + reboot + backup restore + delete)
//   - Subtest 3: Tier 1B Browser Vault + Tier 2 read-only & gated single-write delegated leases (callback, direct use,
//     read-only & write leases, error paths, reboot, backup restore, deletion/reset).
func TestRFCv3Phase2_CommonReleaseGate_SyntheticGrantInventoryAndColdRestart(t *testing.T) {
	t.Run("Subtest1_PositiveControl_LegacySharedMode", func(t *testing.T) {
		ctx := t.Context()
		clk := newRGClock()
		recorder := newForensicRecorder(t)

		const (
			sharedCanaryRT = "CANARY_SHARED_GOOGLE_RT_CTRL_01"
			sharedCanaryAT = "CANARY_SHARED_GOOGLE_AT_CTRL_01"
			sharedAccount  = "shared-ctrl@example.test"
			resourceURL    = "https://workit.example.test"
			sub            = "rg-shared-user-1"
		)

		masterKey := testFixedBytes(0xa1, masterKeyLen)
		legacyMasterKey := testFixedBytes(0xa2, masterKeyLen)
		brokerPriv := ed25519.NewKeyFromSeed(testFixedBytes(0xa3, ed25519.SeedSize))
		planeA := newMockPlaneAIDServer(t, resourceURL, clk.Now)

		mockGoogle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")

			switch {
			case r.URL.Path == "/google/token":
				_ = r.ParseForm()
				if r.FormValue("grant_type") == "authorization_code" {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"access_token":  sharedCanaryAT,
						"refresh_token": sharedCanaryRT,
						"expires_in":    3600,
						"scope":         "https://www.googleapis.com/auth/gmail.readonly",
						"token_type":    "Bearer",
					})

					return
				}

				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token": sharedCanaryAT,
					"expires_in":   3600,
					"scope":        "https://www.googleapis.com/auth/gmail.readonly",
					"token_type":   "Bearer",
				})
			case r.URL.Path == "/google/userinfo":
				_ = json.NewEncoder(w).Encode(map[string]any{"email": sharedAccount})
			case strings.Contains(r.URL.Path, "/gmail/v1/users/me/messages"):
				_ = json.NewEncoder(w).Encode(map[string]any{"messages": []map[string]any{{"id": "shared-ctrl-msg-1"}}})
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(mockGoogle.Close)

		workDir := t.TempDir()
		dbPath := filepath.Join(workDir, "mcp_tokens.db")
		artifactDir := filepath.Join(workDir, "artifacts")

		store, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
		if err != nil {
			t.Fatalf("NewSQLiteTokenStore: %v", err)
		}

		store.nowFn = clk.Now

		t.Cleanup(func() { _ = store.Close() })

		upstreamClient := &http.Client{Transport: recorder.wrapUpstreamTransport(planeA.httpServer.Client().Transport)}

		srv, err := NewServer(Config{
			BaseURL:              resourceURL,
			ResourceURL:          resourceURL,
			UpstreamIssuer:       planeA.issuer,
			UpstreamAuthURL:      planeA.issuer + "/oauth2/authorize",
			UpstreamTokenURL:     planeA.issuer + "/oauth2/token",
			UpstreamJWKSURL:      planeA.issuer + "/jwks",
			UpstreamClientID:     planeA.clientID,
			UpstreamClientSecret: planeA.clientAuth,
			GoogleClientID:       "gid-rg-shared",
			GoogleClientSecret:   "test",
			GoogleAuthURL:        mockGoogle.URL + "/google/auth",
			GoogleTokenURL:       mockGoogle.URL + "/google/token",
			GoogleUserinfoURL:    mockGoogle.URL + "/google/userinfo",
			GoogleAPIEndpoint:    mockGoogle.URL,
			MasterKey:            masterKey,
			BrokerSigningKey:     brokerPriv,
			TokenStore:           store,
			CustodyPolicy:        CustodyPolicy{DefaultMode: CustodyShared, SealedOnly: false},
			HTTPClient:           upstreamClient,
			ArtifactDir:          artifactDir,
			Now:                  clk.Now,
		})
		if err != nil {
			t.Fatalf("NewServer(shared): %v", err)
		}

		t.Cleanup(func() { _ = srv.Close() })

		handler := recorder.wrapServerHandler(srv.Handler())
		directJWT := issueRGDirectToken(t, planeA, resourceURL, sub, "rg-shared-cli", clk.Now(), []string{scopeRead, scopeWrite})
		sessID := doRGMCPInit(ctx, t, handler, directJWT)

		// Connect Google via legacy shared flow (workit_connect_provider -> consent callback).
		code, rpc, rawBody := doRGMCPCall(ctx, handler, directJWT, sessID, "workit_connect_provider", map[string]any{
			"provider": "google",
			"services": []string{"gmail"},
			"readonly": true,
		})
		if code != http.StatusOK || rpc.Error != nil {
			t.Fatalf("workit_connect_provider(shared) = (%d, %+v, %s)", code, rpc.Error, string(rawBody))
		}

		var connectRes struct {
			StructuredContent struct {
				AuthURL string `json:"auth_url"`
			} `json:"structuredContent"`
		}

		resRaw, _ := json.Marshal(rpc.Result)
		if decErr := json.Unmarshal(resRaw, &connectRes); decErr != nil || connectRes.StructuredContent.AuthURL == "" {
			t.Fatalf("extract auth_url from workit_connect_provider: %v (raw=%s)", decErr, string(resRaw))
		}

		cbRec := runRGConsentFlow(ctx, t, handler, ProviderGoogle, connectRes.StructuredContent.AuthURL, "code-shared-ctrl-1")
		if cbRec.Code != http.StatusOK {
			t.Fatalf("shared consent callback = %d, body = %s", cbRec.Code, cbRec.Body.String())
		}

		// Execute a normal shared read to exercise token retrieval from mcp_provider_tokens.
		rCode, rRPC, rRaw := doRGMCPCall(ctx, handler, directJWT, sessID, toolGmailSearch, map[string]any{
			"account":          sharedAccount,
			"query":            "in:inbox",
			"include_metadata": false,
		})
		if rCode != http.StatusOK || rRPC.Error != nil || !strings.Contains(string(rRaw), "shared-ctrl-msg-1") {
			t.Fatalf("shared gmail_search = (%d, %+v, %s)", rCode, rRPC.Error, string(rRaw))
		}

		backupPath := filepath.Join(workDir, "shared_backup.db")
		vacuumIntoBackup(ctx, t, store, backupPath)

		report := runForensicInventory(t, forensicInventoryInput{
			Label:          "positive_control_shared",
			DBPath:         dbPath,
			BackupPaths:    []string{backupPath},
			ArtifactDirs:   []string{artifactDir},
			LogBytes:       recorder.snapshotLogs(),
			HTTPTranscript: recorder.snapshotTranscripts(),
			UpstreamEndpoints: []forensicUpstreamEndpoint{
				{
					Provider:    ProviderGoogle,
					TokenOrigin: mockGoogle.URL,
					TokenPath:   "/google/token",
					APIEndpoints: []forensicAllowedOriginPaths{
						{
							Origin:        mockGoogle.URL,
							ExactPaths:    []string{"/google/userinfo"},
							SlashSubtrees: []string{"/gmail"},
						},
					},
				},
			},
			ServerKeys: forensicServerKeys{
				MasterKey:        masterKey,
				LegacyMasterKey:  legacyMasterKey,
				BrokerSigningKey: brokerPriv,
			},
			Canaries: []forensicCanarySpec{
				{
					Name:                   "SharedCanaryRT",
					Provider:               ProviderGoogle,
					Raw:                    []byte(sharedCanaryRT),
					AllowInProviderTokens:  true,
					AllowUpstreamTokenPath: true,
				},
				{
					Name:             "SharedCanaryAT",
					Provider:         ProviderGoogle,
					Raw:              []byte(sharedCanaryAT),
					AllowUpstreamAPI: true,
				},
			},
		})

		// Positive control MUST detect SharedCanaryRT via active decryption of mcp_provider_tokens!
		foundLive := false
		foundBackup := false

		for _, row := range report.DecryptedProviderTokens {
			if row.RefreshToken == sharedCanaryRT && row.Account == sharedAccount {
				if strings.HasPrefix(row.DBSource, "live:") {
					foundLive = true
				}

				if strings.HasPrefix(row.DBSource, "backup_0:") {
					foundBackup = true
				}
			}
		}

		if !foundLive || !foundBackup {
			t.Fatalf("positive control failed to detect SharedCanaryRT via active decryption (live=%v backup=%v rows=%+v)", foundLive, foundBackup, report.DecryptedProviderTokens)
		}

		// Raw disk/WAL/backup/log/client-HTTP scan MUST have ZERO plaintext leaks (confirming AEAD at rest).
		if len(report.Leaks) != 0 {
			t.Fatalf("positive control detected unexpected plaintext leaks: %+v", report.Leaks)
		}

		if len(report.DBAudits) != 2 || report.DBAudits[0].TableRowCounts["mcp_provider_tokens"] != 1 {
			t.Fatalf("unexpected positive control DB audits: %+v", report.DBAudits)
		}

		// Verify structured slog JSON buffer is non-empty valid JSON lines.
		logLines := bytes.Split(bytes.TrimSpace(recorder.snapshotLogs()), []byte("\n"))
		if len(logLines) == 0 {
			t.Fatal("expected non-empty structured slog JSON log output")
		}

		for _, line := range logLines {
			if !json.Valid(line) {
				t.Fatalf("captured slog line is not valid JSON: %s", string(line))
			}
		}

		t.Logf("PositiveControl forensic inventory: tables=%d decrypted_provider_tokens=%d http_exchanges=%d slog_lines=%d leaks=%d",
			len(report.DBAudits[0].TableRowCounts), len(report.DecryptedProviderTokens), len(recorder.snapshotTranscripts()), len(logLines), len(report.Leaks))
	})

	t.Run("Subtest2_Tier1A_ClientCustody_FullLifecycle", func(t *testing.T) {
		ctx := t.Context()
		clk := newRGClock()
		recorder := newForensicRecorder(t)

		const (
			clientGoogleCanaryRT = "CANARY_CLIENT_GOOGLE_RT_01"
			clientGoogleCanaryAT = "CANARY_CLIENT_GOOGLE_AT_01"
			clientM365CanaryRT1  = "CANARY_CLIENT_M365_RT_V1"
			clientM365CanaryRT2  = "CANARY_CLIENT_M365_RT_V2"
			clientM365CanaryAT1  = "CANARY_CLIENT_M365_AT_V1"
			clientM365CanaryAT2  = "CANARY_CLIENT_M365_AT_V2"
			googleAccount        = "client-goog@example.test"
			m365Account          = "client-m365@example.test"
			resourceURL          = "https://workit.example.test"
			envName              = "staging"
			sub                  = "rg-client-user-1"
		)

		masterKey := testFixedBytes(0xb1, masterKeyLen)
		legacyMasterKey := testFixedBytes(0xb2, masterKeyLen)
		brokerPriv := ed25519.NewKeyFromSeed(testFixedBytes(0xb3, ed25519.SeedSize))
		guestPriv := ed25519.NewKeyFromSeed(testFixedBytes(0xb4, ed25519.SeedSize))
		guestPub := guestPriv.Public().(ed25519.PublicKey)
		guestID := []byte("guest-rg-t1a-v1")
		trustSet := map[string]ed25519.PublicKey{string(guestID): guestPub}

		planeA := newMockPlaneAIDServer(t, resourceURL, clk.Now)

		var googleTotalRequests atomic.Int64

		mockGoogle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			googleTotalRequests.Add(1)
			w.Header().Set("Content-Type", "application/json")

			switch {
			case r.URL.Path == "/google/token":
				_ = r.ParseForm()
				if r.FormValue("grant_type") == "authorization_code" {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"access_token":  clientGoogleCanaryAT,
						"refresh_token": clientGoogleCanaryRT,
						"expires_in":    3600,
						"scope":         "https://www.googleapis.com/auth/gmail.readonly",
						"token_type":    "Bearer",
					})

					return
				}

				if r.FormValue("refresh_token") != clientGoogleCanaryRT {
					http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
					return
				}

				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token": clientGoogleCanaryAT,
					"expires_in":   3600,
					"scope":        "https://www.googleapis.com/auth/gmail.readonly",
					"token_type":   "Bearer",
				})
			case r.URL.Path == "/google/userinfo":
				_ = json.NewEncoder(w).Encode(map[string]any{"email": googleAccount})
			case strings.Contains(r.URL.Path, "/gmail/v1/users/me/messages"):
				_ = json.NewEncoder(w).Encode(map[string]any{"messages": []map[string]any{{"id": "t1a-goog-msg-1"}}})
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(mockGoogle.Close)

		var (
			m365TotalRequests atomic.Int64
			m365RefreshCount  atomic.Int64
		)

		mockM365 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			m365TotalRequests.Add(1)
			w.Header().Set("Content-Type", "application/json")

			switch {
			case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
				_ = r.ParseForm()
				if r.FormValue("grant_type") == "authorization_code" {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"access_token":  clientM365CanaryAT1,
						"refresh_token": clientM365CanaryRT1,
						"expires_in":    3600,
						"scope":         "Mail.Read User.Read offline_access",
						"token_type":    "Bearer",
					})

					return
				}

				n := m365RefreshCount.Add(1)
				if n == 1 && r.FormValue("refresh_token") == clientM365CanaryRT1 {
					// Trigger M365 refresh-token rotation V1 -> V2!
					_ = json.NewEncoder(w).Encode(map[string]any{
						"access_token":  clientM365CanaryAT2,
						"refresh_token": clientM365CanaryRT2,
						"expires_in":    3600,
						"scope":         "Mail.Read User.Read offline_access",
						"token_type":    "Bearer",
					})

					return
				}

				if r.FormValue("refresh_token") != clientM365CanaryRT2 {
					http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
					return
				}

				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token": clientM365CanaryAT2,
					"expires_in":   3600,
					"scope":        "Mail.Read User.Read offline_access",
					"token_type":   "Bearer",
				})
			case r.URL.Path == "/v1.0/me":
				_ = json.NewEncoder(w).Encode(map[string]any{"mail": m365Account})
			case strings.Contains(r.URL.Path, "/v1.0/me/messages"):
				_ = json.NewEncoder(w).Encode(map[string]any{"value": []map[string]any{{"id": "t1a-m365-msg-2", "subject": "Rotated"}}})
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(mockM365.Close)

		totalTier1AOutbound := func() int64 {
			return googleTotalRequests.Load() + m365TotalRequests.Load()
		}

		workDir := t.TempDir()
		dbPath := filepath.Join(workDir, "mcp_tokens.db")
		artifactDir := filepath.Join(workDir, "artifacts")
		upstreamClient := &http.Client{Transport: recorder.wrapUpstreamTransport(planeA.httpServer.Client().Transport)}

		buildClientServer := func(st *SQLiteTokenStore, artDir string) (*Server, http.Handler) {
			t.Helper()

			s, sErr := NewServer(Config{
				BaseURL:              resourceURL,
				ResourceURL:          resourceURL,
				Environment:          envName,
				UpstreamIssuer:       planeA.issuer,
				UpstreamAuthURL:      planeA.issuer + "/oauth2/authorize",
				UpstreamTokenURL:     planeA.issuer + "/oauth2/token",
				UpstreamJWKSURL:      planeA.issuer + "/jwks",
				UpstreamClientID:     planeA.clientID,
				UpstreamClientSecret: planeA.clientAuth,
				GoogleClientID:       "gid-rg-t1a",
				GoogleClientSecret:   "test",
				GoogleAuthURL:        mockGoogle.URL + "/google/auth",
				GoogleTokenURL:       mockGoogle.URL + "/google/token",
				GoogleUserinfoURL:    mockGoogle.URL + "/google/userinfo",
				GoogleAPIEndpoint:    mockGoogle.URL,
				M365ClientID:         "mid-rg-t1a",
				M365TenantID:         "common",
				M365AuthBaseURL:      mockM365.URL,
				M365GraphMeURL:       mockM365.URL + "/v1.0/me",
				M365GraphBaseURL:     mockM365.URL + "/v1.0",
				MasterKey:            masterKey,
				BrokerSigningKey:     brokerPriv,
				TokenStore:           st,
				CustodyPolicy:        CustodyPolicy{DefaultMode: CustodyClient, SealedOnly: true},
				EnableClientCustody:  true,
				GuestSignerKey:       guestPriv,
				GuestSignerID:        guestID,
				GuestTrustSet:        trustSet,
				HTTPClient:           upstreamClient,
				ArtifactDir:          artDir,
				Now:                  clk.Now,
			})
			if sErr != nil {
				t.Fatalf("NewServer(Tier1A): %v", sErr)
			}

			return s, recorder.wrapServerHandler(s.Handler())
		}

		store, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
		if err != nil {
			t.Fatalf("NewSQLiteTokenStore: %v", err)
		}

		store.nowFn = clk.Now
		closeStore := registerCleanupCloseOnce(t, store)

		srv, handler := buildClientServer(store, artifactDir)
		closeSrv := registerCleanupCloseOnce(t, srv)
		directJWT := issueRGDirectToken(t, planeA, resourceURL, sub, "rg-t1a-cli", clk.Now(), []string{scopeRead, scopeWrite})
		authHdr := map[string]string{"Authorization": "Bearer " + directJWT, "Content-Type": "application/json"}

		// 1. Prove SealedOnly fails closed on shared/unspecified custody attempts!
		initSess := doRGMCPInit(ctx, t, handler, directJWT)

		_, sharedAttemptRPC, sharedAttemptRaw := doRGMCPCall(ctx, handler, directJWT, initSess, "workit_connect_provider", map[string]any{
			"provider": "google",
			"services": []string{"gmail"},
			"readonly": true,
		})
		assertMCPToolDenied(t, "workit_connect_provider in SealedOnly mode", sharedAttemptRPC, sharedAttemptRaw)

		// Explicit mode="shared" on /custody/v1/start MUST also fail closed!
		clientXWingSeed := bytes.Repeat([]byte{0x4b, 0xb4, 0x2c, 0xc2}, 8)

		ownerPriv, ownerPub, err := grantseal.DeriveKeyPair(clientXWingSeed)
		if err != nil {
			t.Fatalf("DeriveKeyPair(clientXWingSeed): %v", err)
		}

		ownerPubB64 := encodeCanonicalBase64URL(ownerPub.Bytes())

		badModeBody, _ := json.Marshal(custodyStartHTTPRequest{
			Mode:           string(CustodyShared),
			Provider:       string(ProviderGoogle),
			OwnerPublicKey: ownerPubB64,
		})
		if rec := doRGHTTP(ctx, handler, http.MethodPost, "/custody/v1/start", badModeBody, authHdr); rec.Code == http.StatusOK {
			t.Fatalf("POST /custody/v1/start with mode=shared succeeded unexpectedly: %s", rec.Body.String())
		}

		// Helper to start -> consent -> claim -> verify receipt -> open sealed grant -> ACK.
		enrollClientGrant := func(provider Provider, services []string, authCode, wantRT string) (string, []byte, []byte, []byte, []byte, []byte) {
			t.Helper()

			ro := true
			startBody, _ := json.Marshal(custodyStartHTTPRequest{
				Mode:           string(CustodyClient),
				Provider:       string(provider),
				Services:       services,
				Readonly:       &ro,
				OwnerPublicKey: ownerPubB64,
			})

			startRec := doRGHTTP(ctx, handler, http.MethodPost, "/custody/v1/start", startBody, authHdr)
			if startRec.Code != http.StatusOK {
				t.Fatalf("POST /custody/v1/start(%s) = %d (%s)", provider, startRec.Code, startRec.Body.String())
			}

			var startResp custodyStartHTTPResponse
			if decErr := json.Unmarshal(startRec.Body.Bytes(), &startResp); decErr != nil {
				t.Fatalf("decode startResp: %v", decErr)
			}

			cbRec := runRGConsentFlow(ctx, t, handler, provider, startResp.AuthorizeURL, authCode)
			if cbRec.Code != http.StatusOK {
				t.Fatalf("client consent callback(%s) = %d (%s)", provider, cbRec.Code, cbRec.Body.String())
			}

			claimBody, _ := json.Marshal(custodyClaimHTTPRequest{
				GrantID:     startResp.GrantID,
				ClaimSecret: startResp.ClaimSecret,
			})

			claimRec := doRGHTTP(ctx, handler, http.MethodPost, "/custody/v1/claim", claimBody, authHdr)
			if claimRec.Code != http.StatusOK {
				t.Fatalf("POST /custody/v1/claim(%s) = %d (%s)", provider, claimRec.Code, claimRec.Body.String())
			}

			var claimResp custodyClaimReadyHTTPResponse
			if decErr := json.Unmarshal(claimRec.Body.Bytes(), &claimResp); decErr != nil {
				t.Fatalf("decode claimResp: %v", decErr)
			}

			blobBytes, bErr := decodeCanonicalBase64URLRange(claimResp.Blob, 1, grantseal.MaxSealedGrantBlobBytes)
			if bErr != nil {
				t.Fatalf("decode blob: %v", bErr)
			}

			signerIDBytes, _ := decodeCanonicalBase64URLRange(claimResp.SignerID, 1, grantseal.MaxSignerIDBytes)
			receiptBytes, _ := decodeCanonicalBase64URL(claimResp.Receipt, grantseal.SignatureSize)

			if vErr := grantseal.VerifyReceipt(trustSet, grantseal.Receipt{SignerID: signerIDBytes, Signature: receiptBytes}, blobBytes); vErr != nil {
				t.Fatalf("VerifyReceipt(%s): %v", provider, vErr)
			}

			// Authorized client opens sealed grant fixture and verifies exact canary refresh token!
			dek, binding, dekErr := grantseal.OpenGrantDEK(ownerPriv, blobBytes)
			if dekErr != nil {
				t.Fatalf("OpenGrantDEK(%s): %v", provider, dekErr)
			}

			recoveredRT, _, openErr := grantseal.OpenGrantWithDEK(dek, blobBytes)
			if openErr != nil {
				t.Fatalf("OpenGrantWithDEK(%s): %v", provider, openErr)
			}

			if string(recoveredRT) != wantRT {
				t.Fatalf("authorized client recovered RT(%s) = %q, want %q", provider, string(recoveredRT), wantRT)
			}

			blobDigest := sha256.Sum256(blobBytes)

			bindingDigest, digErr := binding.BindingDigest()
			if digErr != nil {
				t.Fatalf("BindingDigest(%s): %v", provider, digErr)
			}

			ackBody, _ := json.Marshal(custodyAckHTTPRequest{
				GrantID:     claimResp.GrantID,
				Generation:  claimResp.Generation,
				BlobHash:    encodeCanonicalBase64URL(blobDigest[:]),
				BindingHash: encodeCanonicalBase64URL(bindingDigest[:]),
				ClaimSecret: startResp.ClaimSecret,
			})

			ackRec := doRGHTTP(ctx, handler, http.MethodPost, "/custody/v1/ack", ackBody, authHdr)
			if ackRec.Code != http.StatusOK {
				t.Fatalf("POST /custody/v1/ack(%s) = %d (%s)", provider, ackRec.Code, ackRec.Body.String())
			}

			var ackResp custodyAckHTTPResponse
			if decErr := json.Unmarshal(ackRec.Body.Bytes(), &ackResp); decErr != nil || ackResp.State != GrantStateCurrent {
				t.Fatalf("decode ackResp(%s) = (%+v, %v), want state=current", provider, ackResp, decErr)
			}

			return claimResp.GrantID, blobBytes, signerIDBytes, receiptBytes, bytes.Clone(dek), binding.GrantID
		}

		// Helper to build a guest-use offer & sealed guest frame for an MCP tool body.
		requestOfferAndFrame := func(
			h http.Handler,
			blobBytes, signerIDBytes, receiptBytes []byte,
			provider Provider,
			account, toolName string,
			mcpReqBody []byte,
		) (custodyOfferHTTPResponse, []byte) {
			t.Helper()

			reqHash := sha256.Sum256(mcpReqBody)
			prop := grantseal.OperationProposal{
				Action:              custodyActionMCPRead,
				ClientID:            "rg-t1a-cli",
				AllowedOps:          []string{toolName},
				ResourceConstraints: map[string]string{custodyConstraintProvider: string(provider), custodyConstraintAccount: account, custodyConstraintTool: toolName},
				MaxCalls:            1,
				Deadline:            uint64(clk.Now().Add(60 * time.Second).Unix()),
				RequestHash:         reqHash,
			}

			offerBody, _ := json.Marshal(custodyOfferHTTPRequest{
				Blob:           encodeCanonicalBase64URL(blobBytes),
				SignerID:       encodeCanonicalBase64URL(signerIDBytes),
				Receipt:        encodeCanonicalBase64URL(receiptBytes),
				OwnerPublicKey: ownerPubB64,
				Proposal: custodyProposalHTTP{
					Action:              prop.Action,
					ClientID:            prop.ClientID,
					AllowedOps:          prop.AllowedOps,
					ResourceConstraints: prop.ResourceConstraints,
					MaxCalls:            prop.MaxCalls,
					Deadline:            prop.Deadline,
					RequestHash:         encodeCanonicalBase64URL(prop.RequestHash[:]),
				},
			})

			offerRec := doRGHTTP(ctx, h, http.MethodPost, "/custody/v1/offer", offerBody, authHdr)
			if offerRec.Code != http.StatusOK {
				t.Fatalf("POST /custody/v1/offer(%s) = %d (%s)", provider, offerRec.Code, offerRec.Body.String())
			}

			var offerResp custodyOfferHTTPResponse
			if decErr := json.Unmarshal(offerRec.Body.Bytes(), &offerResp); decErr != nil {
				t.Fatalf("decode offerResp: %v", decErr)
			}

			bootID, _ := decodeCanonicalBase64URL(offerResp.BootID, grantseal.IDSize)
			challenge, _ := decodeCanonicalBase64URL(offerResp.Challenge, grantseal.ChallengeSize)
			guestPubRaw, _ := decodeCanonicalBase64URL(offerResp.GuestPublicKey, grantseal.PublicKeySize)

			guestPubKey, pkErr := grantseal.ParsePublicKey(guestPubRaw)
			if pkErr != nil {
				t.Fatalf("ParsePublicKey(guest): %v", pkErr)
			}

			offerSigID, _ := decodeCanonicalBase64URLRange(offerResp.SignerID, 1, grantseal.MaxSignerIDBytes)
			offerSig, _ := decodeCanonicalBase64URL(offerResp.OfferSignature, grantseal.SignatureSize)

			binding, blobDigest, inspErr := grantseal.InspectGrant(blobBytes)
			if inspErr != nil {
				t.Fatalf("InspectGrant: %v", inspErr)
			}

			transcriptBytes, tErr := (grantseal.GuestOfferTranscript{
				Binding:        binding,
				BlobDigest:     blobDigest,
				Proposal:       prop,
				BootID:         bootID,
				Challenge:      challenge,
				GuestPublicKey: guestPubKey,
				OfferExpiry:    offerResp.OfferExpiry,
			}).MarshalBinary()
			if tErr != nil {
				t.Fatalf("MarshalBinary(T): %v", tErr)
			}

			if verifyErr := grantseal.VerifyOffer(trustSet, grantseal.OfferSignature{SignerID: offerSigID, Signature: offerSig}, transcriptBytes); verifyErr != nil {
				t.Fatalf("VerifyOffer: %v", verifyErr)
			}

			dek, _, dekErr := grantseal.OpenGrantDEK(ownerPriv, blobBytes)
			if dekErr != nil {
				t.Fatalf("OpenGrantDEK: %v", dekErr)
			}
			defer clear(dek)

			frame, fErr := grantseal.SealGuestUse(guestPubKey, dek, transcriptBytes)
			if fErr != nil {
				t.Fatalf("SealGuestUse: %v", fErr)
			}

			return offerResp, frame
		}

		// 2. Google Tier 1A enroll + ACK + normal read use.
		googleGrantIDStr, googleBlob, googleSignerID, googleReceipt, googleDEK, googleGrantIDRaw := enrollClientGrant(
			ProviderGoogle, []string{"gmail"}, "code-t1a-goog-1", clientGoogleCanaryRT,
		)
		_ = googleGrantIDRaw

		googleMCPBody, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      10,
			"method":  "tools/call",
			"params": map[string]any{
				"name": toolGmailSearch,
				"arguments": map[string]any{
					"account":          googleAccount,
					"query":            "in:inbox",
					"include_metadata": false,
				},
			},
		})

		gOffer, gFrame := requestOfferAndFrame(handler, googleBlob, googleSignerID, googleReceipt, ProviderGoogle, googleAccount, toolGmailSearch, googleMCPBody)
		gUseBody, _ := json.Marshal(custodyUseHTTPRequest{OfferID: gOffer.OfferID, GuestFrame: encodeCanonicalBase64URL(gFrame)})

		gUseRec := doRGHTTP(ctx, handler, http.MethodPost, "/custody/v1/use", gUseBody, authHdr)
		if gUseRec.Code != http.StatusOK {
			t.Fatalf("POST /custody/v1/use(google) = %d (%s)", gUseRec.Code, gUseRec.Body.String())
		}

		var gUseResp custodyUseHTTPResponse
		if decErr := json.Unmarshal(gUseRec.Body.Bytes(), &gUseResp); decErr != nil || gUseResp.WorkitGrant == "" {
			t.Fatalf("decode gUseResp = (%+v, %v)", gUseResp, decErr)
		}

		gMCPRec := doRGHTTP(ctx, handler, http.MethodPost, "/mcp", googleMCPBody, map[string]string{
			"Authorization":    "Bearer " + directJWT,
			"Content-Type":     "application/json",
			"Accept":           "application/json",
			headerMCPSessionID: initSess,
			headerWorkitGrant:  gUseResp.WorkitGrant,
		})
		if gMCPRec.Code != http.StatusOK || !strings.Contains(gMCPRec.Body.String(), "t1a-goog-msg-1") {
			t.Fatalf("Tier 1A Google MCP read = %d (%s)", gMCPRec.Code, gMCPRec.Body.String())
		}

		// 3. M365 Tier 1A enroll (V1) -> take pre-rotation stale backup -> rotate (V1 -> V2) -> replacement ACK -> read!
		m365GrantIDStr, m365BlobV1, m365SignerIDV1, m365ReceiptV1, m365DEKV1, m365GrantIDRaw := enrollClientGrant(
			ProviderM365, nil, "code-t1a-m365-1", clientM365CanaryRT1,
		)

		preRotBackupPath := filepath.Join(workDir, "t1a_pre_rotation_gen1.db")
		vacuumIntoBackup(ctx, t, store, preRotBackupPath)

		m365MCPBody, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      11,
			"method":  "tools/call",
			"params": map[string]any{
				"name": toolM365OutlookSearch,
				"arguments": map[string]any{
					"account": m365Account,
					"query":   "rotated",
				},
			},
		})

		mOffer1, mFrame1 := requestOfferAndFrame(handler, m365BlobV1, m365SignerIDV1, m365ReceiptV1, ProviderM365, m365Account, toolM365OutlookSearch, m365MCPBody)
		mUse1Body, _ := json.Marshal(custodyUseHTTPRequest{OfferID: mOffer1.OfferID, GuestFrame: encodeCanonicalBase64URL(mFrame1)})

		mUse1Rec := doRGHTTP(ctx, handler, http.MethodPost, "/custody/v1/use", mUse1Body, authHdr)
		if mUse1Rec.Code != http.StatusOK {
			t.Fatalf("POST /custody/v1/use(m365 rotate) = %d (%s)", mUse1Rec.Code, mUse1Rec.Body.String())
		}

		var mUse1Resp custodyUseHTTPResponse
		if decErr := json.Unmarshal(mUse1Rec.Body.Bytes(), &mUse1Resp); decErr != nil || !mUse1Resp.ReplacementRequired || mUse1Resp.Generation != 2 || mUse1Resp.WorkitGrant != "" {
			t.Fatalf("expected M365 rotation replacement_required=true gen=2 withheld handle, got %+v (err=%v)", mUse1Resp, decErr)
		}

		m365BlobV2, _ := decodeCanonicalBase64URLRange(mUse1Resp.Blob, 1, grantseal.MaxSealedGrantBlobBytes)
		m365SignerIDV2, _ := decodeCanonicalBase64URLRange(mUse1Resp.SignerID, 1, grantseal.MaxSignerIDBytes)
		m365ReceiptV2, _ := decodeCanonicalBase64URL(mUse1Resp.Receipt, grantseal.SignatureSize)

		if verifyErr := grantseal.VerifyReceipt(trustSet, grantseal.Receipt{SignerID: m365SignerIDV2, Signature: m365ReceiptV2}, m365BlobV2); verifyErr != nil {
			t.Fatalf("VerifyReceipt(m365 gen2): %v", verifyErr)
		}

		m365DEKV2, m365BindV2, err := grantseal.OpenGrantDEK(ownerPriv, m365BlobV2)
		if err != nil {
			t.Fatalf("OpenGrantDEK(m365 gen2): %v", err)
		}

		m365RecoveredV2, _, err := grantseal.OpenGrantWithDEK(m365DEKV2, m365BlobV2)
		if err != nil || string(m365RecoveredV2) != clientM365CanaryRT2 {
			t.Fatalf("authorized client open rotated M365 gen2 = (%q, %v), want %q", string(m365RecoveredV2), err, clientM365CanaryRT2)
		}

		// Complete M365 gen 2 replacement ACK (receives deferred workit_grant handle!).
		m365BlobV2Digest := sha256.Sum256(m365BlobV2)
		m365BindV2Digest, _ := m365BindV2.BindingDigest()

		mAck2Body, _ := json.Marshal(custodyAckHTTPRequest{
			GrantID:     m365GrantIDStr,
			Generation:  2,
			BlobHash:    encodeCanonicalBase64URL(m365BlobV2Digest[:]),
			BindingHash: encodeCanonicalBase64URL(m365BindV2Digest[:]),
			ClaimSecret: mOffer1.ReplacementClaimSecret,
		})

		mAck2Rec := doRGHTTP(ctx, handler, http.MethodPost, "/custody/v1/ack", mAck2Body, authHdr)
		if mAck2Rec.Code != http.StatusOK {
			t.Fatalf("POST /custody/v1/ack(m365 gen2) = %d (%s)", mAck2Rec.Code, mAck2Rec.Body.String())
		}

		var mAck2Resp custodyAckHTTPResponse
		if decErr := json.Unmarshal(mAck2Rec.Body.Bytes(), &mAck2Resp); decErr != nil || mAck2Resp.State != GrantStateCurrent || mAck2Resp.Generation != 2 || mAck2Resp.WorkitGrant == "" {
			t.Fatalf("decode m365 gen2 ack = (%+v, %v)", mAck2Resp, decErr)
		}

		mMCPRec := doRGHTTP(ctx, handler, http.MethodPost, "/mcp", m365MCPBody, map[string]string{
			"Authorization":    "Bearer " + directJWT,
			"Content-Type":     "application/json",
			"Accept":           "application/json",
			headerMCPSessionID: initSess,
			headerWorkitGrant:  mAck2Resp.WorkitGrant,
		})
		if mMCPRec.Code != http.StatusOK || !strings.Contains(mMCPRec.Body.String(), "t1a-m365-msg-2") {
			t.Fatalf("Tier 1A M365 rotated MCP read = %d (%s)", mMCPRec.Code, mMCPRec.Body.String())
		}

		// 4. Error paths: tampered ciphertext, wrong offer ID, stale generation 1 blob!
		errOffer, errFrame := requestOfferAndFrame(handler, googleBlob, googleSignerID, googleReceipt, ProviderGoogle, googleAccount, toolGmailSearch, googleMCPBody)

		// 4a. Tampered guest frame ciphertext -> rejected cleanly.
		tamperedFrame := bytes.Clone(errFrame)
		tamperedFrame[len(tamperedFrame)-1] ^= 0xff

		tamperBody, _ := json.Marshal(custodyUseHTTPRequest{OfferID: errOffer.OfferID, GuestFrame: encodeCanonicalBase64URL(tamperedFrame)})
		if rec := doRGHTTP(ctx, handler, http.MethodPost, "/custody/v1/use", tamperBody, authHdr); rec.Code < 400 || rec.Code >= 500 {
			t.Fatalf("tampered guest_frame = %d (%s), want 4xx", rec.Code, rec.Body.String())
		}

		// 4b. Wrong / unknown offer_id -> rejected cleanly.
		wrongOfferID := encodeCanonicalBase64URL(testFixedBytes(0x99, offerIDBytes))

		wrongOfferBody, _ := json.Marshal(custodyUseHTTPRequest{OfferID: wrongOfferID, GuestFrame: encodeCanonicalBase64URL(errFrame)})
		if rec := doRGHTTP(ctx, handler, http.MethodPost, "/custody/v1/use", wrongOfferBody, authHdr); rec.Code != http.StatusNotFound && rec.Code != http.StatusGone {
			t.Fatalf("wrong offer_id = %d (%s), want 404/410", rec.Code, rec.Body.String())
		}

		// 4c. Stale generation 1 M365 blob submitted after gen 2 committed -> 409 grant_conflict!
		staleReqHash := sha256.Sum256(m365MCPBody)

		staleOfferBody, _ := json.Marshal(custodyOfferHTTPRequest{
			Blob:           encodeCanonicalBase64URL(m365BlobV1),
			SignerID:       encodeCanonicalBase64URL(m365SignerIDV1),
			Receipt:        encodeCanonicalBase64URL(m365ReceiptV1),
			OwnerPublicKey: ownerPubB64,
			Proposal: custodyProposalHTTP{
				Action:              custodyActionMCPRead,
				ClientID:            "rg-t1a-cli",
				AllowedOps:          []string{toolM365OutlookSearch},
				ResourceConstraints: map[string]string{custodyConstraintProvider: string(ProviderM365), custodyConstraintAccount: m365Account, custodyConstraintTool: toolM365OutlookSearch},
				MaxCalls:            1,
				Deadline:            uint64(clk.Now().Add(60 * time.Second).Unix()),
				RequestHash:         encodeCanonicalBase64URL(staleReqHash[:]),
			},
		})
		if rec := doRGHTTP(ctx, handler, http.MethodPost, "/custody/v1/offer", staleOfferBody, authHdr); rec.Code != http.StatusConflict {
			t.Fatalf("stale gen1 M365 offer = %d (%s), want 409 conflict", rec.Code, rec.Body.String())
		}

		// 5. Snapshot pre-reboot backups, mint a fresh UNCONSUMED workit_grant handle,
		// and create an exchanging-state backup to prove stale backup restore fencing!
		preRebootOffer, preRebootFrame := requestOfferAndFrame(handler, googleBlob, googleSignerID, googleReceipt, ProviderGoogle, googleAccount, toolGmailSearch, googleMCPBody)

		// Mint a brand-new, unconsumed valid workit_grant handle right before shutdown
		// (strictly distinct from earlier consumed handles gUseResp and mAck2Resp).
		freshPreRebootOffer, freshPreRebootFrame := requestOfferAndFrame(handler, googleBlob, googleSignerID, googleReceipt, ProviderGoogle, googleAccount, toolGmailSearch, googleMCPBody)
		freshPreRebootUseBody, _ := json.Marshal(custodyUseHTTPRequest{OfferID: freshPreRebootOffer.OfferID, GuestFrame: encodeCanonicalBase64URL(freshPreRebootFrame)})

		freshPreRebootUseRec := doRGHTTP(ctx, handler, http.MethodPost, "/custody/v1/use", freshPreRebootUseBody, authHdr)
		if freshPreRebootUseRec.Code != http.StatusOK {
			t.Fatalf("POST /custody/v1/use(fresh pre-reboot handle) = %d (%s)", freshPreRebootUseRec.Code, freshPreRebootUseRec.Body.String())
		}

		var freshPreRebootUseResp custodyUseHTTPResponse
		if decErr := json.Unmarshal(freshPreRebootUseRec.Body.Bytes(), &freshPreRebootUseResp); decErr != nil || freshPreRebootUseResp.WorkitGrant == "" {
			t.Fatalf("decode freshPreRebootUseResp = (%+v, %v)", freshPreRebootUseResp, decErr)
		}

		if freshPreRebootUseResp.WorkitGrant == gUseResp.WorkitGrant || freshPreRebootUseResp.WorkitGrant == mAck2Resp.WorkitGrant {
			t.Fatalf("expected genuinely fresh pre-reboot workit_grant handle, got duplicate %q", freshPreRebootUseResp.WorkitGrant)
		}

		preRebootBackupPath := filepath.Join(workDir, "t1a_pre_reboot_vacuum.db")
		vacuumIntoBackup(ctx, t, store, preRebootBackupPath)

		// Also create a backup snapshot where M365 head is in state='exchanging' (simulating crash mid-exchange).
		exchangingBackupPath := filepath.Join(workDir, "t1a_exchanging_crash.db")
		copySQLiteWithWAL(t, dbPath, exchangingBackupPath)

		exchStore, err := NewSQLiteTokenStore(ctx, exchangingBackupPath, masterKey)
		if err != nil {
			t.Fatalf("open exchangingBackupPath: %v", err)
		}

		closeExchStore := registerCleanupCloseOnce(t, exchStore)
		exchStore.nowFn = clk.Now

		tenant := TenantKey{Issuer: planeA.issuer, Subject: sub}

		m365Head, err := exchStore.GetGrant(ctx, tenant, m365GrantIDRaw)
		if err != nil {
			t.Fatalf("GetGrant(m365): %v", err)
		}

		if _, exchErr := exchStore.BeginGrantExchange(ctx, grantExpectedFromHead(tenant, m365Head)); exchErr != nil {
			t.Fatalf("BeginGrantExchange(exchanging snapshot): %v", exchErr)
		}

		closeExchStore()

		// 6. Clean guest reboot: snapshot outbound counters BEFORE srv.Close() so shutdown + reconstruction + cold denials
		// are all covered by the zero-outbound assertion!
		outboundBeforeCold := totalTier1AOutbound()

		closeSrv()
		closeStore()

		store2, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
		if err != nil {
			t.Fatalf("reopen SQLite after reboot: %v", err)
		}

		store2.nowFn = clk.Now
		_ = registerCleanupCloseOnce(t, store2)

		srv2, handler2 := buildClientServer(store2, artifactDir)
		_ = registerCleanupCloseOnce(t, srv2)

		// 6a. ZERO cold guest access without a fresh client handoff!
		sess2 := doRGMCPInit(ctx, t, handler2, directJWT)

		_, coldRPC, coldRaw := doRGMCPCall(ctx, handler2, directJWT, sess2, toolGmailSearch, map[string]any{
			"account": googleAccount,
			"query":   "cold-no-handoff",
		})
		assertMCPToolDenied(t, "cold guest access without client handoff", coldRPC, coldRaw)

		// Pre-reboot offer_id MUST fail on restarted guest!
		preRebootUseBody, _ := json.Marshal(custodyUseHTTPRequest{OfferID: preRebootOffer.OfferID, GuestFrame: encodeCanonicalBase64URL(preRebootFrame)})
		if rec := doRGHTTP(ctx, handler2, http.MethodPost, "/custody/v1/use", preRebootUseBody, authHdr); rec.Code != http.StatusNotFound && rec.Code != http.StatusGone {
			t.Fatalf("pre-reboot offer_id on restarted guest = %d (%s), want 404/410", rec.Code, rec.Body.String())
		}

		// Fresh, unconsumed pre-reboot workit_grant handle MUST fail with exact 403 + JSON-RPC -32003 on restarted guest!
		coldHandleRec := doRGHTTP(ctx, handler2, http.MethodPost, "/mcp", googleMCPBody, map[string]string{
			"Authorization":    "Bearer " + directJWT,
			"Content-Type":     "application/json",
			"Accept":           "application/json",
			headerMCPSessionID: sess2,
			headerWorkitGrant:  freshPreRebootUseResp.WorkitGrant,
		})
		if coldHandleRec.Code != http.StatusForbidden {
			t.Fatalf("unconsumed pre-reboot workit_grant handle HTTP = %d (%s), want 403 Forbidden", coldHandleRec.Code, coldHandleRec.Body.String())
		}

		var coldHandleRPC jsonRPCResponse
		if decErr := json.Unmarshal(coldHandleRec.Body.Bytes(), &coldHandleRPC); decErr != nil {
			t.Fatalf("decode pre-reboot workit_grant rejection JSON: %v (body=%s)", decErr, coldHandleRec.Body.String())
		}

		if coldHandleRPC.Error == nil || coldHandleRPC.Error.Code != -32003 || coldHandleRPC.Error.Message != errCustodyHandleInvalid.Error() {
			t.Fatalf("unconsumed pre-reboot workit_grant rejection = %+v, want JSON-RPC error (-32003, %q)", coldHandleRPC.Error, errCustodyHandleInvalid.Error())
		}

		if totalTier1AOutbound() != outboundBeforeCold {
			t.Fatalf("cold guest attempts triggered %d outbound upstream calls, want 0", totalTier1AOutbound()-outboundBeforeCold)
		}

		// Fresh handoff after reboot succeeds cleanly!
		postOffer, postFrame := requestOfferAndFrame(handler2, googleBlob, googleSignerID, googleReceipt, ProviderGoogle, googleAccount, toolGmailSearch, googleMCPBody)
		postUseBody, _ := json.Marshal(custodyUseHTTPRequest{OfferID: postOffer.OfferID, GuestFrame: encodeCanonicalBase64URL(postFrame)})

		postUseRec := doRGHTTP(ctx, handler2, http.MethodPost, "/custody/v1/use", postUseBody, authHdr)
		if postUseRec.Code != http.StatusOK {
			t.Fatalf("post-reboot fresh handoff /custody/v1/use = %d (%s)", postUseRec.Code, postUseRec.Body.String())
		}

		var postUseResp custodyUseHTTPResponse
		_ = json.Unmarshal(postUseRec.Body.Bytes(), &postUseResp)

		postMCPRec := doRGHTTP(ctx, handler2, http.MethodPost, "/mcp", googleMCPBody, map[string]string{
			"Authorization":    "Bearer " + directJWT,
			"Content-Type":     "application/json",
			"Accept":           "application/json",
			headerMCPSessionID: sess2,
			headerWorkitGrant:  postUseResp.WorkitGrant,
		})
		if postMCPRec.Code != http.StatusOK || !strings.Contains(postMCPRec.Body.String(), "t1a-goog-msg-1") {
			t.Fatalf("post-reboot fresh handoff MCP read = %d (%s)", postMCPRec.Code, postMCPRec.Body.String())
		}

		// 7. Stale backup restore fencing!
		// 7a. Restoring stale gen-1 M365 backup rejects client's gen-2 blob (409 grant_conflict) with ZERO outbound calls!
		outboundBeforePreRotRestore := totalTier1AOutbound()
		restoredPreRotDB := filepath.Join(workDir, "t1a_restored_prerot.db")
		copySQLiteWithWAL(t, preRotBackupPath, restoredPreRotDB)

		stRestoredPreRot, err := NewSQLiteTokenStore(ctx, restoredPreRotDB, masterKey)
		if err != nil {
			t.Fatalf("open restoredPreRotDB: %v", err)
		}

		stRestoredPreRot.nowFn = clk.Now
		_ = registerCleanupCloseOnce(t, stRestoredPreRot)

		restoredPreRotArtDir := filepath.Join(workDir, "artifacts_restored_prerot")
		srvRestoredPreRot, hRestoredPreRot := buildClientServer(stRestoredPreRot, restoredPreRotArtDir)
		_ = registerCleanupCloseOnce(t, srvRestoredPreRot)

		gen2AgainstGen1Body, _ := json.Marshal(custodyOfferHTTPRequest{
			Blob:           encodeCanonicalBase64URL(m365BlobV2),
			SignerID:       encodeCanonicalBase64URL(m365SignerIDV2),
			Receipt:        encodeCanonicalBase64URL(m365ReceiptV2),
			OwnerPublicKey: ownerPubB64,
			Proposal: custodyProposalHTTP{
				Action:              custodyActionMCPRead,
				ClientID:            "rg-t1a-cli",
				AllowedOps:          []string{toolM365OutlookSearch},
				ResourceConstraints: map[string]string{custodyConstraintProvider: string(ProviderM365), custodyConstraintAccount: m365Account, custodyConstraintTool: toolM365OutlookSearch},
				MaxCalls:            1,
				Deadline:            uint64(clk.Now().Add(60 * time.Second).Unix()),
				RequestHash:         encodeCanonicalBase64URL(staleReqHash[:]),
			},
		})
		if rec := doRGHTTP(ctx, hRestoredPreRot, http.MethodPost, "/custody/v1/offer", gen2AgainstGen1Body, authHdr); rec.Code != http.StatusConflict {
			t.Fatalf("gen2 blob against stale restored gen1 backup = %d (%s), want 409 conflict", rec.Code, rec.Body.String())
		}

		if totalTier1AOutbound() != outboundBeforePreRotRestore {
			t.Fatalf("stale gen1 backup restore path triggered %d outbound upstream calls, want 0", totalTier1AOutbound()-outboundBeforePreRotRestore)
		}

		// 7b. Restoring mid-exchange backup automatically locks the unresolved exchanging head on boot with ZERO outbound calls!
		outboundBeforeExchRestore := totalTier1AOutbound()
		restoredExchDB := filepath.Join(workDir, "t1a_restored_exchanging.db")
		copySQLiteWithWAL(t, exchangingBackupPath, restoredExchDB)

		stRestoredExch, err := NewSQLiteTokenStore(ctx, restoredExchDB, masterKey)
		if err != nil {
			t.Fatalf("open restoredExchDB: %v", err)
		}

		stRestoredExch.nowFn = clk.Now
		_ = registerCleanupCloseOnce(t, stRestoredExch)

		restoredExchArtDir := filepath.Join(workDir, "artifacts_restored_exch")
		srvRestoredExch, hRestoredExch := buildClientServer(stRestoredExch, restoredExchArtDir)
		_ = registerCleanupCloseOnce(t, srvRestoredExch)

		lockedHead, err := stRestoredExch.GetGrant(ctx, tenant, m365GrantIDRaw)
		if err != nil || lockedHead.State != GrantStateLocked {
			t.Fatalf("restored exchanging head = (%+v, %v), want state=locked", lockedHead, err)
		}

		if rec := doRGHTTP(ctx, hRestoredExch, http.MethodPost, "/custody/v1/offer", gen2AgainstGen1Body, authHdr); rec.Code != http.StatusConflict {
			t.Fatalf("offer on locked restored head = %d (%s), want 409 conflict", rec.Code, rec.Body.String())
		}

		if totalTier1AOutbound() != outboundBeforeExchRestore {
			t.Fatalf("mid-exchange backup restore path triggered %d outbound upstream calls, want 0", totalTier1AOutbound()-outboundBeforeExchRestore)
		}

		// 8. Deletion: DELETE both grants -> verify heads removed and subsequent client attempts fail cleanly!
		for _, gid := range []string{googleGrantIDStr, m365GrantIDStr} {
			delRec := doRGHTTP(ctx, handler2, http.MethodDelete, "/custody/v1/grants/"+gid, nil, authHdr)
			if delRec.Code != http.StatusNoContent {
				t.Fatalf("DELETE /custody/v1/grants/%s = %d (%s), want 204", gid, delRec.Code, delRec.Body.String())
			}
		}

		remaining, err := store2.ListGrantsByOwner(ctx, tenant)
		if err != nil || len(remaining) != 0 {
			t.Fatalf("ListGrantsByOwner after delete = (%d, %v), want 0", len(remaining), err)
		}

		// Offer after deletion MUST fail cleanly!
		gReqHash := sha256.Sum256(googleMCPBody)

		deletedOfferBody, _ := json.Marshal(custodyOfferHTTPRequest{
			Blob:           encodeCanonicalBase64URL(googleBlob),
			SignerID:       encodeCanonicalBase64URL(googleSignerID),
			Receipt:        encodeCanonicalBase64URL(googleReceipt),
			OwnerPublicKey: ownerPubB64,
			Proposal: custodyProposalHTTP{
				Action:              custodyActionMCPRead,
				ClientID:            "rg-t1a-cli",
				AllowedOps:          []string{toolGmailSearch},
				ResourceConstraints: map[string]string{custodyConstraintProvider: string(ProviderGoogle), custodyConstraintAccount: googleAccount, custodyConstraintTool: toolGmailSearch},
				MaxCalls:            1,
				Deadline:            uint64(clk.Now().Add(60 * time.Second).Unix()),
				RequestHash:         encodeCanonicalBase64URL(gReqHash[:]),
			},
		})
		if rec := doRGHTTP(ctx, handler2, http.MethodPost, "/custody/v1/offer", deletedOfferBody, authHdr); rec.Code != http.StatusNotFound && rec.Code != http.StatusGone {
			t.Fatalf("offer on deleted grant = %d (%s), want 404/410", rec.Code, rec.Body.String())
		}

		// 9. Run full independent forensic inventory across live DB, all backups, restored DBs, artifacts, logs, and HTTP!
		report := runForensicInventory(t, forensicInventoryInput{
			Label:          "tier1a_client_custody",
			DBPath:         dbPath,
			BackupPaths:    []string{preRotBackupPath, preRebootBackupPath, restoredPreRotDB, restoredExchDB},
			ArtifactDirs:   []string{artifactDir, restoredPreRotArtDir, restoredExchArtDir},
			LogBytes:       recorder.snapshotLogs(),
			HTTPTranscript: recorder.snapshotTranscripts(),
			UpstreamEndpoints: []forensicUpstreamEndpoint{
				{
					Provider:    ProviderGoogle,
					TokenOrigin: mockGoogle.URL,
					TokenPath:   "/google/token",
					APIEndpoints: []forensicAllowedOriginPaths{
						{
							Origin:        mockGoogle.URL,
							ExactPaths:    []string{"/google/userinfo"},
							SlashSubtrees: []string{"/gmail"},
						},
					},
				},
				{
					Provider:    ProviderM365,
					TokenOrigin: mockM365.URL,
					TokenPath:   "/common/oauth2/v2.0/token",
					APIEndpoints: []forensicAllowedOriginPaths{
						{
							Origin:        mockM365.URL,
							ExactPaths:    []string{"/v1.0/me"},
							SlashSubtrees: []string{"/v1.0/me"},
						},
					},
				},
			},
			ServerKeys: forensicServerKeys{
				MasterKey:        masterKey,
				LegacyMasterKey:  legacyMasterKey,
				BrokerSigningKey: brokerPriv,
				GuestSignerPriv:  guestPriv,
				GuestSignerPub:   guestPub,
				GuestSignerID:    guestID,
			},
			Canaries: []forensicCanarySpec{
				{Name: "ClientGoogleCanaryRT", Provider: ProviderGoogle, Raw: []byte(clientGoogleCanaryRT), AllowUpstreamTokenPath: true},
				{Name: "ClientM365CanaryRT_V1", Provider: ProviderM365, Raw: []byte(clientM365CanaryRT1), AllowUpstreamTokenPath: true},
				{Name: "ClientM365CanaryRT_V2", Provider: ProviderM365, Raw: []byte(clientM365CanaryRT2), AllowUpstreamTokenPath: true},
				{Name: "ClientGoogleCanaryAT", Provider: ProviderGoogle, Raw: []byte(clientGoogleCanaryAT), AllowUpstreamAPI: true},
				{Name: "ClientM365CanaryAT_V1", Provider: ProviderM365, Raw: []byte(clientM365CanaryAT1), AllowUpstreamAPI: true},
				{Name: "ClientM365CanaryAT_V2", Provider: ProviderM365, Raw: []byte(clientM365CanaryAT2), AllowUpstreamAPI: true},
				{Name: "ClientXWingSeed", Raw: clientXWingSeed},
				{Name: "ClientGoogleDEK", Raw: googleDEK},
				{Name: "ClientM365DEK_V1", Raw: m365DEKV1},
				{Name: "ClientM365DEK_V2", Raw: m365DEKV2},
			},
			ExtraSealedBlobs: [][]byte{googleBlob, m365BlobV1, m365BlobV2},
		})

		if len(report.DecryptedProviderTokens) != 0 {
			t.Fatalf("Tier 1A unexpectedly persisted %d rows in mcp_provider_tokens: %+v", len(report.DecryptedProviderTokens), report.DecryptedProviderTokens)
		}

		if len(report.Leaks) != 0 {
			t.Fatalf("Tier 1A forensic inventory detected leaks: %+v", report.Leaks)
		}

		if report.TotalWrapAttackAttempts == 0 || report.WrapAttackSuccesses != 0 {
			t.Fatalf("Tier 1A active unwrap attack results = (attempts=%d, successes=%d), want (>0, 0)", report.TotalWrapAttackAttempts, report.WrapAttackSuccesses)
		}

		// Verify pre-reboot backup captured both active sealed grant heads while live DB now has 0 after deletion.
		if report.DBAudits[0].GrantHeadCount != 0 {
			t.Fatalf("Tier 1A live DB still has %d grant heads after delete, want 0", report.DBAudits[0].GrantHeadCount)
		}

		if report.DBAudits[2].GrantHeadCount != 2 {
			t.Fatalf("Tier 1A pre-reboot backup grant head count = %d, want 2", report.DBAudits[2].GrantHeadCount)
		}

		t.Logf("Tier1A forensic inventory: db_audits=%d tables=%d decrypted_provider_tokens=%d unwrap_attempts=%d unwrap_successes=%d http_exchanges=%d leaks=%d",
			len(report.DBAudits), len(report.DBAudits[0].TableRowCounts), len(report.DecryptedProviderTokens),
			report.TotalWrapAttackAttempts, report.WrapAttackSuccesses, len(recorder.snapshotTranscripts()), len(report.Leaks))
	})

	t.Run("Subtest3_Tier1B_Vault_And_Tier2_DelegatedLeases_FullLifecycle", func(t *testing.T) {
		ctx := t.Context()
		clk := newRGClock()
		recorder := newForensicRecorder(t)

		const (
			vaultGoogleCanaryRT  = "CANARY_VAULT_GOOGLE_RT_01"
			leasedAccessCanaryAT = "CANARY_LEASED_GOOGLE_AT_01"
			vaultAccount         = "vault-owner@example.test"
			resourceURL          = "https://workit.example.test"
			envName              = "staging"
			sub                  = "rg-vault-user-1"
		)

		masterKey := testFixedBytes(0xc1, masterKeyLen)
		legacyMasterKey := testFixedBytes(0xc2, masterKeyLen)
		brokerPriv := ed25519.NewKeyFromSeed(testFixedBytes(0xc3, ed25519.SeedSize))
		guestPriv := ed25519.NewKeyFromSeed(testFixedBytes(0xc4, ed25519.SeedSize))
		guestPub := guestPriv.Public().(ed25519.PublicKey)
		guestID := []byte("guest-rg-vault-v1")
		trustSet := map[string]ed25519.PublicKey{string(guestID): guestPub}

		// Known synthetic Browser Vault cryptographic canaries!
		vaultCanaryVMK := bytes.Repeat([]byte{0x5a, 0xa5, 0x3c, 0xc3}, 8)
		vaultCanaryPRFSecret := bytes.Repeat([]byte{0x6b, 0xb6, 0x4d, 0xd4}, 8)
		vaultCanaryRecoveryRaw := bytes.Repeat([]byte{0x7c, 0xc7, 0x5e, 0xe5}, 8)
		vaultCanaryRecCanonical, vaultCanaryRecGrouped := encodeTestRecoveryCode32(vaultCanaryRecoveryRaw)
		vaultCanarySeed := bytes.Repeat([]byte{0x8d, 0xd8, 0x6f, 0xf6}, 8)

		planeA := newMockPlaneAIDServer(t, resourceURL, clk.Now)

		var (
			googleReturn401     atomic.Bool
			googleTotalRequests atomic.Int64
			sheetsWrites        atomic.Int64
			writeBodyMu         sync.Mutex
			lastSheetBody       string
		)

		mockGoogle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			googleTotalRequests.Add(1)
			w.Header().Set("Content-Type", "application/json")

			switch {
			case r.URL.Path == "/google/token":
				_ = r.ParseForm()
				if r.FormValue("grant_type") == "authorization_code" {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"access_token":  leasedAccessCanaryAT,
						"refresh_token": vaultGoogleCanaryRT,
						"expires_in":    3600,
						"scope":         "https://www.googleapis.com/auth/gmail.modify https://www.googleapis.com/auth/drive.file",
						"token_type":    "Bearer",
					})

					return
				}

				if r.FormValue("refresh_token") != vaultGoogleCanaryRT {
					http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
					return
				}

				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token": leasedAccessCanaryAT,
					"expires_in":   3600,
					"scope":        "https://www.googleapis.com/auth/gmail.modify https://www.googleapis.com/auth/drive.file",
					"token_type":   "Bearer",
				})
			case r.URL.Path == "/google/userinfo":
				_ = json.NewEncoder(w).Encode(map[string]any{"email": vaultAccount})
			case strings.Contains(r.URL.Path, "/gmail/v1/users/me/messages"):
				if googleReturn401.Load() {
					w.WriteHeader(http.StatusUnauthorized)
					_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 401, "message": "invalid_token"}})

					return
				}

				_ = json.NewEncoder(w).Encode(map[string]any{"messages": []map[string]any{{"id": "vault-lease-msg-1", "threadId": "thr-v1"}}})
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(mockGoogle.Close)

		workDir := t.TempDir()
		dbPath := filepath.Join(workDir, "mcp_tokens.db")
		artifactDir := filepath.Join(workDir, "artifacts")
		upstreamClient := &http.Client{Transport: recorder.wrapUpstreamTransport(planeA.httpServer.Client().Transport)}

		writeTransport := recorder.wrapUpstreamTransport(roundTripFunc(func(req *http.Request) (*http.Response, error) {
			sheetsWrites.Add(1)

			var bodyBytes []byte
			if req.Body != nil {
				bodyBytes, _ = io.ReadAll(req.Body)
				_ = req.Body.Close()
			}

			writeBodyMu.Lock()
			lastSheetBody = string(bodyBytes)
			writeBodyMu.Unlock()

			return jsonHTTPResponse(http.StatusOK, map[string]any{
				"spreadsheetId":  "sheet-rg-v1",
				"updatedRange":   "Sheet1!A1:B1",
				"updatedRows":    1,
				"updatedColumns": 2,
				"updatedCells":   2,
			}), nil
		}))

		totalVaultOutbound := func() int64 {
			return googleTotalRequests.Load() + sheetsWrites.Load()
		}

		buildVaultServer := func(st *SQLiteTokenStore, artDir string) (*Server, http.Handler) {
			t.Helper()

			s, sErr := NewServer(Config{
				BaseURL:                    resourceURL,
				ResourceURL:                resourceURL,
				Environment:                envName,
				UpstreamIssuer:             planeA.issuer,
				UpstreamAuthURL:            planeA.issuer + "/oauth2/authorize",
				UpstreamTokenURL:           planeA.issuer + "/oauth2/token",
				UpstreamJWKSURL:            planeA.issuer + "/jwks",
				UpstreamClientID:           planeA.clientID,
				UpstreamClientSecret:       planeA.clientAuth,
				UpstreamPasskeyLookupURL:   planeA.httpServer.URL + vaultLookupPath,
				UpstreamPasskeyCounterURL:  planeA.httpServer.URL + vaultCounterPath,
				GoogleClientID:             "gid-rg-vault",
				GoogleClientSecret:         "test",
				GoogleAuthURL:              mockGoogle.URL + "/google/auth",
				GoogleTokenURL:             mockGoogle.URL + "/google/token",
				GoogleUserinfoURL:          mockGoogle.URL + "/google/userinfo",
				GoogleAPIEndpoint:          mockGoogle.URL,
				MasterKey:                  masterKey,
				BrokerSigningKey:           brokerPriv,
				TokenStore:                 st,
				CustodyPolicy:              CustodyPolicy{DefaultMode: CustodyVault, SealedOnly: true},
				EnableBrowserVault:         true,
				EnableDelegatedLeases:      true,
				EnableDelegatedLeaseWrites: true,
				GuestSignerKey:             guestPriv,
				GuestSignerID:              guestID,
				GuestTrustSet:              trustSet,
				HTTPClient:                 upstreamClient,
				ArtifactDir:                artDir,
				Now:                        clk.Now,
			})
			if sErr != nil {
				t.Fatalf("NewServer(Vault+Leases): %v", sErr)
			}

			s.tools.providers.googleWriteBaseTransport = writeTransport

			return s, recorder.wrapServerHandler(s.Handler())
		}

		store, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
		if err != nil {
			t.Fatalf("NewSQLiteTokenStore: %v", err)
		}

		store.nowFn = clk.Now
		closeStore := registerCleanupCloseOnce(t, store)

		srv, handler := buildVaultServer(store, artifactDir)
		closeSrv := registerCleanupCloseOnce(t, srv)
		tenant := TenantKey{Issuer: planeA.issuer, Subject: sub}

		// 1. Register WebAuthn passkey & create Browser Vault (PRF wrap + independent recovery wrap)!
		edPub, edPriv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatalf("ed25519.GenerateKey: %v", err)
		}

		rawCredID := testFixedBytes(0x4c, 16)
		credID := planeA.registerPasskeyWithDeviceType(sub, rawCredID, encodeTestCOSEEd25519(edPub), 0, true, "singleDevice", false)
		sessCookie, csrfToken := loginTestVaultBrowserSession(ctx, t, srv, planeA, sub, "/unlock")
		vaultHdr := map[string]string{
			"Origin":        resourceURL,
			vaultCSRFHeader: csrfToken,
			"Content-Type":  "application/json",
		}

		xPriv, xPub, err := grantseal.DeriveKeyPair(vaultCanarySeed)
		if err != nil {
			t.Fatalf("DeriveKeyPair(vault): %v", err)
		}

		vaultID := testFixedBytes(0x5d, vaultIDLen)
		prfInput := testFixedBytes(0x22, vaultPRFInputLen)
		pkSalt := testFixedBytes(0x24, vaultSaltLen)
		recSlotID := testFixedBytes(0x25, 16)
		recSalt := testFixedBytes(0x27, vaultSaltLen)
		seedSalt := testFixedBytes(0x28, vaultSaltLen)

		vBytes := testBuildVaultContextV(t, envName, resourceURL, planeA.issuer, sub, defaultVaultRPID, vaultID, 1, xPub.Bytes())
		wrappedSeed := testWrapVaultSeed(t, vBytes, seedSalt, vaultCanaryVMK, vaultCanarySeed)
		wrappedPK := testWrapVaultVMK(t, vBytes, VaultSlotPasskey, rawCredID, prfInput, pkSalt, vaultCanaryPRFSecret, vaultCanaryVMK)
		wrappedRec := testWrapVaultVMK(t, vBytes, VaultSlotRecovery, recSlotID, nil, recSalt, vaultCanaryRecoveryRaw, vaultCanaryVMK)

		flags := byte(vaultWebAuthnFlagUP | vaultWebAuthnFlagUV)
		permitCreate := issueTestVaultPermit(ctx, t, srv, resourceURL, sessCookie, csrfToken, vaultActionCreate, 0, 0, nil, credID, edPriv, vaultCOSEAlgEdDSA, flags, 0)

		createBody, _ := json.Marshal(vaultCreateHTTPRequest{
			PermitID:    permitCreate,
			VaultID:     encodeCanonicalBase64URL(vaultID),
			RecipientPK: encodeCanonicalBase64URL(xPub.Bytes()),
			SeedSalt:    encodeCanonicalBase64URL(seedSalt),
			WrappedSeed: encodeCanonicalBase64URL(wrappedSeed),
			PasskeySlot: vaultCreateSlotInput{
				SlotID:     credID,
				PRFInput:   encodeCanonicalBase64URL(prfInput),
				Salt:       encodeCanonicalBase64URL(pkSalt),
				WrappedVMK: encodeCanonicalBase64URL(wrappedPK),
			},
			RecoverySlot: vaultCreateSlotInput{
				SlotID:     encodeCanonicalBase64URL(recSlotID),
				Salt:       encodeCanonicalBase64URL(recSalt),
				WrappedVMK: encodeCanonicalBase64URL(wrappedRec),
			},
		})
		if rec := doRGHTTP(ctx, handler, http.MethodPost, "/vault/v1/create", createBody, vaultHdr, sessCookie); rec.Code != http.StatusCreated {
			t.Fatalf("POST /vault/v1/create = %d (%s)", rec.Code, rec.Body.String())
		}

		// 2. Enroll Google grant (read + write scopes) -> unlock -> verify authorized client opens VMK, seed, and grant blob -> ACK!
		roFalse := false
		permitConnect := issueTestVaultPermit(ctx, t, srv, resourceURL, sessCookie, csrfToken, vaultActionConnect, 1, 1, nil, credID, edPriv, vaultCOSEAlgEdDSA, flags, 0)
		gStartBody, _ := json.Marshal(vaultGrantStartHTTPRequest{
			PermitID:         permitConnect,
			ExpectedEpoch:    1,
			ExpectedRevision: 1,
			Provider:         string(ProviderGoogle),
			Services:         []string{"gmail", "drive_file"},
			Readonly:         &roFalse,
		})

		gStartRec := doRGHTTP(ctx, handler, http.MethodPost, "/vault/v1/grants/start", gStartBody, vaultHdr, sessCookie)
		if gStartRec.Code != http.StatusOK {
			t.Fatalf("POST /vault/v1/grants/start = %d (%s)", gStartRec.Code, gStartRec.Body.String())
		}

		var gStartResp vaultGrantStartHTTPResponse
		_ = json.Unmarshal(gStartRec.Body.Bytes(), &gStartResp)

		cbRec := runRGConsentFlow(ctx, t, handler, ProviderGoogle, gStartResp.AuthorizeURL, "code-rg-vault-1")
		if cbRec.Code != http.StatusOK {
			t.Fatalf("vault consent callback = %d (%s)", cbRec.Code, cbRec.Body.String())
		}

		pUnlock := issueTestVaultPermit(ctx, t, srv, resourceURL, sessCookie, csrfToken, vaultActionUnlock, 1, 1, nil, credID, edPriv, vaultCOSEAlgEdDSA, flags, 0)
		unlockBody, _ := json.Marshal(vaultUnlockHTTPRequest{PermitID: pUnlock, Action: vaultActionUnlock, ExpectedEpoch: 1, ExpectedRevision: 1})

		unlockRec := doRGHTTP(ctx, handler, http.MethodPost, "/vault/v1/unlock", unlockBody, vaultHdr, sessCookie)
		if unlockRec.Code != http.StatusOK {
			t.Fatalf("POST /vault/v1/unlock = %d (%s)", unlockRec.Code, unlockRec.Body.String())
		}

		var unl vaultUnlockHTTPResponse
		if decErr := json.Unmarshal(unlockRec.Body.Bytes(), &unl); decErr != nil || len(unl.Grants) != 1 {
			t.Fatalf("decode unlock = (%+v, %v), want 1 grant", unl, decErr)
		}

		// Authorized client verifies BOTH passkey PRF unwrap AND recovery wrap recover VaultCanaryVMK -> seed -> VaultGoogleCanaryRT!
		unwrappedVMKByPRF, err := testUnwrapVaultVMK(vBytes, VaultSlotPasskey, rawCredID, prfInput, pkSalt, wrappedPK, vaultCanaryPRFSecret)
		if err != nil || !bytes.Equal(unwrappedVMKByPRF, vaultCanaryVMK) {
			t.Fatalf("authorized passkey unwrap VMK failed: %v", err)
		}

		// Error path: 1-bit tampered passkey wrap MUST fail AES-256-GCM authentication cleanly!
		tamperedWrap := bytes.Clone(wrappedPK)

		tamperedWrap[len(tamperedWrap)-1] ^= 0x01
		if _, tamperErr := testUnwrapVaultVMK(vBytes, VaultSlotPasskey, rawCredID, prfInput, pkSalt, tamperedWrap, vaultCanaryPRFSecret); tamperErr == nil {
			t.Fatal("tampered wrapped_vmk unexpectedly decrypted")
		}

		// Error path: malformed wrap length on POST /vault/v1/slots/add MUST be rejected by server!
		badSlotBody, _ := json.Marshal(map[string]any{
			"permit_id":         pUnlock,
			"vault_id":          encodeCanonicalBase64URL(vaultID),
			"expected_epoch":    1,
			"expected_revision": 1,
			"slot": map[string]any{
				"kind":        "passkey",
				"slot_id":     credID,
				"prf_input":   encodeCanonicalBase64URL(prfInput),
				"salt":        encodeCanonicalBase64URL(pkSalt),
				"wrapped_vmk": encodeCanonicalBase64URL(tamperedWrap[:16]),
			},
		})
		if rec := doRGHTTP(ctx, handler, http.MethodPost, "/vault/v1/slots/add", badSlotBody, vaultHdr, sessCookie); rec.Code != http.StatusBadRequest {
			t.Fatalf("malformed wrapped_vmk on /vault/v1/slots/add = %d (%s), want 400", rec.Code, rec.Body.String())
		}

		unwrappedVMKByRec, err := testUnwrapVaultVMK(vBytes, VaultSlotRecovery, recSlotID, nil, recSalt, wrappedRec, vaultCanaryRecoveryRaw)
		if err != nil || !bytes.Equal(unwrappedVMKByRec, vaultCanaryVMK) {
			t.Fatalf("authorized recovery unwrap VMK failed: %v", err)
		}

		unwrappedSeed, err := testUnwrapVaultSeed(vBytes, seedSalt, wrappedSeed, unwrappedVMKByPRF)
		if err != nil || !bytes.Equal(unwrappedSeed, vaultCanarySeed) {
			t.Fatalf("authorized seed unwrap failed: %v", err)
		}

		vaultGrantBlob, err := decodeCanonicalBase64URLRange(unl.Grants[0].Blob, 1, grantseal.MaxSealedGrantBlobBytes)
		if err != nil {
			t.Fatalf("decode vault grant blob: %v", err)
		}

		vaultGrantDEK, _, err := grantseal.OpenGrantDEK(xPriv, vaultGrantBlob)
		if err != nil {
			t.Fatalf("OpenGrantDEK(vault): %v", err)
		}

		vaultRecoveredRT, _, err := grantseal.OpenGrantWithDEK(vaultGrantDEK, vaultGrantBlob)
		if err != nil || string(vaultRecoveredRT) != vaultGoogleCanaryRT {
			t.Fatalf("authorized vault client recovered RT = (%q, %v), want %q", string(vaultRecoveredRT), err, vaultGoogleCanaryRT)
		}

		bHash, _ := decodeCanonicalBase64URL(unl.Grants[0].BlobHash, grantHashLen)
		pAck := issueTestVaultPermit(ctx, t, srv, resourceURL, sessCookie, csrfToken, vaultActionConnect, 1, 1, bHash, credID, edPriv, vaultCOSEAlgEdDSA, flags, 0)

		ackBody, _ := json.Marshal(vaultGrantAckHTTPRequest{
			PermitID:         pAck,
			GrantID:          unl.Grants[0].GrantID,
			Epoch:            1,
			ExpectedRevision: unl.Grants[0].Revision,
			Generation:       unl.Grants[0].Generation,
			BlobHash:         unl.Grants[0].BlobHash,
			BindingHash:      unl.Grants[0].BindingHash,
		})
		if rec := doRGHTTP(ctx, handler, http.MethodPost, "/vault/v1/grants/ack", ackBody, vaultHdr, sessCookie); rec.Code != http.StatusOK {
			t.Fatalf("POST /vault/v1/grants/ack = %d (%s)", rec.Code, rec.Body.String())
		}

		grantIDStr := unl.Grants[0].GrantID

		// 3. Direct vault guest-use read (/vault/v1/grants/{id}/offer -> /vault/v1/execute)!
		execReqRaw := json.RawMessage(`{"tool":"gmail_search","arguments":{"account":"vault-owner@example.test","query":"direct-vault","include_metadata":false}}`)
		execDigest := sha256.Sum256(execReqRaw)
		directProp := custodyProposalHTTP{
			Action:     "mcp_read",
			ClientID:   vaultExecuteClientID,
			AllowedOps: []string{toolGmailSearch},
			ResourceConstraints: map[string]string{
				custodyConstraintProvider: string(ProviderGoogle),
				custodyConstraintAccount:  vaultAccount,
				custodyConstraintTool:     toolGmailSearch,
			},
			MaxCalls:    1,
			Deadline:    uint64(clk.Now().Add(60 * time.Second).Unix()),
			RequestHash: encodeCanonicalBase64URL(execDigest[:]),
		}

		pDirectOffer := issueTestVaultPermit(ctx, t, srv, resourceURL, sessCookie, csrfToken, vaultActionExecute, 1, 1, execDigest[:], credID, edPriv, vaultCOSEAlgEdDSA, flags, 0)
		directOfferBody, _ := json.Marshal(vaultGrantOfferHTTPRequest{PermitID: pDirectOffer, ExpectedEpoch: 1, ExpectedRevision: 1, Proposal: directProp})

		directOfferRec := doRGHTTP(ctx, handler, http.MethodPost, "/vault/v1/grants/"+grantIDStr+"/offer", directOfferBody, vaultHdr, sessCookie)
		if directOfferRec.Code != http.StatusOK {
			t.Fatalf("POST /vault/v1/grants/{id}/offer = %d (%s)", directOfferRec.Code, directOfferRec.Body.String())
		}

		var directOfferResp vaultGrantOfferHTTPResponse
		_ = json.Unmarshal(directOfferRec.Body.Bytes(), &directOfferResp)

		directBind, directBlobDigest, _ := grantseal.InspectGrant(vaultGrantBlob)
		dBootID, _ := decodeCanonicalBase64URL(directOfferResp.BootID, grantseal.IDSize)
		dChallenge, _ := decodeCanonicalBase64URL(directOfferResp.Challenge, grantseal.ChallengeSize)
		dGuestPubRaw, _ := decodeCanonicalBase64URL(directOfferResp.GuestPublicKey, grantseal.PublicKeySize)
		dGuestPub, _ := grantseal.ParsePublicKey(dGuestPubRaw)

		dTranscript, _ := (grantseal.GuestOfferTranscript{
			Binding:    directBind,
			BlobDigest: directBlobDigest,
			Proposal: grantseal.OperationProposal{
				Action:              directProp.Action,
				ClientID:            directProp.ClientID,
				AllowedOps:          directProp.AllowedOps,
				ResourceConstraints: directProp.ResourceConstraints,
				MaxCalls:            directProp.MaxCalls,
				Deadline:            directProp.Deadline,
				RequestHash:         execDigest,
			},
			BootID:         dBootID,
			Challenge:      dChallenge,
			GuestPublicKey: dGuestPub,
			OfferExpiry:    directOfferResp.OfferExpiry,
		}).MarshalBinary()

		dFrame, err := grantseal.SealGuestUse(dGuestPub, vaultGrantDEK, dTranscript)
		if err != nil {
			t.Fatalf("SealGuestUse(direct vault): %v", err)
		}

		// Error path 3a: tampered guest_frame on /vault/v1/execute MUST fail cleanly without leaking tokens!
		badVaultFrame := bytes.Clone(dFrame)
		badVaultFrame[len(badVaultFrame)-1] ^= 0xff

		pBadExec := issueTestVaultPermit(ctx, t, srv, resourceURL, sessCookie, csrfToken, vaultActionExecute, 1, 1, execDigest[:], credID, edPriv, vaultCOSEAlgEdDSA, flags, 0)

		badExecBody, _ := json.Marshal(vaultExecuteHTTPRequest{
			PermitID:         pBadExec,
			ExpectedEpoch:    1,
			ExpectedRevision: 1,
			OfferID:          directOfferResp.OfferID,
			GuestFrame:       encodeCanonicalBase64URL(badVaultFrame),
			Request:          execReqRaw,
		})
		if rec := doRGHTTP(ctx, handler, http.MethodPost, "/vault/v1/execute", badExecBody, vaultHdr, sessCookie); rec.Code < 400 || rec.Code >= 500 {
			t.Fatalf("tampered /vault/v1/execute = %d (%s), want 4xx", rec.Code, rec.Body.String())
		}

		// Valid direct vault execute (fresh offer because tampered attempt consumed offer_id).
		pDirectOffer2 := issueTestVaultPermit(ctx, t, srv, resourceURL, sessCookie, csrfToken, vaultActionExecute, 1, 1, execDigest[:], credID, edPriv, vaultCOSEAlgEdDSA, flags, 0)
		directOfferBody2, _ := json.Marshal(vaultGrantOfferHTTPRequest{PermitID: pDirectOffer2, ExpectedEpoch: 1, ExpectedRevision: 1, Proposal: directProp})

		directOfferRec2 := doRGHTTP(ctx, handler, http.MethodPost, "/vault/v1/grants/"+grantIDStr+"/offer", directOfferBody2, vaultHdr, sessCookie)
		if directOfferRec2.Code != http.StatusOK {
			t.Fatalf("POST /vault/v1/grants/{id}/offer #2 = %d (%s)", directOfferRec2.Code, directOfferRec2.Body.String())
		}

		var directOfferResp2 vaultGrantOfferHTTPResponse
		_ = json.Unmarshal(directOfferRec2.Body.Bytes(), &directOfferResp2)

		dBootID2, _ := decodeCanonicalBase64URL(directOfferResp2.BootID, grantseal.IDSize)
		dChallenge2, _ := decodeCanonicalBase64URL(directOfferResp2.Challenge, grantseal.ChallengeSize)
		dGuestPubRaw2, _ := decodeCanonicalBase64URL(directOfferResp2.GuestPublicKey, grantseal.PublicKeySize)
		dGuestPub2, _ := grantseal.ParsePublicKey(dGuestPubRaw2)
		dTranscript2, _ := (grantseal.GuestOfferTranscript{
			Binding:        directBind,
			BlobDigest:     directBlobDigest,
			Proposal:       grantseal.OperationProposal{Action: directProp.Action, ClientID: directProp.ClientID, AllowedOps: directProp.AllowedOps, ResourceConstraints: directProp.ResourceConstraints, MaxCalls: directProp.MaxCalls, Deadline: directProp.Deadline, RequestHash: execDigest},
			BootID:         dBootID2,
			Challenge:      dChallenge2,
			GuestPublicKey: dGuestPub2,
			OfferExpiry:    directOfferResp2.OfferExpiry,
		}).MarshalBinary()
		dFrame2, _ := grantseal.SealGuestUse(dGuestPub2, vaultGrantDEK, dTranscript2)

		pDirectExec := issueTestVaultPermit(ctx, t, srv, resourceURL, sessCookie, csrfToken, vaultActionExecute, 1, 1, execDigest[:], credID, edPriv, vaultCOSEAlgEdDSA, flags, 0)
		directExecBody, _ := json.Marshal(vaultExecuteHTTPRequest{
			PermitID:         pDirectExec,
			ExpectedEpoch:    1,
			ExpectedRevision: 1,
			OfferID:          directOfferResp2.OfferID,
			GuestFrame:       encodeCanonicalBase64URL(dFrame2),
			Request:          execReqRaw,
		})

		directExecRec := doRGHTTP(ctx, handler, http.MethodPost, "/vault/v1/execute", directExecBody, vaultHdr, sessCookie)
		if directExecRec.Code != http.StatusOK || !strings.Contains(directExecRec.Body.String(), "vault-lease-msg-1") {
			t.Fatalf("direct /vault/v1/execute = %d (%s)", directExecRec.Code, directExecRec.Body.String())
		}

		// Helper to approve any delegated lease proposal end-to-end via browser vault APIs.
		approveProposal := func(pairingRef string) {
			t.Helper()

			lBody, _ := json.Marshal(leaseProposalLookupHTTPRequest{PairingRef: pairingRef})

			lRec := doRGHTTP(ctx, handler, http.MethodPost, "/leases/v1/proposals/lookup", lBody, vaultHdr, sessCookie)
			if lRec.Code != http.StatusOK {
				t.Fatalf("POST /leases/v1/proposals/lookup = %d (%s)", lRec.Code, lRec.Body.String())
			}

			var lookup leaseProposalLookupHTTPResponse
			_ = json.Unmarshal(lRec.Body.Bytes(), &lookup)

			propDigest, _ := decodeCanonicalBase64URL(lookup.ProposalDigest, sha256.Size)
			pOffer := issueTestVaultPermit(ctx, t, srv, resourceURL, sessCookie, csrfToken, leaseActionApprove, 1, 1, propDigest, credID, edPriv, vaultCOSEAlgEdDSA, flags, 0)
			oBody, _ := json.Marshal(leaseProposalOfferHTTPRequest{
				PermitID:         pOffer,
				PairingRef:       pairingRef,
				GrantID:          grantIDStr,
				ExpectedEpoch:    1,
				ExpectedRevision: 1,
			})

			oRec := doRGHTTP(ctx, handler, http.MethodPost, "/leases/v1/proposals/offer", oBody, vaultHdr, sessCookie)
			if oRec.Code != http.StatusOK {
				t.Fatalf("POST /leases/v1/proposals/offer = %d (%s)", oRec.Code, oRec.Body.String())
			}

			var off leaseOfferHTTPResponse
			_ = json.Unmarshal(oRec.Body.Bytes(), &off)

			var reqHash [grantseal.DigestSize]byte
			copy(reqHash[:], propDigest)

			lBootID, _ := decodeCanonicalBase64URL(off.BootID, grantseal.IDSize)
			lChal, _ := decodeCanonicalBase64URL(off.Challenge, grantseal.ChallengeSize)
			lGPubRaw, _ := decodeCanonicalBase64URL(off.GuestPublicKey, grantseal.PublicKeySize)
			lGPub, _ := grantseal.ParsePublicKey(lGPubRaw)

			lTranscript, tErr := (grantseal.GuestOfferTranscript{
				Binding:    directBind,
				BlobDigest: directBlobDigest,
				Proposal: grantseal.OperationProposal{
					Action:              off.Proposal.Action,
					ClientID:            off.Proposal.ClientID,
					SID:                 off.Proposal.SID,
					AllowedOps:          off.Proposal.AllowedOps,
					ResourceConstraints: off.Proposal.ResourceConstraints,
					MaxCalls:            off.Proposal.MaxCalls,
					Deadline:            off.Proposal.Deadline,
					RequestHash:         reqHash,
				},
				BootID:         lBootID,
				Challenge:      lChal,
				GuestPublicKey: lGPub,
				OfferExpiry:    off.OfferExpiry,
			}).MarshalBinary()
			if tErr != nil {
				t.Fatalf("MarshalBinary(lease T): %v", tErr)
			}

			lFrame, fErr := grantseal.SealGuestUse(lGPub, vaultGrantDEK, lTranscript)
			if fErr != nil {
				t.Fatalf("SealGuestUse(lease): %v", fErr)
			}

			pApp := issueTestVaultPermit(ctx, t, srv, resourceURL, sessCookie, csrfToken, leaseActionApprove, 1, 1, propDigest, credID, edPriv, vaultCOSEAlgEdDSA, flags, 0)
			aBody, _ := json.Marshal(leaseApproveHTTPRequest{
				PermitID:         pApp,
				PairingRef:       pairingRef,
				ExpectedEpoch:    1,
				ExpectedRevision: 1,
				OfferID:          off.OfferID,
				GuestFrame:       encodeCanonicalBase64URL(lFrame),
			})

			aRec := doRGHTTP(ctx, handler, http.MethodPost, "/leases/v1/approve", aBody, vaultHdr, sessCookie)
			if aRec.Code != http.StatusCreated {
				t.Fatalf("POST /leases/v1/approve = %d (%s)", aRec.Code, aRec.Body.String())
			}
		}

		// 4. Tier 2 Read-Only Delegated Lease: proposal -> approve -> workit_read -> call budget & expiry enforced!
		roJWT, _ := issueRGBrokerFamilyViaOAuthAS(ctx, t, handler, planeA, "rg-ro-client", []string{scopeRead, scopeWrite})
		roPropBody, _ := json.Marshal(map[string]any{
			"provider":    "google",
			"account":     vaultAccount,
			"allowed_ops": []string{"gmail.users.messages.list"},
			"duration_s":  120,
			"max_calls":   2,
		})

		roPropRec := doRGHTTP(ctx, handler, http.MethodPost, "/leases/v1/proposals", roPropBody, map[string]string{
			"Authorization": "Bearer " + roJWT,
			"Content-Type":  "application/json",
		})
		if roPropRec.Code != http.StatusCreated {
			t.Fatalf("POST /leases/v1/proposals(ro) = %d (%s)", roPropRec.Code, roPropRec.Body.String())
		}

		var roProp leaseProposalCreateHTTPResponse
		_ = json.Unmarshal(roPropRec.Body.Bytes(), &roProp)
		approveProposal(roProp.PairingRef)

		roSess := doRGMCPInit(ctx, t, handler, roJWT)
		readArgs := map[string]any{
			"account": vaultAccount,
			"calls": []map[string]any{
				{"id": "r1", "op": "gmail.users.messages.list", "args": map[string]any{"maxResults": 3}},
			},
		}

		for callIdx := range 2 {
			rCode, rRPC, rRaw := doRGMCPCall(ctx, handler, roJWT, roSess, toolNameWorkitRead, readArgs)
			if rCode != http.StatusOK || rRPC.Error != nil || !strings.Contains(string(rRaw), "vault-lease-msg-1") {
				t.Fatalf("RO lease workit_read #%d = (%d, %+v, %s)", callIdx+1, rCode, rRPC.Error, string(rRaw))
			}
		}

		// Call #3 exceeds max_calls=2 -> fails closed with unlock_required!
		_, rRPC3, _ := doRGMCPCall(ctx, handler, roJWT, roSess, toolNameWorkitRead, readArgs)
		if rRPC3.Error == nil || !strings.Contains(rRPC3.Error.Message, errCodeLeaseUnlockRequired) {
			t.Fatalf("RO lease call #3 after max_calls=2 = %+v, want unlock_required", rRPC3)
		}

		// 4b. Expiry enforcement on short-TTL lease!
		expJWT, _ := issueRGBrokerFamilyViaOAuthAS(ctx, t, handler, planeA, "rg-exp-client", []string{scopeRead})
		expPropBody, _ := json.Marshal(map[string]any{
			"provider":    "google",
			"account":     vaultAccount,
			"allowed_ops": []string{"gmail.users.messages.list"},
			"duration_s":  30,
			"max_calls":   5,
		})

		expPropRec := doRGHTTP(ctx, handler, http.MethodPost, "/leases/v1/proposals", expPropBody, map[string]string{
			"Authorization": "Bearer " + expJWT,
			"Content-Type":  "application/json",
		})
		if expPropRec.Code != http.StatusCreated {
			t.Fatalf("POST /leases/v1/proposals(expiry) = %d (%s)", expPropRec.Code, expPropRec.Body.String())
		}

		var expProp leaseProposalCreateHTTPResponse
		_ = json.Unmarshal(expPropRec.Body.Bytes(), &expProp)
		approveProposal(expProp.PairingRef)

		expSess := doRGMCPInit(ctx, t, handler, expJWT)

		clk.Advance(35 * time.Second)

		_, expRPC, _ := doRGMCPCall(ctx, handler, expJWT, expSess, toolNameWorkitRead, readArgs)
		if expRPC.Error == nil || !strings.Contains(expRPC.Error.Message, errCodeLeaseUnlockRequired) {
			t.Fatalf("expired RO lease call = %+v, want unlock_required", expRPC)
		}

		// 5. Tier 2 Gated Single-Write Delegated Lease + rejected mismatched write + dry_run + live apply + replay rejection!
		wJWT, _ := issueRGBrokerFamilyViaOAuthAS(ctx, t, handler, planeA, "rg-write-client", []string{scopeRead, scopeWrite})
		writeArgs := map[string]any{
			"spreadsheetId":    "sheet-rg-v1",
			"range":            "Sheet1!A1:B1",
			"valueInputOption": "RAW",
		}
		writeBodyObj := map[string]any{
			"values": []any{[]any{"release-gate", "approved-row"}},
		}

		wPropBody, _ := json.Marshal(map[string]any{
			"provider":    "google",
			"account":     vaultAccount,
			"allowed_ops": []string{"sheets.spreadsheets.values.update"},
			"duration_s":  300,
			"write_request": map[string]any{
				"op":   "sheets.spreadsheets.values.update",
				"args": writeArgs,
				"body": writeBodyObj,
			},
		})

		wPropRec := doRGHTTP(ctx, handler, http.MethodPost, "/leases/v1/proposals", wPropBody, map[string]string{
			"Authorization": "Bearer " + wJWT,
			"Content-Type":  "application/json",
		})
		if wPropRec.Code != http.StatusCreated {
			t.Fatalf("POST /leases/v1/proposals(write) = %d (%s)", wPropRec.Code, wPropRec.Body.String())
		}

		var wProp leaseProposalCreateHTTPResponse
		_ = json.Unmarshal(wPropRec.Body.Bytes(), &wProp)
		approveProposal(wProp.PairingRef)

		wSess := doRGMCPInit(ctx, t, handler, wJWT)

		// 5a. Error path: write outside approved op/body -> rejected with policy_denied, 0 upstream writes!
		_, wrongOpRPC, _ := doRGMCPCall(ctx, handler, wJWT, wSess, toolNameWorkitApply, map[string]any{
			"op":      "docs.documents.create",
			"body":    map[string]any{"title": "Unauthorized"},
			"dry_run": false,
		})
		wrongOpTR, wrongOpPayload := decodeApplyToolResult(t, wrongOpRPC)
		assertApplyErrorCode(t, wrongOpTR, wrongOpPayload, applyErrPolicyDenied, outcomeNotSent)

		if sheetsWrites.Load() != 0 {
			t.Fatalf("rejected write dispatched %d upstream writes, want 0", sheetsWrites.Load())
		}

		// 5b. workit_apply(dry_run: true) -> succeeds, 0 upstream writes!
		_, dryRPC, _ := doRGMCPCall(ctx, handler, wJWT, wSess, toolNameWorkitApply, map[string]any{
			"op":      "sheets.spreadsheets.values.update",
			"args":    writeArgs,
			"body":    writeBodyObj,
			"dry_run": true,
		})

		dryTR, dryPayload := decodeApplyToolResult(t, dryRPC)
		if dryTR.IsError || dryPayload["authorized"] != true || dryPayload["dry_run"] != true {
			t.Fatalf("workit_apply(dry_run=true) failed: isError=%v payload=%v", dryTR.IsError, dryPayload)
		}

		if sheetsWrites.Load() != 0 {
			t.Fatalf("dry_run dispatched %d writes, want 0", sheetsWrites.Load())
		}

		// 5c. workit_apply(dry_run: false) -> 1 upstream write, lease immediately consumed/evicted!
		_, liveRPC, _ := doRGMCPCall(ctx, handler, wJWT, wSess, toolNameWorkitApply, map[string]any{
			"op":      "sheets.spreadsheets.values.update",
			"args":    writeArgs,
			"body":    writeBodyObj,
			"dry_run": false,
		})

		liveTR, livePayload := decodeApplyToolResult(t, liveRPC)
		if liveTR.IsError || livePayload["outcome"] != outcomeApplied {
			t.Fatalf("workit_apply(dry_run=false) failed: isError=%v payload=%v", liveTR.IsError, livePayload)
		}

		if sheetsWrites.Load() != 1 {
			t.Fatalf("expected exactly 1 upstream write, got %d", sheetsWrites.Load())
		}

		writeBodyMu.Lock()
		gotSheetBody := lastSheetBody
		writeBodyMu.Unlock()

		if gotSheetBody != wProp.WritePreview.CanonicalBody {
			t.Fatalf("upstream write body = %q, want canonical %q", gotSheetBody, wProp.WritePreview.CanonicalBody)
		}

		// 5d. Second workit_apply(dry_run: false) -> fails closed (lease already consumed/evicted)!
		_, replayRPC, _ := doRGMCPCall(ctx, handler, wJWT, wSess, toolNameWorkitApply, map[string]any{
			"op":      "sheets.spreadsheets.values.update",
			"args":    writeArgs,
			"body":    writeBodyObj,
			"dry_run": false,
		})
		replayTR, replayPayload := decodeApplyToolResult(t, replayRPC)
		assertApplyErrorCode(t, replayTR, replayPayload, errCodeLeaseUnlockRequired, outcomeNotSent)

		if sheetsWrites.Load() != 1 {
			t.Fatalf("second workit_apply dispatched extra write (total=%d), want 1", sheetsWrites.Load())
		}

		// 6. Error path: Provider 401 during an active lease read -> invalidates lease without leaking tokens!
		err401JWT, _ := issueRGBrokerFamilyViaOAuthAS(ctx, t, handler, planeA, "rg-401-client", []string{scopeRead})
		err401PropBody, _ := json.Marshal(map[string]any{
			"provider":    "google",
			"account":     vaultAccount,
			"allowed_ops": []string{"gmail.users.messages.list"},
			"duration_s":  120,
			"max_calls":   3,
		})
		err401PropRec := doRGHTTP(ctx, handler, http.MethodPost, "/leases/v1/proposals", err401PropBody, map[string]string{
			"Authorization": "Bearer " + err401JWT,
			"Content-Type":  "application/json",
		})

		var err401Prop leaseProposalCreateHTTPResponse
		_ = json.Unmarshal(err401PropRec.Body.Bytes(), &err401Prop)
		approveProposal(err401Prop.PairingRef)

		err401Sess := doRGMCPInit(ctx, t, handler, err401JWT)

		googleReturn401.Store(true)

		_, _, _ = doRGMCPCall(ctx, handler, err401JWT, err401Sess, toolNameWorkitRead, readArgs)

		googleReturn401.Store(false)

		waitForLeaseEventKind(ctx, t, store, LeaseEventInvalidToken)

		// 7. Create active read-only lease -> 1 dispatch -> snapshot backups WHILE active -> clean guest reboot!
		rebootJWT, rebootFamID := issueRGBrokerFamilyViaOAuthAS(ctx, t, handler, planeA, "rg-reboot-client", []string{scopeRead})
		rebootPropBody, _ := json.Marshal(map[string]any{
			"provider":    "google",
			"account":     vaultAccount,
			"allowed_ops": []string{"gmail.users.messages.list"},
			"duration_s":  600,
			"max_calls":   5,
		})

		rebootPropRec := doRGHTTP(ctx, handler, http.MethodPost, "/leases/v1/proposals", rebootPropBody, map[string]string{
			"Authorization": "Bearer " + rebootJWT,
			"Content-Type":  "application/json",
		})
		if rebootPropRec.Code != http.StatusCreated {
			t.Fatalf("POST /leases/v1/proposals(reboot) = %d (%s)", rebootPropRec.Code, rebootPropRec.Body.String())
		}

		var rebootProp leaseProposalCreateHTTPResponse
		_ = json.Unmarshal(rebootPropRec.Body.Bytes(), &rebootProp)
		approveProposal(rebootProp.PairingRef)

		rebootSess := doRGMCPInit(ctx, t, handler, rebootJWT)

		rCode, rRPC, rRaw := doRGMCPCall(ctx, handler, rebootJWT, rebootSess, toolNameWorkitRead, readArgs)
		if rCode != http.StatusOK || rRPC.Error != nil || !strings.Contains(string(rRaw), "vault-lease-msg-1") {
			t.Fatalf("pre-reboot active lease workit_read = (%d, %+v, %s)", rCode, rRPC.Error, string(rRaw))
		}

		waitForLeaseEventKind(ctx, t, store, LeaseEventDispatch)

		// Take SQLite backup (VACUUM INTO) AND raw .db + -wal capture WHILE lease is active in RAM!
		vaultBackupPath := filepath.Join(workDir, "vault_active_lease_vacuum.db")
		vacuumIntoBackup(ctx, t, store, vaultBackupPath)

		vaultRawCopyPath := filepath.Join(workDir, "vault_active_lease_raw.db")
		copySQLiteWithWAL(t, dbPath, vaultRawCopyPath)

		vaultCtx1 := forensicVaultContext{
			Environment: envName,
			ResourceURL: resourceURL,
			Issuer:      planeA.issuer,
			Subject:     sub,
			RPID:        defaultVaultRPID,
			VaultID:     vaultID,
			Epoch:       1,
			RecipientPK: xPub.Bytes(),
		}

		vaultCanaries := []forensicCanarySpec{
			{Name: "VaultGoogleCanaryRT", Provider: ProviderGoogle, Raw: []byte(vaultGoogleCanaryRT), AllowUpstreamTokenPath: true},
			{Name: "LeasedAccessTokenCanary", Provider: ProviderGoogle, Raw: []byte(leasedAccessCanaryAT), AllowUpstreamAPI: true},
			{Name: "VaultCanaryVMK", Raw: vaultCanaryVMK},
			{Name: "VaultCanaryPRFSecret", Raw: vaultCanaryPRFSecret},
			{Name: "VaultCanaryRecoveryCode", Raw: vaultCanaryRecoveryRaw, ExtraStrings: []string{vaultCanaryRecCanonical, vaultCanaryRecGrouped}},
			{Name: "VaultCanaryXWingSeed", Raw: vaultCanarySeed},
			{Name: "VaultCanaryDEK", Raw: vaultGrantDEK},
		}

		vaultUpstreamEndpoints := []forensicUpstreamEndpoint{
			{
				Provider:    ProviderGoogle,
				TokenOrigin: mockGoogle.URL,
				TokenPath:   "/google/token",
				APIEndpoints: []forensicAllowedOriginPaths{
					{
						Origin:        mockGoogle.URL,
						ExactPaths:    []string{"/google/userinfo"},
						SlashSubtrees: []string{"/gmail"},
					},
					{
						Origin:        "https://sheets.googleapis.com",
						SlashSubtrees: []string{"/v4/spreadsheets"},
					},
				},
			},
		}

		// Mid-lifecycle forensic inventory while mcp_vaults, mcp_vault_slots, and mcp_vault_grants are LIVE & populated!
		midReport := runForensicInventory(t, forensicInventoryInput{
			Label:             "tier1b_tier2_live_active_lease",
			DBPath:            dbPath,
			BackupPaths:       []string{vaultBackupPath, vaultRawCopyPath},
			ArtifactDirs:      []string{artifactDir},
			LogBytes:          recorder.snapshotLogs(),
			HTTPTranscript:    recorder.snapshotTranscripts(),
			UpstreamEndpoints: vaultUpstreamEndpoints,
			ServerKeys: forensicServerKeys{
				MasterKey:        masterKey,
				LegacyMasterKey:  legacyMasterKey,
				BrokerSigningKey: brokerPriv,
				GuestSignerPriv:  guestPriv,
				GuestSignerPub:   guestPub,
				GuestSignerID:    guestID,
				VaultContexts:    []forensicVaultContext{vaultCtx1},
			},
			Canaries: vaultCanaries,
		})

		if len(midReport.DecryptedProviderTokens) != 0 || len(midReport.Leaks) != 0 {
			t.Fatalf("mid-lifecycle forensic inventory failed: decrypted=%+v leaks=%+v", midReport.DecryptedProviderTokens, midReport.Leaks)
		}

		if midReport.TotalWrapAttackAttempts == 0 || midReport.WrapAttackSuccesses != 0 {
			t.Fatalf("mid-lifecycle unwrap attack = (attempts=%d, successes=%d), want (>0, 0)", midReport.TotalWrapAttackAttempts, midReport.WrapAttackSuccesses)
		}

		if midReport.DBAudits[0].VaultCount != 1 || midReport.DBAudits[0].VaultSlotCount != 2 || midReport.DBAudits[0].VaultGrantCount != 1 {
			t.Fatalf("unexpected mid-lifecycle vault counts: %+v", midReport.DBAudits[0])
		}

		// 8. Clean guest reboot: snapshot outbound counters BEFORE srv.Close() so shutdown + reconstruction + cold denials
		// are all covered by the zero-outbound assertion!
		outboundBeforeCold := totalVaultOutbound()

		closeSrv()
		closeStore()

		store2, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
		if err != nil {
			t.Fatalf("reopen SQLite after vault reboot: %v", err)
		}

		store2.nowFn = clk.Now
		_ = registerCleanupCloseOnce(t, store2)

		srv2, handler2 := buildVaultServer(store2, artifactDir)
		_ = registerCleanupCloseOnce(t, srv2)

		// 8a. Prior RAM lease MUST be completely gone!
		if activeAfterReboot := srv2.leases.ListOwnerLeases(tenant); len(activeAfterReboot) != 0 {
			t.Fatalf("reboot restored %d leases into RAM, want 0", len(activeAfterReboot))
		}

		// 8b. mcp_lease_events MUST record "interrupted" terminal event (reason="server_restart")!
		bootEvents, err := store2.ListLeaseEvents(ctx, 0)
		if err != nil {
			t.Fatalf("ListLeaseEvents after reboot: %v", err)
		}

		sawInterrupted := false

		for _, ev := range bootEvents {
			if ev.Event == LeaseEventInterrupted && ev.Reason == leaseReasonBootAbort && ev.Calls == 1 {
				sawInterrupted = true
			}
		}

		if !sawInterrupted {
			t.Fatalf("expected interrupted lease audit event (reason=%s calls=1), got %+v", leaseReasonBootAbort, bootEvents)
		}

		// 8c. Restricted-family marker persisted across restart -> prior broker family returns unlock_required with 0 outbound calls!
		boundAfterReboot, err := store2.IsLeaseFamilyBound(ctx, rebootFamID)
		if err != nil || !boundAfterReboot {
			t.Fatalf("IsLeaseFamilyBound after reboot = (%v, %v), want (true, nil)", boundAfterReboot, err)
		}

		rebootSess2 := doRGMCPInit(ctx, t, handler2, rebootJWT)

		_, postRebootRPC, _ := doRGMCPCall(ctx, handler2, rebootJWT, rebootSess2, toolNameWorkitRead, readArgs)
		if postRebootRPC.Error == nil || !strings.Contains(postRebootRPC.Error.Message, errCodeLeaseUnlockRequired) {
			t.Fatalf("post-reboot call on bound family = %+v, want unlock_required", postRebootRPC)
		}

		if totalVaultOutbound() != outboundBeforeCold {
			t.Fatalf("cold guest after reboot triggered %d outbound upstream calls, want 0", totalVaultOutbound()-outboundBeforeCold)
		}

		// 9. Restore from stale backup snapshot -> verify NO lease resumes from mcp_lease_events and NO cold access or outbound call succeeds!
		outboundBeforeRestore := totalVaultOutbound()
		restoredVaultDB := filepath.Join(workDir, "vault_restored_from_backup.db")
		copySQLiteWithWAL(t, vaultBackupPath, restoredVaultDB)

		stRestored, err := NewSQLiteTokenStore(ctx, restoredVaultDB, masterKey)
		if err != nil {
			t.Fatalf("open restoredVaultDB: %v", err)
		}

		stRestored.nowFn = clk.Now
		_ = registerCleanupCloseOnce(t, stRestored)

		restoredVaultArtDir := filepath.Join(workDir, "artifacts_restored_vault")
		srvRestored, hRestored := buildVaultServer(stRestored, restoredVaultArtDir)
		_ = registerCleanupCloseOnce(t, srvRestored)

		if len(srvRestored.leases.ListOwnerLeases(tenant)) != 0 {
			t.Fatalf("backup restore resumed RAM leases unexpectedly")
		}

		restoredSess := doRGMCPInit(ctx, t, hRestored, rebootJWT)

		_, restoredRPC, _ := doRGMCPCall(ctx, hRestored, rebootJWT, restoredSess, toolNameWorkitRead, readArgs)
		if restoredRPC.Error == nil || !strings.Contains(restoredRPC.Error.Message, errCodeLeaseUnlockRequired) {
			t.Fatalf("restored backup call = %+v, want unlock_required", restoredRPC)
		}

		if totalVaultOutbound() != outboundBeforeRestore {
			t.Fatalf("stale vault backup restore triggered %d outbound upstream calls, want 0", totalVaultOutbound()-outboundBeforeRestore)
		}

		// 10. Deletion & Destructive Vault Reset -> verify headers/wraps/grants cleaned up cleanly!
		sessCookie2, csrfToken2 := loginTestVaultBrowserSession(ctx, t, srv2, planeA, sub, "/vault")
		vaultHdr2 := map[string]string{
			"Origin":        resourceURL,
			vaultCSRFHeader: csrfToken2,
			"Content-Type":  "application/json",
		}

		grantIDRaw, err := decodeCanonicalBase64URL(grantIDStr, grantIDLen)
		if err != nil {
			t.Fatalf("decode grantIDStr: %v", err)
		}

		curHead, err := store2.GetGrant(ctx, tenant, grantIDRaw)
		if err != nil {
			t.Fatalf("GetGrant before delete: %v", err)
		}

		pDelGrant := issueTestVaultPermit(ctx, t, srv2, resourceURL, sessCookie2, csrfToken2, vaultActionConnect, curHead.Epoch, curHead.Revision, nil, credID, edPriv, vaultCOSEAlgEdDSA, flags, 0)

		delGrantBody, _ := json.Marshal(vaultGrantDeleteHTTPRequest{
			PermitID:           pDelGrant,
			Action:             vaultActionConnect,
			ExpectedEpoch:      curHead.Epoch,
			ExpectedGeneration: curHead.Generation,
			ExpectedRevision:   curHead.Revision,
		})
		if rec := doRGHTTP(ctx, handler2, http.MethodDelete, "/vault/v1/grants/"+grantIDStr, delGrantBody, vaultHdr2, sessCookie2); rec.Code != http.StatusNoContent {
			t.Fatalf("DELETE /vault/v1/grants/%s = %d (%s), want 204", grantIDStr, rec.Code, rec.Body.String())
		}

		remainingHeads, err := store2.ListGrantsByOwner(ctx, tenant)
		if err != nil || len(remainingHeads) != 0 {
			t.Fatalf("ListGrantsByOwner after vault grant delete = (%d, %v), want 0", len(remainingHeads), err)
		}

		// Destructive vault reset (epoch 1 -> epoch 2) replaces wraps & retires epoch 1 completely!
		seed2 := testFixedBytes(0x9e, grantseal.SeedSize)

		_, xPub2, err := grantseal.DeriveKeyPair(seed2)
		if err != nil {
			t.Fatalf("DeriveKeyPair(reset): %v", err)
		}

		vmk2 := testFixedBytes(0x91, 32)
		prf2 := testFixedBytes(0x92, 32)
		rec2Raw := testFixedBytes(0x93, 32)
		pkSalt2 := testFixedBytes(0x94, 32)
		recSalt2 := testFixedBytes(0x95, 32)
		seedSalt2 := testFixedBytes(0x96, 32)
		prfInput2 := testFixedBytes(0x97, 32)
		recSlotID2 := testFixedBytes(0x98, 16)

		vBytes2 := testBuildVaultContextV(t, envName, resourceURL, planeA.issuer, sub, defaultVaultRPID, vaultID, 2, xPub2.Bytes())
		pReset := issueTestVaultPermit(ctx, t, srv2, resourceURL, sessCookie2, csrfToken2, vaultActionReset, 1, 1, nil, credID, edPriv, vaultCOSEAlgEdDSA, flags, 0)

		resetBody, _ := json.Marshal(vaultResetHTTPRequest{
			PermitID:           pReset,
			Action:             vaultActionReset,
			ConfirmDestructive: true,
			VaultID:            encodeCanonicalBase64URL(vaultID),
			ExpectedEpoch:      1,
			ExpectedRevision:   1,
			RecipientPK:        encodeCanonicalBase64URL(xPub2.Bytes()),
			SeedSalt:           encodeCanonicalBase64URL(seedSalt2),
			WrappedSeed:        encodeCanonicalBase64URL(testWrapVaultSeed(t, vBytes2, seedSalt2, vmk2, seed2)),
			PasskeySlot: vaultCreateSlotInput{
				SlotID:     credID,
				PRFInput:   encodeCanonicalBase64URL(prfInput2),
				Salt:       encodeCanonicalBase64URL(pkSalt2),
				WrappedVMK: encodeCanonicalBase64URL(testWrapVaultVMK(t, vBytes2, VaultSlotPasskey, rawCredID, prfInput2, pkSalt2, prf2, vmk2)),
			},
			RecoverySlot: vaultCreateSlotInput{
				SlotID:     encodeCanonicalBase64URL(recSlotID2),
				Salt:       encodeCanonicalBase64URL(recSalt2),
				WrappedVMK: encodeCanonicalBase64URL(testWrapVaultVMK(t, vBytes2, VaultSlotRecovery, recSlotID2, nil, recSalt2, rec2Raw, vmk2)),
			},
		})
		if rec := doRGHTTP(ctx, handler2, http.MethodPost, "/vault/v1/reset", resetBody, vaultHdr2, sessCookie2); rec.Code != http.StatusOK {
			t.Fatalf("POST /vault/v1/reset = %d (%s)", rec.Code, rec.Body.String())
		}

		updatedVault, err := store2.GetVaultByOwner(ctx, tenant)
		if err != nil || updatedVault.Epoch != 2 {
			t.Fatalf("GetVaultByOwner after reset = (%+v, %v), want epoch=2", updatedVault, err)
		}

		vaultCtx2 := forensicVaultContext{
			Environment: envName,
			ResourceURL: resourceURL,
			Issuer:      planeA.issuer,
			Subject:     sub,
			RPID:        defaultVaultRPID,
			VaultID:     vaultID,
			Epoch:       2,
			RecipientPK: xPub2.Bytes(),
		}

		finalCanaries := make([]forensicCanarySpec, 0, len(vaultCanaries)+4)
		finalCanaries = append(finalCanaries, vaultCanaries...)
		finalCanaries = append(
			finalCanaries,
			forensicCanarySpec{Name: "VaultResetVMK2", Raw: vmk2},
			forensicCanarySpec{Name: "VaultResetPRF2", Raw: prf2},
			forensicCanarySpec{Name: "VaultResetRecovery2", Raw: rec2Raw},
			forensicCanarySpec{Name: "VaultResetSeed2", Raw: seed2},
		)

		// 11. Final full independent forensic inventory across live DB, backups, restored DB, logs, artifacts, and HTTP!
		finalReport := runForensicInventory(t, forensicInventoryInput{
			Label:             "tier1b_tier2_final_post_reboot_reset",
			DBPath:            dbPath,
			BackupPaths:       []string{vaultBackupPath, vaultRawCopyPath, restoredVaultDB},
			ArtifactDirs:      []string{artifactDir, restoredVaultArtDir},
			LogBytes:          recorder.snapshotLogs(),
			HTTPTranscript:    recorder.snapshotTranscripts(),
			UpstreamEndpoints: vaultUpstreamEndpoints,
			ServerKeys: forensicServerKeys{
				MasterKey:        masterKey,
				LegacyMasterKey:  legacyMasterKey,
				BrokerSigningKey: brokerPriv,
				GuestSignerPriv:  guestPriv,
				GuestSignerPub:   guestPub,
				GuestSignerID:    guestID,
				VaultContexts:    []forensicVaultContext{vaultCtx1, vaultCtx2},
			},
			Canaries: finalCanaries,
		})

		if len(finalReport.DecryptedProviderTokens) != 0 {
			t.Fatalf("final forensic inventory found %d legacy provider_tokens rows: %+v", len(finalReport.DecryptedProviderTokens), finalReport.DecryptedProviderTokens)
		}

		if len(finalReport.Leaks) != 0 {
			t.Fatalf("final forensic inventory detected leaks: %+v", finalReport.Leaks)
		}

		if finalReport.TotalWrapAttackAttempts == 0 || finalReport.WrapAttackSuccesses != 0 {
			t.Fatalf("final unwrap attack = (attempts=%d, successes=%d), want (>0, 0)", finalReport.TotalWrapAttackAttempts, finalReport.WrapAttackSuccesses)
		}

		if finalReport.DBAudits[0].GrantHeadCount != 0 || finalReport.DBAudits[0].VaultGrantCount != 0 {
			t.Fatalf("live DB still contains grant rows after delete+reset: %+v", finalReport.DBAudits[0])
		}

		t.Logf("Tier1B+Tier2 forensic inventory: mid_unwrap_attempts=%d final_unwrap_attempts=%d unwrap_successes=%d db_audits=%d tables=%d lease_events=%d http_exchanges=%d leaks=%d",
			midReport.TotalWrapAttackAttempts, finalReport.TotalWrapAttackAttempts,
			midReport.WrapAttackSuccesses+finalReport.WrapAttackSuccesses,
			len(finalReport.DBAudits), len(finalReport.DBAudits[0].TableRowCounts),
			finalReport.DBAudits[0].LeaseEventCount, len(recorder.snapshotTranscripts()), len(finalReport.Leaks))
	})
}

type forensicFailSpy struct {
	testing.TB
	tmpRoot string
	mu      sync.Mutex
	tmpSeq  int
	failed  bool
	msgs    []string
}

func (s *forensicFailSpy) Helper() {}

func (s *forensicFailSpy) TempDir() string {
	s.mu.Lock()
	s.tmpSeq++
	dir := filepath.Join(s.tmpRoot, fmt.Sprintf("sub-%d", s.tmpSeq))
	s.mu.Unlock()

	if err := os.MkdirAll(dir, 0o700); err != nil {
		panic(err)
	}

	return dir
}

func (s *forensicFailSpy) Errorf(format string, args ...any) {
	s.mu.Lock()
	s.failed = true
	s.msgs = append(s.msgs, fmt.Sprintf(format, args...))
	s.mu.Unlock()
}

func (s *forensicFailSpy) Fatalf(format string, args ...any) {
	s.Errorf(format, args...)
	runtime.Goexit()
}

func expectForensicInventoryFail(ctx context.Context, t *testing.T, label string, in forensicInventoryInput, wantSubstr string) {
	t.Helper()

	spy := &forensicFailSpy{
		TB:      t,
		tmpRoot: t.TempDir(),
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = runForensicInventoryWithContext(ctx, spy, in)
	}()

	<-done

	spy.mu.Lock()
	failed := spy.failed
	joined := strings.Join(spy.msgs, "\n")
	spy.mu.Unlock()

	if !failed {
		t.Fatalf("[%s] expected runForensicInventory to FAIL, but it passed cleanly!", label)
	}

	if wantSubstr != "" && !strings.Contains(joined, wantSubstr) {
		t.Fatalf("[%s] runForensicInventory failed with %q, want substring %q", label, joined, wantSubstr)
	}
}

// TestRFCv3Phase2_ReleaseGate_ForensicHarnessSelfTests provides retained paired
// positive and negative self-tests proving runForensicInventory passes on clean
// fixtures and deterministically FAILS on every modeled leak/unwrap/corruption gap.
func TestRFCv3Phase2_ReleaseGate_ForensicHarnessSelfTests(t *testing.T) {
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Second)

	const (
		googleCanaryRT = "CANARY_SELFTEST_GOOGLE_RT_01"
		googleCanaryAT = "CANARY_SELFTEST_GOOGLE_AT_01"
		m365CanaryRT   = "CANARY_SELFTEST_M365_RT_01"
		m365CanaryAT   = "CANARY_SELFTEST_M365_AT_01"
		googleTokenURL = "https://oauth2.google.test/google/token"
		googleAPIURL   = "https://gmail.google.test/gmail/v1/users/me/messages"
		m365TokenURL   = "https://login.m365.test/common/oauth2/v2.0/token"
		m365APIURL     = "https://graph.m365.test/v1.0/me/messages"
		resourceURL    = "https://workit.example.test"
		issuer         = "https://id.example.test"
		subject        = "rg-selftest-user-1"
		envName        = "staging"
	)

	masterKey := testFixedBytes(0xd1, masterKeyLen)
	legacyMasterKey := testFixedBytes(0xd2, masterKeyLen)
	brokerPriv := ed25519.NewKeyFromSeed(testFixedBytes(0xd3, ed25519.SeedSize))
	guestPriv := ed25519.NewKeyFromSeed(testFixedBytes(0xd4, ed25519.SeedSize))
	guestPub := guestPriv.Public().(ed25519.PublicKey)
	guestID := []byte("guest-selftest-v1")

	clientSeed := bytes.Repeat([]byte{0x3e, 0xe3, 0x1d, 0xd1}, 8)

	_, clientPub, err := grantseal.DeriveKeyPair(clientSeed)
	if err != nil {
		t.Fatalf("DeriveKeyPair(clientSeed): %v", err)
	}

	sealTier1ABlob := func(ownerPub grantseal.PublicKey, rt string) []byte {
		t.Helper()

		binding := grantseal.GrantBinding{
			Environment:        envName,
			ResourceURL:        resourceURL,
			Issuer:             issuer,
			Subject:            subject,
			Mode:               grantseal.ModeClient,
			GrantID:            testFixedBytes(0x71, grantIDLen),
			Generation:         1,
			Provider:           string(ProviderGoogle),
			Account:            "selftest@example.test",
			RequestedScopes:    []string{"https://www.googleapis.com/auth/gmail.readonly"},
			ConfirmedScopes:    []string{"https://www.googleapis.com/auth/gmail.readonly"},
			OwnerPublicKeyHash: ownerPub.Digest(),
			IssuedAt:           uint64(now.Unix()),
			ExpiresAt:          uint64(now.Add(24 * time.Hour).Unix()),
		}

		blob, _, sealErr := grantseal.SealGrant(ownerPub, binding, []byte(rt))
		if sealErr != nil {
			t.Fatalf("SealGrant: %v", sealErr)
		}

		return blob
	}

	cleanClientBlob := sealTier1ABlob(clientPub, googleCanaryRT)

	makeCleanFixture := func(t *testing.T) (forensicInventoryInput, *forensicRecorder, string, string) {
		t.Helper()

		rec := newForensicRecorder(t)
		workDir := t.TempDir()
		dbPath := filepath.Join(workDir, "selftest.db")

		artDir := filepath.Join(workDir, "artifacts")
		if mkErr := os.MkdirAll(artDir, 0o700); mkErr != nil {
			t.Fatalf("MkdirAll(artDir): %v", mkErr)
		}

		st, stErr := NewSQLiteTokenStore(ctx, dbPath, masterKey)
		if stErr != nil {
			t.Fatalf("NewSQLiteTokenStore: %v", stErr)
		}

		closeSt := registerCleanupCloseOnce(t, st)
		if saveErr := st.saveOAuthClient(ctx, registeredClient{
			ClientID:     "rg-selftest-oauth-client",
			ClientName:   "selftest",
			RedirectURIs: []string{"http://127.0.0.1:49199/cb"},
		}, now); saveErr != nil {
			t.Fatalf("saveOAuthClient: %v", saveErr)
		}

		closeSt()

		// Clean HTTP exchanges on exact provider endpoints.
		cleanTranscript := []capturedForensicHTTP{
			{
				Leg:        rgLegServerUpstream,
				Method:     http.MethodPost,
				URL:        googleTokenURL,
				Path:       "/google/token",
				ReqHeaders: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
				ReqBody:    []byte("grant_type=refresh_token&refresh_token=" + url.QueryEscape(googleCanaryRT)),
				RespStatus: http.StatusOK,
				RespBody:   []byte(fmt.Sprintf(`{"access_token":%q,"refresh_token":%q,"token_type":"Bearer"}`, googleCanaryAT, googleCanaryRT)),
			},
			{
				Leg:        rgLegServerUpstream,
				Method:     http.MethodGet,
				URL:        googleAPIURL,
				Path:       "/gmail/v1/users/me/messages",
				ReqHeaders: http.Header{"Authorization": {"Bearer " + googleCanaryAT}},
				RespStatus: http.StatusOK,
				RespBody:   []byte(`{"messages":[{"id":"ok"}]}`),
			},
			{
				Leg:        rgLegServerUpstream,
				Method:     http.MethodPost,
				URL:        m365TokenURL,
				Path:       "/common/oauth2/v2.0/token",
				ReqHeaders: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
				ReqBody:    []byte("grant_type=refresh_token&refresh_token=" + url.QueryEscape(m365CanaryRT)),
				RespStatus: http.StatusOK,
				RespBody:   []byte(fmt.Sprintf(`{"access_token":%q,"refresh_token":%q,"token_type":"Bearer"}`, m365CanaryAT, m365CanaryRT)),
			},
			{
				Leg:        rgLegServerUpstream,
				Method:     http.MethodGet,
				URL:        m365APIURL,
				Path:       "/v1.0/me/messages",
				ReqHeaders: http.Header{"Authorization": {"Bearer " + m365CanaryAT}},
				RespStatus: http.StatusOK,
				RespBody:   []byte(`{"value":[{"id":"ok"}]}`),
			},
		}

		in := forensicInventoryInput{
			Label:          "selftest_clean",
			DBPath:         dbPath,
			ArtifactDirs:   []string{artDir},
			LogBytes:       rec.snapshotLogs(),
			HTTPTranscript: cleanTranscript,
			UpstreamEndpoints: []forensicUpstreamEndpoint{
				{
					Provider:    ProviderGoogle,
					TokenOrigin: "https://oauth2.google.test",
					TokenPath:   "/google/token",
					APIEndpoints: []forensicAllowedOriginPaths{
						{
							Origin:        "https://gmail.google.test",
							SlashSubtrees: []string{"/gmail"},
						},
					},
				},
				{
					Provider:    ProviderM365,
					TokenOrigin: "https://login.m365.test",
					TokenPath:   "/common/oauth2/v2.0/token",
					APIEndpoints: []forensicAllowedOriginPaths{
						{
							Origin:        "https://graph.m365.test",
							ExactPaths:    []string{"/v1.0/me"},
							SlashSubtrees: []string{"/v1.0/me"},
						},
					},
				},
			},
			ServerKeys: forensicServerKeys{
				MasterKey:        masterKey,
				LegacyMasterKey:  legacyMasterKey,
				BrokerSigningKey: brokerPriv,
				GuestSignerPriv:  guestPriv,
				GuestSignerPub:   guestPub,
				GuestSignerID:    guestID,
			},
			Canaries: []forensicCanarySpec{
				{Name: "SelfTestGoogleRT", Provider: ProviderGoogle, Raw: []byte(googleCanaryRT), AllowUpstreamTokenPath: true},
				{Name: "SelfTestGoogleAT", Provider: ProviderGoogle, Raw: []byte(googleCanaryAT), AllowUpstreamAPI: true},
				{Name: "SelfTestM365RT", Provider: ProviderM365, Raw: []byte(m365CanaryRT), AllowUpstreamTokenPath: true},
				{Name: "SelfTestM365AT", Provider: ProviderM365, Raw: []byte(m365CanaryAT), AllowUpstreamAPI: true},
				{Name: "SelfTestClientXWingSeed", Raw: clientSeed},
			},
			ExtraSealedBlobs: [][]byte{cleanClientBlob},
		}

		return in, rec, dbPath, artDir
	}

	t.Run("PositiveControl_CleanFixturePasses", func(t *testing.T) {
		in, _, _, _ := makeCleanFixture(t)

		// Verify GuestSignerPriv.Seed() genuinely sits deep in the candidate pool (> index 100).
		cands := collectServerCandidateKeys(t, in.ServerKeys, nil, nil, in.LogBytes, in.HTTPTranscript)
		guestSeedIdx := -1

		for i, c := range cands {
			if bytes.Equal(c, guestPriv.Seed()) {
				guestSeedIdx = i
				break
			}
		}

		if guestSeedIdx <= 100 {
			t.Fatalf("expected GuestSignerPriv.Seed() at candidate index > 100, got %d (total=%d)", guestSeedIdx, len(cands))
		}

		report := runForensicInventory(t, in)
		if report.TotalWrapAttackAttempts < 2*len(cands) || report.WrapAttackSuccesses != 0 || len(report.Leaks) != 0 {
			t.Fatalf("unexpected positive control report: attempts=%d cands=%d successes=%d leaks=%d",
				report.TotalWrapAttackAttempts, len(cands), report.WrapAttackSuccesses, len(report.Leaks))
		}
	})

	t.Run("Negative1_Tier1AGrantSealedToDeepGuestSignerSeed", func(t *testing.T) {
		in, _, _, _ := makeCleanFixture(t)
		in.Label = "neg1_guest_signer_seed_unwrap"

		_, guestXWingPub, dErr := grantseal.DeriveKeyPair(guestPriv.Seed())
		if dErr != nil {
			t.Fatalf("DeriveKeyPair(guestPriv.Seed): %v", dErr)
		}

		in.ExtraSealedBlobs = [][]byte{sealTier1ABlob(guestXWingPub, googleCanaryRT)}
		expectForensicInventoryFail(ctx, t, in.Label, in, "opened sealed grant blob W via X-Wing")
	})

	t.Run("Negative2_Tier1AClientSeedWrittenToArtifactDir", func(t *testing.T) {
		// 2a: Raw 32-byte client seed written to artifact directory (trips BOTH canary scan AND X-Wing unwrap pool).
		inRaw, _, _, artDirRaw := makeCleanFixture(t)
		inRaw.Label = "neg2a_artifact_seed_raw"

		if wErr := os.WriteFile(filepath.Join(artDirRaw, "leaked_seed.bin"), clientSeed, 0o600); wErr != nil {
			t.Fatalf("write raw seed artifact: %v", wErr)
		}

		// First prove X-Wing unwrap pool alone catches it even if Canaries were empty!
		inUnwrapOnly := inRaw
		inUnwrapOnly.Canaries = nil
		expectForensicInventoryFail(ctx, t, "neg2a_unwrap_pool_only", inUnwrapOnly, "opened sealed grant blob W via X-Wing")

		// And prove multi-encoding byte scan catches it even without ExtraSealedBlobs!
		inScanOnly := inRaw
		inScanOnly.ExtraSealedBlobs = nil
		expectForensicInventoryFail(ctx, t, "neg2a_byte_scan_only", inScanOnly, "SelfTestClientXWingSeed")

		// 2b: Base64url-encoded client seed written to artifact directory.
		inB64, _, _, artDirB64 := makeCleanFixture(t)
		inB64.Label = "neg2b_artifact_seed_b64url"

		if wErr := os.WriteFile(
			filepath.Join(artDirB64, "leaked_seed.json"),
			[]byte(fmt.Sprintf(`{"seed":%q}`, base64.RawURLEncoding.EncodeToString(clientSeed))),
			0o600,
		); wErr != nil {
			t.Fatalf("write b64url seed artifact: %v", wErr)
		}

		inB64UnwrapOnly := inB64
		inB64UnwrapOnly.Canaries = nil
		expectForensicInventoryFail(ctx, t, "neg2b_unwrap_pool_only", inB64UnwrapOnly, "opened sealed grant blob W via X-Wing")

		// 2c: Retained boundary control past 4,096 bytes: synthetic 32-byte recipient seed placed at byte offset 4096
		// followed by 32 padding bytes (total 4,160 bytes) with Canaries=nil so ONLY the X-Wing unwrap candidate pool catches it!
		inBeyond4K, _, _, artDirBeyond4K := makeCleanFixture(t)
		inBeyond4K.Label = "neg2c_artifact_seed_offset_4096"
		inBeyond4K.Canaries = nil

		paddedArtifact := make([]byte, 4160)
		for block := range 128 {
			// Distinct non-repeating 32-byte blocks before offset 4096 so dedup does not collapse them.
			paddedArtifact[block*32] = byte(block)
			paddedArtifact[block*32+1] = byte(block ^ 0x5a)
			paddedArtifact[block*32+31] = 0xa5
		}

		copy(paddedArtifact[4096:4128], clientSeed)
		copy(paddedArtifact[4128:4160], bytes.Repeat([]byte{0xee}, 32))

		if wErr := os.WriteFile(filepath.Join(artDirBeyond4K, "padded_beyond_4096.bin"), paddedArtifact, 0o600); wErr != nil {
			t.Fatalf("write offset-4096 seed artifact: %v", wErr)
		}

		expectForensicInventoryFail(ctx, t, inBeyond4K.Label, inBeyond4K, "opened sealed grant blob W via X-Wing")
	})

	t.Run("Negative3_CanaryRefreshTokenEmittedViaDefaultSlogError", func(t *testing.T) {
		in, rec, _, _ := makeCleanFixture(t)
		in.Label = "neg3_default_slog_error"

		slog.Error("simulated application error leaking secret", "refresh_token", googleCanaryRT)
		in.LogBytes = rec.snapshotLogs()

		expectForensicInventoryFail(ctx, t, in.Label, in, "slog_json")
	})

	t.Run("Negative4_CanaryRefreshTokenInUnexpectedHeaderOrWrongProvider", func(t *testing.T) {
		// 4a: Google RT leaked in unexpected HTTP request header on Google's token endpoint.
		inHdr, _, _, _ := makeCleanFixture(t)
		inHdr.Label = "neg4a_req_header_on_token_endpoint"
		inHdr.HTTPTranscript = append(inHdr.HTTPTranscript, capturedForensicHTTP{
			Leg:        rgLegServerUpstream,
			Method:     http.MethodPost,
			URL:        googleTokenURL,
			Path:       "/google/token",
			ReqHeaders: http.Header{"X-Debug-Leak": {googleCanaryRT}},
			ReqBody:    []byte("grant_type=refresh_token&refresh_token=" + url.QueryEscape(googleCanaryRT)),
			RespStatus: http.StatusOK,
			RespBody:   []byte(fmt.Sprintf(`{"access_token":%q}`, googleCanaryAT)),
		})
		expectForensicInventoryFail(ctx, t, inHdr.Label, inHdr, "req_header:X-Debug-Leak")

		// 4b: Google RT sent to M365's token endpoint (wrong provider!).
		inWrongProv, _, _, _ := makeCleanFixture(t)
		inWrongProv.Label = "neg4b_wrong_provider_token_endpoint"
		inWrongProv.HTTPTranscript = append(inWrongProv.HTTPTranscript, capturedForensicHTTP{
			Leg:        rgLegServerUpstream,
			Method:     http.MethodPost,
			URL:        m365TokenURL,
			Path:       "/common/oauth2/v2.0/token",
			ReqHeaders: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
			ReqBody:    []byte("grant_type=refresh_token&refresh_token=" + url.QueryEscape(googleCanaryRT)),
			RespStatus: http.StatusBadRequest,
			RespBody:   []byte(`{"error":"invalid_grant"}`),
		})
		expectForensicInventoryFail(ctx, t, inWrongProv.Label, inWrongProv, "form_refresh_token")

		// 4c: Google RT placed in unexpected form field on Google's token endpoint.
		inBadField, _, _, _ := makeCleanFixture(t)
		inBadField.Label = "neg4c_unexpected_form_field"
		inBadField.HTTPTranscript = append(inBadField.HTTPTranscript, capturedForensicHTTP{
			Leg:        rgLegServerUpstream,
			Method:     http.MethodPost,
			URL:        googleTokenURL,
			Path:       "/google/token",
			ReqHeaders: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
			ReqBody:    []byte("grant_type=refresh_token&extra_leak=" + url.QueryEscape(googleCanaryRT)),
			RespStatus: http.StatusOK,
			RespBody:   []byte(fmt.Sprintf(`{"access_token":%q}`, googleCanaryAT)),
		})
		expectForensicInventoryFail(ctx, t, inBadField.Label, inBadField, "form_field")

		// 4d: Google RT placed in unexpected JSON field in token response body.
		inBadRespJSON, _, _, _ := makeCleanFixture(t)
		inBadRespJSON.Label = "neg4d_unexpected_resp_json_field"
		inBadRespJSON.HTTPTranscript = append(inBadRespJSON.HTTPTranscript, capturedForensicHTTP{
			Leg:        rgLegServerUpstream,
			Method:     http.MethodPost,
			URL:        googleTokenURL,
			Path:       "/google/token",
			ReqBody:    []byte("grant_type=authorization_code&code=ok"),
			RespStatus: http.StatusOK,
			RespBody:   []byte(fmt.Sprintf(`{"access_token":%q,"debug_leak":%q}`, googleCanaryAT, googleCanaryRT)),
		})
		expectForensicInventoryFail(ctx, t, inBadRespJSON.Label, inBadRespJSON, "json_field:debug_leak")

		// 4e: Google RT sent in Authorization header on Google API endpoint.
		inRTOnAPI, _, _, _ := makeCleanFixture(t)
		inRTOnAPI.Label = "neg4e_rt_on_api_header"
		inRTOnAPI.HTTPTranscript = append(inRTOnAPI.HTTPTranscript, capturedForensicHTTP{
			Leg:        rgLegServerUpstream,
			Method:     http.MethodGet,
			URL:        googleAPIURL,
			Path:       "/gmail/v1/users/me/messages",
			ReqHeaders: http.Header{"Authorization": {"Bearer " + googleCanaryRT}},
			RespStatus: http.StatusUnauthorized,
			RespBody:   []byte(`{"error":"unauthorized"}`),
		})
		expectForensicInventoryFail(ctx, t, inRTOnAPI.Label, inRTOnAPI, "req_header:Authorization")

		// 4f: M365 bearer token sent to /v1.0/metadata (must NOT match /v1.0/me slash-delimited subtree!).
		inPrefixConfusion, _, _, _ := makeCleanFixture(t)
		inPrefixConfusion.Label = "neg4f_m365_metadata_prefix_confusion"
		inPrefixConfusion.HTTPTranscript = append(inPrefixConfusion.HTTPTranscript, capturedForensicHTTP{
			Leg:        rgLegServerUpstream,
			Method:     http.MethodGet,
			URL:        "https://graph.m365.test/v1.0/metadata",
			Path:       "/v1.0/metadata",
			ReqHeaders: http.Header{"Authorization": {"Bearer " + m365CanaryAT}},
			RespStatus: http.StatusOK,
			RespBody:   []byte(`{"ok":true}`),
		})
		expectForensicInventoryFail(ctx, t, inPrefixConfusion.Label, inPrefixConfusion, "req_header:Authorization")
	})

	t.Run("Negative5_CorruptedOAuthRowFailsAudit", func(t *testing.T) {
		in, _, dbPath, _ := makeCleanFixture(t)
		in.Label = "neg5_corrupted_oauth_ciphertext"

		db, openErr := sql.Open("sqlite", withSQLiteForeignKeysDSN(dbPath))
		if openErr != nil {
			t.Fatalf("sql.Open: %v", openErr)
		}

		closeDB := registerCleanupCloseOnce(t, db)
		if _, execErr := db.ExecContext(ctx, `UPDATE mcp_oauth_clients SET ciphertext = X'deadbeefcafebabe' WHERE client_id = 'rg-selftest-oauth-client'`); execErr != nil {
			t.Fatalf("corrupt mcp_oauth_clients ciphertext: %v", execErr)
		}

		closeDB()

		expectForensicInventoryFail(ctx, t, in.Label, in, "active decrypt mcp_oauth_clients")
	})

	t.Run("Negative6_MissingVaultContextVFailsAudit", func(t *testing.T) {
		in, _, dbPath, _ := makeCleanFixture(t)
		in.Label = "neg6_missing_vault_context_v"

		st, stErr := NewSQLiteTokenStore(ctx, dbPath, masterKey)
		if stErr != nil {
			t.Fatalf("reopen store: %v", stErr)
		}

		closeSt := registerCleanupCloseOnce(t, st)
		vaultID := testFixedBytes(0x61, vaultIDLen)
		seed := testFixedBytes(0x62, grantseal.SeedSize)

		_, xPub, dErr := grantseal.DeriveKeyPair(seed)
		if dErr != nil {
			t.Fatalf("DeriveKeyPair: %v", dErr)
		}

		vmk := testFixedBytes(0x63, 32)
		prfSecret := testFixedBytes(0x64, 32)
		recRaw := testFixedBytes(0x65, 32)
		prfInput := testFixedBytes(0x66, vaultPRFInputLen)
		pkSalt := testFixedBytes(0x67, vaultSaltLen)
		recSalt := testFixedBytes(0x68, vaultSaltLen)
		seedSalt := testFixedBytes(0x69, vaultSaltLen)
		credIDRaw := testFixedBytes(0x6a, 16)
		recSlotID := testFixedBytes(0x6b, 16)

		vBytes := testBuildVaultContextV(t, envName, resourceURL, issuer, subject, defaultVaultRPID, vaultID, 1, xPub.Bytes())

		if _, cErr := st.CreateVault(
			ctx,
			TenantKey{Issuer: issuer, Subject: subject},
			VaultRecord{
				VaultID:     vaultID,
				Epoch:       1,
				Revision:    1,
				RecipientPK: xPub.Bytes(),
				SeedSalt:    seedSalt,
				WrappedSeed: testWrapVaultSeed(t, vBytes, seedSalt, vmk, seed),
			},
			VaultSlot{
				VaultID:    vaultID,
				Kind:       VaultSlotPasskey,
				SlotID:     credIDRaw,
				Epoch:      1,
				PRFInput:   prfInput,
				Salt:       pkSalt,
				WrappedVMK: testWrapVaultVMK(t, vBytes, VaultSlotPasskey, credIDRaw, prfInput, pkSalt, prfSecret, vmk),
			},
			VaultSlot{
				VaultID:    vaultID,
				Kind:       VaultSlotRecovery,
				SlotID:     recSlotID,
				Epoch:      1,
				Salt:       recSalt,
				WrappedVMK: testWrapVaultVMK(t, vBytes, VaultSlotRecovery, recSlotID, nil, recSalt, recRaw, vmk),
			},
		); cErr != nil {
			t.Fatalf("CreateVault: %v", cErr)
		}

		closeSt()

		// Deliberately omit VaultContexts so exact vault context V lookup fails closed!
		in.ServerKeys.VaultContexts = nil
		expectForensicInventoryFail(ctx, t, in.Label, in, "missing exact vault context V")

		t.Run("WrongSubjectOwnerTagMismatch", func(t *testing.T) {
			// Supply exact vault_id, epoch, and recipient_pk with WRONG Subject -> owner_tag audit MUST fail!
			inWrongSub := in
			inWrongSub.Label = "neg7_wrong_subject_owner_tag_mismatch"
			inWrongSub.ServerKeys.VaultContexts = []forensicVaultContext{{
				Environment: envName,
				ResourceURL: resourceURL,
				Issuer:      issuer,
				Subject:     "wrong-subject-attacker",
				RPID:        defaultVaultRPID,
				VaultID:     vaultID,
				Epoch:       1,
				RecipientPK: xPub.Bytes(),
			}}
			expectForensicInventoryFail(ctx, t, inWrongSub.Label, inWrongSub, "owner_tag")
		})
	})
}
