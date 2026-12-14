package mcp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"google.golang.org/api/gmail/v1"
)

func TestGmailDecode_ExactCapAndCapPlusOneAndMultipartBudget(t *testing.T) {
	t.Parallel()

	// Exact cap (524,288 bytes ending in END) must NOT truncate or drop END.
	exactBody := strings.Repeat("a", maxDecodedBodyBytes-3) + "END"
	rawExact := "From: sender@example.com\r\nSubject: Exact\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + exactBody

	// Astra 6.3 reproduction: 524,291 bytes ending in END (cap + 3) and 524,289 bytes (cap + 1).
	overBody := strings.Repeat("a", maxDecodedBodyBytes) + "END"
	rawOver := "From: sender@example.com\r\nSubject: Over\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + overBody

	capPlusOneBody := strings.Repeat("b", maxDecodedBodyBytes) + "!"
	rawCapPlusOne := "From: sender@example.com\r\nSubject: CapPlusOne\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + capPlusOneBody

	// Multipart total exceeding shared budget across two parts (each under cap, sum > cap).
	partA := strings.Repeat("x", 300*1024)
	partB := strings.Repeat("y", 300*1024)
	rawMultipartOver := strings.Join([]string{
		"From: sender@example.com",
		"Subject: Multipart Over",
		`Content-Type: multipart/alternative; boundary="bnd-over"`,
		"",
		"--bnd-over",
		"Content-Type: text/plain; charset=utf-8",
		"",
		partA,
		"--bnd-over",
		"Content-Type: text/html; charset=utf-8",
		"",
		partB,
		"--bnd-over--",
		"",
	}, "\r\n")

	// Base64 transfer-encoded body exceeding cap must signal truncation cleanly without corrupted fallback.
	rawB64Over := strings.Join([]string{
		"From: sender@example.com",
		"Subject: Base64 Over",
		"Content-Type: text/plain; charset=utf-8",
		"Content-Transfer-Encoding: base64",
		"",
		base64.StdEncoding.EncodeToString([]byte(strings.Repeat("Z", maxDecodedBodyBytes+50))),
	}, "\r\n")

	// ISO-8859-1 bodies for workit_read: each 0xE9 byte expands to 2 UTF-8 bytes ("é"),
	// so the JSON response fits comfortably under the 512 KiB HTTP cap while decoded UTF-8
	// hits exact cap (524,288 bytes), cap+1 (524,289 bytes), and multipart shared budget.
	isoExactBytes := bytes.Repeat([]byte{0xE9}, maxDecodedBodyBytes/2)                   // 262,144 ISO bytes -> 524,288 UTF-8 bytes
	isoCapPlusOneBytes := append(bytes.Repeat([]byte{0xE9}, maxDecodedBodyBytes/2), 'E') // -> 524,289 UTF-8 bytes
	isoPartHalf := bytes.Repeat([]byte{0xE9}, (maxDecodedBodyBytes/4)+16)                // each ~262,176 UTF-8 bytes; 2 parts > 524,288

	// Oversized HTTP JSON response (> maxGmailGetHTTPBytes = 1 MiB) for gmail_get transport bound check.
	hugeRawJSON := `{"id":"m-huge","threadId":"t-huge","raw":"` + strings.Repeat("A", maxGmailGetHTTPBytes+4096) + `"}`

	h := newCatalogTestHarness(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 3600})
		case "/gmail/v1/users/me/messages/m-exact", "/users/me/messages/m-exact":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "m-exact",
				"threadId": "t-1",
				"raw":      base64.RawURLEncoding.EncodeToString([]byte(rawExact)),
			})
		case "/gmail/v1/users/me/messages/m-over", "/users/me/messages/m-over":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "m-over",
				"threadId": "t-2",
				"raw":      base64.RawURLEncoding.EncodeToString([]byte(rawOver)),
			})
		case "/gmail/v1/users/me/messages/m-cap-plus-1", "/users/me/messages/m-cap-plus-1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "m-cap-plus-1",
				"threadId": "t-3",
				"raw":      base64.RawURLEncoding.EncodeToString([]byte(rawCapPlusOne)),
			})
		case "/gmail/v1/users/me/messages/m-mp-over", "/users/me/messages/m-mp-over":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "m-mp-over",
				"threadId": "t-4",
				"raw":      base64.RawURLEncoding.EncodeToString([]byte(rawMultipartOver)),
			})
		case "/gmail/v1/users/me/messages/m-b64-over", "/users/me/messages/m-b64-over":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "m-b64-over",
				"threadId": "t-5",
				"raw":      base64.RawURLEncoding.EncodeToString([]byte(rawB64Over)),
			})
		case "/gmail/v1/users/me/messages/m-huge", "/users/me/messages/m-huge":
			_, _ = w.Write([]byte(hugeRawJSON))
		case "/gmail/v1/users/me/messages/m-iso-exact", "/users/me/messages/m-iso-exact":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "m-iso-exact",
				"threadId": "t-6",
				"payload": map[string]any{
					"mimeType": "text/plain",
					"headers": []map[string]any{
						{"name": "Content-Type", "value": "text/plain; charset=ISO-8859-1"},
					},
					"body": map[string]any{"data": base64.RawURLEncoding.EncodeToString(isoExactBytes)},
				},
			})
		case "/gmail/v1/users/me/messages/m-iso-over", "/users/me/messages/m-iso-over":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "m-iso-over",
				"threadId": "t-7",
				"payload": map[string]any{
					"mimeType": "text/plain",
					"headers": []map[string]any{
						{"name": "Content-Type", "value": "text/plain; charset=ISO-8859-1"},
					},
					"body": map[string]any{"data": base64.RawURLEncoding.EncodeToString(isoCapPlusOneBytes)},
				},
			})
		case "/gmail/v1/users/me/messages/m-iso-mp-over", "/users/me/messages/m-iso-mp-over":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "m-iso-mp-over",
				"threadId": "t-8",
				"payload": map[string]any{
					"mimeType": "multipart/alternative",
					"parts": []map[string]any{
						{
							"partId":   "0",
							"mimeType": "text/plain",
							"headers":  []map[string]any{{"name": "Content-Type", "value": "text/plain; charset=ISO-8859-1"}},
							"body":     map[string]any{"data": base64.RawURLEncoding.EncodeToString(isoPartHalf)},
						},
						{
							"partId":   "1",
							"mimeType": "text/html",
							"headers":  []map[string]any{{"name": "Content-Type", "value": "text/html; charset=ISO-8859-1"}},
							"body":     map[string]any{"data": base64.RawURLEncoding.EncodeToString(isoPartHalf)},
						},
					},
				},
			})
		case "/gmail/v1/users/me/threads/thr-over":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "thr-over",
				"messages": []map[string]any{
					{
						"id":       "tm-1",
						"threadId": "thr-over",
						"payload": map[string]any{
							"mimeType": "text/plain",
							"headers":  []map[string]any{{"name": "Content-Type", "value": "text/plain; charset=ISO-8859-1"}},
							"body":     map[string]any{"data": base64.RawURLEncoding.EncodeToString(isoPartHalf)},
						},
					},
					{
						"id":       "tm-2",
						"threadId": "thr-over",
						"payload": map[string]any{
							"mimeType": "text/plain",
							"headers":  []map[string]any{{"name": "Content-Type", "value": "text/plain; charset=ISO-8859-1"}},
							"body":     map[string]any{"data": base64.RawURLEncoding.EncodeToString(isoPartHalf)},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	})

	h.seedGoogle(t, "alice", "alice@example.com", []string{"https://www.googleapis.com/auth/gmail.readonly"})
	tok := mintTestDirectToken(t, h.priv, "alice", DefaultResourceURL, "workit:read")
	sess := initializeTestSession(t, h.srv, tok)

	// 1. gmail_get(format=raw) exact cap: full body with trailing END, truncated absent.
	gmExact := decodeStructuredResult(t, callMCPTool(t, h.srv, tok, sess, "gmail_get", map[string]any{
		"message_id": "m-exact",
		"format":     "raw",
	}))
	if got := gmExact["body_text"].(string); len(got) != maxDecodedBodyBytes || !strings.HasSuffix(got, "END") {
		t.Fatalf("gmail_get exact cap len=%d hasEND=%v", len(got), strings.HasSuffix(got, "END"))
	}

	if _, hasTrunc := gmExact["truncated"]; hasTrunc {
		t.Fatalf("gmail_get exact cap must not set truncated: %+v", gmExact["truncated"])
	}

	// 2. gmail_get(format=raw) 524,291 bytes ending in END (Astra 6.3 repro) and cap+1:
	// MUST explicitly signal truncated=true and attach artifact_ref.
	for _, msgID := range []string{"m-over", "m-cap-plus-1", "m-mp-over", "m-b64-over"} {
		gmOver := decodeStructuredResult(t, callMCPTool(t, h.srv, tok, sess, "gmail_get", map[string]any{
			"message_id": msgID,
			"format":     "raw",
		}))
		if gmOver["truncated"] != true {
			t.Fatalf("gmail_get(%s) expected truncated=true, got %+v", msgID, gmOver["truncated"])
		}

		ref, ok := gmOver["artifact_ref"].(map[string]any)
		if !ok || ref["schema"] != artifactRefSchema || len(ref["sha256"].(string)) != 64 {
			t.Fatalf("gmail_get(%s) expected valid artifact_ref, got %+v", msgID, gmOver["artifact_ref"])
		}

		totalLen := len(gmOver["body_text"].(string)) + len(gmOver["body_html"].(string))
		if totalLen > maxDecodedBodyBytes {
			t.Fatalf("gmail_get(%s) decoded body len=%d exceeded cap %d", msgID, totalLen, maxDecodedBodyBytes)
		}
	}

	// 3. gmail_get huge HTTP response (> 1 MiB) bounded BEFORE SDK JSON decode.
	gmHuge := decodeStructuredResult(t, callMCPTool(t, h.srv, tok, sess, "gmail_get", map[string]any{
		"message_id": "m-huge",
		"format":     "raw",
	}))
	if gmHuge["truncated"] != true {
		t.Fatalf("gmail_get(m-huge) expected truncated=true, got %+v", gmHuge)
	}

	hugeRef := gmHuge["artifact_ref"].(map[string]any)
	if int(hugeRef["size_bytes_read"].(float64)) != maxGmailGetHTTPBytes+1 || int(hugeRef["exceeded_cap_bytes"].(float64)) != maxGmailGetHTTPBytes {
		t.Fatalf("gmail_get(m-huge) unexpected artifact_ref: %+v", hugeRef)
	}

	// 4. workit_read exact cap, cap+1, multipart shared budget, and thread shared budget propagation.
	env := decodeReadEnvelope(t, callMCPTool(t, h.srv, tok, sess, "workit_read", map[string]any{
		"calls": []map[string]any{
			{"id": "iso-exact", "op": "gmail.users.messages.get", "args": map[string]any{"id": "m-iso-exact", "format": "full"}},
			{"id": "iso-over", "op": "gmail.users.messages.get", "args": map[string]any{"id": "m-iso-over", "format": "full"}},
			{"id": "iso-mp-over", "op": "gmail.users.messages.get", "args": map[string]any{"id": "m-iso-mp-over", "format": "full"}},
			{"id": "thr-over", "op": "gmail.users.threads.get", "args": map[string]any{"id": "thr-over", "format": "full"}},
		},
	}))

	// iso-exact: complete=true, truncated=false, exact 524,288 UTF-8 bytes.
	if !env.Results[0].Complete || env.Results[0].Truncated || env.Results[0].ArtifactRef != nil {
		t.Fatalf("workit_read(iso-exact) expected complete without truncation, got %+v", env.Results[0])
	}

	exactDec := env.Results[0].Decoded.(map[string]any)
	if len(exactDec["text_plain"].(string)) != maxDecodedBodyBytes {
		t.Fatalf("workit_read(iso-exact) decoded len=%d, want %d", len(exactDec["text_plain"].(string)), maxDecodedBodyBytes)
	}

	// iso-over (cap+1), iso-mp-over (multipart shared budget), and thr-over (thread shared budget):
	// all MUST propagate truncated=true, complete=false, artifact_ref!=nil.
	for _, idx := range []int{1, 2, 3} {
		res := env.Results[idx]
		if !res.Truncated || res.Complete || res.ArtifactRef == nil {
			t.Fatalf("workit_read(%s) expected truncated=true, complete=false, artifact_ref!=nil, got %+v", res.ID, res)
		}

		if res.ArtifactRef.Schema != artifactRefSchema || len(res.ArtifactRef.SHA256) != 64 || res.ArtifactRef.ExceededCapBytes != maxDecodedBodyBytes {
			t.Fatalf("workit_read(%s) unexpected artifact_ref: %+v", res.ID, res.ArtifactRef)
		}

		decMap := res.Decoded.(map[string]any)
		if decMap["truncated"] != true {
			t.Fatalf("workit_read(%s) expected decoded.truncated=true, got %+v", res.ID, decMap["truncated"])
		}
	}
}

func TestGmailDecode_NonUTF8CharsetsAndUnsupportedWarning(t *testing.T) {
	t.Parallel()

	// ISO-8859-1 quoted-printable: "> caf=E9" -> exact "> café" (Astra 6.3 repro).
	rawISOQP := strings.Join([]string{
		"From: alice@example.com",
		"Subject: Coffee",
		"Content-Type: text/plain; charset=ISO-8859-1",
		"Content-Transfer-Encoding: quoted-printable",
		"",
		"Reply line",
		"> caf=E9",
	}, "\r\n")

	// Windows-1252 raw bytes: Euro (0x80), smart quotes (0x93/0x94), en-dash (0x96), e-acute (0xE9).
	win1252Bytes := []byte{'>', ' ', 0x93, 'c', 'a', 'f', 0xE9, 0x94, ' ', 0x80, '5', 0x96, '6'}
	wantWin1252 := "> \u201ccaf\u00e9\u201d \u20ac5\u20136"

	rawWin1252 := strings.Join([]string{
		"From: billing@example.com",
		"Subject: Pricing",
		"Content-Type: text/plain; charset=windows-1252",
		"Content-Transfer-Encoding: base64",
		"",
		base64.StdEncoding.EncodeToString(win1252Bytes),
	}, "\r\n")

	// Unsupported charset must emit an explicit warning.
	rawUnsupported := strings.Join([]string{
		"From: legacy@example.com",
		"Subject: Unknown Charset",
		"Content-Type: text/plain; charset=x-unknown-999",
		"Content-Transfer-Encoding: quoted-printable",
		"",
		"> caf=E9",
	}, "\r\n")

	h := newCatalogTestHarness(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 3600})
		case "/gmail/v1/users/me/messages/m-iso-raw", "/users/me/messages/m-iso-raw":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "m-iso-raw",
				"threadId": "t-1",
				"raw":      base64.RawURLEncoding.EncodeToString([]byte(rawISOQP)),
			})
		case "/gmail/v1/users/me/messages/m-win-raw", "/users/me/messages/m-win-raw":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "m-win-raw",
				"threadId": "t-2",
				"raw":      base64.RawURLEncoding.EncodeToString([]byte(rawWin1252)),
			})
		case "/gmail/v1/users/me/messages/m-win-full", "/users/me/messages/m-win-full":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "m-win-full",
				"threadId": "t-3",
				"payload": map[string]any{
					"partId":   "0",
					"mimeType": "text/plain",
					"headers": []map[string]any{
						{"name": "Content-Type", "value": "text/plain; charset=windows-1252"},
					},
					"body": map[string]any{"data": base64.RawURLEncoding.EncodeToString(win1252Bytes)},
				},
			})
		case "/gmail/v1/users/me/messages/m-bad-cs", "/users/me/messages/m-bad-cs":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "m-bad-cs",
				"threadId": "t-4",
				"raw":      base64.RawURLEncoding.EncodeToString([]byte(rawUnsupported)),
			})
		default:
			http.NotFound(w, r)
		}
	})

	h.seedGoogle(t, "alice", "alice@example.com", []string{"https://www.googleapis.com/auth/gmail.readonly"})
	tok := mintTestDirectToken(t, h.priv, "alice", DefaultResourceURL, "workit:read")
	sess := initializeTestSession(t, h.srv, tok)

	// 1. gmail_get: ISO-8859-1 QP, Windows-1252 (raw & full), and unsupported charset warning.
	gmISO := decodeStructuredResult(t, callMCPTool(t, h.srv, tok, sess, "gmail_get", map[string]any{
		"message_id": "m-iso-raw",
		"format":     "raw",
	}))
	if got := gmISO["body_text"].(string); !strings.Contains(got, "> caf\u00e9") || strings.Contains(got, "\uFFFD") {
		t.Fatalf("gmail_get ISO-8859-1 QP mismatch: %q", got)
	}

	gmWinRaw := decodeStructuredResult(t, callMCPTool(t, h.srv, tok, sess, "gmail_get", map[string]any{
		"message_id": "m-win-raw",
		"format":     "raw",
	}))
	if got := gmWinRaw["body_text"].(string); got != wantWin1252 {
		t.Fatalf("gmail_get Windows-1252 raw got %q, want %q", got, wantWin1252)
	}

	gmWinFull := decodeStructuredResult(t, callMCPTool(t, h.srv, tok, sess, "gmail_get", map[string]any{
		"message_id": "m-win-full",
		"format":     "full",
	}))
	if got := gmWinFull["body_text"].(string); got != wantWin1252 {
		t.Fatalf("gmail_get Windows-1252 full got %q, want %q", got, wantWin1252)
	}

	gmBadCS := decodeStructuredResult(t, callMCPTool(t, h.srv, tok, sess, "gmail_get", map[string]any{
		"message_id": "m-bad-cs",
		"format":     "raw",
	}))

	warnings, ok := gmBadCS["warnings"].([]any)
	if !ok || len(warnings) == 0 || !strings.Contains(warnings[0].(string), `unsupported charset "x-unknown-999"`) {
		t.Fatalf("gmail_get unsupported charset expected explicit warning, got %+v", gmBadCS["warnings"])
	}

	// 2. workit_read: ISO-8859-1 QP, Windows-1252 (raw & full), and unsupported charset warning.
	env := decodeReadEnvelope(t, callMCPTool(t, h.srv, tok, sess, "workit_read", map[string]any{
		"calls": []map[string]any{
			{"id": "iso", "op": "gmail.users.messages.get", "args": map[string]any{"id": "m-iso-raw", "format": "raw"}},
			{"id": "win-raw", "op": "gmail.users.messages.get", "args": map[string]any{"id": "m-win-raw", "format": "raw"}},
			{"id": "win-full", "op": "gmail.users.messages.get", "args": map[string]any{"id": "m-win-full", "format": "full"}},
			{"id": "bad-cs", "op": "gmail.users.messages.get", "args": map[string]any{"id": "m-bad-cs", "format": "raw"}},
		},
	}))

	isoPlain := env.Results[0].Decoded.(map[string]any)["text_plain"].(string)
	if !strings.Contains(isoPlain, "> caf\u00e9") || strings.Contains(isoPlain, "\uFFFD") {
		t.Fatalf("workit_read ISO-8859-1 QP mismatch: %q", isoPlain)
	}

	if got := env.Results[1].Decoded.(map[string]any)["text_plain"].(string); got != wantWin1252 {
		t.Fatalf("workit_read Windows-1252 raw got %q, want %q", got, wantWin1252)
	}

	if got := env.Results[2].Decoded.(map[string]any)["text_plain"].(string); got != wantWin1252 {
		t.Fatalf("workit_read Windows-1252 full got %q, want %q", got, wantWin1252)
	}

	badCSWarns, ok := env.Results[3].Decoded.(map[string]any)["warnings"].([]any)
	if !ok || len(badCSWarns) == 0 || !strings.Contains(badCSWarns[0].(string), `unsupported charset "x-unknown-999"`) {
		t.Fatalf("workit_read unsupported charset expected explicit warning, got %+v", env.Results[3].Decoded)
	}
}

func TestGmailDecode_InlineForwardedRFC822AndDepthCap(t *testing.T) {
	t.Parallel()

	forwardedRFC822 := strings.Join([]string{
		"From: carol@example.com",
		"Date: Thu, 10 Dec 2026 10:00:00 +0000",
		"Subject: =?ISO-8859-1?Q?Caf=E9_Approval?=",
		"Content-Type: text/plain; charset=ISO-8859-1",
		"Content-Transfer-Encoding: quoted-printable",
		"",
		"> caf=E9",
		"Approved for Q4.",
	}, "\r\n")

	attachedRFC822 := strings.Join([]string{
		"From: archive@example.com",
		"Subject: Do Not Inline",
		"Content-Type: text/plain; charset=utf-8",
		"",
		"SECRET_ATTACHED_EML_BODY",
	}, "\r\n")

	rawMultipart := strings.Join([]string{
		"From: bob@example.com",
		"Subject: Fwd: Approval",
		`Content-Type: multipart/mixed; boundary="outer-bnd"`,
		"",
		"--outer-bnd",
		"Content-Type: text/plain; charset=utf-8",
		"",
		"See forwarded email below.",
		"--outer-bnd",
		"Content-Type: message/rfc822",
		"",
		forwardedRFC822,
		"--outer-bnd",
		"Content-Type: message/rfc822",
		`Content-Disposition: attachment; filename="archived.eml"`,
		"",
		attachedRFC822,
		"--outer-bnd",
		"Content-Type: application/pdf",
		`Content-Disposition: attachment; filename="receipt.pdf"`,
		"",
		"%PDF-1.4",
		"--outer-bnd--",
		"",
	}, "\r\n")

	// Build a deeply nested (> maxMIMEDepth) message/rfc822 to verify strict recursion cap.
	deepNested := "From: leaf@example.com\r\nSubject: Leaf\r\nContent-Type: text/plain\r\n\r\nleaf body"
	for range maxMIMEDepth + 2 {
		deepNested = "From: hop@example.com\r\nSubject: Hop\r\nContent-Type: message/rfc822\r\n\r\n" + deepNested
	}

	h := newCatalogTestHarness(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 3600})
		case "/gmail/v1/users/me/messages/m-fwd-raw", "/users/me/messages/m-fwd-raw":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "m-fwd-raw",
				"threadId": "t-fwd-1",
				"raw":      base64.RawURLEncoding.EncodeToString([]byte(rawMultipart)),
			})
		case "/gmail/v1/users/me/messages/m-fwd-full", "/users/me/messages/m-fwd-full":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "m-fwd-full",
				"threadId": "t-fwd-2",
				"payload": map[string]any{
					"mimeType": "multipart/mixed",
					"headers":  []map[string]any{{"name": "Subject", "value": "Fwd: Approval"}},
					"parts": []map[string]any{
						{
							"partId":   "0",
							"mimeType": "text/plain",
							"body":     map[string]any{"data": base64.RawURLEncoding.EncodeToString([]byte("See forwarded email below."))},
						},
						{
							"partId":   "1",
							"mimeType": "message/rfc822",
							"body":     map[string]any{"data": base64.RawURLEncoding.EncodeToString([]byte(forwardedRFC822))},
						},
						{
							"partId":   "2",
							"mimeType": "message/rfc822",
							"filename": "archived.eml",
							"body":     map[string]any{"attachmentId": "att-eml", "size": 96},
						},
						{
							"partId":   "3",
							"mimeType": "application/pdf",
							"filename": "receipt.pdf",
							"body":     map[string]any{"attachmentId": "att-pdf", "size": 1024},
						},
					},
				},
			})
		case "/gmail/v1/users/me/messages/m-fwd-parts", "/users/me/messages/m-fwd-parts":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "m-fwd-parts",
				"threadId": "t-fwd-3",
				"payload": map[string]any{
					"mimeType": "multipart/mixed",
					"headers":  []map[string]any{{"name": "Subject", "value": "Fwd: Approval"}},
					"parts": []map[string]any{
						{
							"partId":   "0",
							"mimeType": "text/plain",
							"body":     map[string]any{"data": base64.RawURLEncoding.EncodeToString([]byte("See forwarded email below."))},
						},
						{
							"partId":   "1",
							"mimeType": "message/rfc822",
							"headers":  []map[string]any{{"name": "Content-Type", "value": "message/rfc822"}},
							"parts": []map[string]any{
								{
									"partId":   "1.0",
									"mimeType": "text/plain",
									"headers": []map[string]any{
										{"name": "From", "value": "carol@example.com"},
										{"name": "Date", "value": "Thu, 10 Dec 2026 10:00:00 +0000"},
										{"name": "Subject", "value": "=?ISO-8859-1?Q?Caf=E9_Approval?="},
										{"name": "Content-Type", "value": "text/plain; charset=ISO-8859-1"},
									},
									"body": map[string]any{"data": base64.RawURLEncoding.EncodeToString([]byte{'>', ' ', 'c', 'a', 'f', 0xE9, '\n', 'A', 'p', 'p', 'r', 'o', 'v', 'e', 'd', ' ', 'f', 'o', 'r', ' ', 'Q', '4', '.'})},
								},
							},
						},
						{
							"partId":   "2",
							"mimeType": "message/rfc822",
							"filename": "archived.eml",
							"body":     map[string]any{"attachmentId": "att-eml", "size": 96},
						},
						{
							"partId":   "3",
							"mimeType": "application/pdf",
							"filename": "receipt.pdf",
							"body":     map[string]any{"attachmentId": "att-pdf", "size": 1024},
						},
					},
				},
			})
		case "/gmail/v1/users/me/messages/m-deep", "/users/me/messages/m-deep":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "m-deep",
				"threadId": "t-deep",
				"raw":      base64.RawURLEncoding.EncodeToString([]byte(deepNested)),
			})
		default:
			http.NotFound(w, r)
		}
	})

	h.seedGoogle(t, "alice", "alice@example.com", []string{"https://www.googleapis.com/auth/gmail.readonly"})
	tok := mintTestDirectToken(t, h.priv, "alice", DefaultResourceURL, "workit:read")
	sess := initializeTestSession(t, h.srv, tok)

	verifyForwarded := func(label, bodyText string, atts []any) {
		t.Helper()

		for _, want := range []string{
			"See forwarded email below.",
			"From: carol@example.com",
			"Subject: Caf\u00e9 Approval",
			"> caf\u00e9",
			"Approved for Q4.",
		} {
			if !strings.Contains(bodyText, want) {
				t.Fatalf("%s body_text missing %q:\n%s", label, want, bodyText)
			}
		}

		if strings.Contains(bodyText, "SECRET_ATTACHED_EML_BODY") {
			t.Fatalf("%s must not inline named message/rfc822 attachment: %s", label, bodyText)
		}

		if len(atts) != 2 {
			t.Fatalf("%s expected 2 attachments (archived.eml + receipt.pdf), got %+v", label, atts)
		}

		names := map[string]bool{}
		for _, a := range atts {
			names[a.(map[string]any)["filename"].(string)] = true
		}

		if !names["archived.eml"] || !names["receipt.pdf"] {
			t.Fatalf("%s unexpected attachment filenames: %+v", label, names)
		}
	}

	// 1. gmail_get (format=raw, format=full with body.data, and format=full with nested parts).
	for _, tc := range []struct {
		id     string
		format string
	}{
		{"m-fwd-raw", "raw"},
		{"m-fwd-full", "full"},
		{"m-fwd-parts", "full"},
	} {
		sc := decodeStructuredResult(t, callMCPTool(t, h.srv, tok, sess, "gmail_get", map[string]any{
			"message_id": tc.id,
			"format":     tc.format,
		}))
		verifyForwarded("gmail_get("+tc.id+")", sc["body_text"].(string), sc["attachments"].([]any))
	}

	// 2. workit_read (format=raw, format=full body.data, format=full nested parts, and depth-exceeded message).
	env := decodeReadEnvelope(t, callMCPTool(t, h.srv, tok, sess, "workit_read", map[string]any{
		"calls": []map[string]any{
			{"id": "fwd-raw", "op": "gmail.users.messages.get", "args": map[string]any{"id": "m-fwd-raw", "format": "raw"}},
			{"id": "fwd-full", "op": "gmail.users.messages.get", "args": map[string]any{"id": "m-fwd-full", "format": "full"}},
			{"id": "fwd-parts", "op": "gmail.users.messages.get", "args": map[string]any{"id": "m-fwd-parts", "format": "full"}},
			{"id": "deep", "op": "gmail.users.messages.get", "args": map[string]any{"id": "m-deep", "format": "raw"}},
		},
	}))

	for _, idx := range []int{0, 1, 2} {
		res := env.Results[idx]
		if !res.Complete || res.Truncated {
			t.Fatalf("workit_read(%s) expected complete=true, truncated=false, got %+v", res.ID, res)
		}

		decMap := res.Decoded.(map[string]any)
		verifyForwarded("workit_read("+res.ID+")", decMap["text_plain"].(string), decMap["attachments"].([]any))
	}

	// Deep nesting (> maxMIMEDepth) must warn and mark truncated=true, complete=false, artifact_ref!=nil.
	deepRes := env.Results[3]
	if !deepRes.Truncated || deepRes.Complete || deepRes.ArtifactRef == nil {
		t.Fatalf("workit_read(deep) expected truncated=true, complete=false, artifact_ref!=nil, got %+v", deepRes)
	}

	deepWarns, ok := deepRes.Decoded.(map[string]any)["warnings"].([]any)
	if !ok || len(deepWarns) == 0 || !strings.Contains(deepWarns[0].(string), "MIME nesting depth exceeded") {
		t.Fatalf("workit_read(deep) expected depth warning, got %+v", deepRes.Decoded)
	}
}

func TestGmailDecode_UnitSharedBudgetAndUTF8Boundary(t *testing.T) {
	t.Parallel()

	// Multi-byte UTF-8 truncation must never split a 2-byte character ("é" = 0xC3 0xA9).
	msg := &gmail.Message{
		Id: "u-1",
		Payload: &gmail.MessagePart{
			MimeType: "text/plain",
			Headers:  []*gmail.MessagePartHeader{{Name: "Content-Type", Value: "text/plain; charset=ISO-8859-1"}},
			Body:     &gmail.MessagePartBody{Data: base64.RawURLEncoding.EncodeToString([]byte{'a', 0xE9, 0xE9})},
		},
	}

	// Limit = 4 bytes: "a" (1) + "é" (2) = 3 bytes; next "é" starts at byte 3..4 (would be cut in half at 4).
	dec := decodeGmailSDKMessageWithLimit(msg, 4)
	if !dec.Truncated {
		t.Fatalf("expected truncated=true for 5 UTF-8 bytes with limit=4")
	}

	if dec.TextPlain != "a\u00e9" {
		t.Fatalf("expected clean UTF-8 boundary trim %q, got %q", "a\u00e9", dec.TextPlain)
	}
}
