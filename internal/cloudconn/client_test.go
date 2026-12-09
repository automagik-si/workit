package cloudconn

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/automagik-si/workit/internal/automagikid"
	"github.com/automagik-si/workit/internal/secrets"
)

func TestNewChecksExplicitServerOrigin(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("WK_KEYRING_BACKEND", "file")
	t.Setenv("WK_KEYRING_PASSWORD", "fixture-keyring-password")
	t.Setenv("WK_ID_SUBJECT", "")

	store, err := secrets.OpenDefault()
	if err != nil {
		t.Fatal(err)
	}

	var requests atomic.Int32

	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer foreign.Close()

	for _, tt := range []struct {
		name     string
		resource string
		server   string
		wantErr  error
	}{
		{"implicit server", foreign.URL, "", nil},
		{"matching loopback", foreign.URL, foreign.URL, nil},
		{"loopback IPv6", "http://[0:0:0:0:0:0:0:1]:80", "http://[::1]", nil},
		{"matching default port and host case", "https://RESOURCE.example.test:443/audience", "https://resource.example.test/api", nil},
		{"matching numeric port", "https://resource.example.test:8443", "https://resource.example.test:08443", nil},
		{"foreign server", "https://resource.example.test", foreign.URL, errServerOrigin},
		{"different scheme", "https://127.0.0.1:8443", "http://127.0.0.1:8443", errServerOrigin},
		{"different host", "https://resource.example.test", "https://other.example.test", errServerOrigin},
		{"distinct IDNA hosts", "https://\u03c3.example.test", "https://\u03c2.example.test", errServerOrigin},
		{"different port", "http://127.0.0.1:1", foreign.URL, errServerOrigin},
		{"missing resource", "", automagikid.DefaultResourceURL, errServerOrigin},
		{"loopback DNS name", "http://localhost", "http://localhost", errInvalidServer},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := automagikid.SaveSession(store, automagikid.LoginResult{
				Subject: "fixture-subject", Resource: tt.resource,
			}); err != nil {
				t.Fatal(err)
			}

			_, err := New(t.Context(), store, tt.server, foreign.Client())
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("New returned %v, want %v", err, tt.wantErr)
			}

			if got := requests.Load(); got != 0 {
				t.Errorf("server received %d HTTP requests, want zero", got)
			}
		})
	}
}
