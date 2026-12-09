package googleauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/automagik-si/workit/internal/config"
)

func TestFetchUserEmailWithURL(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if auth := r.Header.Get("Authorization"); auth != "Bearer test-token" {
				t.Fatalf("expected Bearer test-token, got %q", auth)
			}

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"email": "user@test.com"})
		}))
		defer srv.Close()

		email, err := fetchUserEmailWithURL(context.Background(), "test-token", srv.URL)
		if err != nil {
			t.Fatalf("fetchUserEmailWithURL: %v", err)
		}

		if email != "user@test.com" {
			t.Fatalf("expected user@test.com, got %q", email)
		}
	})

	t.Run("empty email", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"email": ""})
		}))
		defer srv.Close()

		_, err := fetchUserEmailWithURL(context.Background(), "test-token", srv.URL)
		if !errors.Is(err, errNoEmailInResponse) {
			t.Fatalf("expected errNoEmailInResponse, got %v", err)
		}
	})

	t.Run("http error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("unauthorized"))
		}))
		defer srv.Close()

		_, err := fetchUserEmailWithURL(context.Background(), "test-token", srv.URL)
		if !errors.Is(err, errUserinfoRequestFailed) {
			t.Fatalf("expected errUserinfoRequestFailed, got %v", err)
		}
	})

	t.Run("invalid json", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("{invalid"))
		}))
		defer srv.Close()

		if _, err := fetchUserEmailWithURL(context.Background(), "test-token", srv.URL); err == nil {
			t.Fatal("expected error for invalid json")
		}
	})
}

func TestEmailFromIDToken(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		idToken := strings.Join([]string{
			base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)),
			base64.RawURLEncoding.EncodeToString([]byte(`{"email":"me@example.com"}`)),
			"",
		}, ".")

		email, err := emailFromIDToken(idToken)
		if err != nil {
			t.Fatalf("emailFromIDToken: %v", err)
		}

		if email != "me@example.com" {
			t.Fatalf("expected me@example.com, got %q", email)
		}
	})

	t.Run("invalid token", func(t *testing.T) {
		_, err := emailFromIDToken("nope")
		if !errors.Is(err, errInvalidIDToken) {
			t.Fatalf("expected errInvalidIDToken, got %v", err)
		}
	})

	t.Run("missing email", func(t *testing.T) {
		idToken := strings.Join([]string{
			base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)),
			base64.RawURLEncoding.EncodeToString([]byte(`{}`)),
			"",
		}, ".")

		_, err := emailFromIDToken(idToken)
		if !errors.Is(err, errNoEmailInIDToken) {
			t.Fatalf("expected errNoEmailInIDToken, got %v", err)
		}
	})
}

func TestReadHTTPBodySnippet(t *testing.T) {
	if out := readHTTPBodySnippet(strings.NewReader(""), 10); out != "" {
		t.Fatalf("expected empty snippet, got %q", out)
	}

	if out := readHTTPBodySnippet(strings.NewReader("plain error"), 100); out != "plain error" {
		t.Fatalf("expected plain snippet, got %q", out)
	}

	out := readHTTPBodySnippet(strings.NewReader("access_token=secret"), 100)
	if !strings.Contains(out, "response_sha256=") || strings.Contains(out, "secret") {
		t.Fatalf("expected redacted hash, got: %q", out)
	}
}

func TestEmailForRefreshToken(t *testing.T) {
	if _, err := EmailForRefreshToken(context.Background(), "default", "  ", nil, time.Second); !errors.Is(err, errMissingToken) {
		t.Fatalf("expected errMissingToken, got %v", err)
	}

	origRead := readClientCredentials
	origEndpoint := oauthEndpoint

	t.Cleanup(func() {
		readClientCredentials = origRead
		oauthEndpoint = origEndpoint
	})

	readClientCredentials = func(string) (config.ClientCredentials, error) {
		return config.ClientCredentials{ClientID: "id", ClientSecret: "secret"}, nil
	}

	idToken := strings.Join([]string{
		base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)),
		base64.RawURLEncoding.EncodeToString([]byte(`{"email":"idtoken@example.com"}`)),
		"",
	}, ".")

	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "at",
			"refresh_token": "rt",
			"id_token":      idToken,
			"token_type":    "Bearer",
			"expires_in":    3600,
		})
	}))
	defer tokenSrv.Close()

	oauthEndpoint = oauth2.Endpoint{AuthURL: tokenSrv.URL + "/auth", TokenURL: tokenSrv.URL + "/token"}

	email, err := EmailForRefreshToken(context.Background(), "default", "rt", []string{"openid"}, 5*time.Second)
	if err != nil {
		t.Fatalf("EmailForRefreshToken: %v", err)
	}

	if email != "idtoken@example.com" {
		t.Fatalf("expected idtoken@example.com, got %q", email)
	}
}
