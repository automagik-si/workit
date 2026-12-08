package automagikid

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestDiscover_Success(t *testing.T) {
	t.Parallel()

	var srv *httptest.Server

	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/auth/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(DiscoveryDocument{
			Issuer:                            srv.URL + "/api/auth",
			AuthorizationEndpoint:             srv.URL + "/api/auth/oauth2/authorize",
			TokenEndpoint:                     srv.URL + "/api/auth/oauth2/token",
			DeviceAuthorizationEndpoint:       srv.URL + "/api/auth/device/code",
			UserinfoEndpoint:                  srv.URL + "/api/auth/oauth2/userinfo",
			JWKSURI:                           srv.URL + "/api/auth/jwks",
			IDTokenSigningAlgValuesSupported:  []string{"EdDSA"},
			CodeChallengeMethodsSupported:     []string{"S256"},
			AuthResponseIssParameterSupported: true,
		})
	}))
	defer srv.Close()

	doc, err := Discover(context.Background(), srv.URL+"/api/auth", WithDiscoveryHTTPClient(srv.Client()))
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}

	if doc.Issuer != srv.URL+"/api/auth" {
		t.Fatalf("unexpected issuer: %q", doc.Issuer)
	}

	if doc.DeviceAuthorizationEndpoint != srv.URL+"/api/auth/device/code" {
		t.Fatalf("unexpected device endpoint: %q", doc.DeviceAuthorizationEndpoint)
	}

	if !doc.AuthResponseIssParameterSupported {
		t.Fatalf("expected authorization_response_iss_parameter_supported=true")
	}
}

func TestDiscover_DefaultIssuerDeviceEndpointFallbackAndOverride(t *testing.T) {
	t.Parallel()

	httpClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.String() != DefaultIssuer+"/.well-known/openid-configuration" {
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Body:       io.NopCloser(strings.NewReader("not found")),
					Header:     make(http.Header),
				}, nil
			}

			payload := `{
				"issuer": "https://id.automagik.si/api/auth",
				"authorization_endpoint": "https://id.automagik.si/api/auth/oauth2/authorize",
				"token_endpoint": "https://id.automagik.si/api/auth/oauth2/token",
				"jwks_uri": "https://id.automagik.si/api/auth/jwks"
			}`

			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(payload)),
				Header:     http.Header{"Content-Type": []string{"application/json"}},
			}, nil
		}),
	}

	doc, err := Discover(context.Background(), "", WithDiscoveryHTTPClient(httpClient))
	if err != nil {
		t.Fatalf("Discover default issuer: %v", err)
	}

	if doc.DeviceAuthorizationEndpoint != DefaultDeviceAuthEndpoint {
		t.Fatalf("expected fallback device endpoint %q, got %q", DefaultDeviceAuthEndpoint, doc.DeviceAuthorizationEndpoint)
	}

	override := "https://staging.id.automagik.si/api/auth/device/code"

	docOverride, err := Discover(
		context.Background(),
		DefaultIssuer,
		WithDiscoveryHTTPClient(httpClient),
		WithDeviceAuthEndpointOverride(override),
	)
	if err != nil {
		t.Fatalf("Discover with override: %v", err)
	}

	if docOverride.DeviceAuthorizationEndpoint != override {
		t.Fatalf("expected override %q, got %q", override, docOverride.DeviceAuthorizationEndpoint)
	}
}

func TestDiscover_Errors(t *testing.T) {
	t.Parallel()

	t.Run("issuer mismatch", func(t *testing.T) {
		t.Parallel()

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{
				"issuer": "https://wrong.example.com",
				"authorization_endpoint": "https://wrong.example.com/auth",
				"token_endpoint": "https://wrong.example.com/token",
				"jwks_uri": "https://wrong.example.com/jwks"
			}`))
		}))
		defer srv.Close()

		_, err := Discover(context.Background(), srv.URL+"/api/auth", WithDiscoveryHTTPClient(srv.Client()))
		if !errors.Is(err, ErrIssuerMismatch) {
			t.Fatalf("expected ErrIssuerMismatch, got %v", err)
		}
	})

	t.Run("http 503", func(t *testing.T) {
		t.Parallel()

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("upstream unavailable"))
		}))
		defer srv.Close()

		_, err := Discover(context.Background(), srv.URL, WithDiscoveryHTTPClient(srv.Client()))
		if !errors.Is(err, ErrDiscoveryFailed) {
			t.Fatalf("expected ErrDiscoveryFailed, got %v", err)
		}
	})

	t.Run("missing jwks_uri", func(t *testing.T) {
		t.Parallel()

		var srv *httptest.Server

		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 srv.URL,
				"authorization_endpoint": srv.URL + "/auth",
				"token_endpoint":         srv.URL + "/token",
			})
		}))
		defer srv.Close()

		_, err := Discover(context.Background(), srv.URL, WithDiscoveryHTTPClient(srv.Client()))
		if !errors.Is(err, ErrDiscoveryFailed) {
			t.Fatalf("expected ErrDiscoveryFailed, got %v", err)
		}
	})
}
