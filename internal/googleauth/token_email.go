package googleauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

const userinfoURL = "https://www.googleapis.com/oauth2/v2/userinfo"

var (
	errUserinfoRequestFailed = errors.New("userinfo request failed")
	errMissingToken          = errors.New("missing token")
	errMissingAccessToken    = errors.New("missing access token")
	errInvalidIDToken        = errors.New("invalid id_token")
	errNoEmailInIDToken      = errors.New("no email in id_token")
	errNoEmailInResponse     = errors.New("no email in userinfo response")
)

// EmailForRefreshToken exchanges a refresh token and returns the authorized email address.
func EmailForRefreshToken(ctx context.Context, client string, refreshToken string, scopes []string, timeout time.Duration) (string, error) {
	if strings.TrimSpace(refreshToken) == "" {
		return "", errMissingToken
	}

	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	creds, err := readClientCredentials(client)
	if err != nil {
		return "", fmt.Errorf("read credentials: %w", err)
	}

	cfg := oauth2.Config{
		ClientID:     creds.ClientID,
		ClientSecret: creds.ClientSecret,
		Endpoint:     oauthEndpoint,
		Scopes:       scopes,
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ctx = context.WithValue(ctx, oauth2.HTTPClient, &http.Client{Timeout: timeout})

	ts := cfg.TokenSource(ctx, &oauth2.Token{RefreshToken: refreshToken})

	tok, err := ts.Token()
	if err != nil {
		return "", fmt.Errorf("refresh access token: %w", err)
	}

	if raw, ok := tok.Extra("id_token").(string); ok {
		if email, err := emailFromIDToken(raw); err == nil {
			return email, nil
		}
	}

	if strings.TrimSpace(tok.AccessToken) == "" {
		return "", errMissingAccessToken
	}

	return fetchUserEmailWithURL(ctx, tok.AccessToken, userinfoURL)
}

// fetchUserEmailWithURL retrieves the user's email from the specified userinfo URL.
// This is separated for testability.
func fetchUserEmailWithURL(ctx context.Context, accessToken string, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", fmt.Errorf("create userinfo request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+accessToken)

	client := &http.Client{Timeout: 10 * time.Second}

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch userinfo: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		msg := readHTTPBodySnippet(resp.Body, 512)
		if msg != "" {
			return "", fmt.Errorf("%w: status %d: %s", errUserinfoRequestFailed, resp.StatusCode, msg)
		}

		return "", fmt.Errorf("%w: status %d", errUserinfoRequestFailed, resp.StatusCode)
	}

	var userInfo struct {
		Email string `json:"email"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&userInfo); err != nil {
		return "", fmt.Errorf("decode userinfo response: %w", err)
	}

	if userInfo.Email == "" {
		return "", errNoEmailInResponse
	}

	return userInfo.Email, nil
}

func emailFromIDToken(idToken string) (string, error) {
	parts := strings.Split(idToken, ".")
	if len(parts) < 2 {
		return "", errInvalidIDToken
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("%w: decode payload: %w", errInvalidIDToken, err)
	}

	var claims struct {
		Email string `json:"email"`
	}

	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", fmt.Errorf("%w: parse payload: %w", errInvalidIDToken, err)
	}

	email := strings.TrimSpace(claims.Email)
	if email == "" {
		return "", errNoEmailInIDToken
	}

	return email, nil
}

func readHTTPBodySnippet(r io.Reader, limit int64) string {
	b, err := io.ReadAll(io.LimitReader(r, limit))
	if err != nil {
		return ""
	}

	s := strings.TrimSpace(string(b))
	if s == "" {
		return ""
	}

	sum := sha256.Sum256([]byte(s))
	if strings.Contains(s, "access_token") || strings.Contains(s, "refresh_token") || strings.Contains(s, "id_token") {
		return fmt.Sprintf("response_sha256=%x", sum)
	}

	return s
}
