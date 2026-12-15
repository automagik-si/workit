package mcp

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html/template"
	"net/http"
)

const vaultScriptDigestHexLen = 16

type vaultScriptBundle struct {
	data      []byte
	assetPath string
	integrity string
	cspHeader string
}

var (
	vaultBundle = loadVaultScriptBundle()
	vaultPages  = template.Must(template.New("").ParseFS(browserFiles, "ui/templates/vault.html"))
)

func loadVaultScriptBundle() vaultScriptBundle {
	data, err := browserFiles.ReadFile("ui/assets/vault.js")
	if err != nil {
		panic("mcp: missing embedded ui/assets/vault.js: " + err.Error())
	}

	sha384Sum := sha512.Sum384(data)
	sriHash := "sha384-" + base64.StdEncoding.EncodeToString(sha384Sum[:])

	sha256Sum := sha256.Sum256(data)
	shortHex := hex.EncodeToString(sha256Sum[:])[:vaultScriptDigestHexLen]

	assetPath := "/assets/vault." + shortHex + ".js"
	csp := fmt.Sprintf(
		"default-src 'none'; script-src '%s'; script-src-attr 'none'; "+
			"style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; "+
			"worker-src 'none'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
		sriHash,
	)

	return vaultScriptBundle{
		data:      data,
		assetPath: assetPath,
		integrity: sriHash,
		cspHeader: csp,
	}
}

type vaultShellPage struct {
	Title               string
	Heading             string
	Mode                string
	StylesheetHref      string
	ScriptSrc           string
	ScriptIntegrityAttr template.HTMLAttr
	SignInHref          string
}

func (s *Server) serveVaultAsset(w http.ResponseWriter, r *http.Request) bool {
	if !s.cfg.EnableBrowserVault || s.vaultAuth == nil {
		return false
	}

	if r.URL.EscapedPath() != vaultBundle.assetPath {
		return false
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		setVaultSecurityHeaders(w)
		w.Header().Set("Content-Security-Policy", vaultBundle.cspHeader)
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)

		return true
	}

	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.WriteHeader(http.StatusOK)

	if r.Method == http.MethodGet {
		_, _ = w.Write(vaultBundle.data)
	}

	return true
}

func (s *Server) handleVaultPage(w http.ResponseWriter, r *http.Request) {
	s.serveVaultShellPage(w, r, vaultDefaultReturnPath, vaultShellPage{
		Title:               "Workit Browser Vault",
		Heading:             "Browser Vault",
		Mode:                "vault",
		StylesheetHref:      workitCSSHref,
		ScriptSrc:           vaultBundle.assetPath,
		ScriptIntegrityAttr: template.HTMLAttr(`integrity="` + vaultBundle.integrity + `"`), //nolint:gosec // Base64 SHA-384 of embedded vault.js; zero user input.
		SignInHref:          "/vault/auth/start?return_to=%2Fvault",
	})
}

func (s *Server) handleUnlockPage(w http.ResponseWriter, r *http.Request) {
	s.serveVaultShellPage(w, r, vaultUnlockReturnPath, vaultShellPage{
		Title:               "Unlock Workit Vault",
		Heading:             "Unlock Vault",
		Mode:                "unlock",
		StylesheetHref:      workitCSSHref,
		ScriptSrc:           vaultBundle.assetPath,
		ScriptIntegrityAttr: template.HTMLAttr(`integrity="` + vaultBundle.integrity + `"`), //nolint:gosec // Base64 SHA-384 of embedded vault.js; zero user input.
		SignInHref:          "/vault/auth/start?return_to=%2Funlock",
	})
}

func (s *Server) serveVaultShellPage(w http.ResponseWriter, r *http.Request, exactPath string, data vaultShellPage) {
	setVaultSecurityHeaders(w)
	w.Header().Set("Content-Security-Policy", vaultBundle.cspHeader)

	if r.URL.Path != exactPath {
		http.NotFound(w, r)
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)

		return
	}

	var body bytes.Buffer
	if err := vaultPages.ExecuteTemplate(&body, "vault-shell", data); err != nil {
		http.Error(w, "Failed to render vault page.", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)

	if r.Method == http.MethodGet {
		_, _ = w.Write(body.Bytes())
	}
}
