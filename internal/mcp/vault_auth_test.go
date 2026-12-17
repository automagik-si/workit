package mcp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func encodeTestCBORUint(buf *bytes.Buffer, major byte, val uint64) {
	prefix := major << 5

	switch {
	case val < 24:
		buf.WriteByte(prefix | byte(val))
	case val <= 0xff:
		buf.WriteByte(prefix | 24)
		buf.WriteByte(byte(val))
	case val <= 0xffff:
		buf.WriteByte(prefix | 25)
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(val))
		buf.Write(b[:])
	case val <= 0xffffffff:
		buf.WriteByte(prefix | 26)
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(val))
		buf.Write(b[:])
	default:
		buf.WriteByte(prefix | 27)
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], val)
		buf.Write(b[:])
	}
}

func encodeTestCBORInt(buf *bytes.Buffer, v int64) {
	if v >= 0 {
		encodeTestCBORUint(buf, vaultCBORMajorUint, uint64(v))
		return
	}

	encodeTestCBORUint(buf, vaultCBORMajorNegInt, uint64(-1-v))
}

func encodeTestCBORBytes(buf *bytes.Buffer, data []byte) {
	encodeTestCBORUint(buf, vaultCBORMajorBytes, uint64(len(data)))
	buf.Write(data)
}

func encodeTestCBORText(buf *bytes.Buffer, s string) {
	encodeTestCBORUint(buf, vaultCBORMajorText, uint64(len(s)))
	buf.WriteString(s)
}

func encodeTestCOSEEd25519(pub ed25519.PublicKey) []byte {
	var buf bytes.Buffer
	encodeTestCBORUint(&buf, vaultCBORMajorMap, 4)
	encodeTestCBORInt(&buf, 1)
	encodeTestCBORInt(&buf, vaultCOSEKtyOKP)
	encodeTestCBORInt(&buf, 3)
	encodeTestCBORInt(&buf, vaultCOSEAlgEdDSA)
	encodeTestCBORInt(&buf, -1)
	encodeTestCBORInt(&buf, vaultCOSECrvEd25519)
	encodeTestCBORInt(&buf, -2)
	encodeTestCBORBytes(&buf, pub)

	return buf.Bytes()
}

func encodeTestCOSEEC2(t *testing.T, pub *ecdsa.PublicKey, alg, crv int64, coordLen int) []byte {
	t.Helper()

	raw, err := pub.Bytes()
	if err != nil || len(raw) != 1+2*coordLen || raw[0] != 0x04 {
		t.Fatalf("unexpected EC2 public key encoding: len=%d err=%v", len(raw), err)
	}

	xBytes := raw[1 : 1+coordLen]
	yBytes := raw[1+coordLen:]

	var buf bytes.Buffer
	encodeTestCBORUint(&buf, vaultCBORMajorMap, 5)
	encodeTestCBORInt(&buf, 1)
	encodeTestCBORInt(&buf, vaultCOSEKtyEC2)
	encodeTestCBORInt(&buf, 3)
	encodeTestCBORInt(&buf, alg)
	encodeTestCBORInt(&buf, -1)
	encodeTestCBORInt(&buf, crv)
	encodeTestCBORInt(&buf, -2)
	encodeTestCBORBytes(&buf, xBytes)
	encodeTestCBORInt(&buf, -3)
	encodeTestCBORBytes(&buf, yBytes)

	return buf.Bytes()
}

func encodeTestCOSERSA(pub *rsa.PublicKey, alg int64) []byte {
	nBytes := pub.N.Bytes()
	eBytes := big.NewInt(int64(pub.E)).Bytes()

	var buf bytes.Buffer
	encodeTestCBORUint(&buf, vaultCBORMajorMap, 4)
	encodeTestCBORInt(&buf, 1)
	encodeTestCBORInt(&buf, vaultCOSEKtyRSA)
	encodeTestCBORInt(&buf, 3)
	encodeTestCBORInt(&buf, alg)
	encodeTestCBORInt(&buf, -1)
	encodeTestCBORBytes(&buf, nBytes)
	encodeTestCBORInt(&buf, -2)
	encodeTestCBORBytes(&buf, eBytes)

	return buf.Bytes()
}

func buildTestAuthData(rpID string, flags byte, signCount uint32, extCBOR []byte) []byte {
	rpHash := sha256.Sum256([]byte(rpID))
	out := make([]byte, 37+len(extCBOR))
	copy(out[:32], rpHash[:])
	out[32] = flags
	binary.BigEndian.PutUint32(out[33:37], signCount)
	copy(out[37:], extCBOR)

	return out
}

func buildTestClientDataJSON(typ string, challenge []byte, origin string, crossOrigin *bool) []byte {
	obj := map[string]any{
		"type":      typ,
		"challenge": encodeCanonicalBase64URL(challenge),
		"origin":    origin,
	}
	if crossOrigin != nil {
		obj["crossOrigin"] = *crossOrigin
	}

	raw, _ := json.Marshal(obj)

	return raw
}

func signTestAssertion(t *testing.T, signer any, alg int64, authData, clientDataJSON []byte) []byte {
	t.Helper()

	cdHash := sha256.Sum256(clientDataJSON)
	signed := append(cloneBytes(authData), cdHash[:]...)

	switch alg {
	case vaultCOSEAlgEdDSA:
		return ed25519.Sign(signer.(ed25519.PrivateKey), signed)
	case vaultCOSEAlgES256:
		d := sha256.Sum256(signed)

		sig, err := ecdsa.SignASN1(rand.Reader, signer.(*ecdsa.PrivateKey), d[:])
		if err != nil {
			t.Fatal(err)
		}

		return sig
	case vaultCOSEAlgES384:
		d := sha512.Sum384(signed)

		sig, err := ecdsa.SignASN1(rand.Reader, signer.(*ecdsa.PrivateKey), d[:])
		if err != nil {
			t.Fatal(err)
		}

		return sig
	case vaultCOSEAlgES512:
		d := sha512.Sum512(signed)

		sig, err := ecdsa.SignASN1(rand.Reader, signer.(*ecdsa.PrivateKey), d[:])
		if err != nil {
			t.Fatal(err)
		}

		return sig
	case vaultCOSEAlgRS256:
		d := sha256.Sum256(signed)

		sig, err := rsa.SignPKCS1v15(rand.Reader, signer.(*rsa.PrivateKey), crypto.SHA256, d[:])
		if err != nil {
			t.Fatal(err)
		}

		return sig
	case vaultCOSEAlgPS256:
		d := sha256.Sum256(signed)

		sig, err := rsa.SignPSS(rand.Reader, signer.(*rsa.PrivateKey), crypto.SHA256, d[:], &rsa.PSSOptions{
			SaltLength: rsa.PSSSaltLengthEqualsHash,
		})
		if err != nil {
			t.Fatal(err)
		}

		return sig
	default:
		t.Fatalf("unsupported test alg %d", alg)
		return nil
	}
}

func TestWebAuthnCOSEAlgorithmsAndNegativeChecks(t *testing.T) {
	t.Parallel()

	challenge := bytes.Repeat([]byte{0x44}, 32)
	origin := "https://workit.automagik.si"
	rpID := "automagik.si"
	authData := buildTestAuthData(rpID, vaultWebAuthnFlagUP|vaultWebAuthnFlagUV, 7, nil)
	clientData := buildTestClientDataJSON("webauthn.get", challenge, origin, nil)

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	p521Key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		coseKey []byte
		signer  any
		alg     int64
	}{
		{"EdDSA", encodeTestCOSEEd25519(edPub), edPriv, vaultCOSEAlgEdDSA},
		{"ES256", encodeTestCOSEEC2(t, &p256Key.PublicKey, vaultCOSEAlgES256, vaultCOSECrvP256, 32), p256Key, vaultCOSEAlgES256},
		{"ES384", encodeTestCOSEEC2(t, &p384Key.PublicKey, vaultCOSEAlgES384, vaultCOSECrvP384, 48), p384Key, vaultCOSEAlgES384},
		{"ES512", encodeTestCOSEEC2(t, &p521Key.PublicKey, vaultCOSEAlgES512, vaultCOSECrvP521, 66), p521Key, vaultCOSEAlgES512},
		{"RS256", encodeTestCOSERSA(&rsaKey.PublicKey, vaultCOSEAlgRS256), rsaKey, vaultCOSEAlgRS256},
		{"PS256", encodeTestCOSERSA(&rsaKey.PublicKey, vaultCOSEAlgPS256), rsaKey, vaultCOSEAlgPS256},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			sig := signTestAssertion(t, tc.signer, tc.alg, authData, clientData)

			cnt, verifyErr := verifyWebAuthnAssertion(tc.coseKey, challenge, origin, rpID, "singleDevice", false, clientData, authData, sig)
			if verifyErr != nil || cnt != 7 {
				t.Fatalf("verifyWebAuthnAssertion(%s) = (%d, %v), want (7, nil)", tc.name, cnt, verifyErr)
			}

			// Mutated signature MUST fail.
			badSig := cloneBytes(sig)

			badSig[len(badSig)-1] ^= 0x01
			if _, err := verifyWebAuthnAssertion(tc.coseKey, challenge, origin, rpID, "singleDevice", false, clientData, authData, badSig); err == nil {
				t.Fatalf("expected mutated %s signature to fail", tc.name)
			}
		})
	}

	// WebAuthn L3 BE/BS flag checks for singleDevice, multiDevice, and BS=1/BE=0 invalid combination.
	edCOSE := encodeTestCOSEEd25519(edPub)
	flagCases := []struct {
		name       string
		flags      byte
		deviceType string
		backedUp   bool
		wantOK     bool
	}{
		{"singleDevice_BE0_BS0", vaultWebAuthnFlagUP | vaultWebAuthnFlagUV, "singleDevice", false, true},
		{"singleDevice_BE1_BS0_rejected", vaultWebAuthnFlagUP | vaultWebAuthnFlagUV | vaultWebAuthnFlagBE, "singleDevice", false, false},
		{"singleDevice_BE1_BS1_rejected", vaultWebAuthnFlagUP | vaultWebAuthnFlagUV | vaultWebAuthnFlagBE | vaultWebAuthnFlagBS, "singleDevice", false, false},
		{"singleDevice_BE0_BS1_rejected", vaultWebAuthnFlagUP | vaultWebAuthnFlagUV | vaultWebAuthnFlagBS, "singleDevice", false, false},
		{"multiDevice_BE1_BS1", vaultWebAuthnFlagUP | vaultWebAuthnFlagUV | vaultWebAuthnFlagBE | vaultWebAuthnFlagBS, "multiDevice", true, true},
		{"multiDevice_BE1_BS0_transition", vaultWebAuthnFlagUP | vaultWebAuthnFlagUV | vaultWebAuthnFlagBE, "multiDevice", true, true},
		{"multiDevice_BE0_BS0_rejected", vaultWebAuthnFlagUP | vaultWebAuthnFlagUV, "multiDevice", true, false},
		{"multiDevice_BE0_BS1_rejected", vaultWebAuthnFlagUP | vaultWebAuthnFlagUV | vaultWebAuthnFlagBS, "multiDevice", true, false},
		{"empty_deviceType_BE0_BS1_rejected", vaultWebAuthnFlagUP | vaultWebAuthnFlagUV | vaultWebAuthnFlagBS, "", false, false},
	}

	for _, fc := range flagCases {
		ad := buildTestAuthData(rpID, fc.flags, 1, nil)
		sig := signTestAssertion(t, edPriv, vaultCOSEAlgEdDSA, ad, clientData)

		_, fErr := verifyWebAuthnAssertion(edCOSE, challenge, origin, rpID, fc.deviceType, fc.backedUp, clientData, ad, sig)
		if fc.wantOK && fErr != nil {
			t.Fatalf("flag case %s failed unexpectedly: %v", fc.name, fErr)
		}

		if !fc.wantOK && fErr == nil {
			t.Fatalf("flag case %s succeeded unexpectedly, want error", fc.name)
		}
	}

	// Extension data flag (ED) with valid CBOR maps passes; malformed ED fails strictly.
	validExtCBOR := []byte{0xa0} // empty CBOR map {}
	authWithExt := buildTestAuthData(rpID, vaultWebAuthnFlagUP|vaultWebAuthnFlagUV|vaultWebAuthnFlagED, 1, validExtCBOR)

	edSigExt := signTestAssertion(t, edPriv, vaultCOSEAlgEdDSA, authWithExt, clientData)
	if cnt, err := verifyWebAuthnAssertion(edCOSE, challenge, origin, rpID, "singleDevice", false, clientData, authWithExt, edSigExt); err != nil || cnt != 1 {
		t.Fatalf("valid empty ED extension assertion failed: (%d, %v)", cnt, err)
	}

	var validRichExt bytes.Buffer
	encodeTestCBORUint(&validRichExt, vaultCBORMajorMap, 2)
	encodeTestCBORText(&validRichExt, "credProps")
	encodeTestCBORUint(&validRichExt, vaultCBORMajorMap, 1)
	encodeTestCBORText(&validRichExt, "rk")
	validRichExt.WriteByte(0xf5) // CBOR true
	encodeTestCBORText(&validRichExt, "uvm")
	encodeTestCBORUint(&validRichExt, vaultCBORMajorArray, 1)
	encodeTestCBORInt(&validRichExt, 1)

	authWithRichExt := buildTestAuthData(rpID, vaultWebAuthnFlagUP|vaultWebAuthnFlagUV|vaultWebAuthnFlagED, 2, validRichExt.Bytes())

	edSigRichExt := signTestAssertion(t, edPriv, vaultCOSEAlgEdDSA, authWithRichExt, clientData)
	if cnt, err := verifyWebAuthnAssertion(edCOSE, challenge, origin, rpID, "singleDevice", false, clientData, authWithRichExt, edSigRichExt); err != nil || cnt != 2 {
		t.Fatalf("valid rich ED extension assertion failed: (%d, %v)", cnt, err)
	}

	var dupExtKey bytes.Buffer
	encodeTestCBORUint(&dupExtKey, vaultCBORMajorMap, 2)
	encodeTestCBORText(&dupExtKey, "credProps")
	dupExtKey.WriteByte(0xf5)
	encodeTestCBORText(&dupExtKey, "credProps")
	dupExtKey.WriteByte(0xf4)

	var emptyExtKey bytes.Buffer
	encodeTestCBORUint(&emptyExtKey, vaultCBORMajorMap, 1)
	encodeTestCBORText(&emptyExtKey, "")
	emptyExtKey.WriteByte(0xf5)

	var intExtKey bytes.Buffer
	encodeTestCBORUint(&intExtKey, vaultCBORMajorMap, 1)
	encodeTestCBORInt(&intExtKey, 1)
	intExtKey.WriteByte(0xf5)

	badUTF8Key := []byte{0xa1, 0x61, 0xff, 0xf5} // { <invalid-utf8>: true }

	badExtCases := []struct {
		name string
		raw  []byte
	}{
		{"non_map_uint", []byte{0x01}},
		{"non_map_array", []byte{0x80}},
		{"non_map_text", []byte{0x61, 'a'}},
		{"duplicate_key", dupExtKey.Bytes()},
		{"empty_key", emptyExtKey.Bytes()},
		{"non_string_key", intExtKey.Bytes()},
		{"invalid_utf8_key", badUTF8Key},
		{"indefinite_map", []byte{0xbf, 0xff}},
		{"trailing_bytes", []byte{0xa0, 0x00}},
	}

	for _, bc := range badExtCases {
		ad := buildTestAuthData(rpID, vaultWebAuthnFlagUP|vaultWebAuthnFlagUV|vaultWebAuthnFlagED, 1, bc.raw)

		sig := signTestAssertion(t, edPriv, vaultCOSEAlgEdDSA, ad, clientData)
		if _, err := verifyWebAuthnAssertion(edCOSE, challenge, origin, rpID, "singleDevice", false, clientData, ad, sig); err == nil {
			t.Fatalf("malformed ED extension %s succeeded unexpectedly", bc.name)
		}
	}

	// Negative CBOR/COSE encodings: indefinite length, duplicate key, trailing bytes, non-minimal int.
	indefCBOR := []byte{0xbf, 0xff}
	if _, _, err := parseStrictCOSEPublicKey(indefCBOR); err == nil {
		t.Fatal("expected indefinite-length CBOR to fail")
	}

	nonMinimalCBOR := []byte{0xa1, 0x18, 0x01, 0x01} // key 1 encoded with 1-byte uint instead of direct 0x01
	if _, _, err := parseStrictCOSEPublicKey(nonMinimalCBOR); err == nil {
		t.Fatal("expected non-minimal CBOR integer encoding to fail")
	}

	trailingCOSE := append(encodeTestCOSEEd25519(edPub), 0x00)
	if _, _, err := parseStrictCOSEPublicKey(trailingCOSE); err == nil {
		t.Fatal("expected trailing bytes on COSE_Key to fail")
	}

	var dupKeyBuf bytes.Buffer
	encodeTestCBORUint(&dupKeyBuf, vaultCBORMajorMap, 2)
	encodeTestCBORInt(&dupKeyBuf, 1)
	encodeTestCBORInt(&dupKeyBuf, vaultCOSEKtyOKP)
	encodeTestCBORInt(&dupKeyBuf, 1)
	encodeTestCBORInt(&dupKeyBuf, vaultCOSEKtyOKP)

	if _, _, err := parseStrictCOSEPublicKey(dupKeyBuf.Bytes()); err == nil {
		t.Fatal("expected duplicate COSE map key to fail")
	}

	// Negative WebAuthn checks: missing UP, missing UV, AT flag set, crossOrigin=true, wrong origin, wrong rpId.
	crossTrue := true

	badCrossCD := buildTestClientDataJSON("webauthn.get", challenge, origin, &crossTrue)
	if _, err := verifyWebAuthnAssertion(edCOSE, challenge, origin, rpID, "singleDevice", false, badCrossCD, authData, signTestAssertion(t, edPriv, vaultCOSEAlgEdDSA, authData, badCrossCD)); err == nil {
		t.Fatal("expected crossOrigin=true to fail")
	}

	noUV := buildTestAuthData(rpID, vaultWebAuthnFlagUP, 1, nil)
	if _, err := verifyWebAuthnAssertion(edCOSE, challenge, origin, rpID, "singleDevice", false, clientData, noUV, signTestAssertion(t, edPriv, vaultCOSEAlgEdDSA, noUV, clientData)); err == nil {
		t.Fatal("expected missing UV to fail")
	}

	noUP := buildTestAuthData(rpID, vaultWebAuthnFlagUV, 1, nil)
	if _, err := verifyWebAuthnAssertion(edCOSE, challenge, origin, rpID, "singleDevice", false, clientData, noUP, signTestAssertion(t, edPriv, vaultCOSEAlgEdDSA, noUP, clientData)); err == nil {
		t.Fatal("expected missing UP to fail")
	}

	withAT := buildTestAuthData(rpID, vaultWebAuthnFlagUP|vaultWebAuthnFlagUV|vaultWebAuthnFlagAT, 1, nil)
	if _, err := verifyWebAuthnAssertion(edCOSE, challenge, origin, rpID, "singleDevice", false, clientData, withAT, signTestAssertion(t, edPriv, vaultCOSEAlgEdDSA, withAT, clientData)); err == nil {
		t.Fatal("expected AT flag on assertion to fail")
	}

	wrongTypeCD := buildTestClientDataJSON("webauthn.create", challenge, origin, nil)
	if _, err := verifyWebAuthnAssertion(edCOSE, challenge, origin, rpID, "singleDevice", false, wrongTypeCD, authData, signTestAssertion(t, edPriv, vaultCOSEAlgEdDSA, authData, wrongTypeCD)); err == nil {
		t.Fatal("expected webauthn.create type on assertion to fail")
	}
}

func TestVaultBundleDeterministicAndNodeHarness(t *testing.T) {
	t.Parallel()

	assetBytes, err := os.ReadFile(filepath.Join("ui", "assets", "vault.js"))
	if err != nil {
		t.Fatalf("read assets/vault.js: %v", err)
	}

	if len(assetBytes) == 0 || !bytes.HasPrefix(assetBytes, []byte("// Code generated from internal/mcp/ui/vault/entry.mjs; DO NOT EDIT.")) {
		t.Fatal("internal/mcp/ui/assets/vault.js missing expected deterministic generator banner")
	}

	// Execute the offline Node.js browser shell & vault crypto harnesses directly against committed vault.js.
	nodeBin, lookErr := exec.LookPath("node")
	if lookErr != nil {
		t.Log("node not found in PATH; skipping Node.js vault harness execution")
		return
	}

	cmd := exec.CommandContext(
		context.Background(),
		nodeBin,
		"--test",
		filepath.Join("ui", "vault", "shell_test.mjs"),
		filepath.Join("ui", "vault", "vault.test.mjs"),
	)

	out, runErr := cmd.CombinedOutput()
	if runErr != nil {
		t.Fatalf("node vault harness failed: %v\n%s", runErr, string(out))
	}
}

func TestVaultConfigHTTPSAndLoopbackPolicy(t *testing.T) {
	t.Parallel()

	masterKey := bytes.Repeat([]byte{0x19}, masterKeyLen)

	store, err := NewMemoryTokenStore(masterKey)
	if err != nil {
		t.Fatal(err)
	}

	// Non-loopback HTTP MUST fail closed when EnableBrowserVault is true.
	if _, httpErr := NewServer(Config{
		BaseURL:            "http://workit.example.com",
		ResourceURL:        "http://workit.example.com",
		MasterKey:          masterKey,
		TokenStore:         store,
		EnableBrowserVault: true,
	}); !errors.Is(httpErr, errVaultHTTPSRequired) {
		t.Fatalf("non-loopback HTTP NewServer err = %v, want errVaultHTTPSRequired", httpErr)
	}

	// Explicit loopback HTTP succeeds and uses non-__Host- fallback cookie names.
	loopSrv, err := NewServer(Config{
		BaseURL:            "http://127.0.0.1:8080",
		ResourceURL:        "http://127.0.0.1:8080",
		MasterKey:          masterKey,
		TokenStore:         store,
		EnableBrowserVault: true,
	})
	if err != nil {
		t.Fatalf("loopback HTTP NewServer: %v", err)
	}
	defer func() { _ = loopSrv.Close() }()

	if loopSrv.vaultAuth.sessionCookieName != vaultSessionCookieLoopback || loopSrv.vaultAuth.isHTTPS {
		t.Fatalf("loopback cookie = %q, isHTTPS = %v", loopSrv.vaultAuth.sessionCookieName, loopSrv.vaultAuth.isHTTPS)
	}

	// HTTPS uses __Host-wk-vault cookie.
	httpsSrv, err := NewServer(Config{
		BaseURL:            "https://workit.automagik.si",
		ResourceURL:        "https://workit.automagik.si",
		MasterKey:          masterKey,
		TokenStore:         store,
		EnableBrowserVault: true,
	})
	if err != nil {
		t.Fatalf("HTTPS NewServer: %v", err)
	}
	defer func() { _ = httpsSrv.Close() }()

	if httpsSrv.vaultAuth.sessionCookieName != vaultSessionCookieHTTPS || !httpsSrv.vaultAuth.isHTTPS {
		t.Fatalf("HTTPS cookie = %q, isHTTPS = %v", httpsSrv.vaultAuth.sessionCookieName, httpsSrv.vaultAuth.isHTTPS)
	}
}

// mockPlaneAIDServer implements Plane A OIDC + ID-2(b) /api/id/passkeys/v1/{lookup,counter} for tests.
type mockPlaneAIDServer struct {
	t           *testing.T
	httpServer  *httptest.Server
	issuer      string
	resourceURL string
	clientID    string
	clientAuth  string
	kid         string
	priv        ed25519.PrivateKey
	pub         ed25519.PublicKey

	mu                sync.Mutex
	nowFn             func() time.Time
	accessTTL         time.Duration
	accessScopes      string
	returnRefreshTok  string
	emitIDToken       bool
	overrideAccessIss string
	overrideAccessSub string
	overrideAccessAud any
	overrideIDIss     string
	overrideIDNonce   string
	overrideIDSub     string
	overrideIDAud     any
	overrideIDKid     string
	overrideIDTTL     *time.Duration
	overrideRPID      string
	extraJWKSKids     []string
	passkeys          map[string]*mockPlaneAPasskey // sub + "|" + credID -> passkey
	userHandles       map[string]*string            // sub -> optional userHandleB64Url (nil by default per Better Auth)
	counterCalls      int
	forceCounter409   bool
	forceLookupStatus int
	onJWKS            func()
	onLookup          func()
	onCounter         func()
	mutateProof       func(hdr map[string]string, payload *idPasskeyProofPayload, outer *idPasskeyLookupResponse)
}

type mockPlaneAPasskey struct {
	sub           string
	credentialID  string
	active        bool
	publicKeyCose []byte
	counter       uint32
	backedUp      bool
	deviceType    string
	transports    []string
}

func newMockPlaneAIDServer(t *testing.T, resourceURL string, nowFn func() time.Time) *mockPlaneAIDServer {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	m := &mockPlaneAIDServer{
		t:                t,
		resourceURL:      resourceURL,
		clientID:         "workit-mcp",
		clientAuth:       "test-plane-a-auth-key",
		kid:              "id-key-1",
		priv:             priv,
		pub:              pub,
		nowFn:            nowFn,
		accessTTL:        15 * time.Minute,
		accessScopes:     "openid profile workit:read workit:write",
		returnRefreshTok: "upstream-refresh-discard-me",
		emitIDToken:      true,
		passkeys:         make(map[string]*mockPlaneAPasskey),
		userHandles:      make(map[string]*string),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/auth/jwks", m.handleJWKS)
	mux.HandleFunc("/api/auth/oauth2/token", m.handleToken)
	mux.HandleFunc("/api/id/passkeys/v1/lookup", m.handleLookup)
	mux.HandleFunc("/api/id/passkeys/v1/counter", m.handleCounter)

	m.httpServer = httptest.NewServer(mux)
	m.issuer = m.httpServer.URL + "/api/auth"
	t.Cleanup(m.httpServer.Close)

	return m
}

func (m *mockPlaneAIDServer) registerPasskeyWithDeviceType(sub string, credID []byte, coseKey []byte, counter uint32, active bool, deviceType string, backedUp bool) string {
	m.mu.Lock()
	defer m.mu.Unlock()

	encodedID := encodeCanonicalBase64URL(credID)
	m.passkeys[sub+"|"+encodedID] = &mockPlaneAPasskey{
		sub:           sub,
		credentialID:  encodedID,
		active:        active,
		publicKeyCose: cloneBytes(coseKey),
		counter:       counter,
		backedUp:      backedUp,
		deviceType:    deviceType,
		transports:    []string{"internal", "hybrid"},
	}

	return encodedID
}

func (m *mockPlaneAIDServer) registerPasskey(sub string, credID []byte, coseKey []byte, counter uint32, active bool) string {
	return m.registerPasskeyWithDeviceType(sub, credID, coseKey, counter, active, "multiDevice", true)
}

func (m *mockPlaneAIDServer) handleJWKS(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	hook := m.onJWKS
	m.mu.Unlock()

	if hook != nil {
		hook()
	}

	m.mu.Lock()
	extraKids := cloneStringSlice(m.extraJWKSKids)
	m.mu.Unlock()

	keys := make([]jwkEntry, 0, 1+len(extraKids))
	keys = append(keys, jwkEntry{
		Kty: "OKP",
		Crv: "Ed25519",
		Kid: m.kid,
		Use: "sig",
		Alg: "EdDSA",
		X:   base64.RawURLEncoding.EncodeToString(m.pub),
	})

	for _, kid := range extraKids {
		keys = append(keys, jwkEntry{
			Kty: "OKP",
			Crv: "Ed25519",
			Kid: kid,
			Use: "sig",
			Alg: "EdDSA",
			X:   base64.RawURLEncoding.EncodeToString(m.pub),
		})
	}

	writeJSONResponse(w, http.StatusOK, jwksDocument{Keys: keys})
}

func (m *mockPlaneAIDServer) handleToken(w http.ResponseWriter, r *http.Request) {
	u, p, ok := r.BasicAuth()
	if !ok || u != m.clientID || p != m.clientAuth {
		writeOAuthError(w, http.StatusUnauthorized, errCodeInvalidClient, "bad basic auth")
		return
	}

	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "bad form")
		return
	}

	code := r.Form.Get("code")
	// Encode test subject & nonce in synthetic auth code "code:<sub|nonce>".
	parts := strings.SplitN(strings.TrimPrefix(code, "code:"), "|", 2)
	if len(parts) != 2 || parts[0] == "" {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidGrant, "bad test code")
		return
	}

	sub, nonce := parts[0], parts[1]

	m.mu.Lock()
	now := m.nowFn().UTC()
	accessTTL := m.accessTTL
	scopes := m.accessScopes
	refreshTok := m.returnRefreshTok
	emitID := m.emitIDToken
	overrideAccessIss := m.overrideAccessIss
	overrideAccessSub := m.overrideAccessSub
	overrideAccessAud := m.overrideAccessAud
	overrideIDIss := m.overrideIDIss
	overrideNonce := m.overrideIDNonce
	overrideSub := m.overrideIDSub
	overrideIDAud := m.overrideIDAud
	overrideIDKid := m.overrideIDKid
	overrideIDTTL := m.overrideIDTTL
	m.mu.Unlock()

	if overrideNonce != "" {
		nonce = overrideNonce
	}

	accessIss := m.issuer
	if overrideAccessIss != "" {
		accessIss = overrideAccessIss
	}

	accessSub := sub
	if overrideAccessSub != "" {
		accessSub = overrideAccessSub
	}

	var accessAud any = m.resourceURL
	if overrideAccessAud != nil {
		accessAud = overrideAccessAud
	}

	idIss := m.issuer
	if overrideIDIss != "" {
		idIss = overrideIDIss
	}

	idSub := sub
	if overrideSub != "" {
		idSub = overrideSub
	}

	var idAud any = m.clientID
	if overrideIDAud != nil {
		idAud = overrideIDAud
	}

	idKid := m.kid
	if overrideIDKid != "" {
		idKid = overrideIDKid
	}

	idTTL := accessTTL
	if overrideIDTTL != nil {
		idTTL = *overrideIDTTL
	}

	accessJWT, err := signEdDSAJWT(m.priv, map[string]string{
		"alg": "EdDSA",
		"typ": "at+jwt",
		"kid": m.kid,
	}, map[string]any{
		"iss":   accessIss,
		"sub":   accessSub,
		"aud":   accessAud,
		"scope": scopes,
		"iat":   now.Unix(),
		"exp":   now.Add(accessTTL).Unix(),
		"jti":   "jti-direct-human",
	})
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, err.Error())
		return
	}

	resp := map[string]any{
		"access_token":  accessJWT,
		"token_type":    "Bearer",
		"expires_in":    int(accessTTL.Seconds()),
		"refresh_token": refreshTok,
	}

	if emitID {
		idJWT, idErr := signEdDSAJWT(m.priv, map[string]string{
			"alg": "EdDSA",
			"typ": "JWT",
			"kid": idKid,
		}, map[string]any{
			"iss":   idIss,
			"sub":   idSub,
			"aud":   idAud,
			"nonce": nonce,
			"iat":   now.Unix(),
			"exp":   now.Add(idTTL).Unix(),
		})
		if idErr != nil {
			writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, idErr.Error())
			return
		}

		resp["id_token"] = idJWT
	}

	writeJSONResponse(w, http.StatusOK, resp)
}

func (m *mockPlaneAIDServer) handleLookup(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")

	if r.Method != http.MethodPost {
		writeOAuthError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllowed, "POST required")
		return
	}

	u, p, ok := r.BasicAuth()
	if !ok || u != m.clientID || p != m.clientAuth {
		writeJSONResponse(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}

	var req idPasskeyLookupRequest
	if err := readStrictCustodyJSON(w, r, &req); err != nil {
		writeJSONResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}

	m.mu.Lock()
	hook := m.onLookup
	m.mu.Unlock()

	if hook != nil {
		hook()
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.forceLookupStatus != 0 {
		writeJSONResponse(w, m.forceLookupStatus, map[string]string{"error": "forced_error"})
		return
	}

	var creds []idPasskeyCredential

	if req.CredentialID == "" {
		keys := make([]string, 0, len(m.passkeys))

		prefix := req.Sub + "|"
		for k, pk := range m.passkeys {
			if strings.HasPrefix(k, prefix) && pk.active {
				keys = append(keys, k)
			}
		}

		slices.Sort(keys)

		for _, k := range keys {
			pk := m.passkeys[k]
			creds = append(creds, idPasskeyCredential{
				CredentialID:     pk.credentialID,
				Active:           pk.active,
				PublicKeyCoseB64: base64.StdEncoding.EncodeToString(pk.publicKeyCose),
				Counter:          int64(pk.counter),
				DeviceType:       pk.deviceType,
				BackedUp:         pk.backedUp,
				Transports:       cloneStringSlice(pk.transports),
				PRFEnabled:       nil,
			})
		}

		if len(creds) == 0 {
			writeJSONResponse(w, http.StatusNotFound, map[string]string{"error": "passkey_not_found"})
			return
		}
	} else {
		pk, exists := m.passkeys[req.Sub+"|"+req.CredentialID]
		if !exists {
			writeJSONResponse(w, http.StatusNotFound, map[string]string{"error": "passkey_not_found"})
			return
		}

		creds = []idPasskeyCredential{{
			CredentialID:     pk.credentialID,
			Active:           pk.active,
			PublicKeyCoseB64: base64.StdEncoding.EncodeToString(pk.publicKeyCose),
			Counter:          int64(pk.counter),
			DeviceType:       pk.deviceType,
			BackedUp:         pk.backedUp,
			Transports:       cloneStringSlice(pk.transports),
			PRFEnabled:       nil,
		}}
	}

	now := m.nowFn().UTC().Unix()
	exp := now + 60
	userHandle := m.userHandles[req.Sub]

	hdr := map[string]string{
		"typ": vaultProofJWSJWTTyp,
		"alg": "EdDSA",
		"kid": m.kid,
	}

	rpID := defaultVaultRPID
	if m.overrideRPID != "" {
		rpID = m.overrideRPID
	}

	payload := idPasskeyProofPayload{
		Iss:              m.issuer,
		Aud:              req.Audience,
		Sub:              req.Sub,
		RPID:             rpID,
		UserHandleB64URL: userHandle,
		Nonce:            req.Nonce,
		IAT:              now,
		EXP:              exp,
		Credentials:      creds,
	}

	outer := idPasskeyLookupResponse{
		Iss:              payload.Iss,
		Aud:              payload.Aud,
		Sub:              payload.Sub,
		RPID:             payload.RPID,
		UserHandleB64URL: payload.UserHandleB64URL,
		Nonce:            payload.Nonce,
		IssuedAt:         payload.IAT,
		ExpiresAt:        payload.EXP,
		Credentials:      creds,
	}

	if m.mutateProof != nil {
		m.mutateProof(hdr, &payload, &outer)
	}

	jws, err := signEdDSAJWT(m.priv, hdr, payload)
	if err != nil {
		writeJSONResponse(w, http.StatusInternalServerError, map[string]string{"error": "sign_failed"})
		return
	}

	outer.ProofJWS = jws
	writeJSONResponse(w, http.StatusOK, outer)
}

func (m *mockPlaneAIDServer) handleCounter(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")

	if r.Method != http.MethodPost {
		writeOAuthError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllowed, "POST required")
		return
	}

	u, p, ok := r.BasicAuth()
	if !ok || u != m.clientID || p != m.clientAuth {
		writeJSONResponse(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}

	var req idPasskeyCounterRequest
	if err := readStrictCustodyJSON(w, r, &req); err != nil {
		writeJSONResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}

	m.mu.Lock()
	counterHook := m.onCounter
	m.mu.Unlock()

	if counterHook != nil {
		counterHook()
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	m.counterCalls++

	if m.forceCounter409 {
		writeJSONResponse(w, http.StatusConflict, map[string]string{"error": "counter_conflict"})
		return
	}

	pk, exists := m.passkeys[req.Sub+"|"+req.CredentialID]
	if !exists || !pk.active {
		writeJSONResponse(w, http.StatusNotFound, map[string]string{"error": "passkey_not_found"})
		return
	}

	if pk.counter != req.ExpectedCounter || req.NewCounter <= pk.counter {
		writeJSONResponse(w, http.StatusConflict, map[string]string{"error": "counter_conflict"})
		return
	}

	pk.counter = req.NewCounter
	writeJSONResponse(w, http.StatusOK, idPasskeyCounterResponse{Counter: pk.counter})
}

func loginTestVaultBrowserSession(
	ctx context.Context,
	t *testing.T,
	srv *Server,
	planeA *mockPlaneAIDServer,
	sub string,
	returnTo string,
) (*http.Cookie, string) {
	t.Helper()

	startPath := "/vault/auth/start"
	if returnTo != "" {
		startPath += "?return_to=" + url.QueryEscape(returnTo)
	}

	startReq := httptest.NewRequestWithContext(ctx, http.MethodGet, startPath, nil)
	startRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(startRec, startReq)

	if startRec.Code != http.StatusFound {
		t.Fatalf("GET %s = %d, body = %s", startPath, startRec.Code, startRec.Body.String())
	}

	loc, err := url.Parse(startRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect Location: %v", err)
	}

	state := loc.Query().Get("state")
	nonce := loc.Query().Get("nonce")

	var loginCookie *http.Cookie

	for _, c := range startRec.Result().Cookies() {
		if c.Name == srv.vaultAuth.loginCookieName {
			loginCookie = c
		}
	}

	if loginCookie == nil {
		t.Fatalf("missing transient login cookie %s", srv.vaultAuth.loginCookieName)
	}

	cbURL := fmt.Sprintf(
		"/vault/auth/callback?state=%s&code=%s&iss=%s",
		url.QueryEscape(state),
		url.QueryEscape("code:"+sub+"|"+nonce),
		url.QueryEscape(planeA.issuer),
	)
	cbReq := httptest.NewRequestWithContext(ctx, http.MethodGet, cbURL, nil)
	cbReq.AddCookie(loginCookie)
	cbRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cbRec, cbReq)

	if cbRec.Code != http.StatusFound {
		t.Fatalf("GET callback = %d, body = %s", cbRec.Code, cbRec.Body.String())
	}

	var sessCookie *http.Cookie

	for _, c := range cbRec.Result().Cookies() {
		if c.Name == srv.vaultAuth.sessionCookieName && c.Value != "" {
			sessCookie = c
		}
	}

	if sessCookie == nil {
		t.Fatalf("missing session cookie %s", srv.vaultAuth.sessionCookieName)
	}

	// Fetch CSRF token from same-origin GET /vault/v1/session.
	sessReq := httptest.NewRequestWithContext(ctx, http.MethodGet, "/vault/v1/session", nil)
	sessReq.Header.Set("Origin", srv.vaultAuth.resourceOrigin)
	sessReq.Header.Set("Sec-Fetch-Site", "same-origin")
	sessReq.AddCookie(sessCookie)
	sessRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(sessRec, sessReq)

	if sessRec.Code != http.StatusOK {
		t.Fatalf("GET /vault/v1/session = %d, body = %s", sessRec.Code, sessRec.Body.String())
	}

	var sessResp vaultSessionHTTPResponse
	if err := json.Unmarshal(sessRec.Body.Bytes(), &sessResp); err != nil {
		t.Fatalf("unmarshal session response: %v", err)
	}

	return sessCookie, sessResp.CSRFToken
}

func TestVaultAuthLogoutAndCallbackGuards(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	masterKey := bytes.Repeat([]byte{0x66}, masterKeyLen)
	resourceURL := "https://workit.automagik.si"
	now := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	planeA := newMockPlaneAIDServer(t, resourceURL, nowFn)

	dbPath := filepath.Join(t.TempDir(), "vault-logout.db")

	sqStore, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = sqStore.Close() })

	srv, err := NewServer(Config{
		BaseURL:                   resourceURL,
		ResourceURL:               resourceURL,
		UpstreamIssuer:            planeA.issuer,
		UpstreamAuthURL:           planeA.issuer + "/oauth2/authorize",
		UpstreamTokenURL:          planeA.issuer + "/oauth2/token",
		UpstreamJWKSURL:           planeA.issuer + "/jwks",
		UpstreamClientID:          planeA.clientID,
		UpstreamClientSecret:      planeA.clientAuth,
		UpstreamPasskeyLookupURL:  planeA.httpServer.URL + "/api/id/passkeys/v1/lookup",
		UpstreamPasskeyCounterURL: planeA.httpServer.URL + "/api/id/passkeys/v1/counter",
		MasterKey:                 masterKey,
		TokenStore:                sqStore,
		EnableBrowserVault:        true,
		HTTPClient:                planeA.httpServer.Client(),
		Now:                       nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	// Open redirect attempt on return_to MUST fail (400).
	badStart := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badStart, httptest.NewRequestWithContext(ctx, http.MethodGet, "/vault/auth/start?return_to=https://evil.example", nil))

	if badStart.Code != http.StatusBadRequest {
		t.Fatalf("open redirect return_to = %d, want 400", badStart.Code)
	}

	// Callback without login-binding cookie MUST fail (400).
	startRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(startRec, httptest.NewRequestWithContext(ctx, http.MethodGet, "/vault/auth/start", nil))
	loc, _ := url.Parse(startRec.Header().Get("Location"))
	state := loc.Query().Get("state")
	nonce := loc.Query().Get("nonce")

	cbNoCookie := httptest.NewRecorder()
	cbURL := fmt.Sprintf("/vault/auth/callback?state=%s&code=%s&iss=%s", url.QueryEscape(state), url.QueryEscape("code:user-x|"+nonce), url.QueryEscape(planeA.issuer))
	srv.Handler().ServeHTTP(cbNoCookie, httptest.NewRequestWithContext(ctx, http.MethodGet, cbURL, nil))

	if cbNoCookie.Code != http.StatusBadRequest {
		t.Fatalf("callback without login binding cookie = %d, want 400", cbNoCookie.Code)
	}

	// id_token nonce mismatch MUST fail (502).
	planeA.mu.Lock()
	planeA.overrideIDNonce = "wrong-nonce-value"
	planeA.mu.Unlock()

	startRec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(startRec2, httptest.NewRequestWithContext(ctx, http.MethodGet, "/vault/auth/start", nil))
	loc2, _ := url.Parse(startRec2.Header().Get("Location"))

	var loginCookie2 *http.Cookie

	for _, c := range startRec2.Result().Cookies() {
		if c.Name == srv.vaultAuth.loginCookieName {
			loginCookie2 = c
		}
	}

	cbBadNonceReq := httptest.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf(
		"/vault/auth/callback?state=%s&code=%s&iss=%s",
		url.QueryEscape(loc2.Query().Get("state")),
		url.QueryEscape("code:user-x|"+loc2.Query().Get("nonce")),
		url.QueryEscape(planeA.issuer),
	), nil)
	cbBadNonceReq.AddCookie(loginCookie2)
	cbBadNonceRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cbBadNonceRec, cbBadNonceReq)

	if cbBadNonceRec.Code != http.StatusBadGateway {
		t.Fatalf("id_token nonce mismatch = %d, want 502", cbBadNonceRec.Code)
	}

	planeA.mu.Lock()
	planeA.overrideIDNonce = ""
	planeA.mu.Unlock()

	// Missing id_token (access-token-only response) MUST be rejected with zero sessions created!
	planeA.mu.Lock()
	planeA.emitIDToken = false
	planeA.mu.Unlock()

	startRecNoID := httptest.NewRecorder()
	srv.Handler().ServeHTTP(startRecNoID, httptest.NewRequestWithContext(ctx, http.MethodGet, "/vault/auth/start", nil))
	locNoID, _ := url.Parse(startRecNoID.Header().Get("Location"))

	var loginCookieNoID *http.Cookie

	for _, c := range startRecNoID.Result().Cookies() {
		if c.Name == srv.vaultAuth.loginCookieName {
			loginCookieNoID = c
		}
	}

	cbNoIDReq := httptest.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf(
		"/vault/auth/callback?state=%s&code=%s&iss=%s",
		url.QueryEscape(locNoID.Query().Get("state")),
		url.QueryEscape("code:user-no-id|"+locNoID.Query().Get("nonce")),
		url.QueryEscape(planeA.issuer),
	), nil)
	cbNoIDReq.AddCookie(loginCookieNoID)
	cbNoIDRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cbNoIDRec, cbNoIDReq)

	if cbNoIDRec.Code != http.StatusBadGateway {
		t.Fatalf("missing id_token callback = %d, want 502", cbNoIDRec.Code)
	}

	srv.vaultAuth.mu.Lock()
	noIDSessCount := len(srv.vaultAuth.sessions)
	srv.vaultAuth.mu.Unlock()

	if noIDSessCount != 0 {
		t.Fatalf("missing id_token must create 0 sessions, got %d", noIDSessCount)
	}

	planeA.mu.Lock()
	planeA.emitIDToken = true
	planeA.mu.Unlock()

	// id_token exact-deadline expiration (exp == now) MUST be rejected!
	zeroTTL := time.Duration(0)

	planeA.mu.Lock()
	planeA.overrideIDTTL = &zeroTTL
	planeA.mu.Unlock()

	startRecExpID := httptest.NewRecorder()
	srv.Handler().ServeHTTP(startRecExpID, httptest.NewRequestWithContext(ctx, http.MethodGet, "/vault/auth/start", nil))
	locExpID, _ := url.Parse(startRecExpID.Header().Get("Location"))

	var loginCookieExpID *http.Cookie

	for _, c := range startRecExpID.Result().Cookies() {
		if c.Name == srv.vaultAuth.loginCookieName {
			loginCookieExpID = c
		}
	}

	cbExpIDReq := httptest.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf(
		"/vault/auth/callback?state=%s&code=%s&iss=%s",
		url.QueryEscape(locExpID.Query().Get("state")),
		url.QueryEscape("code:user-exp-id|"+locExpID.Query().Get("nonce")),
		url.QueryEscape(planeA.issuer),
	), nil)
	cbExpIDReq.AddCookie(loginCookieExpID)
	cbExpIDRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cbExpIDRec, cbExpIDReq)

	if cbExpIDRec.Code != http.StatusBadGateway {
		t.Fatalf("exact-deadline id_token callback = %d, want 502", cbExpIDRec.Code)
	}

	srv.vaultAuth.mu.Lock()
	expIDSessCount := len(srv.vaultAuth.sessions)
	srv.vaultAuth.mu.Unlock()

	if expIDSessCount != 0 {
		t.Fatalf("exact-deadline id_token must create 0 sessions, got %d", expIDSessCount)
	}

	// access_token exact-deadline expiration (exp == now) while id_token is still strictly unexpired MUST be rejected!
	validIDTTL := 15 * time.Minute

	planeA.mu.Lock()
	planeA.accessTTL = 0
	planeA.overrideIDTTL = &validIDTTL
	planeA.mu.Unlock()

	startRecExpAT := httptest.NewRecorder()
	srv.Handler().ServeHTTP(startRecExpAT, httptest.NewRequestWithContext(ctx, http.MethodGet, "/vault/auth/start", nil))
	locExpAT, _ := url.Parse(startRecExpAT.Header().Get("Location"))

	var loginCookieExpAT *http.Cookie

	for _, c := range startRecExpAT.Result().Cookies() {
		if c.Name == srv.vaultAuth.loginCookieName {
			loginCookieExpAT = c
		}
	}

	cbExpATReq := httptest.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf(
		"/vault/auth/callback?state=%s&code=%s&iss=%s",
		url.QueryEscape(locExpAT.Query().Get("state")),
		url.QueryEscape("code:user-exp-at|"+locExpAT.Query().Get("nonce")),
		url.QueryEscape(planeA.issuer),
	), nil)
	cbExpATReq.AddCookie(loginCookieExpAT)
	cbExpATRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cbExpATRec, cbExpATReq)

	if cbExpATRec.Code != http.StatusBadGateway {
		t.Fatalf("exact-deadline access_token callback = %d, want 502", cbExpATRec.Code)
	}

	srv.vaultAuth.mu.Lock()
	expATSessCount := len(srv.vaultAuth.sessions)
	srv.vaultAuth.mu.Unlock()

	if expATSessCount != 0 {
		t.Fatalf("exact-deadline access_token must create 0 sessions, got %d", expATSessCount)
	}

	planeA.mu.Lock()
	planeA.accessTTL = 15 * time.Minute
	planeA.overrideIDTTL = nil
	planeA.mu.Unlock()

	// Normal login + POST /vault/auth/logout clears session and subsequent /vault/v1/session returns 401.
	sessCookie, csrfToken := loginTestVaultBrowserSession(ctx, t, srv, planeA, "user-logout", "/vault")

	logoutReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/auth/logout", nil)
	logoutReq.Header.Set("Origin", resourceURL)
	logoutReq.Header.Set(vaultCSRFHeader, csrfToken)
	logoutReq.AddCookie(sessCookie)
	logoutRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(logoutRec, logoutReq)

	if logoutRec.Code != http.StatusNoContent {
		t.Fatalf("POST /vault/auth/logout = %d, want 204", logoutRec.Code)
	}

	afterReq := httptest.NewRequestWithContext(ctx, http.MethodGet, "/vault/v1/session", nil)
	afterReq.AddCookie(sessCookie)
	afterRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(afterRec, afterReq)

	if afterRec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /vault/v1/session after logout = %d, want 401", afterRec.Code)
	}
}

func TestVaultAuthConcurrentChallengeLogoutCloseRaceAndMidFlightLogout(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	masterKey := bytes.Repeat([]byte{0x67}, masterKeyLen)
	resourceURL := "https://workit.automagik.si"
	baseNow := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)

	var clockMu sync.Mutex
	curNow := baseNow
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()

		return curNow
	}

	planeA := newMockPlaneAIDServer(t, resourceURL, nowFn)

	dbPath := filepath.Join(t.TempDir(), "vault-race.db")

	store, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = store.Close() })

	srv, err := NewServer(Config{
		BaseURL:                   resourceURL,
		ResourceURL:               resourceURL,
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
		HTTPClient:                planeA.httpServer.Client(),
		Now:                       nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	// 1. Synchronized mid-flight logout during paused Plane A /lookup MUST return 401 and leave 0 permits in RAM!
	sub := "user-midflight-logout"

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	credRaw := bytes.Repeat([]byte{0x71}, 20)
	credID := planeA.registerPasskey(sub, credRaw, encodeTestCOSEEd25519(edPub), 0, true)
	sessCookie, csrfToken := loginTestVaultBrowserSession(ctx, t, srv, planeA, sub, "/vault")

	chReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/challenge", strings.NewReader(`{"action":"vault_unlock"}`))
	chReq.Header.Set("Origin", resourceURL)
	chReq.Header.Set(vaultCSRFHeader, csrfToken)
	chReq.AddCookie(sessCookie)
	chRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(chRec, chReq)

	if chRec.Code != http.StatusOK {
		t.Fatalf("POST /vault/v1/challenge = %d, body = %s", chRec.Code, chRec.Body.String())
	}

	var chResp vaultChallengeHTTPResponse
	if unmErr := json.Unmarshal(chRec.Body.Bytes(), &chResp); unmErr != nil {
		t.Fatal(unmErr)
	}

	chBytes, err := decodeCanonicalBase64URL(chResp.Challenge, vaultChallengeBytes)
	if err != nil {
		t.Fatal(err)
	}

	cd := buildTestClientDataJSON("webauthn.get", chBytes, resourceURL, nil)
	ad := buildTestAuthData(defaultVaultRPID, vaultWebAuthnFlagUP|vaultWebAuthnFlagUV|vaultWebAuthnFlagBE|vaultWebAuthnFlagBS, 0, nil)
	sig := signTestAssertion(t, edPriv, vaultCOSEAlgEdDSA, ad, cd)

	verifyBodyBytes, _ := json.Marshal(vaultVerifyHTTPRequest{
		ChallengeID:       chResp.ChallengeID,
		RawID:             credID,
		ClientDataJSON:    encodeCanonicalBase64URL(cd),
		AuthenticatorData: encodeCanonicalBase64URL(ad),
		Signature:         encodeCanonicalBase64URL(sig),
	})

	lookupEntered := make(chan struct{})
	lookupRelease := make(chan struct{})

	planeA.mu.Lock()
	planeA.onLookup = func() {
		close(lookupEntered)
		<-lookupRelease
	}
	planeA.mu.Unlock()

	verifyRec := httptest.NewRecorder()
	verifyDone := make(chan struct{})

	go func() {
		defer close(verifyDone)

		vReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/verify", bytes.NewReader(verifyBodyBytes))
		vReq.Header.Set("Origin", resourceURL)
		vReq.Header.Set(vaultCSRFHeader, csrfToken)
		vReq.AddCookie(sessCookie)
		srv.Handler().ServeHTTP(verifyRec, vReq)
	}()

	// Wait until /vault/v1/verify is paused inside Plane A /lookup, then log out!
	<-lookupEntered

	logoutReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/auth/logout", nil)
	logoutReq.Header.Set("Origin", resourceURL)
	logoutReq.Header.Set(vaultCSRFHeader, csrfToken)
	logoutReq.AddCookie(sessCookie)
	logoutRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(logoutRec, logoutReq)

	if logoutRec.Code != http.StatusNoContent {
		t.Fatalf("mid-flight logout = %d, want 204", logoutRec.Code)
	}

	// Resume Plane A /lookup and assert verify returns 401 and inserts 0 permits!
	close(lookupRelease)
	<-verifyDone

	planeA.mu.Lock()
	planeA.onLookup = nil
	planeA.mu.Unlock()

	if verifyRec.Code != http.StatusUnauthorized {
		t.Fatalf("verify after mid-flight logout = %d, body = %s, want 401", verifyRec.Code, verifyRec.Body.String())
	}

	srv.vaultAuth.mu.Lock()
	permitsInRAM := len(srv.vaultAuth.permits)
	sessionsInRAM := len(srv.vaultAuth.sessions)
	srv.vaultAuth.mu.Unlock()

	if permitsInRAM != 0 || sessionsInRAM != 0 {
		t.Fatalf("after mid-flight logout: permits=%d sessions=%d, want (0, 0)", permitsInRAM, sessionsInRAM)
	}

	// 2. Concurrent /vault/v1/challenge + logout + Close under -race MUST never race on challenge bytes!
	sessCookie2, csrf2 := loginTestVaultBrowserSession(ctx, t, srv, planeA, "user-race-challenge", "/vault")

	var wg sync.WaitGroup

	start := make(chan struct{})

	for range 12 {
		wg.Add(1)

		go func() {
			defer wg.Done()

			<-start

			req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/challenge", strings.NewReader(`{"action":"vault_unlock"}`))
			req.Header.Set("Origin", resourceURL)
			req.Header.Set(vaultCSRFHeader, csrf2)
			req.AddCookie(sessCookie2)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			if rec.Code == http.StatusOK {
				var out vaultChallengeHTTPResponse
				if decErr := json.Unmarshal(rec.Body.Bytes(), &out); decErr != nil {
					t.Errorf("decode challenge response: %v", decErr)
					return
				}

				if _, bErr := decodeCanonicalBase64URL(out.Challenge, vaultChallengeBytes); bErr != nil {
					t.Errorf("invalid challenge base64url: %v", bErr)
				}
			} else if rec.Code != http.StatusUnauthorized {
				t.Errorf("concurrent challenge status = %d, want 200 or 401", rec.Code)
			}
		}()
	}

	wg.Add(2)

	go func() {
		defer wg.Done()

		<-start

		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/auth/logout", nil)
		req.Header.Set("Origin", resourceURL)
		req.Header.Set(vaultCSRFHeader, csrf2)
		req.AddCookie(sessCookie2)
		srv.Handler().ServeHTTP(httptest.NewRecorder(), req)
	}()

	go func() {
		defer wg.Done()

		<-start
		srv.vaultAuth.Close()
	}()

	close(start)
	wg.Wait()
}

func TestVaultAuthStrictlyExclusiveDeadlines(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	masterKey := bytes.Repeat([]byte{0x68}, masterKeyLen)
	resourceURL := "https://workit.automagik.si"
	baseNow := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)

	var clockMu sync.Mutex
	curNow := baseNow
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()

		return curNow
	}
	setNow := func(ts time.Time) {
		clockMu.Lock()
		curNow = ts
		clockMu.Unlock()
	}

	planeA := newMockPlaneAIDServer(t, resourceURL, nowFn)

	dbPath := filepath.Join(t.TempDir(), "vault-exp.db")

	store, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = store.Close() })

	srv, err := NewServer(Config{
		BaseURL:                   resourceURL,
		ResourceURL:               resourceURL,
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
		HTTPClient:                planeA.httpServer.Client(),
		Now:                       nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	// 1. Login state exact deadline (now == ExpiresAt) -> rejected!
	startRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(startRec, httptest.NewRequestWithContext(ctx, http.MethodGet, "/vault/auth/start", nil))
	loc, _ := url.Parse(startRec.Header().Get("Location"))
	loginState := loc.Query().Get("state")

	setNow(baseNow.Add(vaultLoginStateTTL))

	if _, ok := srv.vaultAuth.consumeLoginState(loginState, nowFn()); ok {
		t.Fatal("login state accepted at exact deadline now == ExpiresAt, want rejected")
	}

	// 2. Session exact deadline (now == ExpiresAt) -> rejected!
	setNow(baseNow)
	sessCookie, csrfToken := loginTestVaultBrowserSession(ctx, t, srv, planeA, "user-exact-exp", "/vault")

	setNow(baseNow.Add(vaultMaxSessionTTL))
	sessReq := httptest.NewRequestWithContext(ctx, http.MethodGet, "/vault/v1/session", nil)
	sessReq.AddCookie(sessCookie)
	sessRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(sessRec, sessReq)

	if sessRec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /vault/v1/session at exact deadline = %d, want 401", sessRec.Code)
	}

	// 3. Challenge exact deadline (now == ExpiresAt) -> rejected!
	setNow(baseNow)
	sub := "user-exact-exp-2"

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	credRaw := bytes.Repeat([]byte{0x72}, 20)
	credID := planeA.registerPasskey(sub, credRaw, encodeTestCOSEEd25519(edPub), 0, true)
	sessCookie, csrfToken = loginTestVaultBrowserSession(ctx, t, srv, planeA, sub, "/vault")

	issueCh := func() vaultChallengeHTTPResponse {
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/challenge", strings.NewReader(`{"action":"vault_unlock"}`))
		req.Header.Set("Origin", resourceURL)
		req.Header.Set(vaultCSRFHeader, csrfToken)
		req.AddCookie(sessCookie)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("challenge = %d, body = %s", rec.Code, rec.Body.String())
		}

		var out vaultChallengeHTTPResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}

		return out
	}

	sendVerify := func(ch vaultChallengeHTTPResponse) *httptest.ResponseRecorder {
		chBytes, decErr := decodeCanonicalBase64URL(ch.Challenge, vaultChallengeBytes)
		if decErr != nil {
			t.Fatal(decErr)
		}

		cd := buildTestClientDataJSON("webauthn.get", chBytes, resourceURL, nil)
		ad := buildTestAuthData(defaultVaultRPID, vaultWebAuthnFlagUP|vaultWebAuthnFlagUV|vaultWebAuthnFlagBE|vaultWebAuthnFlagBS, 0, nil)
		sig := signTestAssertion(t, edPriv, vaultCOSEAlgEdDSA, ad, cd)

		bodyBytes, _ := json.Marshal(vaultVerifyHTTPRequest{
			ChallengeID:       ch.ChallengeID,
			RawID:             credID,
			ClientDataJSON:    encodeCanonicalBase64URL(cd),
			AuthenticatorData: encodeCanonicalBase64URL(ad),
			Signature:         encodeCanonicalBase64URL(sig),
		})
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/verify", bytes.NewReader(bodyBytes))
		req.Header.Set("Origin", resourceURL)
		req.Header.Set(vaultCSRFHeader, csrfToken)
		req.AddCookie(sessCookie)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		return rec
	}

	chAtExp := issueCh()
	setNow(chAtExp.ExpiresAt)

	if rec := sendVerify(chAtExp); rec.Code != http.StatusGone {
		t.Fatalf("verify at exact challenge deadline = %d, want 410", rec.Code)
	}

	// 4. proofJws / ID lookup exact deadline (now == exp) AND non-positive lifetime (exp == iat) -> rejected!
	setNow(baseNow.Add(10 * time.Second))

	planeA.mu.Lock()
	planeA.mutateProof = func(_ map[string]string, p *idPasskeyProofPayload, o *idPasskeyLookupResponse) {
		p.IAT = nowFn().Unix() - 10
		p.EXP = nowFn().Unix() // exact deadline: now == exp
		o.IssuedAt = p.IAT
		o.ExpiresAt = p.EXP
	}
	planeA.mu.Unlock()

	if rec := sendVerify(issueCh()); rec.Code != http.StatusForbidden {
		t.Fatalf("verify at exact proofJws deadline (now == exp) = %d, want 403", rec.Code)
	}

	planeA.mu.Lock()
	planeA.mutateProof = func(_ map[string]string, p *idPasskeyProofPayload, o *idPasskeyLookupResponse) {
		p.IAT = nowFn().Unix()
		p.EXP = p.IAT // non-positive lifetime (exp <= iat)
		o.IssuedAt = p.IAT
		o.ExpiresAt = p.EXP
	}
	planeA.mu.Unlock()

	if rec := sendVerify(issueCh()); rec.Code != http.StatusForbidden {
		t.Fatalf("verify with non-positive proofJws lifetime (exp == iat) = %d, want 403", rec.Code)
	}

	planeA.mu.Lock()
	planeA.mutateProof = nil
	planeA.mu.Unlock()

	// 5. Permit exact deadline (now == ExpiresAt) -> rejected!
	okRec := sendVerify(issueCh())
	if okRec.Code != http.StatusOK {
		t.Fatalf("verify for permit exact deadline = %d, body = %s", okRec.Code, okRec.Body.String())
	}

	var permitResp vaultVerifyHTTPResponse
	if err := json.Unmarshal(okRec.Body.Bytes(), &permitResp); err != nil {
		t.Fatal(err)
	}

	tenant := TenantKey{Issuer: planeA.issuer, Subject: sub}

	setNow(permitResp.ExpiresAt)

	if _, pErr := srv.vaultAuth.consumePermit(tenant, sessCookie.Value, permitResp.PermitID, "vault_unlock", 0, 0, nil); !errors.Is(pErr, errVaultPermitNotFound) {
		t.Fatalf("consumePermit at exact deadline err = %v, want errVaultPermitNotFound", pErr)
	}
}

type blockingVaultBodyReader struct {
	data    []byte
	offset  int
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func (r *blockingVaultBodyReader) Read(p []byte) (int, error) {
	r.once.Do(func() {
		close(r.entered)
		<-r.release
	})

	if r.offset >= len(r.data) {
		return 0, io.EOF
	}

	n := copy(p, r.data[r.offset:])
	r.offset += n

	return n, nil
}

func TestVaultAuthClockAdvanceDuringInsertionLockAndIDVerify(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	masterKey := bytes.Repeat([]byte{0x69}, masterKeyLen)
	resourceURL := "https://workit.automagik.si"
	baseNow := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)

	var clockMu sync.Mutex
	curNow := baseNow
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()

		return curNow
	}
	setNow := func(ts time.Time) {
		clockMu.Lock()
		curNow = ts
		clockMu.Unlock()
	}

	planeA := newMockPlaneAIDServer(t, resourceURL, nowFn)

	dbPath := filepath.Join(t.TempDir(), "vault-clock-lock.db")

	store, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = store.Close() })

	srv, err := NewServer(Config{
		BaseURL:                   resourceURL,
		ResourceURL:               resourceURL,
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
		HTTPClient:                planeA.httpServer.Client(),
		Now:                       nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	// 1. Advance clock past session deadline during the wait right before insertChallenge acquires m.mu.
	sessCookie, csrfToken := loginTestVaultBrowserSession(ctx, t, srv, planeA, "user-clock-ch", "/vault")

	bodyReader := &blockingVaultBodyReader{
		data:    []byte(`{"action":"vault_unlock"}`),
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}

	chRec := httptest.NewRecorder()
	chDone := make(chan struct{})

	go func() {
		defer close(chDone)

		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/challenge", bodyReader)
		req.Header.Set("Origin", resourceURL)
		req.Header.Set(vaultCSRFHeader, csrfToken)
		req.AddCookie(sessCookie)
		srv.Handler().ServeHTTP(chRec, req)
	}()

	<-bodyReader.entered

	// Hold m.mu while releasing body read so insertChallenge waits on m.mu, then advance clock to exact session deadline!
	srv.vaultAuth.mu.Lock()
	close(bodyReader.release)
	setNow(baseNow.Add(vaultMaxSessionTTL))
	srv.vaultAuth.mu.Unlock()

	<-chDone

	if chRec.Code != http.StatusUnauthorized {
		t.Fatalf("POST /vault/v1/challenge across deadline = %d, body = %s, want 401", chRec.Code, chRec.Body.String())
	}

	srv.vaultAuth.mu.Lock()
	chCount := len(srv.vaultAuth.challenges)
	srv.vaultAuth.mu.Unlock()

	if chCount != 0 {
		t.Fatalf("expired challenge wait must publish 0 challenges, got %d", chCount)
	}

	// 2. Advance clock past session deadline during the wait right before insertPermit acquires m.mu.
	setNow(baseNow)
	sub := "user-clock-permit"

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	credRaw := bytes.Repeat([]byte{0x74}, 20)
	credID := planeA.registerPasskeyWithDeviceType(sub, credRaw, encodeTestCOSEEd25519(edPub), 1, true, "singleDevice", false)
	sessCookie, csrfToken = loginTestVaultBrowserSession(ctx, t, srv, planeA, sub, "/vault")

	chReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/challenge", strings.NewReader(`{"action":"vault_unlock"}`))
	chReq.Header.Set("Origin", resourceURL)
	chReq.Header.Set(vaultCSRFHeader, csrfToken)
	chReq.AddCookie(sessCookie)
	chRec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(chRec2, chReq)

	if chRec2.Code != http.StatusOK {
		t.Fatalf("POST /vault/v1/challenge = %d, body = %s", chRec2.Code, chRec2.Body.String())
	}

	var chResp vaultChallengeHTTPResponse
	if unmErr := json.Unmarshal(chRec2.Body.Bytes(), &chResp); unmErr != nil {
		t.Fatal(unmErr)
	}

	chBytes, err := decodeCanonicalBase64URL(chResp.Challenge, vaultChallengeBytes)
	if err != nil {
		t.Fatal(err)
	}

	cd := buildTestClientDataJSON("webauthn.get", chBytes, resourceURL, nil)
	ad := buildTestAuthData(defaultVaultRPID, vaultWebAuthnFlagUP|vaultWebAuthnFlagUV, 2, nil)
	sig := signTestAssertion(t, edPriv, vaultCOSEAlgEdDSA, ad, cd)

	verifyBodyBytes, _ := json.Marshal(vaultVerifyHTTPRequest{
		ChallengeID:       chResp.ChallengeID,
		RawID:             credID,
		ClientDataJSON:    encodeCanonicalBase64URL(cd),
		AuthenticatorData: encodeCanonicalBase64URL(ad),
		Signature:         encodeCanonicalBase64URL(sig),
	})

	counterEntered := make(chan struct{})
	counterRelease := make(chan struct{})

	planeA.mu.Lock()
	planeA.onCounter = func() {
		close(counterEntered)
		<-counterRelease
	}
	planeA.mu.Unlock()

	verifyRec := httptest.NewRecorder()
	verifyDone := make(chan struct{})

	go func() {
		defer close(verifyDone)

		vReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/verify", bytes.NewReader(verifyBodyBytes))
		vReq.Header.Set("Origin", resourceURL)
		vReq.Header.Set(vaultCSRFHeader, csrfToken)
		vReq.AddCookie(sessCookie)
		srv.Handler().ServeHTTP(verifyRec, vReq)
	}()

	<-counterEntered

	// Hold m.mu while releasing /counter so insertPermit blocks on m.mu, then advance clock past session deadline!
	srv.vaultAuth.mu.Lock()
	close(counterRelease)
	setNow(baseNow.Add(vaultMaxSessionTTL))
	srv.vaultAuth.mu.Unlock()

	<-verifyDone

	planeA.mu.Lock()
	planeA.onCounter = nil
	planeA.mu.Unlock()

	if verifyRec.Code != http.StatusUnauthorized {
		t.Fatalf("POST /vault/v1/verify across deadline = %d, body = %s, want 401", verifyRec.Code, verifyRec.Body.String())
	}

	srv.vaultAuth.mu.Lock()
	permitCount := len(srv.vaultAuth.permits)
	srv.vaultAuth.mu.Unlock()

	if permitCount != 0 {
		t.Fatalf("expired permit wait must publish 0 permits, got %d", permitCount)
	}

	// 3. Advance clock during /vault/auth/callback id_token JWKS verification past id_token.exp (within clock skew) -> 502 and 0 sessions!
	setNow(baseNow)

	shortIDTTL := 5 * time.Second

	planeA.mu.Lock()
	planeA.accessTTL = 15 * time.Minute
	planeA.overrideIDTTL = &shortIDTTL
	planeA.overrideIDKid = "id-key-refresh-1"
	planeA.extraJWKSKids = nil
	planeA.onJWKS = func() {
		planeA.mu.Lock()
		planeA.extraJWKSKids = []string{"id-key-refresh-1"}
		planeA.mu.Unlock()
		// Advance clock to exact id_token expiry during id_token JWKS lookup (still inside 30s defaultClockSkew!).
		setNow(baseNow.Add(shortIDTTL))
	}
	planeA.mu.Unlock()

	startRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(startRec, httptest.NewRequestWithContext(ctx, http.MethodGet, "/vault/auth/start", nil))
	loc, _ := url.Parse(startRec.Header().Get("Location"))

	var loginCookie *http.Cookie

	for _, c := range startRec.Result().Cookies() {
		if c.Name == srv.vaultAuth.loginCookieName {
			loginCookie = c
		}
	}

	cbReq := httptest.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf(
		"/vault/auth/callback?state=%s&code=%s&iss=%s",
		url.QueryEscape(loc.Query().Get("state")),
		url.QueryEscape("code:user-clock-idverify|"+loc.Query().Get("nonce")),
		url.QueryEscape(planeA.issuer),
	), nil)
	cbReq.AddCookie(loginCookie)
	cbRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cbRec, cbReq)

	if cbRec.Code != http.StatusBadGateway {
		t.Fatalf("callback with id_token expiring during JWKS verify = %d, body = %s, want 502", cbRec.Code, cbRec.Body.String())
	}

	srv.vaultAuth.mu.Lock()
	sessCountAfterID := len(srv.vaultAuth.sessions)
	srv.vaultAuth.mu.Unlock()

	if sessCountAfterID != 0 {
		t.Fatalf("callback with id_token expiring during verify must create 0 sessions, got %d", sessCountAfterID)
	}

	// 4. Advance clock during /vault/auth/callback id_token JWKS verification past access_token.exp -> 502 and 0 sessions!
	setNow(baseNow)

	longIDTTL := 15 * time.Minute

	planeA.mu.Lock()
	planeA.accessTTL = 5 * time.Second
	planeA.overrideIDTTL = &longIDTTL
	planeA.overrideIDKid = "id-key-refresh-2"
	planeA.onJWKS = func() {
		planeA.mu.Lock()
		planeA.extraJWKSKids = []string{"id-key-refresh-1", "id-key-refresh-2"}
		planeA.mu.Unlock()
		setNow(baseNow.Add(5 * time.Second))
	}
	planeA.mu.Unlock()

	startRecAT := httptest.NewRecorder()
	srv.Handler().ServeHTTP(startRecAT, httptest.NewRequestWithContext(ctx, http.MethodGet, "/vault/auth/start", nil))
	locAT, _ := url.Parse(startRecAT.Header().Get("Location"))

	var loginCookieAT *http.Cookie

	for _, c := range startRecAT.Result().Cookies() {
		if c.Name == srv.vaultAuth.loginCookieName {
			loginCookieAT = c
		}
	}

	cbReqAT := httptest.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf(
		"/vault/auth/callback?state=%s&code=%s&iss=%s",
		url.QueryEscape(locAT.Query().Get("state")),
		url.QueryEscape("code:user-clock-atverify|"+locAT.Query().Get("nonce")),
		url.QueryEscape(planeA.issuer),
	), nil)
	cbReqAT.AddCookie(loginCookieAT)
	cbRecAT := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cbRecAT, cbReqAT)

	if cbRecAT.Code != http.StatusBadGateway {
		t.Fatalf("callback with access_token expiring during id_token verify = %d, body = %s, want 502", cbRecAT.Code, cbRecAT.Body.String())
	}

	srv.vaultAuth.mu.Lock()
	sessCountAfterAT := len(srv.vaultAuth.sessions)
	srv.vaultAuth.mu.Unlock()

	if sessCountAfterAT != 0 {
		t.Fatalf("callback with access_token expiring during verify must create 0 sessions, got %d", sessCountAfterAT)
	}
}

func TestVaultAuthCallbackExactRawClaims(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	masterKey := bytes.Repeat([]byte{0x6a}, masterKeyLen)
	resourceURL := "https://workit.automagik.si"
	now := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	cases := []struct {
		name  string
		setup func(planeA *mockPlaneAIDServer)
	}{
		{
			name: "id_token_iss_whitespace",
			setup: func(planeA *mockPlaneAIDServer) {
				planeA.overrideIDIss = " " + planeA.issuer + " "
			},
		},
		{
			name: "access_token_iss_whitespace",
			setup: func(planeA *mockPlaneAIDServer) {
				planeA.overrideAccessIss = " " + planeA.issuer + " "
			},
		},
		{
			name: "id_token_sub_whitespace",
			setup: func(planeA *mockPlaneAIDServer) {
				planeA.overrideIDSub = " user-raw-claim "
			},
		},
		{
			name: "both_sub_whitespace",
			setup: func(planeA *mockPlaneAIDServer) {
				planeA.overrideAccessSub = " user-raw-claim "
				planeA.overrideIDSub = " user-raw-claim "
			},
		},
		{
			name: "id_token_sub_mismatch",
			setup: func(planeA *mockPlaneAIDServer) {
				planeA.overrideIDSub = "other-user-sub"
			},
		},
		{
			name: "id_token_aud_whitespace_string",
			setup: func(planeA *mockPlaneAIDServer) {
				planeA.overrideIDAud = " " + planeA.clientID + " "
			},
		},
		{
			name: "id_token_aud_whitespace_array",
			setup: func(planeA *mockPlaneAIDServer) {
				planeA.overrideIDAud = []string{" " + planeA.clientID + " "}
			},
		},
		{
			name: "id_token_aud_mismatch",
			setup: func(planeA *mockPlaneAIDServer) {
				planeA.overrideIDAud = "other-client-id"
			},
		},
		{
			name: "access_token_aud_whitespace",
			setup: func(planeA *mockPlaneAIDServer) {
				planeA.overrideAccessAud = " " + resourceURL + " "
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			planeA := newMockPlaneAIDServer(t, resourceURL, nowFn)
			tc.setup(planeA)

			dbPath := filepath.Join(t.TempDir(), "vault-raw-claims.db")

			store, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
			if err != nil {
				t.Fatal(err)
			}

			t.Cleanup(func() { _ = store.Close() })

			srv, err := NewServer(Config{
				BaseURL:                   resourceURL,
				ResourceURL:               resourceURL,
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
				HTTPClient:                planeA.httpServer.Client(),
				Now:                       nowFn,
			})
			if err != nil {
				t.Fatal(err)
			}

			t.Cleanup(func() { _ = srv.Close() })

			startRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(startRec, httptest.NewRequestWithContext(ctx, http.MethodGet, "/vault/auth/start", nil))
			loc, _ := url.Parse(startRec.Header().Get("Location"))

			var loginCookie *http.Cookie

			for _, c := range startRec.Result().Cookies() {
				if c.Name == srv.vaultAuth.loginCookieName {
					loginCookie = c
				}
			}

			cbReq := httptest.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf(
				"/vault/auth/callback?state=%s&code=%s&iss=%s",
				url.QueryEscape(loc.Query().Get("state")),
				url.QueryEscape("code:user-raw-claim|"+loc.Query().Get("nonce")),
				url.QueryEscape(planeA.issuer),
			), nil)
			cbReq.AddCookie(loginCookie)
			cbRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(cbRec, cbReq)

			if cbRec.Code != http.StatusBadGateway {
				t.Fatalf("%s callback = %d, body = %s, want 502", tc.name, cbRec.Code, cbRec.Body.String())
			}

			srv.vaultAuth.mu.Lock()
			sessCount := len(srv.vaultAuth.sessions)
			srv.vaultAuth.mu.Unlock()

			if sessCount != 0 {
				t.Fatalf("%s must create 0 sessions, got %d", tc.name, sessCount)
			}
		})
	}
}

func newClockProbeVaultAuthManager(t *testing.T, deadline time.Time) (*vaultAuthManager, *int, *bool) {
	t.Helper()

	var (
		clockCalls  int
		sawUnlocked bool
		m           *vaultAuthManager
	)

	m = &vaultAuthManager{
		sessionCookieName: vaultSessionCookieHTTPS,
		resourceOrigin:    "https://workit.automagik.si",
		rpID:              defaultVaultRPID,
		loginStates:       make(map[string]*vaultLoginState),
		sessions:          make(map[string]*vaultSession),
		challenges:        make(map[string]*vaultChallenge),
		permits:           make(map[string]*vaultPermit),
		nowFn: func() time.Time {
			clockCalls++

			if m.mu.TryLock() {
				m.mu.Unlock()
				sawUnlocked = true
			}

			return deadline
		},
	}

	t.Cleanup(m.Close)

	return m, &clockCalls, &sawUnlocked
}

func TestVaultAuthInsertionClockReadsUnderMutex(t *testing.T) {
	t.Parallel()

	deadline := time.Date(2026, 12, 15, 14, 5, 0, 0, time.UTC)
	tenant := TenantKey{Issuer: "https://issuer.example", Subject: "user-clock"}.normalized()
	baseSess := vaultSession{
		SessionID: "sess-clock-1",
		CSRFToken: "csrf-clock-1",
		Tenant:    tenant,
		Subject:   tenant.Subject,
		Scopes:    []string{scopeRead, scopeWrite},
		CreatedAt: deadline.Add(-vaultMaxSessionTTL),
		ExpiresAt: deadline,
	}

	t.Run("insertChallenge", func(t *testing.T) {
		t.Parallel()

		m, clockCalls, sawUnlocked := newClockProbeVaultAuthManager(t, deadline)
		sessCopy := baseSess
		m.sessions[sessCopy.SessionID] = &sessCopy

		ch := &vaultChallenge{
			ChallengeID: "challenge-clock-1",
			Challenge:   bytes.Repeat([]byte{0x11}, vaultChallengeBytes),
			Tenant:      tenant,
			SessionID:   sessCopy.SessionID,
			Origin:      m.resourceOrigin,
			RPID:        m.rpID,
			Action:      "vault_unlock",
		}

		_, err := m.insertChallenge(ch, sessCopy)
		if !errors.Is(err, errVaultSessionInactive) {
			t.Fatalf("insertChallenge err = %v, want %v", err, errVaultSessionInactive)
		}

		if *clockCalls == 0 {
			t.Fatal("insertChallenge did not read clock")
		}

		if *sawUnlocked {
			t.Fatal("insertChallenge read clock while m.mu was unlocked")
		}

		if len(m.challenges) != 0 {
			t.Fatalf("insertChallenge published %d challenges after session deadline, want 0", len(m.challenges))
		}

		if len(m.sessions) != 0 {
			t.Fatalf("insertChallenge left %d expired sessions, want 0", len(m.sessions))
		}
	})

	t.Run("insertPermit", func(t *testing.T) {
		t.Parallel()

		m, clockCalls, sawUnlocked := newClockProbeVaultAuthManager(t, deadline)
		sessCopy := baseSess
		m.sessions[sessCopy.SessionID] = &sessCopy

		permit := &vaultPermit{
			PermitID:     "permit-clock-1",
			Tenant:       tenant,
			SessionID:    sessCopy.SessionID,
			CredentialID: bytes.Repeat([]byte{0x22}, 16),
			Action:       "vault_unlock",
		}

		_, err := m.insertPermit(permit, sessCopy)
		if !errors.Is(err, errVaultSessionInactive) {
			t.Fatalf("insertPermit err = %v, want %v", err, errVaultSessionInactive)
		}

		if *clockCalls == 0 {
			t.Fatal("insertPermit did not read clock")
		}

		if *sawUnlocked {
			t.Fatal("insertPermit read clock while m.mu was unlocked")
		}

		if len(m.permits) != 0 {
			t.Fatalf("insertPermit published %d permits after session deadline, want 0", len(m.permits))
		}

		if len(m.sessions) != 0 {
			t.Fatalf("insertPermit left %d expired sessions, want 0", len(m.sessions))
		}
	})

	t.Run("loadActiveSession", func(t *testing.T) {
		t.Parallel()

		m, clockCalls, sawUnlocked := newClockProbeVaultAuthManager(t, deadline)
		sessCopy := baseSess
		m.sessions[sessCopy.SessionID] = &sessCopy

		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/vault/v1/session", nil)
		req.AddCookie(&http.Cookie{Name: m.sessionCookieName, Value: sessCopy.SessionID})

		if _, ok := m.loadActiveSession(req); ok {
			t.Fatal("loadActiveSession accepted session at exact expiry deadline")
		}

		if *clockCalls == 0 {
			t.Fatal("loadActiveSession did not read clock")
		}

		if *sawUnlocked {
			t.Fatal("loadActiveSession read clock while m.mu was unlocked")
		}

		if len(m.sessions) != 0 {
			t.Fatalf("loadActiveSession left %d expired sessions, want 0", len(m.sessions))
		}
	})

	t.Run("consumeChallenge", func(t *testing.T) {
		t.Parallel()

		m, clockCalls, sawUnlocked := newClockProbeVaultAuthManager(t, deadline)
		m.challenges["challenge-clock-2"] = &vaultChallenge{
			ChallengeID: "challenge-clock-2",
			Challenge:   bytes.Repeat([]byte{0x33}, vaultChallengeBytes),
			Tenant:      tenant,
			SessionID:   baseSess.SessionID,
			Origin:      m.resourceOrigin,
			RPID:        m.rpID,
			Action:      "vault_unlock",
			ExpiresAt:   deadline,
		}

		got, ok := m.consumeChallenge("challenge-clock-2", baseSess)
		if ok || got != nil {
			t.Fatalf("consumeChallenge = (%v, %v), want (nil, false)", got, ok)
		}

		if *clockCalls == 0 {
			t.Fatal("consumeChallenge did not read clock")
		}

		if *sawUnlocked {
			t.Fatal("consumeChallenge read clock while m.mu was unlocked")
		}

		if len(m.challenges) != 0 {
			t.Fatalf("consumeChallenge left %d expired challenges, want 0", len(m.challenges))
		}
	})

	t.Run("consumePermit", func(t *testing.T) {
		t.Parallel()

		m, clockCalls, sawUnlocked := newClockProbeVaultAuthManager(t, deadline)
		m.permits["permit-clock-2"] = &vaultPermit{
			PermitID:     "permit-clock-2",
			Tenant:       tenant,
			SessionID:    baseSess.SessionID,
			CredentialID: bytes.Repeat([]byte{0x44}, 16),
			Action:       "vault_unlock",
			ExpiresAt:    deadline,
		}

		credID, err := m.consumePermit(tenant, baseSess.SessionID, "permit-clock-2", "vault_unlock", 0, 0, nil)
		if !errors.Is(err, errVaultPermitNotFound) || credID != nil {
			t.Fatalf("consumePermit = (%v, %v), want (nil, %v)", credID, err, errVaultPermitNotFound)
		}

		if *clockCalls == 0 {
			t.Fatal("consumePermit did not read clock")
		}

		if *sawUnlocked {
			t.Fatal("consumePermit read clock while m.mu was unlocked")
		}

		if len(m.permits) != 0 {
			t.Fatalf("consumePermit left %d expired permits, want 0", len(m.permits))
		}
	})
}

func TestValidateVaultRPIDAndPasskeyURLsAndServerConfig(t *testing.T) {
	t.Parallel()

	t.Run("ValidateVaultRPID", func(t *testing.T) {
		t.Parallel()

		valid := []string{
			"",
			"automagik.si",
			"workit.example.test",
			"localhost",
			"sub.localhost",
			"a-1.b-2.example",
		}
		for _, rpID := range valid {
			if err := ValidateVaultRPID(rpID); err != nil {
				t.Fatalf("ValidateVaultRPID(%q) = %v, want nil", rpID, err)
			}
		}

		invalid := []string{
			"automagik.si:443",
			"bad..example",
			".example.com",
			"example.com.",
			"-bad.com",
			"bad-.com",
			"Example.com",
			"https://automagik.si",
			"automagik.si/vault",
			"automagik.si?foo=1",
			"automagik.si#frag",
			"automagik.si extra",
			"automagik.si\x00",
			"   ",
			"127.0.0.1",
			"::1",
			"[::1]",
			"singlelabel",
			"foo.123",
			strings.Repeat("a", 64) + ".example",
			strings.Repeat("a.", 127) + "com",
		}
		for _, rpID := range invalid {
			if err := ValidateVaultRPID(rpID); !errors.Is(err, errVaultRPIDInvalid) {
				t.Fatalf("ValidateVaultRPID(%q) = %v, want errVaultRPIDInvalid", rpID, err)
			}
		}
	})

	t.Run("ResolveAndValidateVaultPasskeyURLs", func(t *testing.T) {
		t.Parallel()

		lookup, counter, err := ResolveAndValidateVaultPasskeyURLs("https://id.automagik.si/api/auth", "", "")
		if err != nil {
			t.Fatalf("HTTPS issuer derivation failed: %v", err)
		}

		if lookup != "https://id.automagik.si/api/id/passkeys/v1/lookup" || counter != "https://id.automagik.si/api/id/passkeys/v1/counter" {
			t.Fatalf("derived HTTPS URLs = (%q, %q)", lookup, counter)
		}

		for _, loopIssuer := range []struct {
			issuer     string
			wantOrigin string
		}{
			{"http://127.0.0.1:9999/api/auth", "http://127.0.0.1:9999"},
			{"http://[::1]:9999/api/auth", "http://[::1]:9999"},
			{"http://localhost:9999/api/auth", "http://localhost:9999"},
		} {
			gotL, gotC, loopErr := ResolveAndValidateVaultPasskeyURLs(loopIssuer.issuer, "", "")
			if loopErr != nil {
				t.Fatalf("loopback issuer %q failed: %v", loopIssuer.issuer, loopErr)
			}

			if gotL != loopIssuer.wantOrigin+vaultLookupPath || gotC != loopIssuer.wantOrigin+vaultCounterPath {
				t.Fatalf("loopback derived = (%q, %q)", gotL, gotC)
			}
		}

		// Positive control: loopback HTTP issuer with both HTTPS passkey overrides set.
		const (
			explicitLookup  = "https://id.example/lookup"
			explicitCounter = "https://id.example/counter"
		)

		gotL, gotC, bothLoopErr := ResolveAndValidateVaultPasskeyURLs("http://127.0.0.1:9999/api/auth", explicitLookup, explicitCounter)
		if bothLoopErr != nil {
			t.Fatalf("loopback issuer with both overrides failed: %v", bothLoopErr)
		}

		if gotL != explicitLookup || gotC != explicitCounter {
			t.Fatalf("loopback issuer with both overrides = (%q, %q), want (%q, %q)", gotL, gotC, explicitLookup, explicitCounter)
		}

		badCases := []struct {
			name    string
			issuer  string
			lookup  string
			counter string
		}{
			{"non-loopback http issuer", "http://id.example/api/auth", "", ""},
			{"malformed issuer", "not-a-url", "", ""},
			{"partial override lookup with bad issuer", "http://id.example/api/auth", "https://id.example/lookup", ""},
			{"partial override counter with bad issuer", "not-a-url", "", "https://id.example/counter"},
			{"both overrides with non-loopback http issuer", "http://id.example/api/auth", explicitLookup, explicitCounter},
			{"both overrides with malformed issuer", "not-a-url", explicitLookup, explicitCounter},
			{"both overrides with issuer query canary", "https://id.example/api/auth?token=TEST_CANARY", explicitLookup, explicitCounter},
			{"lookup with query canary", "https://id.example/api/auth", "https://id.example/lookup?token=TEST_CANARY", ""},
			{"counter with trailing query mark", "https://id.example/api/auth", "", "https://id.example/counter?"},
			{"issuer with query canary", "https://id.example/api/auth?token=TEST_CANARY", "", ""},
			{"lookup with userinfo", "https://id.example/api/auth", "https://u@id.example/lookup", ""},
			{"counter with fragment", "https://id.example/api/auth", "", "https://id.example/counter#x"},
			{"lookup non-loopback spoof host", "https://id.example/api/auth", "http://127.0.0.1.evil.test/lookup", ""},
		}
		for _, tc := range badCases {
			_, _, badErr := ResolveAndValidateVaultPasskeyURLs(tc.issuer, tc.lookup, tc.counter)
			if !errors.Is(badErr, errVaultPasskeyURLInvalid) {
				t.Fatalf("%s: err = %v, want errVaultPasskeyURLInvalid", tc.name, badErr)
			}

			if strings.Contains(badErr.Error(), "TEST_CANARY") {
				t.Fatalf("%s: error leaked query canary: %q", tc.name, badErr.Error())
			}
		}
	})

	t.Run("ValidateServerConfig", func(t *testing.T) {
		t.Parallel()

		masterKey := bytes.Repeat([]byte{0x42}, masterKeyLen)

		_, guestPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}

		validVaultCfg := Config{
			ResourceURL:          "https://workit.example.test",
			UpstreamIssuer:       "https://id.example.test/api/auth",
			UpstreamClientID:     "workit-mcp",
			UpstreamClientSecret: "test",
			MasterKey:            masterKey,
			EnableBrowserVault:   true,
			GuestSignerKey:       guestPriv,
			GuestSignerID:        []byte("signer-1"),
		}
		if valErr := ValidateServerConfig(validVaultCfg); valErr != nil {
			t.Fatalf("ValidateServerConfig(valid) = %v", valErr)
		}

		// Non-loopback HTTP ResourceURL fails before SQLite.
		badRes := validVaultCfg

		badRes.ResourceURL = "http://workit.example"
		if valErr := ValidateServerConfig(badRes); !errors.Is(valErr, errVaultHTTPSRequired) {
			t.Fatalf("non-loopback HTTP ResourceURL = %v, want errVaultHTTPSRequired", valErr)
		}

		// 129-byte GuestSignerID fails before SQLite.
		badID := validVaultCfg

		badID.GuestSignerID = bytes.Repeat([]byte("a"), 129)
		if valErr := ValidateServerConfig(badID); !errors.Is(valErr, errInvalidGuestIdentity) {
			t.Fatalf("129-byte GuestSignerID = %v, want errInvalidGuestIdentity", valErr)
		}

		// GuestSignerKey seed == MasterKey fails before SQLite.
		masterSeedCollision := validVaultCfg

		masterSeedCollision.GuestSignerKey = ed25519.NewKeyFromSeed(masterKey)
		if valErr := ValidateServerConfig(masterSeedCollision); !errors.Is(valErr, errGuestKeySharesMasterKey) {
			t.Fatalf("master seed collision = %v, want errGuestKeySharesMasterKey", valErr)
		}

		// GuestSignerKey == derived broker signing key fails before SQLite.
		derivedSeed, seedErr := deriveSubkey(masterKey, subkeyDomainBrokerEd25519)
		if seedErr != nil {
			t.Fatal(seedErr)
		}

		brokerCollision := validVaultCfg

		brokerCollision.GuestSignerKey = ed25519.NewKeyFromSeed(derivedSeed)
		if valErr := ValidateServerConfig(brokerCollision); !errors.Is(valErr, errGuestKeySharesBrokerKey) {
			t.Fatalf("derived broker collision = %v, want errGuestKeySharesBrokerKey", valErr)
		}

		// Missing upstream client credentials fails when Browser Vault is enabled.
		missingSecret := validVaultCfg

		missingSecret.UpstreamClientSecret = ""
		if valErr := ValidateServerConfig(missingSecret); !errors.Is(valErr, errVaultClientAuthMissing) {
			t.Fatalf("missing upstream client secret = %v, want errVaultClientAuthMissing", valErr)
		}

		// Invalid issuers fail closed even when BOTH HTTPS passkey overrides are set.
		for _, badIssuer := range []string{
			"http://id.example/api/auth",
			"not-a-url",
			"https://id.example/api/auth?token=TEST_CANARY",
		} {
			badIssCfg := validVaultCfg
			badIssCfg.UpstreamIssuer = badIssuer
			badIssCfg.UpstreamPasskeyLookupURL = "https://id.example/lookup"
			badIssCfg.UpstreamPasskeyCounterURL = "https://id.example/counter"

			valErr := ValidateServerConfig(badIssCfg)
			if !errors.Is(valErr, errVaultPasskeyURLInvalid) {
				t.Fatalf("ValidateServerConfig(issuer=%q with both overrides) = %v, want errVaultPasskeyURLInvalid", badIssuer, valErr)
			}

			if strings.Contains(valErr.Error(), "TEST_CANARY") {
				t.Fatalf("ValidateServerConfig(issuer=%q) leaked query canary: %q", badIssuer, valErr.Error())
			}
		}

		// Loopback HTTP issuer with both HTTPS passkey overrides remains allowed.
		loopIssCfg := validVaultCfg
		loopIssCfg.UpstreamIssuer = "http://127.0.0.1:9999/api/auth"
		loopIssCfg.UpstreamPasskeyLookupURL = "https://id.example/lookup"
		loopIssCfg.UpstreamPasskeyCounterURL = "https://id.example/counter"

		if valErr := ValidateServerConfig(loopIssCfg); valErr != nil {
			t.Fatalf("ValidateServerConfig(loopback issuer with both overrides) = %v, want nil", valErr)
		}
	})
}
