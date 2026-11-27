package fixtures

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

const (
	testIssuer   = "https://idp.sello.test:59000"
	testKID      = "sello-test-idp-oidc"
	testClientID = "sello-rp-client"
	testState    = "sello-flow-state-uuid"
	testNonce    = "sello-nonce-123"
)

func newIDP(t *testing.T) (*httptest.Server, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	// OIDC does not need TLS to be exercised; the handler is the same over HTTP.
	srv := httptest.NewServer(OIDC(testIssuer, key, testKID))
	t.Cleanup(srv.Close)
	return srv, key
}

// noRedirect is a client that returns the redirect response instead of following it.
func noRedirect(srv *httptest.Server) *http.Client {
	c := srv.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

func TestOIDCDiscovery(t *testing.T) {
	srv, _ := newIDP(t)
	resp, err := srv.Client().Get(srv.URL + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if doc["issuer"] != testIssuer || doc["authorization_endpoint"] != testIssuer+"/authorize" ||
		doc["token_endpoint"] != testIssuer+"/token" || doc["jwks_uri"] != testIssuer+"/jwks" {
		t.Fatalf("discovery %v", doc)
	}
}

// exchange posts the manipulation and subject email, drives authorize and
// token, and returns the state the IdP sent back and the verified ID token
// claims.
func exchange(t *testing.T, srv *httptest.Server, key *rsa.PrivateKey, manipulation, email string) (string, map[string]any) {
	t.Helper()
	body, _ := json.Marshal(oidcControl{Manipulation: manipulation, Email: email})
	if _, err := srv.Client().Post(srv.URL+"/control", "application/json", strings.NewReader(string(body))); err != nil {
		t.Fatal(err)
	}
	q := url.Values{"client_id": {testClientID}, "redirect_uri": {"http://auth.sello.test:9999/callback"},
		"response_type": {"code"}, "state": {testState}, "nonce": {testNonce}}
	resp, err := noRedirect(srv).Get(srv.URL + "/authorize?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize status %d", resp.StatusCode)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	code := loc.Query().Get("code")
	if code == "" {
		t.Fatalf("no code in %s", loc)
	}
	tr, err := srv.Client().PostForm(srv.URL+"/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}})
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		IDToken string `json:"id_token"`
	}
	if err := json.NewDecoder(tr.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return loc.Query().Get("state"), verify(t, key, out.IDToken)
}

// verify checks the RS256 signature and kid and returns the payload claims.
func verify(t *testing.T, key *rsa.PrivateKey, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token %q is not a JWS", token)
	}
	var header map[string]any
	h, _ := base64.RawURLEncoding.DecodeString(parts[0])
	json.Unmarshal(h, &header)
	if header["kid"] != testKID || header["alg"] != "RS256" {
		t.Fatalf("header %v", header)
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], sig); err != nil {
		t.Fatalf("signature: %v", err)
	}
	var claims map[string]any
	p, _ := base64.RawURLEncoding.DecodeString(parts[1])
	json.Unmarshal(p, &claims)
	return claims
}

func TestOIDCManipulations(t *testing.T) {
	srv, key := newIDP(t)
	const email = "rp.case@rp.sello.test"

	// Each case asserts the field it manipulates changed and the others did not.
	t.Run("none", func(t *testing.T) {
		state, c := exchange(t, srv, key, "", email)
		if state != testState || c["iss"] != testIssuer || c["aud"] != testClientID || c["nonce"] != testNonce || c["email"] != email {
			t.Fatalf("state=%q claims=%v", state, c)
		}
	})
	t.Run("state-alterado", func(t *testing.T) {
		state, c := exchange(t, srv, key, "state-alterado", email)
		if state == testState || c["iss"] != testIssuer || c["aud"] != testClientID || c["nonce"] != testNonce {
			t.Fatalf("state=%q claims=%v", state, c)
		}
	})
	t.Run("nonce-ausente", func(t *testing.T) {
		state, c := exchange(t, srv, key, "nonce-ausente", email)
		if _, ok := c["nonce"]; ok || state != testState || c["iss"] != testIssuer || c["aud"] != testClientID {
			t.Fatalf("state=%q claims=%v", state, c)
		}
	})
	t.Run("nonce-distinto", func(t *testing.T) {
		state, c := exchange(t, srv, key, "nonce-distinto", email)
		if c["nonce"] == testNonce || c["nonce"] == nil || state != testState || c["iss"] != testIssuer || c["aud"] != testClientID {
			t.Fatalf("state=%q claims=%v", state, c)
		}
	})
	t.Run("iss-ajeno", func(t *testing.T) {
		state, c := exchange(t, srv, key, "iss-ajeno", email)
		if c["iss"] == testIssuer || c["iss"] == nil || state != testState || c["aud"] != testClientID || c["nonce"] != testNonce {
			t.Fatalf("state=%q claims=%v", state, c)
		}
	})
	t.Run("aud-ajeno", func(t *testing.T) {
		state, c := exchange(t, srv, key, "aud-ajeno", email)
		if c["aud"] == testClientID || c["aud"] == nil || state != testState || c["iss"] != testIssuer || c["nonce"] != testNonce {
			t.Fatalf("state=%q claims=%v", state, c)
		}
	})
}
