package idtoken

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/CesarManzoCode/sello/internal/report"
)

const (
	testKid  = "test-kid"
	issuer   = "http://auth.sello.test:9999"
	clientID = "9b0c6f0e-0000-4000-8000-000000000001"
	nonce    = "n-0S6_WzA2Mj"
	access   = "eyJhbGciOiJSUzI1NiJ9.access.token"
)

func newKey(t *testing.T) (*rsa.PrivateKey, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := jwk.Import(&key.PublicKey)
	k.Set(jwk.KeyIDKey, testKid)
	k.Set(jwk.AlgorithmKey, jwa.RS256())
	set := jwk.NewSet()
	set.AddKey(k)
	jwks, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	return key, jwks
}

func sign(t *testing.T, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	signing := enc(map[string]string{"alg": "RS256", "typ": "JWT", "kid": testKid}) + "." + enc(claims)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// good are the claims of an ID token that passes every case except
// at_hash, which it does not carry.
func good(now time.Time) map[string]any {
	return map[string]any{"iss": issuer, "sub": "u1", "aud": []string{clientID}, "client_id": clientID,
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "auth_time": now.Unix(), "nonce": nonce}
}

func with(c map[string]any, k string, v any) map[string]any {
	out := map[string]any{}
	for kk, vv := range c {
		out[kk] = vv
	}
	if v == nil {
		delete(out, k)
	} else {
		out[k] = v
	}
	return out
}

func TestEveryCaseCitesAClause(t *testing.T) {
	if len(Order) != 6 || len(Clauses) != len(Order) {
		t.Errorf("%d cases, %d clause lists", len(Order), len(Clauses))
	}
	for _, id := range Order {
		if len(Clauses[id]) == 0 {
			t.Errorf("%s cites no clause", id)
		}
	}
}

func TestJudge(t *testing.T) {
	key, jwks := newKey(t)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	now := time.Now()
	base := good(now)
	rightHash, err := AtHashOf("RS256", access)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, id string
		token    string
		want     string
	}{
		{"iss-ok", Iss, sign(t, key, base), report.Pass},
		{"iss-other", Iss, sign(t, key, with(base, "iss", "http://evil.sello.test")), report.Fail},
		{"iss-trailing-slash", Iss, sign(t, key, with(base, "iss", issuer+"/")), report.Fail},
		{"iss-absent", Iss, sign(t, key, with(base, "iss", nil)), report.Fail},
		{"aud-ok", Aud, sign(t, key, base), report.Pass},
		{"aud-string", Aud, sign(t, key, with(base, "aud", clientID)), report.Pass},
		{"aud-other", Aud, sign(t, key, with(base, "aud", []string{"otro"})), report.Fail},
		{"aud-extra", Aud, sign(t, key, with(base, "aud", []string{clientID, "otro"})), report.Fail},
		{"aud-azp-other", Aud, sign(t, key, with(base, "azp", "otro")), report.Fail},
		{"exp-ok", Exp, sign(t, key, base), report.Pass},
		{"exp-past", Exp, sign(t, key, with(base, "exp", now.Add(-time.Minute).Unix())), report.Fail},
		{"exp-string", Exp, sign(t, key, with(base, "exp", "9999999999")), report.Fail},
		{"exp-absent", Exp, sign(t, key, with(base, "exp", nil)), report.Fail},
		{"iat-ok", Iat, sign(t, key, base), report.Pass},
		{"iat-old", Iat, sign(t, key, with(base, "iat", now.Add(-time.Hour).Unix())), report.Fail},
		{"iat-future", Iat, sign(t, key, with(base, "iat", now.Add(time.Hour).Unix())), report.Fail},
		{"iat-absent", Iat, sign(t, key, with(base, "iat", nil)), report.Fail},
		{"nonce-ok", Nonce, sign(t, key, base), report.Pass},
		{"nonce-other", Nonce, sign(t, key, with(base, "nonce", "otro")), report.Fail},
		{"nonce-absent", Nonce, sign(t, key, with(base, "nonce", nil)), report.Fail},
		{"at_hash-absent", AtHash, sign(t, key, base), report.NotApp},
		{"at_hash-right", AtHash, sign(t, key, with(base, "at_hash", rightHash)), report.Pass},
		{"at_hash-other", AtHash, sign(t, key, with(base, "at_hash", "77QmUPtjPfzWtF2AnpK9RQ")), report.Fail},
		{"signature-other-key", Iss, sign(t, other, base), report.Fail},
		{"no-id-token", Nonce, "", report.Fail},
	}
	for _, c := range cases {
		d := Judge(c.id, Token{IDToken: c.token, AccessToken: access, JWKS: jwks, Issuer: issuer,
			ClientID: clientID, Nonce: nonce, Now: now})
		if d.Verdict != c.want {
			t.Errorf("%s: %s, want %s (%s)", c.name, d.Verdict, c.want, d.Detail)
		}
	}
}

func TestAtHashOf(t *testing.T) {
	// OIDC Core §A.3: the at_hash of the example access token
	// "jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y" with RS256.
	got, err := AtHashOf("RS256", "jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y")
	if err != nil || got != "77QmUPtjPfzWtF2AnpK9RQ" {
		t.Errorf("AtHashOf = %q, %v", got, err)
	}
	if _, err := AtHashOf("none", "x"); err == nil {
		t.Error("alg none has no hash")
	}
}
