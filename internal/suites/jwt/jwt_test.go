package jwt

import (
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

const testKid = "test-kid"

// fixture is an RSA key, its JWKS and an access token signed with it.
func fixture(t *testing.T) (*rsa.PrivateKey, []byte, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	k, err := jwk.Import(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	k.Set(jwk.KeyIDKey, testKid)
	k.Set(jwk.AlgorithmKey, jwa.RS256())
	set := jwk.NewSet()
	set.AddKey(k)
	jwks, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	token, err := signRS256(encode(map[string]string{"alg": "RS256", "typ": "JWT", "kid": testKid})+"."+
		encode(map[string]any{"sub": "u1", "role": "authenticated", "iat": now, "exp": now + 3600}), key)
	if err != nil {
		t.Fatal(err)
	}
	return key, jwks, token
}

type parts struct {
	header             map[string]any
	payload, signature string
	claims             map[string]any
}

func parse(t *testing.T, token string) parts {
	t.Helper()
	s := strings.Split(token, ".")
	if len(s) != 3 {
		t.Fatalf("%q: %d segments", token, len(s))
	}
	var p parts
	h, _ := base64.RawURLEncoding.DecodeString(s[0])
	c, _ := base64.RawURLEncoding.DecodeString(s[1])
	if json.Unmarshal(h, &p.header) != nil || json.Unmarshal(c, &p.claims) != nil {
		t.Fatalf("%q: header or claims are not JSON", token)
	}
	p.payload, p.signature = s[1], s[2]
	return p
}

func rsaValid(pub *rsa.PublicKey, token string) bool {
	i := strings.LastIndex(token, ".")
	sig, err := base64.RawURLEncoding.DecodeString(token[i+1:])
	if err != nil {
		return false
	}
	sum := sha256.Sum256([]byte(token[:i]))
	return rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) == nil
}

func TestEveryCaseCitesAClause(t *testing.T) {
	cases := append(append(append([]string{}, Order...), Issued, NonBMP), Forged...)
	if len(Order) != 6 || len(Clauses) != len(cases) {
		t.Errorf("%d contract cases, %d cases, %d clause lists", len(Order), len(cases), len(Clauses))
	}
	for _, id := range cases {
		if len(Clauses[id]) == 0 {
			t.Errorf("%s cites no clause", id)
		}
	}
}

func TestIndependentVerifier(t *testing.T) {
	key, jwks, token := fixture(t)
	if err := Verify(token, jwks); err != nil {
		t.Errorf("issued token rejected: %v", err)
	}
	pub, err := PublicKey(token, jwks)
	if err != nil || !pub.Equal(&key.PublicKey) {
		t.Errorf("PublicKey: %v", err)
	}
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	forged, _ := signRS256(token[:strings.LastIndex(token, ".")], other)
	if Verify(forged, jwks) == nil {
		t.Error("token signed with another key accepted")
	}
}

func TestAlgNone(t *testing.T) {
	_, jwks, token := fixture(t)
	forged, err := ForgeAlgNone(token)
	if err != nil {
		t.Fatal(err)
	}
	orig, p := parse(t, token), parse(t, forged)
	if p.header["alg"] != "none" || p.header["kid"] != testKid || p.payload != orig.payload || p.signature != "" {
		t.Errorf("alg=%v kid=%v same payload=%v signature=%q", p.header["alg"], p.header["kid"], p.payload == orig.payload, p.signature)
	}
	if Verify(forged, jwks) == nil {
		t.Error("jwx accepted alg none")
	}
}

func TestConfusion(t *testing.T) {
	key, jwks, token := fixture(t)
	forged, err := ForgeConfusion(token, &key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	orig, p := parse(t, token), parse(t, forged)
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	mac := hmac.New(sha256.New, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	mac.Write([]byte(forged[:strings.LastIndex(forged, ".")]))
	if p.header["alg"] != "HS256" || p.header["kid"] != testKid || p.payload != orig.payload ||
		p.signature != base64.RawURLEncoding.EncodeToString(mac.Sum(nil)) {
		t.Errorf("alg=%v kid=%v same payload=%v, signature is not HMAC-SHA256 with the PEM public key", p.header["alg"], p.header["kid"], p.payload == orig.payload)
	}
	if Verify(forged, jwks) == nil {
		t.Error("jwx accepted the RS/HS confusion")
	}
}

func TestUnknownKid(t *testing.T) {
	key, jwks, token := fixture(t)
	forged, err := ForgeKid(token, key, UnknownKid)
	if err != nil {
		t.Fatal(err)
	}
	orig, p := parse(t, token), parse(t, forged)
	if p.header["kid"] != UnknownKid || p.header["alg"] != "RS256" || p.payload != orig.payload || !rsaValid(&key.PublicKey, forged) {
		t.Errorf("kid=%v alg=%v same payload=%v valid RS256=%v", p.header["kid"], p.header["alg"], p.payload == orig.payload, rsaValid(&key.PublicKey, forged))
	}
	if Verify(forged, jwks) == nil {
		t.Error("jwx accepted an unknown kid")
	}
}

func TestExpired(t *testing.T) {
	key, jwks, token := fixture(t)
	exp := time.Now().Add(-time.Hour)
	forged, err := ForgeExpired(token, key, exp)
	if err != nil {
		t.Fatal(err)
	}
	orig, p := parse(t, token), parse(t, forged)
	if p.header["alg"] != "RS256" || p.header["kid"] != testKid || p.claims["exp"] != float64(exp.Unix()) ||
		p.claims["sub"] != orig.claims["sub"] || p.claims["iat"] != orig.claims["iat"] || !rsaValid(&key.PublicKey, forged) {
		t.Errorf("header=%v claims=%v valid RS256=%v", p.header, p.claims, rsaValid(&key.PublicKey, forged))
	}
	if Verify(forged, jwks) == nil {
		t.Error("jwx accepted an expired token")
	}
}

func TestSignature(t *testing.T) {
	key, jwks, token := fixture(t)
	forged, err := ForgeSignature(token)
	if err != nil {
		t.Fatal(err)
	}
	i, j := strings.LastIndex(token, "."), strings.LastIndex(forged, ".")
	a, _ := base64.RawURLEncoding.DecodeString(token[i+1:])
	b, _ := base64.RawURLEncoding.DecodeString(forged[j+1:])
	if token[:i] != forged[:j] || len(a) != len(b) || a[0]^b[0] != 1 || string(a[1:]) != string(b[1:]) || rsaValid(&key.PublicKey, forged) {
		t.Error("signature is not the original with one bit flipped")
	}
	if Verify(forged, jwks) == nil {
		t.Error("jwx accepted an altered signature")
	}
}
