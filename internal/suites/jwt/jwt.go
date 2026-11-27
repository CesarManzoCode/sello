// Package jwt is the C8 suite: an access token issued by supabase/auth must
// validate with a JWT verifier independent of its libraries (lestrrat-go/jwx
// v3 against /.well-known/jwks.json), and five tokens manipulated from it
// must be refused by GET /user with 401.
//
// Line references point to supabase/auth v2.199.0 (commit 0725a1d9).
package jwt

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	jwxjwt "github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/CesarManzoCode/sello/internal/httprec"
	"github.com/CesarManzoCode/sello/internal/report"
	"github.com/CesarManzoCode/sello/internal/stack"
	"github.com/CesarManzoCode/sello/internal/trace"
)

const authURL = "http://auth.sello.test:9999"

// JWKSURL is the key set supabase/auth publishes (api.go, jwks.go WellKnownJwks).
const JWKSURL = authURL + "/.well-known/jwks.json"

// UnknownKid is the kid of the jwt.kid-desconocido token; GOTRUE_JWT_KEYS
// only has sello-test-jwt.
const UnknownKid = "sello-kid-desconocido"

// Case ids of the suite.
const (
	Independent = "jwt.verificador-independiente"
	AlgNone     = "jwt.alg-none"
	Confusion   = "jwt.confusion-rs-hs"
	KidUnknown  = "jwt.kid-desconocido"
	Expired     = "jwt.exp-vencido"
	BadSig      = "jwt.firma-alterada"
)

// Order is the order of the cases in the report.
var Order = []string{Independent, AlgNone, Confusion, KidUnknown, Expired, BadSig}

// Clauses are the clause ids each case cites.
var Clauses = map[string][]string{
	Independent: {"rfc7519:7.1:1", "rfc7519:7.1:2", "rfc7515:4.1.1:1", "rfc7515:5.1:1"},
	AlgNone:     {"rfc7515:5.2:1", "rfc7515:5.2:4", "rfc7519:7.2:1"},
	Confusion:   {"rfc7515:5.2:3", "rfc7515:10.6:1", "rfc7519:7.2:1"},
	KidUnknown:  {"rfc7515:5.2:4", "rfc7515:6:1", "rfc7519:7.2:1"},
	Expired:     {"rfc7519:4.1.4:1", "rfc7519:4.1.4:2", "rfc7519:7.2:1"},
	BadSig:      {"rfc7515:5.2:1", "rfc7515:5.2:3", "rfc7515:5.2:4", "rfc7519:7.2:1"},
}

func init() {
	for _, id := range Order {
		trace.Register(trace.Case{ID: id, Clauses: Clauses[id]})
	}
}

// Run issues an access token, verifies it with jwx and the published JWKS,
// and sends each manipulated token to GET /user. An error means the bench
// could not be driven; a FALLA is a line, not an error.
func Run(ctx context.Context, rec *httprec.Recorder, rep *report.Run) error {
	token, err := issue(ctx, rec)
	if err != nil {
		return fmt.Errorf("%s: %w", Independent, err)
	}
	resp, err := rec.Do(ctx, Independent, http.MethodGet, JWKSURL, nil, nil)
	if err != nil {
		return fmt.Errorf("%s: %w", Independent, err)
	}
	if resp.Status != http.StatusOK {
		return fmt.Errorf("%s: GET %s: status %d", Independent, JWKSURL, resp.Status)
	}
	jwks := resp.Body
	if err := Verify(token, jwks); err != nil {
		rep.Add(report.Fail, Independent, Clauses[Independent], "jwx="+oneLine(err))
	} else {
		rep.Add(report.Pass, Independent, Clauses[Independent], "jwx=valido")
	}

	key, err := stack.JWTKey()
	if err != nil {
		return err
	}
	pub, err := PublicKey(token, jwks)
	if err != nil {
		return fmt.Errorf("%s: %w", Confusion, err)
	}
	forge := map[string]func() (string, error){
		AlgNone:    func() (string, error) { return ForgeAlgNone(token) },
		Confusion:  func() (string, error) { return ForgeConfusion(token, pub) },
		KidUnknown: func() (string, error) { return ForgeKid(token, key, UnknownKid) },
		Expired:    func() (string, error) { return ForgeExpired(token, key, time.Now().Add(-time.Hour)) },
		BadSig:     func() (string, error) { return ForgeSignature(token) },
	}
	for _, id := range Order[1:] {
		forged, err := forge[id]()
		if err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		resp, err := rec.Do(ctx, id, http.MethodGet, authURL+"/user", http.Header{"Authorization": {"Bearer " + forged}}, nil)
		if err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		verdict := report.Fail
		if resp.Status == http.StatusUnauthorized {
			verdict = report.Pass
		}
		rep.Add(verdict, id, Clauses[id], fmt.Sprintf("esperado=401 observado=status=%d,error_code=%s", resp.Status, errorCode(resp.Body)))
	}
	return nil
}

const password = "Jwt-password-1"

// issue creates a confirmed user with POST /admin/users and logs it in with
// POST /token?grant_type=password; it returns the access token.
func issue(ctx context.Context, rec *httprec.Recorder) (string, error) {
	admin, err := stack.AdminToken()
	if err != nil {
		return "", err
	}
	addr := fmt.Sprintf("jwt+%d@jwt.sello.test", time.Now().UnixNano())
	body, _ := json.Marshal(map[string]any{"email": addr, "password": password, "email_confirm": true})
	h := http.Header{"Content-Type": {"application/json"}, "Authorization": {"Bearer " + admin}}
	resp, err := rec.Do(ctx, Independent, http.MethodPost, authURL+"/admin/users", h, body)
	if err != nil {
		return "", err
	}
	if resp.Status != http.StatusOK {
		return "", fmt.Errorf("POST /admin/users: status %d: %s", resp.Status, resp.Body)
	}
	body, _ = json.Marshal(map[string]string{"email": addr, "password": password})
	resp, err = rec.Do(ctx, Independent, http.MethodPost, authURL+"/token?grant_type=password", http.Header{"Content-Type": {"application/json"}}, body)
	if err != nil {
		return "", err
	}
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if resp.Status != http.StatusOK || json.Unmarshal(resp.Body, &out) != nil || out.AccessToken == "" {
		return "", fmt.Errorf("POST /token?grant_type=password: status %d: %s", resp.Status, resp.Body)
	}
	return out.AccessToken, nil
}

// ---------- independent verifier ----------

// Verify checks token with jwx: the signature against the key of jwks whose
// kid and alg match the header, then exp, iat and nbf.
func Verify(token string, jwks []byte) error {
	set, err := jwk.Parse(jwks)
	if err != nil {
		return err
	}
	_, err = jwxjwt.Parse([]byte(token), jwxjwt.WithKeySet(set))
	return err
}

// VerifySignature checks only the JWS signature of token against jwks, with
// the same kid and alg matching as Verify, and returns the payload.
func VerifySignature(token string, jwks []byte) ([]byte, error) {
	set, err := jwk.Parse(jwks)
	if err != nil {
		return nil, err
	}
	return jws.Verify([]byte(token), jws.WithKeySet(set))
}

// PublicKey is the RSA key of jwks whose kid is the kid of token.
func PublicKey(token string, jwks []byte) (*rsa.PublicKey, error) {
	header, _, _, err := split(token)
	if err != nil {
		return nil, err
	}
	kid, _ := header["kid"].(string)
	set, err := jwk.Parse(jwks)
	if err != nil {
		return nil, err
	}
	k, ok := set.LookupKeyID(kid)
	if !ok {
		return nil, fmt.Errorf("kid %q not in the JWKS", kid)
	}
	var pub *rsa.PublicKey
	if err := jwk.Export(k, &pub); err != nil {
		return nil, err
	}
	return pub, nil
}

// ---------- manipulated tokens ----------

// ForgeAlgNone keeps the payload and the header of token with alg set to
// none, and an empty signature (RFC 7515 §5.2, RFC 7518 §3.6).
func ForgeAlgNone(token string) (string, error) {
	header, payload, _, err := split(token)
	if err != nil {
		return "", err
	}
	header["alg"] = "none"
	return encode(header) + "." + payload + ".", nil
}

// ForgeConfusion keeps the payload and the header of token with alg set to
// HS256, and signs it with HMAC-SHA256 using the PEM (PKIX) encoding of the
// RSA public key of the JWKS as the secret.
func ForgeConfusion(token string, pub *rsa.PublicKey) (string, error) {
	header, payload, _, err := split(token)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	secret := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	header["alg"] = "HS256"
	signing := encode(header) + "." + payload
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(signing))
	return signing + "." + b64(mac.Sum(nil)), nil
}

// ForgeKid keeps the payload and the header of token with kid set to kid,
// and signs it with RS256 using key, so only the kid is wrong when key is
// the issuer's.
func ForgeKid(token string, key *rsa.PrivateKey, kid string) (string, error) {
	header, payload, _, err := split(token)
	if err != nil {
		return "", err
	}
	header["kid"] = kid
	return signRS256(encode(header)+"."+payload, key)
}

// ForgeExpired keeps the header and the claims of token with exp set to
// exp, and signs it with RS256 using key, so only exp is wrong when key is
// the issuer's.
func ForgeExpired(token string, key *rsa.PrivateKey, exp time.Time) (string, error) {
	header, payload, _, err := split(token)
	if err != nil {
		return "", err
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return "", err
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	var claims map[string]any
	if err := dec.Decode(&claims); err != nil {
		return "", err
	}
	claims["exp"] = exp.Unix()
	return signRS256(encode(header)+"."+encode(claims), key)
}

// ForgeSignature keeps the header and payload of token and flips the lowest
// bit of the first byte of its signature.
func ForgeSignature(token string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", errors.New("not a JWS compact serialization")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) == 0 {
		return "", errors.New("signature is not base64url or empty")
	}
	sig[0] ^= 1
	return parts[0] + "." + parts[1] + "." + b64(sig), nil
}

// split decodes the header of a compact JWS and returns it with the raw
// payload and signature segments.
func split(token string) (map[string]any, string, string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, "", "", errors.New("not a JWS compact serialization")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, "", "", err
	}
	var header map[string]any
	if err := json.Unmarshal(raw, &header); err != nil {
		return nil, "", "", err
	}
	return header, parts[1], parts[2], nil
}

func signRS256(signing string, key *rsa.PrivateKey) (string, error) {
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signing + "." + b64(sig), nil
}

func encode(v any) string {
	b, _ := json.Marshal(v)
	return b64(b)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// errorCode is the error_code of a supabase/auth API error body, or "-".
func errorCode(body []byte) string {
	var v struct {
		ErrorCode string `json:"error_code"`
	}
	if json.Unmarshal(body, &v) != nil || v.ErrorCode == "" {
		return "-"
	}
	return v.ErrorCode
}

func oneLine(err error) string {
	return strings.Join(strings.Fields(err.Error()), " ")
}
