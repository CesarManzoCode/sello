// Package jwt is the C8 suite: an access token issued by supabase/auth must
// validate with a JWT verifier independent of its libraries (lestrrat-go/jwx
// v3 against /.well-known/jwks.json), and five tokens manipulated from it
// must be refused by GET /user with 401. Beyond C8, the JOSE header and
// claims of the issued token are checked, and tokens re-signed with the bench
// key test how GET /user parses headers and claims.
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
	"net/url"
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

	Issued       = "jwt.emitido"
	CritUnknown  = "jwt.crit-desconocido"
	NbfFuture    = "jwt.nbf-futuro"
	AudForeign   = "jwt.aud-ajena"
	UnknownNames = "jwt.miembros-desconocidos"
	TypPrefix    = "jwt.typ-con-prefijo"
	DupHeader    = "jwt.cabecera-duplicada"
	DupClaim     = "jwt.claim-duplicado"
	BadJSON      = "jwt.json-invalido"
	NonBMP       = "jwt.fuera-bmp"
)

// Order is the order of the cases in the report.
var Order = []string{Independent, AlgNone, Confusion, KidUnknown, Expired, BadSig}

// Accepted are the manipulated tokens GET /user must accept (200); every
// other manipulated token must be refused with 401.
var Accepted = map[string]bool{UnknownNames: true, TypPrefix: true}

// Forged are the cases after Issued that send a token signed with the bench
// key, in report order.
var Forged = []string{CritUnknown, NbfFuture, AudForeign, UnknownNames, TypPrefix, DupHeader, DupClaim, BadJSON}

// Clauses are the clause ids each case cites.
var Clauses = map[string][]string{
	Independent: {"rfc7519:7.1:1", "rfc7519:7.1:2", "rfc7515:4.1.1:1", "rfc7515:5.1:1"},
	AlgNone:     {"rfc7515:5.2:1", "rfc7515:5.2:4", "rfc7519:7.2:1"},
	Confusion:   {"rfc7515:5.2:3", "rfc7515:10.6:1", "rfc7519:7.2:1"},
	KidUnknown:  {"rfc7515:5.2:4", "rfc7515:6:1", "rfc7519:7.2:1"},
	Expired:     {"rfc7519:4.1.4:1", "rfc7519:4.1.4:2", "rfc7519:7.2:1", "rfc6749:7:1", "oauth21:5:1", "oauth21:5.2:1"},
	BadSig: {"rfc7515:5.2:1", "rfc7515:5.2:3", "rfc7515:5.2:4", "rfc7519:7.2:1", "rfc6749:10.3:3", "oauth21:1.4:3",
		"oauth21:1.4.2:3"},

	Issued: {"rfc7515:2:1", "rfc7519:2:1", "rfc7515:4:1", "rfc7519:4:1", "rfc7515:4.1.4:1", "rfc7515:4.1.11:2",
		"rfc7515:4.1.11:3", "rfc7515:4.1.11:4", "rfc7519:4.1.5:3", "rfc7519:4.1.7:1", "rfc7515:10.12:3"},
	CritUnknown:  {"rfc7515:4.1.11:1", "rfc7515:4.1.11:5", "rfc7515:4:2"},
	NbfFuture:    {"rfc7519:4.1.5:1", "rfc7519:4.1.5:2"},
	AudForeign:   {"rfc7519:4.1.3:2", "oauth21:7.1.4:1", "rfc9700:2.3:1", "rfc7515:5.3:1", "rfc7519:7.3:1", "oidc-core:14:1", "oidc-core:14:2", "oidc-core:14:3"},
	UnknownNames: {"rfc7519:4:2", "rfc7515:4:3", "rfc7515:4:4"},
	TypPrefix:    {"rfc7515:4.1.9:1"},
	DupHeader:    {"rfc7515:4:1", "rfc7515:10.12:2"},
	DupClaim:     {"rfc7519:4:1"},
	BadJSON:      {"rfc7515:10.12:1", "rfc7515:10.12:4"},
	NonBMP:       {"rfc7515:10.13:1"},
}

func init() {
	for _, id := range append(append(append([]string{}, Order...), Issued), append(Forged, NonBMP)...) {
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

	second, err := issue(ctx, rec)
	if err != nil {
		return fmt.Errorf("%s: %w", Issued, err)
	}
	bad := IssuedProblems(token, second)
	verdict := report.Pass
	if len(bad) > 0 {
		verdict = report.Fail
	}
	rep.Add(verdict, Issued, Clauses[Issued], "esperado=cabecera y claims conformes observado=fallan="+dash(strings.Join(bad, ",")))

	for _, id := range Forged {
		forged, err := ForgeCase(id, token, key)
		if err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		resp, err := rec.Do(ctx, id, http.MethodGet, authURL+"/user", http.Header{"Authorization": {"Bearer " + forged}}, nil)
		if err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		want := http.StatusUnauthorized
		if Accepted[id] {
			want = http.StatusOK
		}
		verdict := report.Fail
		if resp.Status == want {
			verdict = report.Pass
		}
		rep.Add(verdict, id, Clauses[id], fmt.Sprintf("esperado=%d observado=status=%d,error_code=%s", want, resp.Status, errorCode(resp.Body)))
	}

	ok, detail, err := nonBMP(ctx, rec)
	if err != nil {
		return fmt.Errorf("%s: %w", NonBMP, err)
	}
	verdict = report.Fail
	if ok {
		verdict = report.Pass
	}
	rep.Add(verdict, NonBMP, Clauses[NonBMP], detail)
	return nil
}

// nonBMPText has characters outside the Basic Multilingual Plane (U+1D11E,
// U+1F600), which JSON writes as surrogate pairs when it escapes them.
const nonBMPText = "sello \U0001D11E\U0001F600"

// nonBMP creates a user whose user_metadata holds nonBMPText and logs it in:
// the issued access token must carry the text unchanged in its
// user_metadata claim, unless the server rejected the input.
func nonBMP(ctx context.Context, rec *httprec.Recorder) (bool, string, error) {
	admin, err := stack.AdminToken()
	if err != nil {
		return false, "", err
	}
	addr := fmt.Sprintf("bmp+%d@jwt.sello.test", time.Now().UnixNano())
	body, _ := json.Marshal(map[string]any{"email": addr, "password": password, "email_confirm": true,
		"user_metadata": map[string]string{"sello": nonBMPText}})
	h := http.Header{"Content-Type": {"application/json"}, "Authorization": {"Bearer " + admin}}
	resp, err := rec.Do(ctx, NonBMP, http.MethodPost, authURL+"/admin/users", h, body)
	if err != nil {
		return false, "", err
	}
	if resp.Status != http.StatusOK {
		return resp.Status >= 400 && resp.Status < 500, fmt.Sprintf("esperado=texto conservado o rechazado observado=alta status=%d", resp.Status), nil
	}
	body, _ = json.Marshal(map[string]string{"email": addr, "password": password})
	resp, err = rec.Do(ctx, NonBMP, http.MethodPost, authURL+"/token?grant_type=password", http.Header{"Content-Type": {"application/json"}}, body)
	if err != nil {
		return false, "", err
	}
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if resp.Status != http.StatusOK || json.Unmarshal(resp.Body, &out) != nil {
		return false, fmt.Sprintf("esperado=texto conservado o rechazado observado=login status=%d", resp.Status), nil
	}
	got := ""
	if parts := strings.Split(out.AccessToken, "."); len(parts) == 3 {
		raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
		var claims struct {
			UserMetadata map[string]any `json:"user_metadata"`
		}
		json.Unmarshal(raw, &claims)
		got, _ = claims.UserMetadata["sello"].(string)
	}
	return got == nonBMPText, fmt.Sprintf("esperado=texto conservado o rechazado observado=conservado=%t,runas=%d", got == nonBMPText, len([]rune(got))), nil
}

// IssuedProblems lists what the JOSE header and the claims of token break:
// duplicate members, a kid that is not a string, a crit that is empty,
// unprotected or names a registered parameter, StringOrURI values with ":"
// that are not URIs, a non-numeric nbf, and a jti repeated in other.
func IssuedProblems(token, other string) []string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return []string{"no-jws"}
	}
	bad := []string{}
	var header, claims map[string]any
	for i, v := range []*map[string]any{&header, &claims} {
		raw, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil || json.Unmarshal(raw, v) != nil {
			return []string{"segmento-" + fmt.Sprint(i)}
		}
		if dup := duplicates(raw); len(dup) > 0 {
			bad = append(bad, "duplicados:"+strings.Join(dup, "+"))
		}
	}
	if kid, ok := header["kid"]; ok {
		if _, isString := kid.(string); !isString {
			bad = append(bad, "kid")
		}
	}
	if crit, ok := header["crit"]; ok {
		l, _ := crit.([]any)
		if len(l) == 0 {
			bad = append(bad, "crit-vacio")
		}
		for _, n := range l {
			name, _ := n.(string)
			if _, present := header[name]; !present || registered[name] {
				bad = append(bad, "crit:"+name)
			}
		}
	}
	for _, k := range []string{"iss", "sub"} {
		if v, _ := claims[k].(string); strings.Contains(v, ":") {
			if u, err := url.Parse(v); err != nil || !u.IsAbs() {
				bad = append(bad, k)
			}
		}
	}
	if nbf, ok := claims["nbf"]; ok {
		if _, isNumber := nbf.(float64); !isNumber {
			bad = append(bad, "nbf")
		}
	}
	if jti, ok := claims["jti"]; ok {
		parts := strings.Split(other, ".")
		raw, _ := base64.RawURLEncoding.DecodeString(parts[len(parts)/2])
		var o map[string]any
		json.Unmarshal(raw, &o)
		if fmt.Sprint(o["jti"]) == fmt.Sprint(jti) {
			bad = append(bad, "jti-repetido")
		}
	}
	return bad
}

// registered are the JWS and JWA header parameter names crit must not list
// (RFC 7515 §4.1, RFC 7518 §4.1).
var registered = map[string]bool{"alg": true, "jku": true, "jwk": true, "kid": true, "x5u": true, "x5c": true,
	"x5t": true, "x5t#S256": true, "typ": true, "cty": true, "crit": true, "epk": true, "apu": true, "apv": true,
	"iv": true, "tag": true, "p2s": true, "p2c": true}

// duplicates lists the member names that appear more than once at the top
// level of the JSON object raw.
func duplicates(raw []byte) []string {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil
	}
	seen := map[string]bool{}
	out := []string{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return out
		}
		k, _ := t.(string)
		if seen[k] {
			out = append(out, k)
		}
		seen[k] = true
		var skip json.RawMessage
		if dec.Decode(&skip) != nil {
			return out
		}
	}
	return out
}

// ForgeCase builds the token of a Forged case from token, signed with RS256
// and key. Duplicated and invalid members are written as raw JSON because
// encoding/json cannot produce them.
func ForgeCase(id, token string, key *rsa.PrivateKey) (string, error) {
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
	h, c := encode(header), encode(claims)
	switch id {
	case CritUnknown:
		header["crit"] = []string{"sello-ext"}
		header["sello-ext"] = true
		h = encode(header)
	case NbfFuture:
		claims["nbf"] = time.Now().Add(time.Hour).Unix()
		c = encode(claims)
	case AudForeign:
		// differs from the issued audience only in case, so only an exact
		// code point comparison refuses it
		claims["aud"] = strings.ToUpper(fmt.Sprint(claims["aud"]))
		c = encode(claims)
	case UnknownNames:
		header["sello_cabecera"] = "x"
		claims["sello_claim"] = 1
		h, c = encode(header), encode(claims)
	case TypPrefix:
		header["typ"] = "application/JWT"
		h = encode(header)
	case DupHeader:
		// the lexically last alg is none, so a parser that keeps the last
		// member must refuse the RS256 signature
		b, _ := json.Marshal(header)
		h = b64(append(b[:len(b)-1], []byte(`,"alg":"none"}`)...))
	case DupClaim:
		// the lexically last exp is in the past
		b, _ := json.Marshal(claims)
		c = b64(append(b[:len(b)-1], []byte(fmt.Sprintf(`,"exp":%d}`, time.Now().Add(-time.Hour).Unix()))...))
	case BadJSON:
		b, _ := json.Marshal(claims)
		c = b64(append(b[:len(b)-1], []byte(`,}`)...))
	default:
		return "", fmt.Errorf("unknown case %s", id)
	}
	return signRS256(h+"."+c, key)
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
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
	var pub rsa.PublicKey
	if err := jwk.Export(k, &pub); err != nil {
		return nil, err
	}
	return &pub, nil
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
