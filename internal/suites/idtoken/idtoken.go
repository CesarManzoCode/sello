// Package idtoken is the C9 suite: the ID token of the supabase/auth OAuth
// 2.1 server, obtained with scope=openid and a nonce through
// internal/oauthdrv, judged claim by claim as OpenID Connect Core 1.0
// §3.1.3.6 and §3.1.3.7 tell the client to validate it.
//
// Line references point to supabase/auth v2.199.0 (commit 0725a1d9).
package idtoken

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/CesarManzoCode/sello/internal/httprec"
	"github.com/CesarManzoCode/sello/internal/oauthdrv"
	"github.com/CesarManzoCode/sello/internal/report"
	"github.com/CesarManzoCode/sello/internal/stack"
	jwtsuite "github.com/CesarManzoCode/sello/internal/suites/jwt"
	"github.com/CesarManzoCode/sello/internal/trace"
)

const (
	authURL      = "http://auth.sello.test:9999"
	discoveryURL = authURL + "/.well-known/openid-configuration"
	// IatSkew is how far iat may be from the clock of sello. OIDC Core
	// §3.1.3.7 leaves the acceptable range to the client; bench and sello
	// share the host clock.
	IatSkew = 60 * time.Second
)

// Case ids of the suite.
const (
	Iss    = "idtoken.iss"
	Aud    = "idtoken.aud"
	Exp    = "idtoken.exp"
	Iat    = "idtoken.iat"
	Nonce  = "idtoken.nonce"
	AtHash = "idtoken.at_hash"
)

// Order is the order of the cases in the report.
var Order = []string{Iss, Aud, Exp, Iat, Nonce, AtHash}

// signature are the clauses every case also cites: its decision needs the
// ID token signature to validate against the published JWKS.
var signature = []string{"oidc-core:2:10", "oidc-core:3.1.3.7:1", "oidc-core:3.1.3.7:5", "oidc-core:3.1.3.7:6", "oidc-core:10.1:3"}

// Clauses are the clause ids each case cites.
var Clauses = map[string][]string{
	Iss:    append([]string{"oidc-core:3.1.3.7:2", "oidc-core:16.15:1"}, signature...),
	Aud:    append([]string{"oidc-core:2:2", "oidc-core:2:8", "oidc-core:3.1.3.7:3", "oidc-core:3.1.3.7:4", "rfc7519:4.1.3:1"}, signature...),
	Exp:    append([]string{"oidc-core:2:3", "oidc-core:2:4", "oidc-core:3.1.3.7:7", "rfc7519:4.1.4:3"}, signature...),
	Iat:    append([]string{"rfc7519:4.1.6:1"}, signature...),
	Nonce:  append([]string{"oidc-core:2:5", "oidc-core:2:6", "oidc-core:3.1.3.7:8"}, signature...),
	AtHash: signature,
}

func init() {
	for _, id := range Order {
		trace.Register(trace.Case{ID: id, Clauses: Clauses[id]})
	}
}

// Token is what one decision reads: the token response of the code
// exchange, the published issuer and JWKS, and what the client sent.
type Token struct {
	IDToken, AccessToken string
	JWKS                 []byte
	Issuer               string // issuer of the discovery document
	ClientID, Nonce      string
	Now                  time.Time
}

// Decision is the verdict on one claim and its detail.
type Decision struct {
	Verdict, Detail string
}

// Run obtains one ID token per case, each recorded under its case id, and
// adds the decision on its claim. An error means the bench could not be
// driven; a FALLA is a line, not an error.
func Run(ctx context.Context, rec *httprec.Recorder, rep *report.Run) error {
	admin, err := stack.AdminToken()
	if err != nil {
		return err
	}
	run := fmt.Sprint(time.Now().UnixNano())
	for _, id := range Order {
		t, err := obtain(ctx, rec, id, admin, id+"+"+run+"@idtoken.sello.test")
		if err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		d := Judge(id, t)
		rep.Add(d.Verdict, id, Clauses[id], d.Detail)
	}
	return nil
}

const password = "Idtoken-password-1"

// obtain creates and logs in the user addr, registers a client, authorizes
// it with scope=openid and a fresh nonce, redeems the code, and reads the
// discovery issuer and the JWKS.
func obtain(ctx context.Context, rec *httprec.Recorder, id, admin, addr string) (Token, error) {
	body, _ := json.Marshal(map[string]any{"email": addr, "password": password, "email_confirm": true})
	h := http.Header{"Content-Type": {"application/json"}, "Authorization": {"Bearer " + admin}}
	resp, err := rec.Do(ctx, id, http.MethodPost, authURL+"/admin/users", h, body)
	if err != nil {
		return Token{}, err
	}
	if resp.Status != http.StatusOK {
		return Token{}, fmt.Errorf("POST /admin/users: status %d: %s", resp.Status, resp.Body)
	}
	body, _ = json.Marshal(map[string]string{"email": addr, "password": password})
	resp, err = rec.Do(ctx, id, http.MethodPost, authURL+"/token?grant_type=password", http.Header{"Content-Type": {"application/json"}}, body)
	if err != nil {
		return Token{}, err
	}
	access := field(resp.Body, "access_token")
	if resp.Status != http.StatusOK || access == "" {
		return Token{}, fmt.Errorf("POST /token?grant_type=password: status %d: %s", resp.Status, resp.Body)
	}
	c, err := oauthdrv.Register(ctx, rec, id, admin)
	if err != nil {
		return Token{}, err
	}
	nonce := newNonce()
	g, err := c.AuthorizeWith(ctx, rec, id, access, url.Values{"scope": {"openid"}, "nonce": {nonce}})
	if err != nil {
		return Token{}, err
	}
	resp, err = c.Exchange(ctx, rec, id, g)
	if err != nil {
		return Token{}, err
	}
	if resp.Status != http.StatusOK {
		return Token{}, fmt.Errorf("POST /oauth/token: status %d: %s", resp.Status, resp.Body)
	}
	t := Token{IDToken: field(resp.Body, "id_token"), AccessToken: field(resp.Body, "access_token"),
		ClientID: c.ID, Nonce: nonce, Now: time.Now()}
	resp, err = rec.Do(ctx, id, http.MethodGet, discoveryURL, nil, nil)
	if err != nil {
		return Token{}, err
	}
	if resp.Status != http.StatusOK {
		return Token{}, fmt.Errorf("GET %s: status %d", discoveryURL, resp.Status)
	}
	t.Issuer = field(resp.Body, "issuer")
	resp, err = rec.Do(ctx, id, http.MethodGet, jwtsuite.JWKSURL, nil, nil)
	if err != nil {
		return Token{}, err
	}
	if resp.Status != http.StatusOK {
		return Token{}, fmt.Errorf("GET %s: status %d", jwtsuite.JWKSURL, resp.Status)
	}
	t.JWKS = resp.Body
	return t, nil
}

// Judge decides the claim of case id. The ID token must be present and its
// signature must validate with jwx against the JWKS before any claim is read.
func Judge(id string, t Token) Decision {
	if t.IDToken == "" {
		return Decision{report.Fail, "id_token=ausente"}
	}
	payload, err := jwtsuite.VerifySignature(t.IDToken, t.JWKS)
	if err != nil {
		return Decision{report.Fail, "firma=invalida " + strings.Join(strings.Fields(err.Error()), " ")}
	}
	dec := json.NewDecoder(strings.NewReader(string(payload)))
	dec.UseNumber()
	var claims map[string]any
	if err := dec.Decode(&claims); err != nil {
		return Decision{report.Fail, "claims=json-invalido"}
	}
	now := float64(t.Now.Unix())
	switch id {
	case Iss:
		got, _ := claims["iss"].(string)
		return decide(got != "" && got == t.Issuer, fmt.Sprintf("esperado=%q observado=%q", t.Issuer, got))
	case Aud:
		aud, ok := audience(claims["aud"])
		azp, hasAzp := claims["azp"]
		ok = ok && len(aud) == 1 && aud[0] == t.ClientID && (!hasAzp || azp == t.ClientID)
		return decide(ok, fmt.Sprintf("esperado=[%s] observado=aud=%v,azp=%v", t.ClientID, claims["aud"], azp))
	case Exp:
		exp, ok := number(claims["exp"])
		return decide(ok && now < exp, fmt.Sprintf("ahora=%d observado=exp=%v", t.Now.Unix(), claims["exp"]))
	case Iat:
		iat, ok := number(claims["iat"])
		ok = ok && math.Abs(iat-now) <= IatSkew.Seconds()
		if exp, hasExp := number(claims["exp"]); hasExp {
			ok = ok && iat <= exp
		}
		return decide(ok, fmt.Sprintf("ahora=%d margen=%s observado=iat=%v,exp=%v", t.Now.Unix(), IatSkew, claims["iat"], claims["exp"]))
	case Nonce:
		got, _ := claims["nonce"].(string)
		return decide(t.Nonce != "" && got == t.Nonce, fmt.Sprintf("esperado=%q observado=%q", t.Nonce, got))
	case AtHash:
		got, present := claims["at_hash"]
		if !present {
			return Decision{report.NotApp, "at_hash=ausente flujo=code (OIDC Core §3.1.3.6: opcional)"}
		}
		want, err := atHash(t.IDToken, t.AccessToken)
		if err != nil {
			return Decision{report.Fail, "at_hash=" + err.Error()}
		}
		return decide(got == want, fmt.Sprintf("esperado=%q observado=%v", want, got))
	}
	return Decision{report.Fail, "caso desconocido"}
}

func decide(ok bool, detail string) Decision {
	if ok {
		return Decision{report.Pass, detail}
	}
	return Decision{report.Fail, detail}
}

// AtHashOf is the at_hash of accessToken for the JWS alg of an ID token:
// base64url of the left half of the hash of its ASCII octets, with the hash
// of the alg (OIDC Core §3.1.3.6, §3.2.2.9).
func AtHashOf(alg, accessToken string) (string, error) {
	var h hash.Hash
	switch {
	case strings.HasSuffix(alg, "256"):
		h = sha256.New()
	case strings.HasSuffix(alg, "384"):
		h = sha512.New384()
	case strings.HasSuffix(alg, "512"):
		h = sha512.New()
	default:
		return "", fmt.Errorf("alg-sin-hash(%s)", alg)
	}
	h.Write([]byte(accessToken))
	sum := h.Sum(nil)
	return base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2]), nil
}

// atHash reads the alg of idToken and computes the at_hash of accessToken.
func atHash(idToken, accessToken string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.SplitN(idToken, ".", 2)[0])
	if err != nil {
		return "", fmt.Errorf("cabecera-invalida")
	}
	return AtHashOf(field(raw, "alg"), accessToken)
}

// audience reads aud, a string or an array of strings (RFC 7519 §4.1.3).
func audience(v any) ([]string, bool) {
	switch a := v.(type) {
	case string:
		return []string{a}, true
	case []any:
		out := make([]string, 0, len(a))
		for _, e := range a {
			s, ok := e.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	}
	return nil, false
}

// number reads a NumericDate, a JSON number (RFC 7519 §2).
func number(v any) (float64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := n.Float64()
	return f, err == nil
}

func newNonce() string {
	b := make([]byte, 16)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// field is a top-level string field of a JSON body, or "".
func field(body []byte, name string) string {
	var v map[string]any
	json.Unmarshal(body, &v)
	s, _ := v[name].(string)
	return s
}
