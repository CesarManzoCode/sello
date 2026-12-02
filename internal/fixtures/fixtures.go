// Package fixtures holds the minimal OIDC and SAML identity providers of the
// bench (the SAML one in saml.go) and the site that serves the mail templates
// and the OAuth consent screen.
package fixtures

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// OIDC serves a minimal OIDC identity provider: discovery, JWKS, authorize,
// token and UserInfo, plus POST /control that fixes, for the next
// authorize+token exchange, one manipulation and the subject email the token
// will carry, and GET /requests with the token and UserInfo requests received
// since the last /control. The manipulations are the ones the rp-oidc suite
// drives: state-alterado, nonce-ausente, nonce-distinto, iss-ajeno, aud-ajeno,
// sub-distinto (another sub for the same email), claim-desconocido (an extra
// claim), sin-id-token (a token response without id_token), or "" for none.
// issuer is the HTTPS base URL the provider is reached at.
func OIDC(issuer string, key *rsa.PrivateKey, kid string) http.Handler {
	idp := &oidcIDP{issuer: issuer, key: key, kid: kid, flows: map[string]oidcFlow{}, access: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", idp.discovery)
	mux.HandleFunc("GET /jwks", idp.jwks)
	mux.HandleFunc("POST /control", idp.control)
	mux.HandleFunc("GET /authorize", idp.authorize)
	mux.HandleFunc("POST /token", idp.token)
	mux.HandleFunc("GET /userinfo", idp.userinfo)
	mux.HandleFunc("GET /requests", func(w http.ResponseWriter, r *http.Request) {
		idp.mu.Lock()
		defer idp.mu.Unlock()
		writeJSON(w, idp.requests)
	})
	return mux
}

// oidcControl is the manipulation and subject email of the next exchange.
type oidcControl struct {
	Manipulation string `json:"manipulation"`
	Email        string `json:"email"`
}

// oidcFlow is the state an authorize request leaves for its token request,
// keyed by the authorization code.
type oidcFlow struct {
	clientID, nonce, email, manipulation string
}

type oidcIDP struct {
	issuer string
	key    *rsa.PrivateKey
	kid    string

	mu       sync.Mutex
	next     oidcControl
	flows    map[string]oidcFlow
	access   map[string]string // access token -> subject email
	requests []OIDCRequest
}

// OIDCRequest is one token or UserInfo request: its path, Authorization
// header and form fields.
type OIDCRequest struct {
	Path          string            `json:"path"`
	Authorization string            `json:"authorization"`
	Form          map[string]string `json:"form"`
}

// record appends r to the requests since the last /control.
func (s *oidcIDP) record(r *http.Request) {
	form := map[string]string{}
	for k := range r.PostForm {
		form[k] = r.PostForm.Get(k)
	}
	s.mu.Lock()
	s.requests = append(s.requests, OIDCRequest{Path: r.URL.Path, Authorization: r.Header.Get("Authorization"), Form: form})
	s.mu.Unlock()
}

func (s *oidcIDP) discovery(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{
		"issuer":                                s.issuer,
		"authorization_endpoint":                s.issuer + "/authorize",
		"token_endpoint":                        s.issuer + "/token",
		"jwks_uri":                              s.issuer + "/jwks",
		"userinfo_endpoint":                     s.issuer + "/userinfo",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
	})
}

func (s *oidcIDP) jwks(w http.ResponseWriter, r *http.Request) {
	b64 := base64.RawURLEncoding.EncodeToString
	pub := &s.key.PublicKey
	writeJSON(w, map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "use": "sig", "alg": "RS256", "kid": s.kid,
		"n": b64(pub.N.Bytes()), "e": b64(big.NewInt(int64(pub.E)).Bytes()),
	}}})
}

// control fixes the manipulation and subject email of the next exchange.
func (s *oidcIDP) control(w http.ResponseWriter, r *http.Request) {
	var c oidcControl
	if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	s.next = c
	s.requests = []OIDCRequest{}
	s.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

// authorize consumes the pending control, records the flow keyed by a fresh
// code and redirects to redirect_uri with that code and the state, which it
// alters for state-alterado.
func (s *oidcIDP) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	code := randID()
	s.mu.Lock()
	c := s.next
	s.next = oidcControl{}
	s.flows[code] = oidcFlow{clientID: q.Get("client_id"), nonce: q.Get("nonce"), email: c.Email, manipulation: c.Manipulation}
	s.mu.Unlock()

	state := q.Get("state")
	if c.Manipulation == "state-alterado" {
		state += "-tampered"
	}
	u, err := url.Parse(q.Get("redirect_uri"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	rq := u.Query()
	rq.Set("code", code)
	rq.Set("state", state)
	u.RawQuery = rq.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// token returns the ID token of the flow of code, with the manipulation of the
// authorize request applied to iss, aud and nonce, and an access token for
// UserInfo.
func (s *oidcIDP) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.record(r)
	access := "sello-rp-access-" + randID()
	s.mu.Lock()
	f, ok := s.flows[r.FormValue("code")]
	delete(s.flows, r.FormValue("code"))
	if ok {
		s.access[access] = f.email
	}
	s.mu.Unlock()
	if !ok {
		http.Error(w, "unknown code", http.StatusBadRequest)
		return
	}

	iss := s.issuer
	if f.manipulation == "iss-ajeno" {
		iss = "https://evil.sello.test"
	}
	aud := f.clientID
	if f.manipulation == "aud-ajeno" {
		aud = "sello-rp-unexpected-aud"
	}
	now := time.Now()
	claims := map[string]any{
		"iss": iss, "aud": aud, "sub": "sello-rp-" + f.email,
		"email": f.email, "email_verified": true, "preferred_username": "sello",
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	}
	switch f.manipulation {
	case "sub-distinto":
		claims["sub"] = "sello-rp-otro-" + f.email
	case "claim-desconocido":
		claims["sello_desconocido"] = map[string]any{"x": 1}
	}
	switch f.manipulation {
	case "nonce-ausente":
		// omit the nonce claim
	case "nonce-distinto":
		claims["nonce"] = f.nonce + "-distinto"
	default:
		if f.nonce != "" {
			claims["nonce"] = f.nonce
		}
	}
	idToken, err := SignRS256(s.key, s.kid, claims)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	resp := map[string]any{"access_token": access, "token_type": "bearer", "expires_in": 3600, "id_token": idToken}
	if f.manipulation == "sin-id-token" {
		delete(resp, "id_token")
	}
	writeJSON(w, resp)
}

// userinfo answers the bearer access token of a token response with the
// claims of its subject.
func (s *oidcIDP) userinfo(w http.ResponseWriter, r *http.Request) {
	s.record(r)
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	s.mu.Lock()
	email, ok := s.access[token]
	s.mu.Unlock()
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	writeJSON(w, map[string]any{"sub": "sello-rp-" + email, "email": email, "email_verified": true})
}

// SignRS256 signs claims as a compact JWS with RS256 and the given kid.
func SignRS256(key *rsa.PrivateKey, kid string, claims map[string]any) (string, error) {
	b64 := base64.RawURLEncoding.EncodeToString
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid})
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signing := b64(header) + "." + b64(payload)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signing + "." + b64(sig), nil
}

func randID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// MagicLinkTemplate is the magic link mail body that supabase/auth fetches
// (GOTRUE_MAILER_TEMPLATES_MAGIC_LINK). Unlike the default body it carries the
// 6-digit code, so the email OTP can be read from the raw message.
const MagicLinkTemplate = `<h2>Your sign-in link</h2>
<p><a href="{{ .ConfirmationURL }}">Sign in</a></p>
<p>Code: {{ .Token }}</p>
`

// Site serves what supabase/auth fetches from SITE_URL, the mail templates,
// and the consent screen at the OAuth server authorization path
// (GOTRUE_OAUTH_SERVER_AUTHORIZATION_PATH=/oauth/consent) that the
// Conformance Suite browser fills in.
func Site() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /templates/magic-link.html", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, MagicLinkTemplate)
	})
	mux.HandleFunc("GET /oauth/consent", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		consentPage.Execute(w, r.URL.Query().Get("authorization_id"))
	})
	mux.HandleFunc("POST /oauth/consent", consent)
	return mux
}

// siteAuthURL is supabase/auth as the fixtures container reaches it.
const siteAuthURL = "http://auth.sello.test:9999"

// consentPage is the form the Conformance Suite browser fills by the names
// email and password and submits with the button of class submit.
var consentPage = template.Must(template.New("consent").Parse(`<!doctype html>
<title>sello consent</title>
<form method="post" action="/oauth/consent">
<input type="hidden" name="authorization_id" value="{{.}}">
<input type="email" name="email">
<input type="password" name="password">
<button type="submit" class="submit">Sign in and approve</button>
</form>
`))

// consent signs the user in with grant_type=password, claims the
// authorization with GET /oauth/authorizations/{id}, approves it with POST
// .../consent unless it was auto-approved, and redirects to redirect_url.
func consent(w http.ResponseWriter, r *http.Request) {
	login, _ := json.Marshal(map[string]string{"email": r.FormValue("email"), "password": r.FormValue("password")})
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := authCall(http.MethodPost, "/token?grant_type=password", "", login, &tok); err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	path := "/oauth/authorizations/" + url.PathEscape(r.FormValue("authorization_id"))
	var out struct {
		RedirectURL string `json:"redirect_url"`
	}
	if err := authCall(http.MethodGet, path, tok.AccessToken, nil, &out); err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	if out.RedirectURL == "" {
		if err := authCall(http.MethodPost, path+"/consent", tok.AccessToken, []byte(`{"action":"approve"}`), &out); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
	}
	http.Redirect(w, r, out.RedirectURL, http.StatusFound)
}

// authCall sends a JSON request to supabase/auth, with a bearer token if
// given, and decodes a 200 response into out.
func authCall(method, path, token string, body []byte, out any) error {
	req, err := http.NewRequest(method, siteAuthURL+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s %s: status %d", method, path, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}
