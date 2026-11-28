// Package pkce is the C5 suite: the four PKCE cases of contract §10 on the
// OAuth 2.1 server (/oauth/authorize, /oauth/token) and on the own PKCE flow
// of supabase/auth (/magiclink with code_challenge, link read from Mailpit,
// /token?grant_type=pkce).
//
// Line references point to supabase/auth v2.199.0 (commit 0725a1d9).
package pkce

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/CesarManzoCode/sello/internal/httprec"
	"github.com/CesarManzoCode/sello/internal/mail"
	"github.com/CesarManzoCode/sello/internal/oauthdrv"
	"github.com/CesarManzoCode/sello/internal/report"
	"github.com/CesarManzoCode/sello/internal/stack"
	"github.com/CesarManzoCode/sello/internal/trace"
)

const (
	authURL     = "http://auth.sello.test:9999"
	mailTimeout = 10 * time.Second
	// badMethod is a code_challenge_method neither surface supports
	// (authorize.go:486, models/flow_state.go ParseCodeChallengeMethod).
	badMethod = "S512"
)

// Case ids of the suite.
const (
	OAuthWrong      = "pkce.servidor-oauth.verificador-incorrecto"
	OAuthMissing    = "pkce.servidor-oauth.verificador-ausente"
	OAuthOtherCode  = "pkce.servidor-oauth.verificador-de-otro-codigo"
	OAuthBadMethod  = "pkce.servidor-oauth.metodo-no-permitido"
	FlowWrong       = "pkce.flujo-propio.verificador-incorrecto"
	FlowMissing     = "pkce.flujo-propio.verificador-ausente"
	FlowOtherCode   = "pkce.flujo-propio.verificador-de-otro-codigo"
	FlowBadMethod   = "pkce.flujo-propio.metodo-no-permitido"
	grantMismatch   = "invalid_grant"
	requestInvalid  = "invalid_request"
	missingVerifier = grantMismatch + "|" + requestInvalid
)

// Order is the order of the cases in the report.
var Order = []string{OAuthWrong, OAuthMissing, OAuthOtherCode, OAuthBadMethod, FlowWrong, FlowMissing, FlowOtherCode, FlowBadMethod}

// Clauses are the clause ids each case cites.
var Clauses = map[string][]string{
	OAuthWrong:     {"rfc7636:4.5:1", "rfc7636:4.6:2", "oauth21:4.1.3:4", "rfc9700:2.1.1:5", "rfc9700:4.8.2:2"},
	OAuthMissing:   {"rfc7636:4.6:2", "oauth21:4.1.1:4", "oauth21:4.1.3:4", "rfc9700:2.1.1:5", "rfc9700:4.8.2:2"},
	OAuthOtherCode: {"rfc7636:4.4:1", "rfc7636:4.6:2", "oauth21:4.1.2:3"},
	OAuthBadMethod: {"rfc7636:4.4.1:2", "oauth21:4.1.2.1:4"},
	FlowWrong:      {"rfc7636:4.5:1", "rfc7636:4.6:2"},
	FlowMissing:    {"rfc7636:4.6:2"},
	FlowOtherCode:  {"rfc7636:4.4:1", "rfc7636:4.6:2"},
	FlowBadMethod:  {"rfc7636:4.4.1:2"},
}

// Expected is the error each case expects, from the clause: invalid_grant
// when the verifier does not match the challenge (RFC 7636 §4.6), and
// invalid_request for an unsupported method (§4.4.1). A missing verifier
// is a mismatch for §4.6 and a missing required parameter for RFC 6749
// §5.2, so both are accepted.
var Expected = map[string]string{
	OAuthWrong: grantMismatch, OAuthMissing: missingVerifier, OAuthOtherCode: grantMismatch, OAuthBadMethod: requestInvalid,
	FlowWrong: grantMismatch, FlowMissing: missingVerifier, FlowOtherCode: grantMismatch, FlowBadMethod: requestInvalid,
}

func init() {
	for _, id := range Order {
		trace.Register(trace.Case{ID: id, Clauses: Clauses[id]})
	}
}

type suite struct {
	rec   *httprec.Recorder
	mail  *mail.Client
	rep   *report.Run
	admin string
	nonce string
	// oauthAccess is the access token of the user of the current
	// servidor-oauth case, which approves its authorizations.
	oauthAccess string
}

// Run executes the eight cases and adds their lines to rep. An error means
// the bench could not be driven; a FALLA is a line, not an error.
func Run(ctx context.Context, rec *httprec.Recorder, rep *report.Run) error {
	admin, err := stack.AdminToken()
	if err != nil {
		return err
	}
	s := &suite{rec: rec, mail: mail.New(rec), rep: rep, admin: admin, nonce: fmt.Sprint(time.Now().UnixNano())}
	run := map[string]func(context.Context, string) error{
		OAuthWrong: s.oauthWrong, OAuthMissing: s.oauthMissing, OAuthOtherCode: s.oauthOtherCode, OAuthBadMethod: s.oauthBadMethod,
		FlowWrong: s.flowWrong, FlowMissing: s.flowMissing, FlowOtherCode: s.flowOtherCode, FlowBadMethod: s.flowBadMethod,
	}
	for _, id := range Order {
		if err := run[id](ctx, id); err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
	}
	return nil
}

// ---------- servidor-oauth ----------

func (s *suite) oauthWrong(ctx context.Context, id string) error {
	c, g, err := s.oauthGrant(ctx, id)
	if err != nil {
		return err
	}
	resp, err := c.Exchange(ctx, s.rec, id, oauthdrv.Grant{Code: g.Code, Verifier: oauthdrv.NewVerifier()})
	if err != nil {
		return err
	}
	s.add(id, TokenError(resp, Expected[id]))
	return nil
}

func (s *suite) oauthMissing(ctx context.Context, id string) error {
	c, g, err := s.oauthGrant(ctx, id)
	if err != nil {
		return err
	}
	resp, err := c.Token(ctx, s.rec, id, url.Values{"grant_type": {"authorization_code"}, "code": {g.Code},
		"redirect_uri": {oauthdrv.RedirectURI}})
	if err != nil {
		return err
	}
	s.add(id, TokenError(resp, Expected[id]))
	return nil
}

func (s *suite) oauthOtherCode(ctx context.Context, id string) error {
	c, g, err := s.oauthGrant(ctx, id)
	if err != nil {
		return err
	}
	other, err := c.Authorize(ctx, s.rec, id, s.oauthAccess)
	if err != nil {
		return err
	}
	resp, err := c.Exchange(ctx, s.rec, id, oauthdrv.Grant{Code: g.Code, Verifier: other.Verifier})
	if err != nil {
		return err
	}
	s.add(id, TokenError(resp, Expected[id]))
	return nil
}

func (s *suite) oauthBadMethod(ctx context.Context, id string) error {
	c, err := s.oauthClient(ctx, id)
	if err != nil {
		return err
	}
	q := c.Query(oauthdrv.NewVerifier())
	q.Set("code_challenge_method", badMethod)
	resp, err := oauthdrv.Request(ctx, s.rec, id, q)
	if err != nil {
		return err
	}
	s.add(id, AuthorizeError(resp, oauthdrv.RedirectURI, Expected[id]))
	return nil
}

// oauthClient logs in the user of case id and registers a client; the
// access token approves the authorizations of the case.
func (s *suite) oauthClient(ctx context.Context, id string) (*oauthdrv.Client, error) {
	addr := s.address(id)
	if err := s.createUser(ctx, id, addr); err != nil {
		return nil, err
	}
	body, _ := json.Marshal(map[string]string{"email": addr, "password": password})
	resp, err := s.rec.Do(ctx, id, http.MethodPost, authURL+"/token?grant_type=password", http.Header{"Content-Type": {"application/json"}}, body)
	if err != nil {
		return nil, err
	}
	if s.oauthAccess = field(resp.Body, "access_token"); resp.Status != http.StatusOK || s.oauthAccess == "" {
		return nil, fmt.Errorf("POST /token?grant_type=password: status %d: %s", resp.Status, resp.Body)
	}
	return oauthdrv.Register(ctx, s.rec, id, s.admin)
}

func (s *suite) oauthGrant(ctx context.Context, id string) (*oauthdrv.Client, oauthdrv.Grant, error) {
	c, err := s.oauthClient(ctx, id)
	if err != nil {
		return nil, oauthdrv.Grant{}, err
	}
	g, err := c.Authorize(ctx, s.rec, id, s.oauthAccess)
	return c, g, err
}

// ---------- flujo-propio ----------

func (s *suite) flowWrong(ctx context.Context, id string) error {
	g, err := s.flowGrant(ctx, id, s.address(id))
	if err != nil {
		return err
	}
	resp, err := s.pkceToken(ctx, id, map[string]string{"auth_code": g.Code, "code_verifier": oauthdrv.NewVerifier()})
	if err != nil {
		return err
	}
	s.add(id, TokenError(resp, Expected[id]))
	return nil
}

func (s *suite) flowMissing(ctx context.Context, id string) error {
	g, err := s.flowGrant(ctx, id, s.address(id))
	if err != nil {
		return err
	}
	resp, err := s.pkceToken(ctx, id, map[string]string{"auth_code": g.Code})
	if err != nil {
		return err
	}
	s.add(id, TokenError(resp, Expected[id]))
	return nil
}

func (s *suite) flowOtherCode(ctx context.Context, id string) error {
	g, err := s.flowGrant(ctx, id, s.address(id))
	if err != nil {
		return err
	}
	other, err := s.flowGrant(ctx, id, s.address(id+".otro"))
	if err != nil {
		return err
	}
	resp, err := s.pkceToken(ctx, id, map[string]string{"auth_code": g.Code, "code_verifier": other.Verifier})
	if err != nil {
		return err
	}
	s.add(id, TokenError(resp, Expected[id]))
	return nil
}

func (s *suite) flowBadMethod(ctx context.Context, id string) error {
	addr := s.address(id)
	if err := s.createUser(ctx, id, addr); err != nil {
		return err
	}
	resp, err := s.post(ctx, id, "/magiclink", map[string]string{"email": addr,
		"code_challenge": oauthdrv.Challenge(oauthdrv.NewVerifier()), "code_challenge_method": badMethod})
	if err != nil {
		return err
	}
	s.add(id, TokenError(resp, Expected[id]))
	return nil
}

// flowGrant creates the user addr, asks POST /magiclink with an S256
// challenge, reads the link from the raw message and opens it; the server
// redirects to redirect_to with the auth code (verify.go prepPKCERedirectURL).
func (s *suite) flowGrant(ctx context.Context, id, addr string) (oauthdrv.Grant, error) {
	if err := s.createUser(ctx, id, addr); err != nil {
		return oauthdrv.Grant{}, err
	}
	verifier := oauthdrv.NewVerifier()
	resp, err := s.post(ctx, id, "/magiclink", map[string]string{"email": addr,
		"code_challenge": oauthdrv.Challenge(verifier), "code_challenge_method": "s256"})
	if err != nil {
		return oauthdrv.Grant{}, err
	}
	if resp.Status != http.StatusOK {
		return oauthdrv.Grant{}, fmt.Errorf("POST /magiclink: status %d: %s", resp.Status, resp.Body)
	}
	raw, err := s.mail.Raw(ctx, id, addr, mailTimeout)
	if err != nil {
		return oauthdrv.Grant{}, err
	}
	link, err := mail.Link(raw)
	if err != nil {
		return oauthdrv.Grant{}, err
	}
	resp, err = s.rec.Do(ctx, id, http.MethodGet, link, nil, nil)
	if err != nil {
		return oauthdrv.Grant{}, err
	}
	u, err := url.Parse(resp.Header.Get("Location"))
	if resp.Status != http.StatusSeeOther || err != nil || u.Query().Get("code") == "" {
		return oauthdrv.Grant{}, fmt.Errorf("GET magic link: status %d, Location %q", resp.Status, resp.Header.Get("Location"))
	}
	return oauthdrv.Grant{Code: u.Query().Get("code"), Verifier: verifier}, nil
}

// pkceToken sends POST /token?grant_type=pkce (token.go PKCE).
func (s *suite) pkceToken(ctx context.Context, id string, body map[string]string) (*httprec.Response, error) {
	return s.post(ctx, id, "/token?grant_type=pkce", body)
}

// ---------- shared ----------

const password = "Pkce-password-1"

// address is unique per run so earlier users and messages never match.
func (s *suite) address(id string) string {
	return id + "+" + s.nonce + "@pkce.sello.test"
}

func (s *suite) createUser(ctx context.Context, id, addr string) error {
	body, _ := json.Marshal(map[string]any{"email": addr, "password": password, "email_confirm": true})
	h := http.Header{"Content-Type": {"application/json"}, "Authorization": {"Bearer " + s.admin}}
	resp, err := s.rec.Do(ctx, id, http.MethodPost, authURL+"/admin/users", h, body)
	if err != nil {
		return err
	}
	if resp.Status != http.StatusOK {
		return fmt.Errorf("POST /admin/users: status %d: %s", resp.Status, resp.Body)
	}
	return nil
}

func (s *suite) post(ctx context.Context, id, path string, body map[string]string) (*httprec.Response, error) {
	data, _ := json.Marshal(body)
	return s.rec.Do(ctx, id, http.MethodPost, authURL+path, http.Header{"Content-Type": {"application/json"}}, data)
}

// Verdict is the decision on one case and its detail; NotApp marks a
// NO-APLICA line.
type Verdict struct {
	OK     bool
	NotApp bool
	Detail string
}

func (s *suite) add(id string, v Verdict) {
	verdict := report.Fail
	if v.NotApp {
		verdict = report.NotApp
	} else if v.OK {
		verdict = report.Pass
	}
	s.rep.Add(verdict, id, Clauses[id], v.Detail)
}

// TokenError: the endpoint refused with status >= 400, issued no token and
// named one of the expected errors (want, separated by |).
func TokenError(resp *httprec.Response, want string) Verdict {
	got := ErrorOf(resp.Body)
	ok := resp.Status >= 400 && field(resp.Body, "access_token") == "" && slices.Contains(strings.Split(want, "|"), got)
	return Verdict{OK: ok, Detail: fmt.Sprintf("esperado=%s observado=status=%d,error=%s", want, resp.Status, got)}
}

// AuthorizeError judges the authorization endpoint. The authorization error
// response is a 302 to redirectURI with the error parameter (RFC 6749
// §4.1.2.1), never a raw 4xx with the error in the body, which is what a
// PASA needs; so that legitimate response is NO-APLICA with the Location as
// evidence, and anything else is FALLA.
func AuthorizeError(resp *httprec.Response, redirectURI, want string) Verdict {
	loc := resp.Header.Get("Location")
	got := "-"
	if u, err := url.Parse(loc); err == nil && u.Query().Get("error") != "" {
		got = u.Query().Get("error")
	}
	if resp.Status < 300 || resp.Status > 399 {
		got = ErrorOf(resp.Body)
	}
	if resp.Status == http.StatusFound && strings.HasPrefix(loc, redirectURI+"?") && got == want {
		return Verdict{NotApp: true, Detail: fmt.Sprintf("observado=status=302,error=%s,location=%s: error de autorización por redirección (RFC 6749 §4.1.2.1), sin respuesta cruda 4xx", got, loc)}
	}
	return Verdict{Detail: fmt.Sprintf("esperado=302,error=%s observado=status=%d,error=%s", want, resp.Status, got)}
}

// ErrorOf is the error of a JSON error body: the OAuth error parameter, or
// the error_code of the supabase/auth API error.
func ErrorOf(body []byte) string {
	if e := field(body, "error"); e != "" {
		return e
	}
	if e := field(body, "error_code"); e != "" {
		return e
	}
	return "-"
}

// field is a top-level string field of a JSON body, or "".
func field(body []byte, name string) string {
	var v map[string]any
	json.Unmarshal(body, &v)
	s, _ := v[name].(string)
	return s
}
