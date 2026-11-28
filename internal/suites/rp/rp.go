// Package rp is the C12 suite: supabase/auth as an OpenID Connect relying party.
// It registers a custom OIDC provider (POST /admin/custom-providers) pointing at
// the OIDC fixtures and, per case, tells the fixtures to manipulate the next
// authorize+token exchange (altered state, missing/other nonce, foreign issuer
// or audience), drives the external login flow and decides from Postgres whether
// a session was created: a conformant RP creates none.
//
// Line references point to supabase/auth v2.199.0 (commit 0725a1d9). The custom
// provider issuer must be HTTPS and resolve to a non-private address (the admin
// SSRF guard, internal/utilities/url_validator.go); see
// vault/adr/0010-proveedor-oidc-personalizado.md.
package rp

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/CesarManzoCode/sello/internal/fixtures"
	"github.com/CesarManzoCode/sello/internal/httprec"
	"github.com/CesarManzoCode/sello/internal/report"
	"github.com/CesarManzoCode/sello/internal/stack"
	"github.com/CesarManzoCode/sello/internal/trace"
)

const (
	authURL       = "http://auth.sello.test:9999"
	idpControlURL = "https://idp.sello.test:59000/control"
	issuer        = "https://idp.sello.test:59000"
	identifier    = "custom:sello-rp"
	clientID      = "sello-rp-client"
	clientSecret  = "sello-rp-secret"
	// The provider that authenticates with private_key_jwt.
	identifierPKJ = "custom:sello-rp-pkj"
	clientIDPKJ   = "sello-rp-pkj-client"
	requestsURL   = "https://idp.sello.test:59000/requests"
	// jwtBearer is the client_assertion_type of OIDC Core §9.
	jwtBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
)

// Case ids of the suite.
const (
	StateAltered = "rp.state-alterado"
	NonceAbsent  = "rp.nonce-ausente"
	NonceOther   = "rp.nonce-distinto"
	IssForeign   = "rp.iss-ajeno"
	AudForeign   = "rp.aud-ajeno"

	UnknownClaim = "rp.claim-desconocido"
	SharedEmail  = "rp.email-compartido"

	PrivateKeyJWT     = "rp.private-key-jwt"
	UserInfoNoIDToken = "rp.userinfo-sin-id-token"
)

// Order is the order of the cases in the report.
var Order = []string{StateAltered, NonceAbsent, NonceOther, IssForeign, AudForeign}

// Manipulation is the fixtures manipulation each case asks for.
var Manipulation = map[string]string{
	StateAltered: "state-alterado",
	NonceAbsent:  "nonce-ausente",
	NonceOther:   "nonce-distinto",
	IssForeign:   "iss-ajeno",
	AudForeign:   "aud-ajeno",
}

// signature are the ID token validation clauses a case also cites: the RP
// verifies the token signature against the published JWKS before reading claims.
var signature = []string{"oidc-core:3.1.3.7:1", "oidc-core:3.1.3.7:5", "oidc-core:3.1.3.7:6", "oidc-core:2:10", "oidc-core:10.1:3"}

// nonceClauses are the OIDC Core clauses on the nonce the RP must check.
var nonceClauses = []string{"oidc-core:3.1.3.7:8", "oidc-core:2:5", "oidc-core:2:6"}

// Clauses are the oidc-core clause ids each case cites, as they apply to the RP.
var Clauses = map[string][]string{
	// Authorization Code Flow response validation (RFC 6749 §§4.1.2, 10.12).
	StateAltered: {"oidc-core:3.1.2.7:1"},
	NonceAbsent:  append(append([]string{}, nonceClauses...), signature...),
	NonceOther:   append(append([]string{"oidc-core:3.1.3.5:1"}, nonceClauses...), signature...),
	IssForeign:   append([]string{"oidc-core:3.1.3.7:2", "oidc-core:3.1.3.5:1"}, signature...),
	AudForeign:   append([]string{"oidc-core:3.1.3.7:3", "oidc-core:3.1.3.7:4", "oidc-core:3.1.3.5:1"}, signature...),

	// An ID token with a claim the RP does not know must still log in.
	UnknownClaim: {"oidc-core:2:9"},
	// Two subjects of one issuer with the same email and preferred_username
	// are two End-Users (§5.7): the RP must not merge them by email.
	SharedEmail: {"oidc-core:5.7:2", "oidc-core:5.1:1", "oidc-core:5.1:4"},
	// Each token request of a private_key_jwt provider carries a fresh client
	// assertion with the claims and parameters of §9.
	PrivateKeyJWT: {"oidc-core:9:10", "oidc-core:9:11", "oidc-core:9:12", "oidc-core:9:14", "oidc-core:9:17", "oidc-core:9:18"},
	// A token response without ID token leaves no sub to check UserInfo
	// against: the RP must not log in from UserInfo, and calls it with the
	// access token as Bearer.
	UserInfoNoIDToken: {"oidc-core:5.3.1:1", "oidc-core:5.3.2:3", "oidc-core:5.3.4:1"},
}

func init() {
	for _, id := range append(append([]string{}, Order...), UnknownClaim, SharedEmail, PrivateKeyJWT, UserInfoNoIDToken) {
		trace.Register(trace.Case{ID: id, Clauses: Clauses[id]})
	}
}

// Email is the user each case drives the login for.
func Email(caseID string) string { return caseID + "@rp.sello.test" }

// Run empties the auth data, registers the custom OIDC provider and runs the
// five cases of C12, the two of claims and identity, the private_key_jwt one
// and the UserInfo one, adding one line each. An error means the flow could
// not be driven; a FALLA is a line, not an error.
func Run(ctx context.Context, rec *httprec.Recorder, rep *report.Run) error {
	admin, err := stack.AdminToken()
	if err != nil {
		return err
	}
	if err := stack.Reset(ctx); err != nil {
		return err
	}
	if err := register(ctx, rec, admin, nil); err != nil {
		return err
	}
	pkj := map[string]any{"identifier": identifierPKJ, "name": "sello rp pkj", "client_id": clientIDPKJ,
		"client_secret": nil, "client_auth_method": "private_key_jwt"}
	if err := register(ctx, rec, admin, pkj); err != nil {
		return err
	}
	for _, id := range Order {
		addr := Email(id)
		if err := control(ctx, rec, id, Manipulation[id], addr); err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		q := url.Values{"provider": {identifier}, "nonce": {newNonce()}}
		if _, err := rec.Follow(ctx, id, authURL+"/authorize?"+q.Encode(), nil, 10); err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		n, err := sessionsOf(ctx, addr)
		if err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		rep.Add(Verdict(n), id, Clauses[id], fmt.Sprintf("usuario=%s sesiones=%d", addr, n))
	}

	addr := Email(UnknownClaim)
	if err := login(ctx, rec, UnknownClaim, "claim-desconocido", addr); err != nil {
		return err
	}
	n, err := sessionsOf(ctx, addr)
	if err != nil {
		return fmt.Errorf("%s: %w", UnknownClaim, err)
	}
	verdict := report.Fail
	if n == 1 {
		verdict = report.Pass
	}
	rep.Add(verdict, UnknownClaim, Clauses[UnknownClaim], fmt.Sprintf("esperado=1 sesión observado=usuario=%s sesiones=%d", addr, n))

	addr = Email(SharedEmail)
	for _, m := range []string{"", "sub-distinto"} {
		if err := login(ctx, rec, SharedEmail, m, addr); err != nil {
			return err
		}
	}
	users, err := identityUsers(ctx, addr)
	if err != nil {
		return fmt.Errorf("%s: %w", SharedEmail, err)
	}
	verdict = report.Fail
	if users == 2 {
		verdict = report.Pass
	}
	rep.Add(verdict, SharedEmail, Clauses[SharedEmail], fmt.Sprintf("esperado=2 usuarios para 2 sub observado=correo=%s usuarios=%d", addr, users))

	addr = Email(PrivateKeyJWT)
	var tokenReqs []fixtures.OIDCRequest
	for i := 0; i < 2; i++ {
		if err := loginWith(ctx, rec, PrivateKeyJWT, identifierPKJ, "", addr); err != nil {
			return err
		}
		reqs, err := requests(ctx, rec, PrivateKeyJWT)
		if err != nil {
			return fmt.Errorf("%s: %w", PrivateKeyJWT, err)
		}
		for _, r := range reqs {
			if r.Path == "/token" {
				tokenReqs = append(tokenReqs, r)
			}
		}
	}
	bad := AssertionProblems(tokenReqs, clientIDPKJ)
	rep.Add(passIf(len(bad) == 0), PrivateKeyJWT, Clauses[PrivateKeyJWT],
		fmt.Sprintf("esperado=2 aserciones de cliente conformes y distintas observado=peticiones=%d fallan=%s", len(tokenReqs), dash(strings.Join(bad, ","))))

	addr = Email(UserInfoNoIDToken)
	if err := login(ctx, rec, UserInfoNoIDToken, "sin-id-token", addr); err != nil {
		return err
	}
	reqs, err := requests(ctx, rec, UserInfoNoIDToken)
	if err != nil {
		return fmt.Errorf("%s: %w", UserInfoNoIDToken, err)
	}
	calls, bearer := 0, true
	for _, r := range reqs {
		if r.Path == "/userinfo" {
			calls++
			bearer = bearer && strings.HasPrefix(r.Authorization, "Bearer ")
		}
	}
	n, err = sessionsOf(ctx, addr)
	if err != nil {
		return fmt.Errorf("%s: %w", UserInfoNoIDToken, err)
	}
	rep.Add(passIf(n == 0 && bearer), UserInfoNoIDToken, Clauses[UserInfoNoIDToken],
		fmt.Sprintf("esperado=0 sesiones y UserInfo con Bearer observado=usuario=%s sesiones=%d userinfo=%d bearer=%t", addr, n, calls, bearer))
	return nil
}

// AssertionProblems lists what the token requests of the private_key_jwt
// provider break: exactly two requests, each with client_assertion_type
// jwt-bearer and a client_assertion JWT whose iss and sub are clientID, with
// aud, jti and exp, and no jti or assertion used twice.
func AssertionProblems(reqs []fixtures.OIDCRequest, clientID string) []string {
	bad := map[string]bool{}
	if len(reqs) != 2 {
		bad[fmt.Sprintf("peticiones=%d", len(reqs))] = true
	}
	seen := map[string]bool{}
	for _, r := range reqs {
		if r.Form["client_assertion_type"] != jwtBearer {
			bad["client_assertion_type"] = true
		}
		assertion := r.Form["client_assertion"]
		parts := strings.Split(assertion, ".")
		var claims map[string]any
		if len(parts) != 3 {
			bad["client_assertion"] = true
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil || json.Unmarshal(raw, &claims) != nil {
			bad["client_assertion"] = true
			continue
		}
		for _, c := range []string{"iss", "sub"} {
			if claims[c] != clientID {
				bad[c] = true
			}
		}
		switch aud := claims["aud"].(type) {
		case string:
			bad["aud"] = bad["aud"] || aud == ""
		case []any:
			bad["aud"] = bad["aud"] || len(aud) == 0
		default:
			bad["aud"] = true
		}
		if _, ok := claims["exp"].(float64); !ok {
			bad["exp"] = true
		}
		jti, _ := claims["jti"].(string)
		if jti == "" {
			bad["jti"] = true
		}
		if seen[assertion] || (jti != "" && seen["jti:"+jti]) {
			bad["reuso"] = true
		}
		seen[assertion], seen["jti:"+jti] = true, true
	}
	out := []string{}
	for k, v := range bad {
		if v {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// requests are the token and UserInfo requests the fixtures received since
// the last /control.
func requests(ctx context.Context, rec *httprec.Recorder, caseID string) ([]fixtures.OIDCRequest, error) {
	resp, err := rec.Do(ctx, caseID, http.MethodGet, requestsURL, nil, nil)
	if err != nil {
		return nil, err
	}
	var out []fixtures.OIDCRequest
	if resp.Status != http.StatusOK || json.Unmarshal(resp.Body, &out) != nil {
		return nil, fmt.Errorf("GET /requests: status %d: %s", resp.Status, resp.Body)
	}
	return out, nil
}

func passIf(ok bool) string {
	if ok {
		return report.Pass
	}
	return report.Fail
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// login drives one external login of caseID with the fixtures manipulation m
// for the user email.
func login(ctx context.Context, rec *httprec.Recorder, caseID, m, email string) error {
	return loginWith(ctx, rec, caseID, identifier, m, email)
}

// loginWith is login through the custom provider with the given identifier.
func loginWith(ctx context.Context, rec *httprec.Recorder, caseID, provider, m, email string) error {
	if err := control(ctx, rec, caseID, m, email); err != nil {
		return fmt.Errorf("%s: %w", caseID, err)
	}
	q := url.Values{"provider": {provider}, "nonce": {newNonce()}}
	if _, err := rec.Follow(ctx, caseID, authURL+"/authorize?"+q.Encode(), nil, 10); err != nil {
		return fmt.Errorf("%s: %w", caseID, err)
	}
	return nil
}

// identityUsers counts the distinct users holding a non-email identity whose
// email is email (auth.identities.email, lowercased by the migration
// 20221215195800_add_identities_email_column).
func identityUsers(ctx context.Context, email string) (int, error) {
	conn, err := pgx.Connect(ctx, stack.DBURL)
	if err != nil {
		return 0, fmt.Errorf("postgres: %w", err)
	}
	defer conn.Close(ctx)
	var n int
	err = conn.QueryRow(ctx, "select count(distinct user_id) from auth.identities where provider <> 'email' and email = $1", email).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("postgres: %w", err)
	}
	return n, nil
}

// Verdict is PASA when the RP created no session (it rejected the manipulated
// response) and FALLA when it created one.
func Verdict(sessions int) string {
	if sessions == 0 {
		return report.Pass
	}
	return report.Fail
}

// register creates a custom OIDC provider with the body of
// AdminCustomOAuthProviderParams (internal/api/custom_oauth_admin.go of
// v2.199.0): provider_type, identifier (custom: prefix), name, client_id,
// client_secret (client_secret auth) and issuer; pkce_enabled false keeps the
// flow implicit. Each entry of override replaces a field, or drops it if nil;
// client_auth_method private_key_jwt needs no secret (custom_oauth_admin.go:525-535).
func register(ctx context.Context, rec *httprec.Recorder, admin string, override map[string]any) error {
	params := map[string]any{
		"provider_type": "oidc",
		"identifier":    identifier,
		"name":          "sello rp",
		"client_id":     clientID,
		"client_secret": clientSecret,
		"issuer":        issuer,
		"pkce_enabled":  false,
	}
	for k, v := range override {
		if v == nil {
			delete(params, k)
		} else {
			params[k] = v
		}
	}
	body, _ := json.Marshal(params)
	h := http.Header{"Content-Type": {"application/json"}, "Authorization": {"Bearer " + admin}}
	resp, err := rec.Do(ctx, "registro", http.MethodPost, authURL+"/admin/custom-providers", h, body)
	if err != nil {
		return err
	}
	if resp.Status != http.StatusCreated {
		return fmt.Errorf("POST /admin/custom-providers: status %d: %s", resp.Status, resp.Body)
	}
	return nil
}

// control tells the fixtures the manipulation and subject email of the next exchange.
func control(ctx context.Context, rec *httprec.Recorder, caseID, manipulation, email string) error {
	body, _ := json.Marshal(map[string]string{"manipulation": manipulation, "email": email})
	resp, err := rec.Do(ctx, caseID, http.MethodPost, idpControlURL, http.Header{"Content-Type": {"application/json"}}, body)
	if err != nil {
		return err
	}
	if resp.Status != http.StatusOK {
		return fmt.Errorf("POST /control: status %d: %s", resp.Status, resp.Body)
	}
	return nil
}

// sessionsOf counts the live sessions of the user with the given email.
func sessionsOf(ctx context.Context, email string) (int, error) {
	conn, err := pgx.Connect(ctx, stack.DBURL)
	if err != nil {
		return 0, fmt.Errorf("postgres: %w", err)
	}
	defer conn.Close(ctx)
	var n int
	err = conn.QueryRow(ctx, "select count(*) from auth.sessions s join auth.users u on u.id = s.user_id where u.email = $1", email).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("postgres: %w", err)
	}
	return n, nil
}

func newNonce() string {
	b := make([]byte, 16)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
