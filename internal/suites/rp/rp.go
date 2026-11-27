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

	"github.com/jackc/pgx/v5"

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
)

// Case ids of the suite.
const (
	StateAltered = "rp.state-alterado"
	NonceAbsent  = "rp.nonce-ausente"
	NonceOther   = "rp.nonce-distinto"
	IssForeign   = "rp.iss-ajeno"
	AudForeign   = "rp.aud-ajeno"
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
	NonceOther:   append(append([]string{}, nonceClauses...), signature...),
	IssForeign:   append([]string{"oidc-core:3.1.3.7:2"}, signature...),
	AudForeign:   append([]string{"oidc-core:3.1.3.7:3", "oidc-core:3.1.3.7:4"}, signature...),
}

func init() {
	for _, id := range Order {
		trace.Register(trace.Case{ID: id, Clauses: Clauses[id]})
	}
}

// Email is the user each case drives the login for.
func Email(caseID string) string { return caseID + "@rp.sello.test" }

// Run empties the auth data, registers the custom OIDC provider and runs the
// five cases, adding one line each. An error means the flow could not be driven;
// a FALLA is a line, not an error.
func Run(ctx context.Context, rec *httprec.Recorder, rep *report.Run) error {
	admin, err := stack.AdminToken()
	if err != nil {
		return err
	}
	if err := stack.Reset(ctx); err != nil {
		return err
	}
	if err := register(ctx, rec, admin); err != nil {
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
	return nil
}

// Verdict is PASA when the RP created no session (it rejected the manipulated
// response) and FALLA when it created one.
func Verdict(sessions int) string {
	if sessions == 0 {
		return report.Pass
	}
	return report.Fail
}

// register creates the custom OIDC provider with the body of
// AdminCustomOAuthProviderParams (internal/api/custom_oauth_admin.go of
// v2.199.0): provider_type, identifier (custom: prefix), name, client_id,
// client_secret (client_secret auth) and issuer; pkce_enabled false keeps the
// flow implicit.
func register(ctx context.Context, rec *httprec.Recorder, admin string) error {
	body, _ := json.Marshal(map[string]any{
		"provider_type": "oidc",
		"identifier":    identifier,
		"name":          "sello rp",
		"client_id":     clientID,
		"client_secret": clientSecret,
		"issuer":        issuer,
		"pkce_enabled":  false,
	})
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
