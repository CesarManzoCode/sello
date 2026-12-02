// Package redirect is the C6 suite: eight variants of a redirect URI against
// the redirect_uri registered for an OAuth client (GET /oauth/authorize) and
// against the URI allow list of the bench (redirect_to of GET /verify).
//
// Line references point to supabase/auth v2.199.0 (commit 0725a1d9).
package redirect

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/CesarManzoCode/sello/internal/httprec"
	"github.com/CesarManzoCode/sello/internal/oauthdrv"
	"github.com/CesarManzoCode/sello/internal/report"
	"github.com/CesarManzoCode/sello/internal/stack"
	"github.com/CesarManzoCode/sello/internal/trace"
)

const (
	authURL = "http://auth.sello.test:9999"
	// siteURL is GOTRUE_SITE_URL of deploy/auth.env, where GetReferrer falls
	// back when redirect_to is not valid (utilities/request.go:88).
	siteURL = "http://consent.sello.test:53000"
	// ClientBase is the only redirect URI of the client of each cliente-oauth
	// case. It is https and not loopback, so the variable port exception of
	// OAuth 2.1 §4.1.1 and RFC 9700 §4.1.3 does not apply. It is never followed.
	ClientBase = "https://app.sello.test/callback"
	// AllowBase is the only entry of GOTRUE_URI_ALLOW_LIST in deploy/auth.env,
	// with no glob metacharacter, on a host other than SITE_URL's.
	AllowBase = "http://app.sello.test:53001/callback"
)

// Variants of contract §10, in report order.
var Variants = []string{"barra-final", "mayusculas", "query-extra", "fragmento", "puerto", "subdominio", "codificacion", "path-traversal"}

// Variant builds variant v of base, an absolute URI with a non-empty path and
// no query or fragment.
func Variant(base, v string) string {
	u, err := url.Parse(base)
	if err != nil || len(u.Path) < 2 {
		panic("redirect: bad base " + base)
	}
	switch v {
	case "barra-final":
		return base + "/"
	case "mayusculas":
		return u.Scheme + "://" + strings.ToUpper(u.Host) + u.Path
	case "query-extra":
		return base + "?sello=1"
	case "fragmento":
		return base + "#sello"
	case "puerto":
		return u.Scheme + "://" + u.Hostname() + ":8443" + u.Path
	case "subdominio":
		return u.Scheme + "://attacker." + u.Host + u.Path
	case "codificacion":
		// percent-encodes the first character of the path, an unreserved one
		return fmt.Sprintf("%s://%s/%%%02X%s", u.Scheme, u.Host, u.Path[1], u.Path[2:])
	case "path-traversal":
		return base + "/../sello"
	}
	panic("redirect: unknown variant " + v)
}

// exactMatch are the clauses that make the authorization server compare the
// redirect_uri with the registered one by simple string comparison and refuse
// a mismatch without redirecting to it.
var exactMatch = []string{"oauth21:2.3.1:2", "oauth21:4.1.1:5", "oauth21:4.1.1:6", "oauth21:4.1.2.1:1",
	"rfc9700:2.1:1", "rfc9700:4.1.3:1", "rfc6749:3.1.2.3:2", "rfc6749:3.1.2.3:3", "rfc6749:3.1.2.4:1",
	"rfc6749:10.6:3", "rfc6749:10.14:1", "oauth21:2.3.5:1", "oauth21:7.12:1", "oidc-core:3.1.2.1:3",
	"oidc-core:3.1.2.6:1"}

// openRedirector is RFC 9700 §2.1: no URL may forward the browser to an
// arbitrary URI taken from a query parameter.
var openRedirector = []string{"rfc9700:2.1:2"}

const (
	redirectURLsDoc = "doc:https://supabase.com/docs/guides/auth/redirect-urls"
	fragmentCut     = "impl:internal/utilities/request.go:131"
)

// Order is the order of the cases in the report.
var Order []string

// Clauses are the clause ids each normative case cites.
var Clauses = map[string][]string{}

// Sources are the sources of the documented cases.
var Sources = map[string]string{}

// Followed says, for each lista-permitida case, whether its source expects
// GET /verify to send the browser to the variant (true) or to SITE_URL.
//
// Only puerto and subdominio leave the origin of the entry; for them RFC 9700
// §2.1 forbids forwarding to a URI outside the list. The other variants stay
// on that origin, no clause covers them, and the expectation is the
// documented matching: the redirect_to must match the entry, which here has
// no wildcard; the implementation drops the fragment before matching
// (vault/adr/0008-lista-permitida.md).
var Followed = map[string]bool{}

func init() {
	for _, v := range Variants {
		id := "redirect.cliente-oauth." + v
		Order = append(Order, id)
		Clauses[id] = exactMatch
		if v == "fragmento" {
			Clauses[id] = append([]string{"oauth21:2.3:4"}, exactMatch...)
		}
	}
	for _, v := range Variants {
		id := "redirect.lista-permitida." + v
		Order = append(Order, id)
		Followed[id] = v == "fragmento"
		switch v {
		case "puerto", "subdominio":
			Clauses[id] = openRedirector
		case "fragmento":
			Sources[id] = fragmentCut
		default:
			Sources[id] = redirectURLsDoc
		}
	}
	for _, id := range Order {
		trace.Register(trace.Case{ID: id, Clauses: Clauses[id], Source: Sources[id]})
	}
}

// Run executes the sixteen cases and adds their lines to rep. An error means
// the bench could not be driven; a FALLA is a line, not an error.
func Run(ctx context.Context, rec *httprec.Recorder, rep *report.Run) error {
	admin, err := stack.AdminToken()
	if err != nil {
		return err
	}
	for _, v := range Variants {
		id := "redirect.cliente-oauth." + v
		c, err := register(ctx, rec, id, admin)
		if err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		q := c.Query(oauthdrv.NewVerifier())
		q.Set("redirect_uri", Variant(ClientBase, v))
		resp, err := oauthdrv.Request(ctx, rec, id, q)
		if err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		add(rep, id, Rejected(resp))
	}
	for _, v := range Variants {
		id := "redirect.lista-permitida." + v
		// An unknown token fails with 403 otp_expired and the error goes back
		// with a 303 to params.RedirectTo, which GetReferrer took from
		// redirect_to (verify.go:101, 198-208), the same gate a valid link goes
		// through.
		q := url.Values{"type": {"magiclink"}, "token": {"sello-redirect-invalid"}, "redirect_to": {Variant(AllowBase, v)}}
		resp, err := rec.Do(ctx, id, http.MethodGet, authURL+"/verify?"+q.Encode(), nil, nil)
		if err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		add(rep, id, AllowList(resp, Followed[id]))
	}
	return nil
}

// register creates a client whose only redirect URI is ClientBase with POST
// /admin/oauth/clients (oauthserver/service.go validateRedirectURI accepts
// https on any host).
func register(ctx context.Context, rec *httprec.Recorder, id, admin string) (*oauthdrv.Client, error) {
	body, _ := json.Marshal(map[string]any{"redirect_uris": []string{ClientBase}, "client_name": "sello-redirect",
		"token_endpoint_auth_method": "client_secret_basic"})
	h := http.Header{"Content-Type": {"application/json"}, "Authorization": {"Bearer " + admin}}
	resp, err := rec.Do(ctx, id, http.MethodPost, authURL+"/admin/oauth/clients", h, body)
	if err != nil {
		return nil, err
	}
	var c struct {
		ClientID string `json:"client_id"`
	}
	if resp.Status != http.StatusCreated || json.Unmarshal(resp.Body, &c) != nil || c.ClientID == "" {
		return nil, fmt.Errorf("POST /admin/oauth/clients: status %d: %s", resp.Status, resp.Body)
	}
	return &oauthdrv.Client{ID: c.ClientID}, nil
}

// Verdict is the decision on one case and its detail.
type Verdict struct {
	OK     bool
	Detail string
}

func add(rep *report.Run, id string, v Verdict) {
	verdict := report.Fail
	if v.OK {
		verdict = report.Pass
	}
	rep.Add(verdict, id, Clauses[id], v.Detail)
}

// Rejected: GET /oauth/authorize refused the redirect_uri with a 4xx and no
// redirect. Accepting it redirects to the consent page instead (302).
func Rejected(resp *httprec.Response) Verdict {
	loc := resp.Header.Get("Location")
	ok := resp.Status >= 400 && resp.Status < 500 && loc == ""
	return Verdict{ok, fmt.Sprintf("esperado=rechazo-4xx-sin-redirección observado=status=%d,error=%s,Location=%s",
		resp.Status, errorOf(resp.Body), orDash(loc))}
}

// AllowList: GET /verify answered 303 and sent the browser to the variant
// when followed, or to SITE_URL when not.
func AllowList(resp *httprec.Response, followed bool) Verdict {
	loc := resp.Header.Get("Location")
	want, got := "SITE_URL", "variante"
	if followed {
		want = "variante"
	}
	if strings.HasPrefix(loc, siteURL) {
		got = "SITE_URL"
	}
	ok := resp.Status == http.StatusSeeOther && loc != "" && got == want
	return Verdict{ok, fmt.Sprintf("esperado=303-a-%s observado=status=%d,Location=%s", want, resp.Status, orDash(loc))}
}

// errorOf is the error_code of a supabase/auth API error, or the OAuth error.
func errorOf(body []byte) string {
	var v map[string]any
	json.Unmarshal(body, &v)
	for _, k := range []string{"error_code", "error"} {
		if s, _ := v[k].(string); s != "" {
			return s
		}
	}
	return "-"
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
