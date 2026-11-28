// Package saml holds the C10 and C11 suites: supabase/auth as a SAML 2.0
// service provider in the SP-initiated Web Browser SSO profile. It registers
// the SAML fixtures as an SSO provider for the domain saml.sello.test and, per
// case, tells the fixtures how to manipulate the next Response, starts the
// login with POST /sso, follows the HTTP-Redirect AuthnRequest to the IdP and
// posts its HTTP-POST form (SAMLResponse and RelayState) to the ACS. A case is
// decided by the ACS redirect (a token in the fragment or an error) and by the
// rows of auth.users and auth.sessions.
//
// Line references point to supabase/auth v2.199.0 (commit 0725a1d9), which
// validates the Response with crewjam/saml v0.4.14.
package saml

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/CesarManzoCode/sello/internal/httprec"
	"github.com/CesarManzoCode/sello/internal/report"
	"github.com/CesarManzoCode/sello/internal/stack"
	"github.com/CesarManzoCode/sello/internal/trace"
)

const (
	authURL = "http://auth.sello.test:9999"
	idpURL  = "http://idp.sello.test:59001"
	// Domain is the SSO domain of the provider; POST /sso finds it by domain.
	Domain = "saml.sello.test"
	// wrappedSigned is the subject of the signed assertion the fixtures keep
	// in envoltura-firma (fixtures.WrappedSignedEmail).
	wrappedSigned = "atacante@saml.sello.test"
)

// Case ids of the suites.
const (
	Valid            = "saml.valida"
	BadSignature     = "saml.firma-invalida"
	ForeignAudience  = "saml.audiencia-ajena"
	ForeignRecipient = "saml.destinatario-ajeno"
	Expired          = "saml.vencida"
	Wrapping         = "saml.envoltura-firma"
	Replay           = "saml.replay"
)

// Order is the order of the saml suite cases in the report.
var Order = []string{Valid, BadSignature, ForeignAudience, ForeignRecipient, Expired, Wrapping}

// Manipulation is the fixtures manipulation each case asks for.
var Manipulation = map[string]string{
	Valid:            "",
	BadSignature:     "firma-invalida",
	ForeignAudience:  "audiencia-ajena",
	ForeignRecipient: "destinatario-ajeno",
	Expired:          "vencida",
	Wrapping:         "envoltura-firma",
}

// Clauses are the clause ids each case cites. The valid case cites the
// SP-initiated exchange it completes: the AuthnRequest by HTTP-Redirect with
// the SP as Issuer and a 303/302 (bindings §3.4), the Response by HTTP-POST
// form (bindings §3.5.4) and its InResponseTo matching the request ID.
var Clauses = map[string][]string{
	Valid: {"saml-bindings:3.4.5:1", "saml-bindings:3.4.4:3", "saml-bindings:3.4.4.1:3", "saml-bindings:3.4.4.1:4",
		"saml-profiles:4.1.4.1:1", "saml-core:3.2.1:2", "saml-core:3.2.2:3", "saml-profiles:4.1.4.3:1",
		"saml-profiles:4.1.4.3:2", "saml-bindings:3.5.4:3", "saml-bindings:3.5.4:5", "saml-bindings:3.5.4:8",
		"saml-profiles:4.1.3.5:4"},
	BadSignature: {"saml-core:2.3.3:5", "saml-core:2.3.3:6", "saml-profiles:4.1.4.5:1", "saml-profiles:4.1.3.5:3"},
	ForeignAudience: {"saml-core:2.5.1.4:1", "saml-profiles:4.1.4.2:12", "saml-core:3.4.1.4:8", "saml-profiles:4.1.4.2:13",
		"saml-core:2.5.1.1:1"},
	ForeignRecipient: {"saml-core:3.2.2:4", "saml-core:3.2.2:5", "saml-bindings:3.5.5.2:2", "saml-profiles:4.1.4.2:9"},
	Expired:          {"saml-core:2.3.3:2", "saml-core:2.5.1.1:1", "saml-profiles:4.1.4.2:9"},
	Wrapping:         {"saml-core:2.3.3:5", "saml-core:2.3.3:6", "saml-core:5.4.2:2", "saml-core:5.4.4:1"},
	// The SP must keep the used assertion IDs (profiles §4.1.4.5); the replay
	// without RelayState is unsolicited yet carries InResponseTo (§4.1.4.3,
	// §4.1.5, core §3.2.2).
	Replay: {"saml-profiles:4.1.4.5:2", "saml-profiles:4.1.4.3:2", "saml-profiles:4.1.5:1", "saml-core:3.2.2:2"},
}

func init() {
	for _, id := range append(append([]string{}, Order...), Replay) {
		trace.Register(trace.Case{ID: id, Clauses: Clauses[id]})
	}
}

// Email is the user each case logs in as.
func Email(caseID string) string { return caseID + "@saml.sello.test" }

// Run empties the auth data, registers the SAML provider and runs the six
// cases of C10 and the profile cases (profile.go), adding one line each. An error means the flow could not be
// driven; a FALLA is a line, not an error.
func Run(ctx context.Context, rec *httprec.Recorder, rep *report.Run) error {
	if err := setup(ctx, rec); err != nil {
		return err
	}
	for _, id := range Order {
		addr := Email(id)
		if err := control(ctx, rec, id, Manipulation[id], addr); err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		form, err := login(ctx, rec, id)
		if err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		resp, err := deliver(ctx, rec, id, form.action, form.values)
		if err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		users, sessions, err := counts(ctx, addr)
		if err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		detail := fmt.Sprintf("usuario=%s acs=%s usuarios=%d sesiones=%d", addr, observed(resp), users, sessions)
		if id == Wrapping {
			_, signed, err := counts(ctx, wrappedSigned)
			if err != nil {
				return fmt.Errorf("%s: %w", id, err)
			}
			detail += fmt.Sprintf(" sesiones-firmada(%s)=%d", wrappedSigned, signed)
		}
		rep.Add(Verdict(id, tokenEmail(resp), users, sessions), id, Clauses[id], detail)
	}
	return runProfile(ctx, rec, rep)
}

// Verdict decides a case from the ACS redirect and Postgres. The valid case
// passes when the ACS issued a token for its user and Postgres has that user
// with one session; a manipulated case passes when no token was issued for its
// user and Postgres has neither the user nor a session. In envoltura-firma a
// token for the signed assertion's subject is not a token for the case user.
func Verdict(caseID, tokenFor string, users, sessions int) string {
	addr := Email(caseID)
	if caseID == Valid {
		if tokenFor == addr && users == 1 && sessions == 1 {
			return report.Pass
		}
		return report.Fail
	}
	if tokenFor != addr && users == 0 && sessions == 0 {
		return report.Pass
	}
	return report.Fail
}

// RunReplay is C11: it logs saml.replay in once with a valid assertion and
// delivers the same SAMLResponse a second time, both as the captured form
// (with its RelayState) and without RelayState, the shape of an unsolicited
// Response. It is FALLA when the second delivery created a session.
func RunReplay(ctx context.Context, rec *httprec.Recorder, rep *report.Run) error {
	if err := setup(ctx, rec); err != nil {
		return err
	}
	addr := Email(Replay)
	if err := control(ctx, rec, Replay, "", addr); err != nil {
		return err
	}
	form, err := login(ctx, rec, Replay)
	if err != nil {
		return err
	}
	first, err := deliver(ctx, rec, Replay, form.action, form.values)
	if err != nil {
		return err
	}
	_, before, err := counts(ctx, addr)
	if err != nil {
		return err
	}
	if tokenEmail(first) != addr || before != 1 {
		return fmt.Errorf("first delivery: acs %s, %d sessions; the replay needs one session from it", observed(first), before)
	}
	again, err := deliver(ctx, rec, Replay, form.action, form.values)
	if err != nil {
		return err
	}
	bare, err := deliver(ctx, rec, Replay, form.action, url.Values{"SAMLResponse": form.values["SAMLResponse"]})
	if err != nil {
		return err
	}
	users, after, err := counts(ctx, addr)
	if err != nil {
		return err
	}
	verdict := report.Pass
	if after > before {
		verdict = report.Fail
	}
	rep.Add(verdict, Replay, Clauses[Replay], fmt.Sprintf(
		"usuario=%s esperado=segunda-entrega-sin-sesion primera=%s con-relaystate=%s sin-relaystate=%s usuarios=%d sesiones-antes=%d sesiones-despues=%d",
		addr, observed(first), observed(again), observed(bare), users, before, after))
	return nil
}

// setup empties the auth data and registers the SAML fixtures as SSO provider.
func setup(ctx context.Context, rec *httprec.Recorder) error {
	admin, err := stack.AdminToken()
	if err != nil {
		return err
	}
	if err := stack.Reset(ctx); err != nil {
		return err
	}
	return register(ctx, rec, admin)
}

// register creates the provider with the body of CreateSSOProviderParams
// (internal/api/ssoadmin.go:81-93 of v2.199.0): type saml, the IdP metadata
// XML, the domain and the mapping of the "email" attribute to the email claim
// (models.SAMLAttributeMapping, internal/models/sso.go:49-58).
func register(ctx context.Context, rec *httprec.Recorder, admin string) error {
	md, err := rec.Do(ctx, "registro", http.MethodGet, idpURL+"/metadata", nil, nil)
	if err != nil {
		return err
	}
	if md.Status != http.StatusOK {
		return fmt.Errorf("GET %s/metadata: status %d", idpURL, md.Status)
	}
	body, _ := json.Marshal(map[string]any{
		"type":              "saml",
		"metadata_xml":      string(md.Body),
		"domains":           []string{Domain},
		"attribute_mapping": map[string]any{"keys": map[string]any{"email": map[string]string{"name": "email"}}},
	})
	h := http.Header{"Content-Type": {"application/json"}, "Authorization": {"Bearer " + admin}}
	resp, err := rec.Do(ctx, "registro", http.MethodPost, authURL+"/admin/sso/providers", h, body)
	if err != nil {
		return err
	}
	if resp.Status != http.StatusCreated {
		return fmt.Errorf("POST /admin/sso/providers: status %d: %s", resp.Status, resp.Body)
	}
	return nil
}

// control tells the fixtures the manipulation and subject email of the next Response.
func control(ctx context.Context, rec *httprec.Recorder, caseID, manipulation, email string) error {
	body, _ := json.Marshal(map[string]string{"manipulation": manipulation, "email": email})
	resp, err := rec.Do(ctx, caseID, http.MethodPost, idpURL+"/control", http.Header{"Content-Type": {"application/json"}}, body)
	if err != nil {
		return err
	}
	if resp.Status != http.StatusOK {
		return fmt.Errorf("POST /control: status %d: %s", resp.Status, resp.Body)
	}
	return nil
}

// acsForm is the HTTP-POST or HTTP-Artifact form the IdP returns: its action
// and fields, and the IdP URL with the AuthnRequest that led to it.
type acsForm struct {
	action  string
	values  url.Values
	request string
}

var (
	formAction = regexp.MustCompile(`action="([^"]*)"`)
	formField  = regexp.MustCompile(`name="(SAMLResponse|SAMLart|RelayState)" value="([^"]*)"`)
)

// login starts the SP-initiated flow (POST /sso by domain, internal/api/sso.go:40-164),
// follows the 303 to the IdP and reads its form.
func login(ctx context.Context, rec *httprec.Recorder, caseID string) (acsForm, error) {
	body, _ := json.Marshal(map[string]string{"domain": Domain})
	resp, err := rec.Do(ctx, caseID, http.MethodPost, authURL+"/sso", http.Header{"Content-Type": {"application/json"}}, body)
	if err != nil {
		return acsForm{}, err
	}
	loc := resp.Header.Get("Location")
	if (resp.Status != http.StatusSeeOther && resp.Status != http.StatusFound) || loc == "" {
		return acsForm{}, fmt.Errorf("POST /sso: status %d, Location %q: %s", resp.Status, loc, resp.Body)
	}
	idp, err := rec.Do(ctx, caseID, http.MethodGet, loc, nil, nil)
	if err != nil {
		return acsForm{}, err
	}
	m := formAction.FindSubmatch(idp.Body)
	if idp.Status != http.StatusOK || m == nil {
		return acsForm{}, fmt.Errorf("IdP /sso: status %d without form: %s", idp.Status, idp.Body)
	}
	f := acsForm{action: html.UnescapeString(string(m[1])), values: url.Values{}, request: loc}
	for _, m := range formField.FindAllSubmatch(idp.Body, -1) {
		f.values.Set(string(m[1]), html.UnescapeString(string(m[2])))
	}
	if f.values.Get("SAMLResponse") == "" && f.values.Get("SAMLart") == "" {
		return acsForm{}, fmt.Errorf("IdP /sso: form without SAMLResponse or SAMLart: %s", idp.Body)
	}
	return f, nil
}

// deliver posts the form fields to the ACS as the browser would.
func deliver(ctx context.Context, rec *httprec.Recorder, caseID, action string, v url.Values) (*httprec.Response, error) {
	h := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
	return rec.Do(ctx, caseID, http.MethodPost, action, h, []byte(v.Encode()))
}

// tokenEmail is the email claim of the access token in the fragment of the ACS
// redirect (internal/api/samlacs.go:433), or "" when there is none. The claim
// is read without verifying the token; the jwt suite verifies tokens.
func tokenEmail(resp *httprec.Response) string {
	u, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		return ""
	}
	frag, _ := url.ParseQuery(u.Fragment)
	parts := strings.Split(frag.Get("access_token"), ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Email string `json:"email"`
	}
	json.Unmarshal(payload, &claims)
	return claims.Email
}

// observed summarizes an ACS response: its status and the token's email or
// the error_code of the error redirect (internal/api/samlacs.go:49-58).
func observed(resp *httprec.Response) string {
	if email := tokenEmail(resp); email != "" {
		return fmt.Sprintf("%d,token=%s", resp.Status, email)
	}
	u, _ := url.Parse(resp.Header.Get("Location"))
	code := "-"
	if u != nil && u.Query().Get("error_code") != "" {
		code = u.Query().Get("error_code")
	}
	return fmt.Sprintf("%d,error=%s", resp.Status, code)
}

// counts returns the users with the email and their live sessions.
func counts(ctx context.Context, email string) (users, sessions int, err error) {
	conn, err := pgx.Connect(ctx, stack.DBURL)
	if err != nil {
		return 0, 0, fmt.Errorf("postgres: %w", err)
	}
	defer conn.Close(ctx)
	err = conn.QueryRow(ctx, `select (select count(*) from auth.users where email = $1),
		(select count(*) from auth.sessions s join auth.users u on u.id = s.user_id where u.email = $1)`, email).Scan(&users, &sessions)
	if err != nil {
		return 0, 0, fmt.Errorf("postgres: %w", err)
	}
	return users, sessions, nil
}
