package authcode

import (
	"net/http"
	"testing"
	"time"

	"github.com/CesarManzoCode/sello/internal/httprec"
)

func resp(status int, body string, header ...string) *httprec.Response {
	h := http.Header{}
	for i := 0; i+1 < len(header); i += 2 {
		h.Set(header[i], header[i+1])
	}
	return &httprec.Response{Status: status, Header: h, Body: []byte(body)}
}

const (
	tokenOK    = `{"access_token":"eyJ.a.b","token_type":"bearer","expires_in":3600,"refresh_token":"r1"}`
	grantError = `{"error":"invalid_grant","error_description":"Invalid authorization code"}`
	apiError   = `{"code":400,"error_code":"otro_error","msg":"x"}`
	redirect   = "http://localhost/callback"
)

func TestEveryCaseCitesAClause(t *testing.T) {
	if len(Clauses) != len(Order) {
		t.Errorf("%d clause lists for %d cases", len(Clauses), len(Order))
	}
	for _, id := range Order {
		if len(Clauses[id]) == 0 {
			t.Errorf("%s cites no clause", id)
		}
	}
}

func TestVerdicts(t *testing.T) {
	cases := []struct {
		name string
		v    Verdict
		want bool
	}{
		{"issued", Issued(resp(200, tokenOK)), true},
		{"issued-error", Issued(resp(400, grantError)), false},
		{"denied", Denied(resp(400, grantError), "invalid_grant"), true},
		{"denied-200", Denied(resp(200, tokenOK), "invalid_grant"), false},
		{"single-use", SingleUseVerdict(resp(200, tokenOK), resp(400, grantError), "status=400"), true},
		{"single-use-twice", SingleUseVerdict(resp(200, tokenOK), resp(200, tokenOK), "status=200"), false},
		{"expired", ExpiredVerdict(10*time.Minute, resp(400, `{"error":"invalid_grant","error_description":"Authorization code has expired"}`)), true},
		{"expired-long", ExpiredVerdict(time.Hour, resp(400, grantError)), false},
		{"expired-accepted", ExpiredVerdict(time.Minute, resp(200, tokenOK)), false},
		{"client-auth", ClientAuthVerdict(resp(401, `{"error":"invalid_client"}`, "WWW-Authenticate", `Basic realm="oauth"`)), true},
		{"client-auth-400", ClientAuthVerdict(resp(400, apiError)), false},
		{"state", StateVerdict("a b/ä", redirect+"?code=c&state=a+b%2F%C3%A4", redirect+"?error=invalid_request&state=a+b%2F%C3%A4"), true},
		{"state-lost", StateVerdict("a b/ä", redirect+"?code=c", redirect+"?error=invalid_request&state=a+b%2F%C3%A4"), false},
		{"redirect-error", RedirectError(resp(302, "", "Location", redirect+"?error=invalid_request&error_description=x"), redirect, ""), true},
		{"redirect-error-named", RedirectError(resp(302, "", "Location", redirect+"?error=server_error"), redirect, "invalid_request"), false},
		{"redirect-to-consent", RedirectError(resp(302, "", "Location", "http://consent.sello.test:53000/oauth/consent?authorization_id=x"), redirect, ""), false},
		{"error-chars", ErrorCharsVerdict(resp(302, "", "Location", redirect+"?error=invalid_request&error_description=unsupported+scope%3A+x")), true},
		{"error-chars-quote", ErrorCharsVerdict(resp(302, "", "Location", redirect+"?error=invalid_request&error_description=bad+%22x%22")), false},
		{"no-redirect", NoRedirect(resp(400, apiError), "http://localhost/no-registrada"), true},
		{"redirected", NoRedirect(resp(302, "", "Location", "http://localhost/no-registrada?error=invalid_request"), "http://localhost/no-registrada"), false},
		{"not-leaked", NotLeaked("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "http://consent.sello.test:53000/oauth/consent?authorization_id=x", redirect+"?code=c"), true},
		{"leaked", NotLeaked("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", redirect+"?code=c&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"), false},
	}
	for _, c := range cases {
		if c.v.OK != c.want {
			t.Errorf("%s: OK=%v, want %v (%s)", c.name, c.v.OK, c.want, c.v.Detail)
		}
	}
}
