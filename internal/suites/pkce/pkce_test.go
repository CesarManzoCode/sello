package pkce

import (
	"net/http"
	"testing"

	"github.com/CesarManzoCode/sello/internal/httprec"
)

func resp(status int, body, location string) *httprec.Response {
	h := http.Header{}
	if location != "" {
		h.Set("Location", location)
	}
	return &httprec.Response{Status: status, Header: h, Body: []byte(body)}
}

func TestEveryCaseCitesAClause(t *testing.T) {
	if len(Order) != 8 || len(Clauses) != len(Order) || len(Expected) != len(Order) {
		t.Errorf("%d cases, %d clause lists, %d expected errors", len(Order), len(Clauses), len(Expected))
	}
	for _, id := range Order {
		if len(Clauses[id]) == 0 {
			t.Errorf("%s cites no clause", id)
		}
	}
}

func TestVerdicts(t *testing.T) {
	const redirect = "http://localhost/callback"
	cases := []struct {
		name string
		v    Verdict
		want bool
	}{
		{"oauth-wrong", TokenError(resp(400, `{"error":"invalid_grant","error_description":"PKCE verification failed"}`, ""), Expected[OAuthWrong]), true},
		{"oauth-wrong-issued", TokenError(resp(200, `{"access_token":"eyJ.a.b","token_type":"bearer"}`, ""), Expected[OAuthWrong]), false},
		{"oauth-missing-request", TokenError(resp(400, `{"error":"invalid_request"}`, ""), Expected[OAuthMissing]), true},
		{"flow-wrong-other-error", TokenError(resp(400, `{"code":400,"error_code":"otro_error","msg":"x"}`, ""), Expected[FlowWrong]), false},
		{"flow-missing-other-error", TokenError(resp(400, `{"code":400,"error_code":"otro_error","msg":"x"}`, ""), Expected[FlowMissing]), false},
		{"flow-method-500", TokenError(resp(500, `{"code":500,"error_code":"otro_error","msg":"x"}`, ""), Expected[FlowBadMethod]), false},
		{"flow-method-request", TokenError(resp(400, `{"error":"invalid_request"}`, ""), Expected[FlowBadMethod]), true},
		{"oauth-method", AuthorizeError(resp(302, "", redirect+"?error=invalid_request&error_description=bad+method"), redirect, Expected[OAuthBadMethod]), false},
		{"oauth-method-consent", AuthorizeError(resp(302, "", "http://consent.sello.test:53000/oauth/consent?authorization_id=x"), redirect, Expected[OAuthBadMethod]), false},
		{"oauth-method-json", AuthorizeError(resp(400, `{"error":"invalid_request"}`, ""), redirect, Expected[OAuthBadMethod]), false},
	}
	for _, c := range cases {
		if c.v.OK != c.want {
			t.Errorf("%s: OK=%v, want %v (%s)", c.name, c.v.OK, c.want, c.v.Detail)
		}
		// Only the authorization error redirect is NO-APLICA.
		if c.v.NotApp != (c.name == "oauth-method") {
			t.Errorf("%s: NotApp=%v (%s)", c.name, c.v.NotApp, c.v.Detail)
		}
	}
}
