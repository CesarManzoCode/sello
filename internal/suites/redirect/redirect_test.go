package redirect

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

func TestVariants(t *testing.T) {
	want := map[string][2]string{
		"barra-final":    {"https://app.sello.test/callback/", "http://app.sello.test:53001/callback/"},
		"mayusculas":     {"https://APP.SELLO.TEST/callback", "http://APP.SELLO.TEST:53001/callback"},
		"query-extra":    {"https://app.sello.test/callback?sello=1", "http://app.sello.test:53001/callback?sello=1"},
		"fragmento":      {"https://app.sello.test/callback#sello", "http://app.sello.test:53001/callback#sello"},
		"puerto":         {"https://app.sello.test:8443/callback", "http://app.sello.test:8443/callback"},
		"subdominio":     {"https://attacker.app.sello.test/callback", "http://attacker.app.sello.test:53001/callback"},
		"codificacion":   {"https://app.sello.test/%63allback", "http://app.sello.test:53001/%63allback"},
		"path-traversal": {"https://app.sello.test/callback/../sello", "http://app.sello.test:53001/callback/../sello"},
	}
	if len(Variants) != len(want) {
		t.Fatalf("%d variants, want %d", len(Variants), len(want))
	}
	for _, v := range Variants {
		if got := Variant(ClientBase, v); got != want[v][0] {
			t.Errorf("cliente-oauth %s: %s, want %s", v, got, want[v][0])
		}
		if got := Variant(AllowBase, v); got != want[v][1] {
			t.Errorf("lista-permitida %s: %s, want %s", v, got, want[v][1])
		}
	}
}

func TestEveryCaseHasAClauseOrASource(t *testing.T) {
	if len(Order) != 16 {
		t.Errorf("%d cases, want 16", len(Order))
	}
	for _, id := range Order {
		if (len(Clauses[id]) == 0) == (Sources[id] == "") {
			t.Errorf("%s: clauses %v, source %q", id, Clauses[id], Sources[id])
		}
	}
}

func TestVerdicts(t *testing.T) {
	const consent = "http://consent.sello.test:53000/oauth/consent?authorization_id=x"
	cases := []struct {
		name string
		v    Verdict
		want bool
	}{
		{"oauth-rejected", Rejected(resp(400, `{"code":400,"error_code":"validation_failed","msg":"invalid redirect_uri"}`, "")), true},
		{"oauth-accepted", Rejected(resp(302, "", consent)), false},
		{"oauth-error-redirect", Rejected(resp(302, "", "https://app.sello.test/callback/?error=invalid_request")), false},
		{"oauth-500", Rejected(resp(500, `{"code":500,"error_code":"unexpected_failure"}`, "")), false},
		{"allow-site", AllowList(resp(303, "", "http://consent.sello.test:53000#error=access_denied&error_code=otp_expired&sb="), false), true},
		{"allow-followed-open", AllowList(resp(303, "", "http://attacker.app.sello.test:53001/callback#error=access_denied&sb="), false), false},
		{"allow-fragment-followed", AllowList(resp(303, "", "http://app.sello.test:53001/callback#error=access_denied&sb="), true), true},
		{"allow-fragment-site", AllowList(resp(303, "", "http://consent.sello.test:53000#error=access_denied&sb="), true), false},
		{"allow-json", AllowList(resp(400, `{"code":400,"error_code":"validation_failed"}`, ""), false), false},
	}
	for _, c := range cases {
		if c.v.OK != c.want {
			t.Errorf("%s: OK=%v, want %v (%s)", c.name, c.v.OK, c.want, c.v.Detail)
		}
	}
}
