package trace

import (
	"bytes"
	"strings"
	"testing"

	"github.com/CesarManzoCode/sello/internal/norms"
)

func TestCheck(t *testing.T) {
	clauses := []norms.Clause{
		{ID: "rfc6749:1.9:1", Doc: "rfc6749", Section: "1.9"},
		{ID: "rfc6749:4.1.2:1", Doc: "rfc6749", Section: "4.1.2"},
		{ID: "rfc6749:4.1.2:2", Doc: "rfc6749", Section: "4.1.2"},
		{ID: "rfc7636:4.6:1", Doc: "rfc7636", Section: "4.6"},
		{ID: "saml-core:2.1:1", Doc: "saml-core", Section: "2.1"},
	}
	a := norms.Applicability{
		Format: norms.Format,
		Sections: []norms.Rule{
			{Doc: "rfc6749", Section: "1.9", Status: norms.DoesNotApply, Motivo: "convención"},
			{Doc: "rfc6749", Section: "4", Status: norms.Applies},
			{Doc: "rfc7636", Section: "4", Status: norms.Applies},
		},
	}
	cases := []Case{
		{ID: "authcode.state", Clauses: []string{"rfc6749:4.1.2:1"}},
		{ID: "pkce.x", Clauses: []string{"rfc7636:4.6:1", "rfc7636:9.9:9"}},
		{ID: "model.S1"},
		{ID: "email.otp", Source: "doc:https://supabase.com/docs"},
	}
	r := Check(cases, clauses, a)
	if strings.Join(r.Missing, ",") != "rfc6749:4.1.2:2" {
		t.Errorf("missing = %v", r.Missing)
	}
	if strings.Join(r.Uncited, ",") != "model.S1,pkce.x" {
		t.Errorf("uncited = %v", r.Uncited)
	}
	if strings.Join(r.Unresolved, ",") != "saml-core:2.1:1" {
		t.Errorf("unresolved = %v", r.Unresolved)
	}
	if r.OK() {
		t.Error("OK with missing, uncited and unresolved")
	}
	var out, errw bytes.Buffer
	r.Print(&out, &errw)
	want := "FALTA-PRUEBA rfc6749:4.1.2:2\n" +
		"PRUEBA-SIN-CLAUSULA model.S1\nPRUEBA-SIN-CLAUSULA pkce.x\n" +
		"DOCUMENTADO email.otp doc:https://supabase.com/docs\n" +
		"RESUMEN clausulas=5 aplicables=3 no-aplicables=1 pruebas=4\n"
	if out.String() != want {
		t.Errorf("output =\n%s\nwant\n%s", out.String(), want)
	}
	if !strings.Contains(errw.String(), "saml-core:2.1:1") {
		t.Errorf("stderr = %q", errw.String())
	}

	ok := Check([]Case{{ID: "a", Clauses: []string{"rfc6749:4.1.2:1", "rfc6749:4.1.2:2"}}, {ID: "p", Clauses: []string{"rfc7636:4.6:1"}}},
		clauses[:4], a)
	if !ok.OK() {
		t.Errorf("not OK: %+v", ok)
	}
}
