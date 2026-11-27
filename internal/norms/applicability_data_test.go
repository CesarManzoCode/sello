package norms

import (
	"strings"
	"testing"
)

// classified are the documents whose clauses norms/applicability.json resolves.
var classified = []string{"rfc6749", "rfc7636", "oauth21", "rfc9700", "oidc-core", "rfc7515", "rfc7519", "saml-core", "saml-profiles", "saml-bindings"}

// TestApplicability checks the versioned data: every clause of the classified
// documents resolves with a motivo, and every no-aplica carries one of the
// reasons of the contract (fuera-de-alcance with its explanation).
func TestApplicability(t *testing.T) {
	cs, err := LoadClauses("../../norms")
	if err != nil {
		t.Fatal(err)
	}
	a, err := LoadApplicability("../../norms")
	if err != nil {
		t.Fatal(err)
	}
	reasons := map[string]bool{"actor-cliente": true, "sin-superficie": true, "convención": true, "fuera-de-alcance": true}
	seen := map[string]int{}
	for _, doc := range classified {
		seen[doc] = 0
	}
	for _, c := range cs {
		if _, ok := seen[c.Doc]; !ok {
			continue
		}
		seen[c.Doc]++
		e, ok := a.Resolve(c)
		if !ok {
			t.Errorf("%s: unresolved", c.ID)
			continue
		}
		if strings.TrimSpace(e.Motivo) == "" {
			t.Errorf("%s: empty motivo", c.ID)
			continue
		}
		if e.Status != DoesNotApply {
			continue
		}
		code, why, _ := strings.Cut(e.Motivo, ":")
		if !reasons[code] {
			t.Errorf("%s: motivo %q is not a contract reason", c.ID, e.Motivo)
		}
		if code == "fuera-de-alcance" && strings.TrimSpace(why) == "" {
			t.Errorf("%s: fuera-de-alcance without its reason", c.ID)
		}
	}
	for _, doc := range classified {
		if seen[doc] == 0 {
			t.Errorf("%s: no clauses in clauses.json", doc)
		}
	}
}
