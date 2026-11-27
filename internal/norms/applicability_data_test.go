package norms

import (
	"strings"
	"testing"
)

// TestOAuthApplicability checks the versioned data: every clause of the four
// OAuth documents resolves, and every no-aplica carries one of the reasons of
// the contract (fuera-de-alcance with its explanation).
func TestOAuthApplicability(t *testing.T) {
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
	for _, c := range cs {
		switch c.Doc {
		case "rfc6749", "rfc7636", "oauth21", "rfc9700":
		default:
			continue
		}
		seen[c.Doc]++
		e, ok := a.Resolve(c)
		if !ok {
			t.Errorf("%s: unresolved", c.ID)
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
	for _, doc := range []string{"rfc6749", "rfc7636", "oauth21", "rfc9700"} {
		if seen[doc] == 0 {
			t.Errorf("%s: no clauses in clauses.json", doc)
		}
	}
}
