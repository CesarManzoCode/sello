package trace_test

import (
	"testing"

	// The CLI imports every suite and the model, so the registry holds the
	// same cases sello trace sees.
	_ "github.com/CesarManzoCode/sello/internal/cli"
	"github.com/CesarManzoCode/sello/internal/norms"
	"github.com/CesarManzoCode/sello/internal/trace"
)

// TestCoverage checks criterion C3 on the real registry and the versioned
// norms/ files: every applicable clause has a case, and every normative case
// cites only clauses that exist and resolve to aplica.
func TestCoverage(t *testing.T) {
	clauses, err := norms.LoadClauses("../../norms")
	if err != nil {
		t.Fatal(err)
	}
	a, err := norms.LoadApplicability("../../norms")
	if err != nil {
		t.Fatal(err)
	}
	cases := trace.Cases()
	if len(cases) == 0 {
		t.Fatal("empty registry")
	}
	r := trace.Check(cases, clauses, a)
	for _, id := range r.Missing {
		t.Errorf("applicable clause without a case: %s", id)
	}
	for _, id := range r.Uncited {
		t.Errorf("normative case without an existing clause: %s", id)
	}
	for _, id := range r.Unresolved {
		t.Errorf("unresolved clause: %s", id)
	}

	byID := map[string]norms.Clause{}
	for _, c := range clauses {
		byID[c.ID] = c
	}
	for _, c := range cases {
		for _, id := range c.Clauses {
			clause, ok := byID[id]
			if !ok {
				t.Errorf("%s cites unknown clause %s", c.ID, id)
				continue
			}
			if e, ok := a.Resolve(clause); !ok || e.Status != norms.Applies {
				t.Errorf("%s cites %s, which does not resolve to aplica", c.ID, id)
			}
		}
	}
}
