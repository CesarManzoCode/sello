package rp

import (
	"testing"

	"github.com/CesarManzoCode/sello/internal/report"
)

func TestEveryCaseCitesAClauseAndAManipulation(t *testing.T) {
	if len(Order) != 5 {
		t.Fatalf("%d cases, want 5", len(Order))
	}
	for _, id := range Order {
		if len(Clauses[id]) == 0 {
			t.Errorf("%s cites no clause", id)
		}
		if Manipulation[id] == "" {
			t.Errorf("%s has no manipulation", id)
		}
	}
}

func TestEmail(t *testing.T) {
	if got := Email(StateAltered); got != "rp.state-alterado@rp.sello.test" {
		t.Errorf("Email = %q", got)
	}
}

// TestVerdict is the per-case decision over the rows Postgres recorded: a session
// for the manipulated login is a FALLA, none is a PASA.
func TestVerdict(t *testing.T) {
	if Verdict(0) != report.Pass {
		t.Errorf("no session should be PASA, got %s", Verdict(0))
	}
	if Verdict(1) != report.Fail || Verdict(3) != report.Fail {
		t.Errorf("a session should be FALLA, got %s/%s", Verdict(1), Verdict(3))
	}
}
