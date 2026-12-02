package reduce

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// The violation appears only when ops 4 and 11 are both present.
func TestDDMinFindsTheTwoSteps(t *testing.T) {
	ops := []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13}
	oracle := func(c []int) bool { return slices.Contains(c, 4) && slices.Contains(c, 11) }
	if got := DDMin(ops, oracle); !slices.Equal(got, []int{4, 11}) {
		t.Errorf("DDMin = %v, want [4 11]", got)
	}
}

// A candidate that reproduces only on its last attempt is kept.
func TestReduceRetriesCandidates(t *testing.T) {
	tries := map[string]int{}
	run := func(ops []int, dir string) (string, error) {
		k := fmt.Sprint(ops)
		tries[k]++
		if slices.Contains(ops, 2) && tries[k] == Attempts {
			return "MODELO VIOLACION op=2 regla=S7 aal2", nil
		}
		return "MODELO OK", nil
	}
	if got := Reduce([]int{1, 2, 3}, "S7", run, t.TempDir(), &strings.Builder{}); !slices.Equal(got, []int{2}) {
		t.Errorf("Reduce = %v, want [2]", got)
	}
}

func TestFindingRoundTrip(t *testing.T) {
	dir := t.TempDir()
	f := &Finding{AuthVersion: "v2.193.0", RTVersion: 1, Seed: 3, Scenario: "mfa-refresh", N: 8, Rule: "S7",
		HistoryOps: []int{1, 4, 7, 11}, OriginalOps: []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13},
		Status: Reproduced, Reporte: Pending, Command: "sello repro " + dir + " --k 5"}
	if err := f.Write(dir); err != nil {
		t.Fatal(err)
	}
	got, err := ReadFinding(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, f) {
		t.Errorf("round trip = %+v, want %+v", got, f)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "finding.json"))
	for _, k := range []string{"auth_version", "rt_version", "seed", "scenario", "rule", "history_ops", "original_ops", "status", "reporte", "command"} {
		if !strings.Contains(string(data), `"`+k+`"`) {
			t.Errorf("finding.json lacks %q", k)
		}
	}
}

func TestReproNotReproducedIsDiscarded(t *testing.T) {
	dir := t.TempDir()
	f := &Finding{AuthVersion: "v2.193.0", RTVersion: 1, Seed: 3, Scenario: "mfa-refresh", N: 8, Rule: "S7",
		HistoryOps: []int{1}, OriginalOps: []int{1, 2}, Status: Reproduced, Reporte: Pending}
	if err := f.Write(dir); err != nil {
		t.Fatal(err)
	}
	calls := 0
	run := func(ops []int, d string) (string, error) {
		calls++
		if calls == 3 {
			return "MODELO VIOLACION op=1 regla=S7 aal2", nil
		}
		return "MODELO OK", nil
	}
	got, err := Repro(f, 5, run, dir, &strings.Builder{})
	if err != nil {
		t.Fatal(err)
	}
	if got != 1 {
		t.Errorf("reproduced %d, want 1", got)
	}
	disk, err := ReadFinding(dir)
	if err != nil || disk.Status != Discarded {
		t.Errorf("status on disk = %v (%v), want %s", disk, err, Discarded)
	}
	log, _ := os.ReadFile(filepath.Join(dir, "repro.log"))
	want := "INTENTO 1 NO-REPRODUCIDO\nINTENTO 2 NO-REPRODUCIDO\nINTENTO 3 REPRODUCIDO\nINTENTO 4 NO-REPRODUCIDO\nINTENTO 5 NO-REPRODUCIDO\n"
	if string(log) != want {
		t.Errorf("repro.log = %q, want %q", log, want)
	}
}
