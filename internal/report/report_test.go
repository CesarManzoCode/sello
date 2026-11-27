package report

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExitCodeAndSummary(t *testing.T) {
	for _, tc := range []struct {
		verdicts []string
		code     int
		summary  string
	}{
		{[]string{Pass, NotApp, Pass}, 0, "RESUMEN pasa=2 falla=0 no-aplica=1"},
		{[]string{Pass, Fail}, 1, "RESUMEN pasa=1 falla=1 no-aplica=0"},
	} {
		dir := filepath.Join(t.TempDir(), "run")
		r, err := Open("suite email", "suite-email", dir, "v2.199.0", nil, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		for i, v := range tc.verdicts {
			r.Add(v, "case."+string(rune('a'+i)), nil, "detail\nwith newline")
		}
		if got := r.Code(); got != tc.code {
			t.Fatalf("%v: code %d, want %d", tc.verdicts, got, tc.code)
		}
		if err := r.Close(r.Code()); err != nil {
			t.Fatal(err)
		}
		data, _ := os.ReadFile(filepath.Join(dir, "report.txt"))
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		if len(lines) != len(tc.verdicts)+1 || lines[len(lines)-1] != tc.summary {
			t.Fatalf("report.txt:\n%s", data)
		}
		if lines[0] != tc.verdicts[0]+" case.a - detail with newline" {
			t.Fatalf("case line %q", lines[0])
		}
		var m map[string]any
		data, _ = os.ReadFile(filepath.Join(dir, "meta.json"))
		if err := json.Unmarshal(data, &m); err != nil || m["exit_code"] != float64(tc.code) || m["command"] != "suite email" {
			t.Fatalf("meta.json %s: %v", data, err)
		}
	}
}
