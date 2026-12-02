package full

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPeakIsLargestSumPerInstant(t *testing.T) {
	// Instant 2 has the largest sum (700) but not the largest row (instant 3).
	tsv := "t\tfuente\tbytes\n" +
		"2026-11-28T10:00:00.1Z\tsello-auth-1\t100\n" +
		"2026-11-28T10:00:00.1Z\tproc:10:sello\t200\n" +
		"2026-11-28T10:00:01.1Z\tsello-auth-1\t300\n" +
		"2026-11-28T10:00:01.1Z\tsello-db-1\t250\n" +
		"2026-11-28T10:00:01.1Z\tproc:10:sello\t150\n" +
		"2026-11-28T10:00:02.1Z\tsello-db-1\t650\n" +
		"malformed row\n"
	p := filepath.Join(t.TempDir(), "memory.tsv")
	if err := os.WriteFile(p, []byte(tsv), 0o644); err != nil {
		t.Fatal(err)
	}
	peak, err := Peak(p)
	if err != nil {
		t.Fatal(err)
	}
	if peak != 700 {
		t.Fatalf("peak %d, want 700", peak)
	}
}

func TestRulesForSubnets(t *testing.T) {
	got := Rules([]string{"192.0.2.0/24", "fd00:5e11::/64", "172.18.0.0/16"})
	want := "table inet sello_offline {\n" +
		"\tchain output {\n" +
		"\t\ttype filter hook output priority 0; policy accept;\n" +
		"\t\toifname \"lo\" accept\n" +
		"\t\tip daddr { 172.18.0.0/16, 192.0.2.0/24 } accept\n" +
		"\t\tip6 daddr { fd00:5e11::/64 } accept\n" +
		"\t\tdrop\n" +
		"\t}\n" +
		"}\n"
	if got != want {
		t.Fatalf("rules:\n%s\nwant:\n%s", got, want)
	}
}
