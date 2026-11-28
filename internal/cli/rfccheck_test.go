package cli

import (
	"strings"
	"testing"
)

func rfcDoc(skip string) string {
	var b strings.Builder
	for _, s := range rfcSections {
		if s != skip {
			b.WriteString("# " + s + "\n\nText.\n\n")
		}
	}
	return b.String()
}

func TestRFCCheckAllSections(t *testing.T) {
	var out strings.Builder
	if code := rfcCheck(rfcDoc(""), &out); code != 0 {
		t.Fatalf("code %d, output:\n%s", code, out.String())
	}
	if strings.Contains(out.String(), " FALTA") {
		t.Fatalf("unexpected FALTA:\n%s", out.String())
	}
}

func TestRFCCheckMissingPriorArt(t *testing.T) {
	var out strings.Builder
	if code := rfcCheck(rfcDoc("Prior art"), &out); code != 1 {
		t.Fatalf("code %d, want 1", code)
	}
	if !strings.Contains(out.String(), "SECCION Prior art FALTA\n") {
		t.Fatalf("missing FALTA line:\n%s", out.String())
	}
}
