package gen

import (
	"reflect"
	"slices"
	"testing"
	"time"
)

// contractPhases are the phases of contract §8, written here independently
// of Scenarios.
var contractPhases = map[string][]string{
	"refresh-race":         {"concurrente", "dentro-ventana", "padre", "fuera-ventana", "posterior"},
	"logout-rotation":      {"concurrente", "posterior"},
	"reuse-revoked":        {"rotacion", "fuera-ventana", "posterior"},
	"password-change":      {"concurrente", "posterior", "propia"},
	"mfa-refresh":          {"alta", "concurrente", "atacante"},
	"code-double-exchange": {"concurrente"},
}

func TestSameSeedSameProgram(t *testing.T) {
	for name := range Scenarios {
		a, err := Generate(name, 7, DefaultN)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := Generate(name, 7, DefaultN)
		if !reflect.DeepEqual(a, b) {
			t.Errorf("%s: seed 7 gave two programs", name)
		}
		c, _ := Generate(name, 8, DefaultN)
		if reflect.DeepEqual(a.Steps(), c.Steps()) && a.Victim == c.Victim {
			t.Errorf("%s: seeds 7 and 8 gave the same program", name)
		}
	}
}

func TestScenarioPhasesAndNoise(t *testing.T) {
	if len(Scenarios) != len(contractPhases) {
		t.Fatalf("scenarios %v, want %v", Scenarios, contractPhases)
	}
	for name, want := range contractPhases {
		if !slices.Equal(Scenarios[name], want) {
			t.Errorf("%s declares phases %v, want %v", name, Scenarios[name], want)
		}
		p, err := Generate(name, 1, DefaultN)
		if err != nil {
			t.Fatal(err)
		}
		phases := map[string]bool{}
		noise := map[string]bool{}
		for i, s := range p.Steps() {
			phases[s.Phase] = true
			if s.Op != i+1 {
				t.Errorf("%s: step %d has op %d", name, i, s.Op)
			}
			if s.Kind == "noise" {
				noise[s.Client] = true
			}
			if s.Phase == "posterior" && s.Kind != "refresh" {
				t.Errorf("%s: posterior holds a %s", name, s.Kind)
			}
		}
		for _, ph := range want {
			if !phases[ph] {
				t.Errorf("%s: no step in phase %s", name, ph)
			}
		}
		if len(noise) < 2 {
			t.Errorf("%s: %d noise clients, want at least 2", name, len(noise))
		}
		for _, g := range p.Groups {
			seen := map[string]bool{}
			for _, s := range g.Steps {
				if seen[s.Client] {
					t.Errorf("%s: client %s twice in one group", name, s.Client)
				}
				seen[s.Client] = true
			}
		}
	}
}

func TestRefreshRaceConcurrent(t *testing.T) {
	p, err := Generate("refresh-race", 1, DefaultN)
	if err != nil {
		t.Fatal(err)
	}
	same := 0
	for _, s := range p.Steps() {
		if s.Phase == "concurrente" && s.Kind == "refresh" && s.Token == (Ref{Op: 1}) {
			same++
		}
	}
	if same != DefaultN {
		t.Errorf("%d concurrent refreshes of the login token, want %d", same, DefaultN)
	}
}

// RFC 6238 Appendix B, SHA1 rows. The vectors have 8 digits; a 6-digit code
// is the same truncated value modulo 10^6, so its last 6 digits.
func TestTOTPRFC6238(t *testing.T) {
	secret := []byte("12345678901234567890")
	vectors := []struct {
		unix int64
		code string
	}{
		{59, "94287082"},
		{1111111109, "07081804"},
		{1111111111, "14050471"},
		{1234567890, "89005924"},
		{2000000000, "69279037"},
		{20000000000, "65353130"},
	}
	for _, v := range vectors {
		if got := TOTP(secret, time.Unix(v.unix, 0)); got != v.code[2:] {
			t.Errorf("TOTP at %d = %s, want %s", v.unix, got, v.code[2:])
		}
	}
}

func TestDecodeSecret(t *testing.T) {
	got, err := DecodeSecret("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
	if err != nil || string(got) != "12345678901234567890" {
		t.Errorf("DecodeSecret = %q, %v", got, err)
	}
}
