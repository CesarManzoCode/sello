package history

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CesarManzoCode/sello/internal/model"
)

var t0 = time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)

// rec is op id over [from, to] seconds after t0; args alternate key, value.
func rec(id int, kind string, from, to float64, res Result, args ...string) Record {
	a := map[string]string{}
	for i := 0; i+1 < len(args); i += 2 {
		a[args[i]] = args[i+1]
	}
	at := func(s float64) time.Time { return t0.Add(time.Duration(s * float64(time.Second))) }
	return Record{Op: id, Client: fmt.Sprintf("c%d", id), Kind: kind, Phase: "test", Args: a, TInvoke: at(from), TComplete: at(to), Result: res}
}

func ok(token, session, aal string) Result {
	return Result{OK: true, Status: 200, RefreshToken: token, SessionID: session, AAL: aal}
}

func login(id int, session, token string) Record {
	return rec(id, "login", 0, 0.05, ok(token, session, "aal1"), "email", "u@sello.test")
}

func refresh(id int, from, to float64, token string, res Result) Record {
	return rec(id, "refresh", from, to, res, "refresh_token", token)
}

func TestCheck(t *testing.T) {
	cases := []struct {
		name  string
		recs  []Record
		want  string
		order []int
	}{
		{"concurrent refreshes, one success and the rest inside the window", []Record{login(1, "s1", "a"),
			refresh(2, 1, 1.3, "a", ok("b", "s1", "aal1")), refresh(3, 1, 1.4, "a", ok("b", "s1", "aal1")),
			refresh(4, 1, 1.5, "a", ok("b", "s1", "aal1")), refresh(5, 1, 1.6, "a", ok("b", "s1", "aal1"))},
			"MODELO OK", nil},
		{"two successes outside the window", []Record{login(1, "s1", "a"),
			refresh(2, 1, 1.05, "a", ok("b", "s1", "aal1")), refresh(3, 2, 2.05, "b", ok("c", "s1", "aal1")),
			refresh(4, 20, 20.05, "a", ok("d", "s1", "aal1")), refresh(5, 25, 25.05, "c", ok("e", "s1", "aal1"))},
			"MODELO VIOLACION op=4 regla=S4 ", nil},
		{"reuse in the ambiguous band accepted", []Record{login(1, "s1", "a"),
			refresh(2, 1, 1.05, "a", ok("b", "s1", "aal1")), refresh(3, 1.1, 1.15, "b", ok("c", "s1", "aal1")),
			refresh(4, 11.5, 11.55, "a", ok("c", "s1", "aal1"))},
			"MODELO OK", nil},
		{"refresh accepted after logout", []Record{login(1, "s1", "a"),
			rec(2, "logout", 1, 1.05, ok("", "", ""), "session_id", "s1", "scope", "local"),
			refresh(3, 2, 2.05, "a", ok("b", "s1", "aal1"))},
			"MODELO VIOLACION op=3 regla=S9 ", nil},
		{"AAL1 token escalates after MFA", []Record{login(1, "s1", "a"),
			rec(2, "mfa_verify", 1, 1.05, ok("m", "s1", "aal2"), "session_id", "s1"),
			refresh(3, 1.5, 1.55, "a", ok("m", "s1", "aal2"))},
			"MODELO VIOLACION op=3 regla=S7 ", nil},
		{"code redeemed twice", []Record{
			rec(1, "code_exchange", 0, 0.5, ok("a", "s1", "aal1"), "email", "u@sello.test", "code", "k"),
			rec(2, "code_exchange", 0, 0.6, ok("b", "s2", "aal1"), "email", "u@sello.test", "code", "k")},
			"MODELO VIOLACION op=2 regla=S8 ", nil},
		// They complete in reverse, but each presents the token the previous
		// one returns, so only 2, 3, 4 is valid.
		{"only one order of overlapping ops is valid", []Record{login(1, "s1", "a"),
			refresh(2, 1, 1.9, "a", ok("b", "s1", "aal1")), refresh(3, 1, 1.8, "b", ok("c", "s1", "aal1")),
			refresh(4, 1, 1.7, "c", ok("d", "s1", "aal1"))},
			"MODELO OK", []int{1, 2, 3, 4}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "history.jsonl")
			if err := Write(path, c.recs); err != nil {
				t.Fatal(err)
			}
			recs, err := Read(path)
			if err != nil {
				t.Fatal(err)
			}
			v, err := Check(recs, model.BenchParams(10*time.Second))
			if err != nil {
				t.Fatal(err)
			}
			if got := v.Line(); !strings.HasPrefix(got, c.want) {
				t.Fatalf("%q, want prefix %q", got, c.want)
			}
			if c.order != nil && !slices.Equal(v.Order, c.order) {
				t.Fatalf("order %v, want %v", v.Order, c.order)
			}
		})
	}
}
