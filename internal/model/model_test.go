package model

import (
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)

// at is an operation that takes 50 ms starting sec seconds after t0.
func at(sec float64) Interval {
	start := t0.Add(time.Duration(sec * float64(time.Second)))
	return Interval{start, start.Add(50 * time.Millisecond)}
}

func login(sec float64, user, session, token string) Op {
	return Op{Kind: Login, User: user, Time: at(sec), Result: Result{OK: true, SessionID: session, RefreshToken: token, AAL: AAL1}}
}

func refresh(sec float64, token string, ok bool, got string, aal AAL) Op {
	return Op{Kind: Refresh, Token: token, Time: at(sec), Result: Result{OK: ok, RefreshToken: got, AAL: aal}}
}

func onSession(sec float64, kind Kind, session string, scope Scope, got string) Op {
	return Op{Kind: kind, Session: session, Scope: scope, Time: at(sec), Result: Result{OK: true, RefreshToken: got}}
}

func exchange(sec float64, code string, ok bool, session, token string) Op {
	return Op{Kind: CodeExchange, User: "u", Code: code, Time: at(sec), Result: Result{OK: ok, SessionID: session, RefreshToken: token}}
}

// run applies ops in order with reuse window w and returns the rule of the
// first violation, or "".
func run(ops []Op, w time.Duration) string {
	states := []State{New()}
	for _, op := range ops {
		var next []State
		var v *Violation
		for _, s := range states {
			ns, sv := Step(s, op, BenchParams(w))
			next = append(next, ns...)
			if sv != nil {
				v = sv
			}
		}
		if len(next) == 0 {
			return v.Rule
		}
		states = next
	}
	return ""
}

// TestRules runs with a 10 s window.
func TestRules(t *testing.T) {
	a := login(0, "u", "s1", "a")
	// a -> b at 1 s, b -> c at 2 s: a is revoked and not the parent of c.
	rotated := []Op{a, refresh(1, "a", true, "b", AAL1), refresh(2, "b", true, "c", AAL1)}
	three := []Op{a, login(0, "u", "s2", "x"), login(0, "u", "s3", "y")}
	cases := []struct {
		name string
		ops  []Op
		rule string
	}{
		{"S1 active token swapped", []Op{a, refresh(1, "a", true, "b", AAL1)}, ""},
		{"S1 active token rejected", []Op{a, refresh(1, "a", false, "", 0)}, "S1"},
		{"S1 child is not new", []Op{a, refresh(1, "a", true, "a", AAL1)}, "S1"},
		{"S2 reuse inside, v1 new child", append(rotated, refresh(3, "a", true, "d", AAL1)), ""},
		{"S2 reuse inside, v2 active returned", append(rotated, refresh(3, "a", true, "c", AAL1)), ""},
		{"S2 reuse inside rejected", append(rotated, refresh(3, "a", false, "", 0)), "S2"},
		{"S2 ambiguous band accepted", append(rotated, refresh(10.5, "a", true, "c", AAL1)), ""},
		{"S2 ambiguous band rejected", append(rotated, refresh(10.5, "a", false, "", 0)), ""},
		{"S4 reuse outside rejected", append(rotated, refresh(20, "a", false, "", 0)), ""},
		{"S4 reuse outside accepted", append(rotated, refresh(20, "a", true, "c", AAL1)), "S4"},
		{"S4 family revoked, later refresh rejected",
			append(rotated, refresh(20, "a", false, "", 0), refresh(21, "c", false, "", 0)), ""},
		{"S4 family revoked, later refresh accepted",
			append(rotated, refresh(20, "a", false, "", 0), refresh(21, "c", true, "d", AAL1)), "S4"},
		{"S3 parent returns active", []Op{a, refresh(1, "a", true, "b", AAL1), refresh(30, "a", true, "b", AAL1)}, ""},
		{"S3 parent returns another token", []Op{a, refresh(1, "a", true, "b", AAL1), refresh(30, "a", true, "z", AAL1)}, "S3"},
		{"S3 parent rejected", []Op{a, refresh(1, "a", true, "b", AAL1), refresh(30, "a", false, "", 0)}, "S3"},
		{"S5 global ends own", append(three, onSession(1, Logout, "s1", ScopeGlobal, ""), refresh(2, "a", true, "b", AAL1)), "S9"},
		{"S5 global ends others", append(three, onSession(1, Logout, "s1", ScopeGlobal, ""), refresh(2, "x", true, "b", AAL1)), "S9"},
		{"S5 local ends own", append(three, onSession(1, Logout, "s1", ScopeLocal, ""), refresh(2, "a", true, "b", AAL1)), "S9"},
		{"S5 local keeps others", append(three, onSession(1, Logout, "s1", ScopeLocal, ""), refresh(2, "x", true, "b", AAL1)), ""},
		{"S5 others keeps own", append(three, onSession(1, Logout, "s1", ScopeOthers, ""), refresh(2, "a", true, "b", AAL1)), ""},
		{"S5 others ends others", append(three, onSession(1, Logout, "s1", ScopeOthers, ""), refresh(2, "y", true, "b", AAL1)), "S9"},
		{"S6 other sessions end", append(three, onSession(1, Password, "s1", "", ""), refresh(2, "x", true, "b", AAL1)), "S9"},
		{"S6 own session stays", append(three, onSession(1, Password, "s1", "", ""), refresh(2, "a", true, "b", AAL1)), ""},
		{"S7 AAL2 token refreshed", []Op{a, onSession(1, MFAVerify, "s1", "", "m"), refresh(2, "m", true, "n", AAL2)}, ""},
		{"S7 AAL1 parent escalates", []Op{a, onSession(1, MFAVerify, "s1", "", "m"), refresh(1.5, "a", true, "m", AAL2)}, "S7"},
		{"S7 AAL1 parent rejected", []Op{a, onSession(1, MFAVerify, "s1", "", "m"), refresh(1.5, "a", false, "", 0)}, ""},
		{"S7 AAL1 parent outside accepted", []Op{a, onSession(1, MFAVerify, "s1", "", "m"), refresh(30, "a", true, "m", AAL1)}, "S4"},
		{"S8 code redeemed once", []Op{exchange(0, "k", true, "s1", "a"), exchange(0.1, "k", false, "", "")}, ""},
		{"S8 code with two successes", []Op{exchange(0, "k", true, "s1", "a"), exchange(0.1, "k", true, "s2", "b")}, "S8"},
		{"S9 logout of ended session", []Op{a, onSession(1, Logout, "s1", ScopeLocal, ""), onSession(2, Logout, "s1", ScopeLocal, "")}, "S9"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := run(c.ops, 10*time.Second); got != c.rule {
				t.Fatalf("rule %q, want %q", got, c.rule)
			}
		})
	}
}

// TestWindow runs the same reuses of a revoked token that is not the parent of
// the active one with a 0 s and a 10 s window: S2 and S4 both follow it.
func TestWindow(t *testing.T) {
	// a -> b at 1 s, b -> c at 2 s: a is revoked at 1 s and the session last
	// refreshed at 2 s, so from 3.1 s on a reuse is outside a 0 s window.
	rotated := []Op{login(0, "u", "s1", "a"), refresh(1, "a", true, "b", AAL1), refresh(2, "b", true, "c", AAL1)}
	cases := []struct {
		name      string
		reuse     Op
		zero, ten string
	}{
		{"reuse in the margin accepted", refresh(1.5, "a", true, "c", AAL1), "", ""},
		{"reuse in the margin rejected", refresh(1.5, "a", false, "", 0), "", "S2"},
		{"reuse at 3.5 s accepted", refresh(3.5, "a", true, "c", AAL1), "S4", ""},
		{"reuse at 3.5 s rejected", refresh(3.5, "a", false, "", 0), "", "S2"},
		{"reuse at 10.5 s accepted", refresh(10.5, "a", true, "c", AAL1), "S4", ""},
		{"reuse at 10.5 s rejected", refresh(10.5, "a", false, "", 0), "", ""},
		{"reuse at 20 s accepted", refresh(20, "a", true, "c", AAL1), "S4", "S4"},
		{"reuse at 20 s rejected", refresh(20, "a", false, "", 0), "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ops := append(rotated[:3:3], c.reuse)
			if got := run(ops, 0); got != c.zero {
				t.Errorf("window 0 s: rule %q, want %q", got, c.zero)
			}
			if got := run(ops, 10*time.Second); got != c.ten {
				t.Errorf("window 10 s: rule %q, want %q", got, c.ten)
			}
		})
	}
	// With a 0 s window a rejected reuse ends the session (S4), so a later
	// refresh of the active token must be rejected too.
	ended := append(rotated[:3:3], refresh(3.5, "a", false, "", 0), refresh(4, "c", true, "d", AAL1))
	if got := run(ended, 0); got != "S4" {
		t.Errorf("window 0 s: refresh after S4 gave rule %q, want S4", got)
	}
	// The parent of the active token is S3, not a reuse, under both windows.
	parent := []Op{login(0, "u", "s1", "a"), refresh(1, "a", true, "b", AAL1), refresh(3, "a", true, "b", AAL1)}
	for _, w := range []time.Duration{0, 10 * time.Second} {
		if got := run(parent, w); got != "" {
			t.Errorf("window %s: parent gave rule %q, want none", w, got)
		}
	}
}
