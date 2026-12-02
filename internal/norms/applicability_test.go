package norms

import "testing"

func TestResolve(t *testing.T) {
	a := Applicability{
		Format: Format,
		Sections: []Rule{
			{Doc: "rfc6749", Section: "4", Status: Applies},
			{Doc: "rfc6749", Section: "4.1", Status: DoesNotApply, Motivo: "actor-cliente"},
			{Doc: "rfc6749", Section: "1.9", Status: DoesNotApply, Motivo: "convención"},
			{Doc: "oauth21", Section: "10", Status: DoesNotApply, Motivo: "sin-superficie"},
		},
		Clauses: map[string]Entry{"rfc6749:4.1.2:1": {Status: Applies}},
	}
	for _, tc := range []struct {
		id, doc, section string
		status           string
		ok               bool
	}{
		{"rfc6749:4.1.2:1", "rfc6749", "4.1.2", Applies, true},      // the clause entry wins
		{"rfc6749:4.1.2:2", "rfc6749", "4.1.2", DoesNotApply, true}, // longest prefix 4.1
		{"rfc6749:4.2:1", "rfc6749", "4.2", Applies, true},          // prefix 4
		{"rfc6749:4:1", "rfc6749", "4", Applies, true},              // equal section
		{"rfc6749:1.9:1", "rfc6749", "1.9", DoesNotApply, true},     // notation
		{"rfc6749:10.1:1", "rfc6749", "10.1", "", false},            // oauth21 §10 is another document
		{"rfc6749:41.1:1", "rfc6749", "41.1", "", false},            // 4 is not a dotted prefix of 41
		{"rfc6749:1:1", "rfc6749", "1", "", false},                  // a rule on 1.9 does not cover 1
	} {
		e, ok := a.Resolve(Clause{ID: tc.id, Doc: tc.doc, Section: tc.section})
		if ok != tc.ok || e.Status != tc.status {
			t.Errorf("%s: (%q, %v), want (%q, %v)", tc.id, e.Status, ok, tc.status, tc.ok)
		}
	}
}
