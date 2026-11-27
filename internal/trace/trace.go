// Package trace keeps the global registry of test cases with the clauses they
// cite or, for documented cases, the source that describes the behavior.
package trace

import "sync"

// Case is one registered test case. A normative case lists clause ids; a
// documented case has no clauses and a Source of the form doc:<url> or
// impl:<file>:<line>.
type Case struct {
	ID      string
	Clauses []string
	Source  string
}

var (
	mu    sync.Mutex
	cases []Case
)

// Register adds cases to the registry.
func Register(cs ...Case) {
	mu.Lock()
	defer mu.Unlock()
	cases = append(cases, cs...)
}

// Cases returns a copy of the registry.
func Cases() []Case {
	mu.Lock()
	defer mu.Unlock()
	return append([]Case(nil), cases...)
}
