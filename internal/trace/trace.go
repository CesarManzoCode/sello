// Package trace keeps the global registry of test cases with the clauses they
// cite or, for documented cases, the source that describes the behavior, and
// crosses it with the resolved clauses (contract §6).
package trace

import (
	"fmt"
	"io"
	"sort"
	"sync"

	"github.com/CesarManzoCode/sello/internal/norms"
)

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

// Result is the traceability of a set of cases against the clauses.
type Result struct {
	Missing       []string // applicable clauses no case cites
	Uncited       []string // normative cases with no clause or an unknown one
	Documented    []Case   // cases with a source instead of clauses
	Unresolved    []string // clauses no applicability entry or rule covers
	Clauses       int
	Applicable    int
	NotApplicable int
	Cases         int
}

// Check crosses cs with the clauses resolved by a.
func Check(cs []Case, clauses []norms.Clause, a norms.Applicability) Result {
	cs = append([]Case(nil), cs...)
	sort.SliceStable(cs, func(i, j int) bool { return cs[i].ID < cs[j].ID })
	known := map[string]bool{}
	for _, c := range clauses {
		known[c.ID] = true
	}
	cited := map[string]bool{}
	r := Result{Clauses: len(clauses), Cases: len(cs)}
	for _, c := range cs {
		if len(c.Clauses) == 0 && c.Source != "" {
			r.Documented = append(r.Documented, c)
			continue
		}
		ok := len(c.Clauses) > 0
		for _, id := range c.Clauses {
			cited[id] = true
			ok = ok && known[id]
		}
		if !ok {
			r.Uncited = append(r.Uncited, c.ID)
		}
	}
	for _, c := range clauses {
		e, ok := a.Resolve(c)
		switch {
		case !ok:
			r.Unresolved = append(r.Unresolved, c.ID)
		case e.Status == norms.Applies:
			r.Applicable++
			if !cited[c.ID] {
				r.Missing = append(r.Missing, c.ID)
			}
		default:
			r.NotApplicable++
		}
	}
	return r
}

// OK reports whether every applicable clause has a case, every normative case
// cites existing clauses and every clause is resolved.
func (r Result) OK() bool {
	return len(r.Missing) == 0 && len(r.Uncited) == 0 && len(r.Unresolved) == 0
}

// Print writes the lines of contract §5 to stdout and the unresolved clauses
// to stderr.
func (r Result) Print(stdout, stderr io.Writer) {
	for _, id := range r.Missing {
		fmt.Fprintf(stdout, "FALTA-PRUEBA %s\n", id)
	}
	for _, id := range r.Uncited {
		fmt.Fprintf(stdout, "PRUEBA-SIN-CLAUSULA %s\n", id)
	}
	for _, c := range r.Documented {
		fmt.Fprintf(stdout, "DOCUMENTADO %s %s\n", c.ID, c.Source)
	}
	for _, id := range r.Unresolved {
		fmt.Fprintf(stderr, "sello: unresolved clause %s\n", id)
	}
	fmt.Fprintf(stdout, "RESUMEN clausulas=%d aplicables=%d no-aplicables=%d pruebas=%d\n",
		r.Clauses, r.Applicable, r.NotApplicable, r.Cases)
}
