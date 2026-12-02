package norms

import (
	"fmt"
	"path/filepath"
	"strings"
)

// Format is the value of the format key of norms/applicability.json.
const Format = "sello-applicability/1"

// Statuses of a clause.
const (
	Applies      = "aplica"
	DoesNotApply = "no-aplica"
)

// Rule gives the status of every clause of a section and its subsections.
type Rule struct {
	Doc     string `json:"doc"`
	Section string `json:"section"`
	Status  string `json:"status"`
	Motivo  string `json:"motivo"`
}

// Entry gives the status of one clause.
type Entry struct {
	Status string `json:"status"`
	Motivo string `json:"motivo"`
}

// Applicability is norms/applicability.json.
type Applicability struct {
	Format   string           `json:"format"`
	Sections []Rule           `json:"sections"`
	Clauses  map[string]Entry `json:"clauses"`
}

// LoadApplicability reads norms/applicability.json under dir and checks its
// format and statuses.
func LoadApplicability(dir string) (Applicability, error) {
	var a Applicability
	path := filepath.Join(dir, "applicability.json")
	if err := readJSON(path, &a); err != nil {
		return a, err
	}
	if a.Format != Format {
		return a, fmt.Errorf("%s: format %q, want %q", path, a.Format, Format)
	}
	for _, r := range a.Sections {
		if r.Status != Applies && r.Status != DoesNotApply {
			return a, fmt.Errorf("%s: %s §%s: status %q", path, r.Doc, r.Section, r.Status)
		}
	}
	for id, e := range a.Clauses {
		if e.Status != Applies && e.Status != DoesNotApply {
			return a, fmt.Errorf("%s: %s: status %q", path, id, e.Status)
		}
	}
	return a, nil
}

// Resolve returns the status of c: its clause entry if there is one, else the
// rule of the same document whose section equals the clause section or is a
// dotted prefix of it, the longest winning. ok is false if nothing matches.
func (a Applicability) Resolve(c Clause) (e Entry, ok bool) {
	if e, ok := a.Clauses[c.ID]; ok {
		return e, true
	}
	best := -1
	for _, r := range a.Sections {
		if r.Doc != c.Doc || (c.Section != r.Section && !strings.HasPrefix(c.Section, r.Section+".")) {
			continue
		}
		if len(r.Section) > best {
			best = len(r.Section)
			e, ok = Entry{r.Status, r.Motivo}, true
		}
	}
	return e, ok
}
