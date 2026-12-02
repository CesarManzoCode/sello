// Package reduce turns a model violation into a finding (contract §5, §8 and
// §9): ddmin over the steps of the scenario program, repetition of the
// minimal program and the finding package (finding.json, repro.log and
// attempt-<i>/).
//
// The package does not drive the bench; the caller passes a Run that executes
// the program of the scenario restricted to some ops on empty data, with the
// same seed and server version, and returns line 1 of its verdict.txt.
package reduce

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	// Attempts is how many times a ddmin candidate may run before it is
	// rejected as not reproducing the rule.
	Attempts = 3
	// K is the number of runs that validate a finding (contract §12).
	K = 5
)

// Finding statuses and the report state of contract §5 and §9.
const (
	Reproduced = "reproducido"
	Discarded  = "descartado"
	Pending    = "pendiente"
)

// Finding is finding.json. N, the number of concurrent clients, is not in
// the field list of contract §5; the program cannot be rebuilt without it
// (vault/adr/0004-paquete-de-hallazgo.md).
type Finding struct {
	AuthVersion string `json:"auth_version"`
	RTVersion   int    `json:"rt_version"`
	Seed        uint64 `json:"seed"`
	Scenario    string `json:"scenario"`
	N           int    `json:"n"`
	Rule        string `json:"rule"`
	HistoryOps  []int  `json:"history_ops"`
	OriginalOps []int  `json:"original_ops"`
	Status      string `json:"status"`
	Reporte     string `json:"reporte"`
	Command     string `json:"command"`
}

// ReadFinding reads dir/finding.json.
func ReadFinding(dir string) (*Finding, error) {
	data, err := os.ReadFile(filepath.Join(dir, "finding.json"))
	if err != nil {
		return nil, err
	}
	var f Finding
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Join(dir, "finding.json"), err)
	}
	return &f, nil
}

// Write writes f as dir/finding.json.
func (f *Finding) Write(dir string) error {
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "finding.json"), append(data, '\n'), 0o644)
}

// Run executes the program restricted to ops on empty data, writes its run
// directory in dir and returns line 1 of verdict.txt. An error is an attempt
// that did not reproduce.
type Run func(ops []int, dir string) (string, error)

// Rule returns the rule id of a "MODELO VIOLACION op=<id> regla=<id> ..."
// line, or "" for any other line.
func Rule(line string) string {
	if !strings.HasPrefix(line, "MODELO VIOLACION ") {
		return ""
	}
	for _, f := range strings.Fields(line) {
		if r, ok := strings.CutPrefix(f, "regla="); ok {
			return r
		}
	}
	return ""
}

// DDMin returns a 1-minimal subset of ops, in their order, for which test
// holds; test(ops) is assumed to hold. Every removal is decided by test,
// including that of the op that closes the violation.
func DDMin(ops []int, test func([]int) bool) []int {
	seen := map[string]bool{}
	try := func(c []int) bool {
		key := fmt.Sprint(c)
		if r, ok := seen[key]; ok {
			return r
		}
		seen[key] = test(c)
		return seen[key]
	}
	n := 2
	for len(ops) >= 2 {
		chunks := split(ops, n)
		reduced := false
		for _, c := range chunks {
			if try(c) {
				ops, n, reduced = c, 2, true
				break
			}
		}
		if !reduced && n > 2 {
			for i := range chunks {
				if c := complement(chunks, i); try(c) {
					ops, n, reduced = c, max(n-1, 2), true
					break
				}
			}
		}
		if !reduced {
			if n >= len(ops) {
				break
			}
			n = min(2*n, len(ops))
		}
	}
	return ops
}

func split(ops []int, n int) [][]int {
	var out [][]int
	for i := range n {
		lo, hi := i*len(ops)/n, (i+1)*len(ops)/n
		if hi > lo {
			out = append(out, ops[lo:hi])
		}
	}
	return out
}

func complement(chunks [][]int, skip int) []int {
	var out []int
	for i, c := range chunks {
		if i != skip {
			out = append(out, c...)
		}
	}
	return out
}

// Reduce runs ddmin over ops; a candidate is kept if one of up to Attempts
// runs, each in dir/reduce/cand-<c>-<a>/, reproduces rule.
func Reduce(ops []int, rule string, run Run, dir string, log io.Writer) []int {
	cand := 0
	return DDMin(ops, func(sub []int) bool {
		cand++
		for a := 1; a <= Attempts; a++ {
			line, err := run(sub, filepath.Join(dir, "reduce", fmt.Sprintf("cand-%d-%d", cand, a)))
			if err != nil {
				fmt.Fprintf(log, "sello: candidate %d %v attempt %d: %v\n", cand, sub, a, err)
				continue
			}
			if Rule(line) == rule {
				fmt.Fprintf(log, "sello: candidate %d %v reproduces %s\n", cand, sub, rule)
				return true
			}
		}
		fmt.Fprintf(log, "sello: candidate %d %v does not reproduce %s\n", cand, sub, rule)
		return false
	})
}

// Validate runs ops K times in dir/reduce/validate-<i>/ and reports whether
// every run reproduced rule.
func Validate(ops []int, rule string, run Run, dir string, log io.Writer) bool {
	for i := 1; i <= K; i++ {
		line, err := run(ops, filepath.Join(dir, "reduce", fmt.Sprintf("validate-%d", i)))
		if err != nil || Rule(line) != rule {
			fmt.Fprintf(log, "sello: validation %d did not reproduce %s: %q %v\n", i, rule, line, err)
			return false
		}
	}
	return true
}

// Repro runs the minimal program of f k times in dir/attempt-<i>/ and writes
// dir/repro.log with one INTENTO line per run. If fewer than k runs reproduce
// f.Rule it marks f descartado in dir/finding.json. It returns the number of
// runs that reproduced.
func Repro(f *Finding, k int, run Run, dir string, log io.Writer) (int, error) {
	var lines strings.Builder
	got := 0
	for i := 1; i <= k; i++ {
		line, err := run(f.HistoryOps, filepath.Join(dir, fmt.Sprintf("attempt-%d", i)))
		res := "NO-REPRODUCIDO"
		if err == nil && f.Rule != "" && Rule(line) == f.Rule {
			res = "REPRODUCIDO"
			got++
		} else {
			fmt.Fprintf(log, "sello: attempt %d: %q %v\n", i, line, err)
		}
		fmt.Fprintf(&lines, "INTENTO %d %s\n", i, res)
	}
	if err := os.WriteFile(filepath.Join(dir, "repro.log"), []byte(lines.String()), 0o644); err != nil {
		return got, err
	}
	if got < k {
		f.Status = Discarded
		return got, f.Write(dir)
	}
	return got, nil
}
