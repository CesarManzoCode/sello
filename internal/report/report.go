// Package report creates the run directory and writes meta.json and
// report.txt with one PASA|FALLA|NO-APLICA line per case and the RESUMEN line.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Case verdicts.
const (
	Pass   = "PASA"
	Fail   = "FALLA"
	NotApp = "NO-APLICA"
)

// Run is an open run directory.
type Run struct {
	Dir    string
	out    io.Writer
	mu     sync.Mutex
	meta   meta
	lines  []string
	counts map[string]int
}

type meta struct {
	Command     string  `json:"command"`
	AuthVersion string  `json:"auth_version"`
	Seed        *uint64 `json:"seed"`
	Started     string  `json:"started"`
	Finished    string  `json:"finished"`
	ExitCode    int     `json:"exit_code"`
}

// Open creates the run directory: out if given, else runs/<dirName>/<UTC>/.
// Each case line is also written to w.
func Open(command, dirName, out, authVersion string, seed *uint64, w io.Writer) (*Run, error) {
	now := time.Now().UTC()
	if out == "" {
		out = filepath.Join("runs", dirName, now.Format("20060102T150405Z"))
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return nil, err
	}
	return &Run{
		Dir:    out,
		out:    w,
		meta:   meta{Command: command, AuthVersion: authVersion, Seed: seed, Started: now.Format(time.RFC3339Nano)},
		counts: map[string]int{},
	}, nil
}

// Add records one case line; an empty clause list is written as "-".
func (r *Run) Add(verdict, caseID string, clauses []string, detail string) {
	cl := strings.Join(clauses, ",")
	if cl == "" {
		cl = "-"
	}
	line := strings.Join(strings.Fields(fmt.Sprintf("%s %s %s %s", verdict, caseID, cl, detail)), " ")
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, line)
	r.counts[verdict]++
	fmt.Fprintln(r.out, line)
}

// Code is 1 if any case failed, else 0.
func (r *Run) Code() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.counts[Fail] > 0 {
		return 1
	}
	return 0
}

// Close writes report.txt with the RESUMEN line and meta.json with exitCode.
func (r *Run) Close(exitCode int) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	summary := fmt.Sprintf("RESUMEN pasa=%d falla=%d no-aplica=%d", r.counts[Pass], r.counts[Fail], r.counts[NotApp])
	fmt.Fprintln(r.out, summary)
	text := strings.Join(append(r.lines, summary), "\n") + "\n"
	if err := os.WriteFile(filepath.Join(r.Dir, "report.txt"), []byte(text), 0o644); err != nil {
		return err
	}
	return r.writeMeta(exitCode)
}

// WriteMeta writes only meta.json with exitCode, for runs without
// report.txt (scenarios).
func (r *Run) WriteMeta(exitCode int) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.writeMeta(exitCode)
}

func (r *Run) writeMeta(exitCode int) error {
	r.meta.Finished = time.Now().UTC().Format(time.RFC3339Nano)
	r.meta.ExitCode = exitCode
	data, err := json.MarshalIndent(r.meta, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(r.Dir, "meta.json"), append(data, '\n'), 0o644)
}
