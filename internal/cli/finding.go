package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/CesarManzoCode/sello/internal/gen"
	"github.com/CesarManzoCode/sello/internal/history"
	"github.com/CesarManzoCode/sello/internal/reduce"
	"github.com/CesarManzoCode/sello/internal/stack"
)

// reduceRun runs "sello reduce <run-dir> --out <finding-dir>".
func reduceRun(ctx context.Context, args []string, fl *flag.FlagSet, stdout, stderr io.Writer) int {
	out := fl.String("out", "", "finding directory")
	if len(args) < 2 || fl.Parse(args[2:]) != nil || fl.NArg() != 0 || *out == "" {
		fmt.Fprint(stderr, usage)
		return 2
	}
	f, err := readRun(args[1])
	if err != nil {
		fmt.Fprintf(stderr, "sello: reduce: %v\n", err)
		return 2
	}
	prog, err := gen.Generate(f.Scenario, f.Seed, f.N)
	if err != nil {
		fmt.Fprintf(stderr, "sello: reduce: %v\n", err)
		return 2
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	if err := stack.Up(ctx, f.AuthVersion, f.RTVersion, stderr); err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return stack.ExitCode(err)
	}
	run := keptRun(ctx, strings.Join(args, " "), prog, f, stdout, stderr)
	f.HistoryOps = reduce.Reduce(f.OriginalOps, f.Rule, run, *out, stderr)
	f.Status = reduce.Discarded
	if reduce.Validate(f.HistoryOps, f.Rule, run, *out, stderr) {
		f.Status = reduce.Reproduced
	}
	f.Command = fmt.Sprintf("sello repro %s --k %d", *out, reduce.K)
	if err := f.Write(*out); err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	fmt.Fprintf(stdout, "sello: %d of %d ops, regla=%s, %s\n", len(f.HistoryOps), len(f.OriginalOps), f.Rule, f.Status)
	fmt.Fprintf(stdout, "sello: finding in %s\n", *out)
	if f.Status != reduce.Reproduced {
		return 1
	}
	return 0
}

// readRun builds the finding of a violating run directory from meta.json,
// history.jsonl and verdict.txt. The scenario, --n and --rt-version come
// from the command recorded in meta.json.
func readRun(dir string) (*reduce.Finding, error) {
	data, err := os.ReadFile(filepath.Join(dir, "meta.json"))
	if err != nil {
		return nil, err
	}
	var meta struct {
		Command     string  `json:"command"`
		AuthVersion string  `json:"auth_version"`
		Seed        *uint64 `json:"seed"`
	}
	if err := json.Unmarshal(data, &meta); err != nil {
		return nil, fmt.Errorf("meta.json: %w", err)
	}
	words := strings.Fields(meta.Command)
	if len(words) < 2 || (words[0] != "run" && words[0] != "repeat") || meta.Seed == nil {
		return nil, fmt.Errorf("meta.json: %q is not a scenario run", meta.Command)
	}
	fl := flag.NewFlagSet(words[0], flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	fl.String("out", "", "")
	fl.Uint64("seed", 0, "")
	fl.String("version", "", "")
	fl.Int("k", 0, "")
	n := fl.Int("n", gen.DefaultN, "")
	rt := fl.Int("rt-version", stack.DefaultRTVersion, "")
	if err := fl.Parse(words[2:]); err != nil {
		return nil, fmt.Errorf("meta.json command %q: %w", meta.Command, err)
	}
	recs, err := history.Read(filepath.Join(dir, "history.jsonl"))
	if err != nil {
		return nil, err
	}
	verdict, err := os.ReadFile(filepath.Join(dir, "verdict.txt"))
	if err != nil {
		return nil, err
	}
	line, _, _ := strings.Cut(string(verdict), "\n")
	rule := reduce.Rule(line)
	if rule == "" {
		return nil, fmt.Errorf("verdict.txt: no model violation: %q", line)
	}
	f := &reduce.Finding{AuthVersion: meta.AuthVersion, RTVersion: *rt, Seed: *meta.Seed, Scenario: words[1], N: *n,
		Rule: rule, Reporte: reduce.Pending}
	for _, r := range recs {
		f.OriginalOps = append(f.OriginalOps, r.Op)
	}
	return f, nil
}

// repro runs "sello repro <finding-dir> --k K".
func repro(ctx context.Context, args []string, fl *flag.FlagSet, stdout, stderr io.Writer) int {
	k := fl.Int("k", reduce.K, "number of runs")
	if len(args) < 2 || fl.Parse(args[2:]) != nil || fl.NArg() != 0 || *k < 1 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	dir := args[1]
	f, err := reduce.ReadFinding(dir)
	if err != nil {
		fmt.Fprintf(stderr, "sello: repro: %v\n", err)
		return 2
	}
	prog, err := gen.Generate(f.Scenario, f.Seed, f.N)
	if err != nil || f.Rule == "" || (f.RTVersion != 1 && f.RTVersion != 2) {
		fmt.Fprintf(stderr, "sello: repro: invalid finding.json: %v\n", err)
		return 2
	}
	if err := stack.Up(ctx, f.AuthVersion, f.RTVersion, stderr); err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return stack.ExitCode(err)
	}
	got, err := reduce.Repro(f, *k, keptRun(ctx, strings.Join(args, " "), prog, f, stdout, stderr), dir, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	fmt.Fprintf(stdout, "sello: regla=%s reproduced %d of %d\n", f.Rule, got, *k)
	if got < *k {
		return 1
	}
	return 0
}

// keptRun runs prog restricted to some ops with runOnce. A set of ops that
// drops an op a kept step depends on is not run and yields an empty line.
func keptRun(ctx context.Context, command string, prog *gen.Program, f *reduce.Finding, stdout, stderr io.Writer) reduce.Run {
	return func(ops []int, dir string) (string, error) {
		kept, err := prog.Keep(ops)
		if err != nil {
			fmt.Fprintf(stderr, "sello: %v not run: %v\n", ops, err)
			return "", nil
		}
		code, line, _ := runOnce(ctx, command, kept, f.RTVersion, f.AuthVersion, dir, stdout, stderr)
		if code == 2 {
			return "", fmt.Errorf("run in %s failed", dir)
		}
		return line, nil
	}
}
