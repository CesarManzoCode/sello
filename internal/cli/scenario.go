package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/CesarManzoCode/sello/internal/dbobs"
	"github.com/CesarManzoCode/sello/internal/gen"
	"github.com/CesarManzoCode/sello/internal/history"
	"github.com/CesarManzoCode/sello/internal/httprec"
	"github.com/CesarManzoCode/sello/internal/model"
	"github.com/CesarManzoCode/sello/internal/report"
	"github.com/CesarManzoCode/sello/internal/stack"
)

// scenarioTimeout is the maximum time of one scenario (contract §12).
const scenarioTimeout = 120 * time.Second

// scenario runs "sello run" and "sello repeat".
func scenario(ctx context.Context, args []string, fl *flag.FlagSet, stdout, stderr io.Writer) int {
	out := fl.String("out", "", "run directory")
	seed := fl.Uint64("seed", 0, "seed of the program")
	n := fl.Int("n", gen.DefaultN, "concurrent clients")
	version := fl.String("version", stack.DefaultVersion, "supabase/auth tag")
	k := fl.Int("k", 0, "number of runs (repeat)")
	rt := fl.Int("rt-version", stack.DefaultRTVersion, "refresh token algorithm (1 or 2)")
	if len(args) < 2 || fl.Parse(args[2:]) != nil || fl.NArg() != 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	set := map[string]bool{}
	fl.Visit(func(f *flag.Flag) { set[f.Name] = true })
	repeat := args[0] == "repeat"
	if !set["seed"] || set["k"] != repeat || (repeat && *k < 1) || (*rt != 1 && *rt != 2) {
		fmt.Fprint(stderr, usage)
		return 2
	}
	name := args[1]
	prog, err := gen.Generate(name, *seed, *n)
	if err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	if err := stack.Up(ctx, *version, *rt, stderr); err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return stack.ExitCode(err)
	}
	command := strings.Join(args, " ")
	if !repeat {
		code, line, dir := runOnce(ctx, command, prog, *rt, *version, *out, stdout, stderr)
		if code != 2 {
			fmt.Fprintln(stdout, line)
		}
		fmt.Fprintf(stdout, "sello: run in %s\n", dir)
		return code
	}
	rep, err := report.Open(command, "repeat", *out, *version, seed, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	code, lines := 0, map[string]bool{}
	for i := 1; i <= *k; i++ {
		c, line, _ := runOnce(ctx, command, prog, *rt, *version, filepath.Join(rep.Dir, fmt.Sprintf("run-%d", i)), stdout, stderr)
		if c == 2 {
			code = 2
			break
		}
		fmt.Fprintf(stdout, "CORRIDA %d %s\n", i, line)
		lines[line] = true
	}
	if code == 0 && len(lines) > 1 {
		code = 1
	}
	if err := rep.WriteMeta(code); err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	fmt.Fprintf(stdout, "sello: runs in %s\n", rep.Dir)
	return code
}

// runOnce runs prog with the raw Go client (runWith with rawExec).
func runOnce(ctx context.Context, command string, prog *gen.Program, rt int, version, out string, stdout, stderr io.Writer) (int, string, string) {
	return runWith(ctx, command, prog, rawExec, rt, version, out, stdout, stderr)
}

// execFunc executes prog against the emptied bench, writes http.jsonl and
// history.jsonl in dir and returns the records of the history.
type execFunc func(ctx context.Context, prog *gen.Program, dir string) ([]history.Record, error)

// rawExec executes prog with the raw Go client (gen.Run).
func rawExec(ctx context.Context, prog *gen.Program, dir string) ([]history.Record, error) {
	rec, err := httprec.New(filepath.Join(dir, "http.jsonl"))
	if err != nil {
		return nil, err
	}
	recs, err := gen.Run(ctx, prog, rec)
	if cerr := rec.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	return recs, history.Write(filepath.Join(dir, "history.jsonl"), recs)
}

// runWith empties the auth data tables, executes prog with exec, reads
// Postgres and writes db.json, verdict.txt and meta.json in out. It exits 0
// only if both verdict lines are OK, and returns the exit code, line 1 of
// verdict.txt and the run directory.
func runWith(ctx context.Context, command string, prog *gen.Program, exec execFunc, rt int, version, out string, stdout, stderr io.Writer) (int, string, string) {
	seed := prog.Seed
	rep, err := report.Open(command, "run", out, version, &seed, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2, "", out
	}
	code, line := 2, ""
	err = func() error {
		sctx, cancel := context.WithTimeout(ctx, scenarioTimeout)
		defer cancel()
		if err := stack.Reset(sctx); err != nil {
			return err
		}
		recs, err := exec(sctx, prog, rep.Dir)
		if err != nil {
			return err
		}
		db, err := dbobs.Read(sctx, prog.Scenario == "mfa-refresh")
		if err != nil {
			return err
		}
		if err := dbobs.Write(filepath.Join(rep.Dir, "db.json"), db); err != nil {
			return err
		}
		window, err := stack.ReuseWindow(version)
		if err != nil {
			return err
		}
		v, err := history.Check(recs, model.BenchParams(window))
		if err != nil {
			return err
		}
		dbLine := dbobs.NoOrder
		if v.OK {
			skip := map[string]bool{}
			for _, r := range recs {
				if r.Kind == "noise" && r.Result.SessionID != "" {
					skip[r.Result.SessionID] = true
				}
			}
			dbLine = dbobs.Line(dbobs.Compare(db, v.Final, rt, skip))
		}
		if err := history.WriteVerdict(filepath.Join(rep.Dir, "verdict.txt"), v, dbLine); err != nil {
			return err
		}
		line, code = v.Line(), 1
		if v.OK && dbLine == "DB OK" {
			code = 0
		}
		return nil
	}()
	if err != nil {
		fmt.Fprintf(stderr, "sello: %s %s: %v\n", command, rep.Dir, err)
	}
	if err := rep.WriteMeta(code); err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2, line, rep.Dir
	}
	return code, line, rep.Dir
}
