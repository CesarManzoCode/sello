package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/CesarManzoCode/sello/internal/conformance"
	"github.com/CesarManzoCode/sello/internal/httprec"
	"github.com/CesarManzoCode/sello/internal/report"
	"github.com/CesarManzoCode/sello/internal/stack"
)

// conformanceCmd runs "sello conformance": the sello suites of the paired
// cases into <out>/sello/<suite>/, the Conformance Suite plan with its raw
// results in <out>/suite/, and the reconciliation in <out>/reconcile.txt. It
// exits 0 with no DIFIERE and at least one common case, 1 with a DIFIERE.
func conformanceCmd(ctx context.Context, args []string, fl *flag.FlagSet, stdout, stderr io.Writer) int {
	out := fl.String("out", "", "run directory")
	if fl.Parse(args[1:]) != nil || fl.NArg() != 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	if err := stack.Up(ctx, stack.DefaultVersion, stack.DefaultRTVersion, stderr); err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return stack.ExitCode(err)
	}
	rep, err := report.Open("conformance", "conformance", *out, stack.DefaultVersion, nil, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "sello: conformance: %v\n", err)
		rep.WriteMeta(2)
		return 2
	}

	sello := map[string]string{}
	names := map[string]bool{}
	for _, c := range conformance.Pairs {
		name, _, _ := strings.Cut(c, ".")
		names[name] = true
	}
	for name := range names {
		dir := filepath.Join(rep.Dir, "sello", name)
		if code := suite(ctx, name, dir, stdout, stderr); code != 0 && code != 1 {
			return fail(fmt.Errorf("sello suite %s exited %d", name, code))
		}
		verdicts, err := conformance.ReadReport(filepath.Join(dir, "report.txt"))
		if err != nil {
			return fail(err)
		}
		for c, v := range verdicts {
			sello[c] = v
		}
	}

	rec, err := httprec.New(filepath.Join(rep.Dir, "http.jsonl"))
	if err != nil {
		return fail(err)
	}
	runErr := conformance.Run(ctx, rec, rep.Dir, stderr)
	if err := rec.Close(); err != nil && runErr == nil {
		runErr = err
	}
	if runErr != nil {
		return fail(runErr)
	}
	results, err := conformance.ReadExport(filepath.Join(rep.Dir, "suite"))
	if err != nil {
		return fail(err)
	}
	lines, code, recErr := conformance.Reconcile(results, sello)
	text := strings.Join(lines, "\n")
	if text != "" {
		text += "\n"
	}
	if err := os.WriteFile(filepath.Join(rep.Dir, "reconcile.txt"), []byte(text), 0o644); err != nil {
		return fail(err)
	}
	fmt.Fprint(stdout, text)
	if recErr != nil {
		return fail(recErr)
	}
	if err := rep.WriteMeta(code); err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	fmt.Fprintf(stdout, "sello: run in %s\n", rep.Dir)
	return code
}
