package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/CesarManzoCode/sello/internal/regress"
	"github.com/CesarManzoCode/sello/internal/report"
	"github.com/CesarManzoCode/sello/internal/stack"
)

// regressCmd runs "sello regress <id> [--version vX]". Without --version it
// observes the vulnerable and the fixed version and exits 0 only if the first
// is VULNERABLE and the second CORREGIDO; with --version it observes that one
// and exits 1 if it is VULNERABLE.
func regressCmd(ctx context.Context, args []string, fl *flag.FlagSet, stdout, stderr io.Writer) int {
	out := fl.String("out", "", "run directory")
	version := fl.String("version", "", "supabase/auth tag")
	if len(args) < 2 || fl.Parse(args[2:]) != nil || fl.NArg() != 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	a, ok := regress.Advisories[args[1]]
	if !ok {
		fmt.Fprintf(stderr, "unknown advisory %q\n%s", args[1], usage)
		return 2
	}
	versions := []string{a.Vulnerable, a.Fixed}
	if *version != "" {
		versions = []string{*version}
	}
	rep, err := report.Open(strings.Join(args, " "), "regress", *out, strings.Join(versions, ","), nil, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	code := 0
	var lines []string
	for i, v := range versions {
		vulnerable, evidence, err := a.Observe(ctx, v, filepath.Join(rep.Dir, v), stderr)
		if err != nil {
			fmt.Fprintf(stderr, "sello: regress %s %s: %v\n", args[1], v, err)
			code = stack.ExitCode(err)
			break
		}
		word := "CORREGIDO"
		if vulnerable {
			word = "VULNERABLE"
		}
		line := strings.Join(strings.Fields(v+" "+word+" "+evidence), " ")
		lines = append(lines, line)
		fmt.Fprintln(stdout, line)
		if (*version != "" && vulnerable) || (*version == "" && vulnerable != (i == 0)) {
			code = 1
		}
	}
	text := strings.Join(lines, "\n")
	if text != "" {
		text += "\n"
	}
	if err := os.WriteFile(filepath.Join(rep.Dir, "report.txt"), []byte(text), 0o644); err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	if err := rep.WriteMeta(code); err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	fmt.Fprintf(stdout, "sello: run in %s\n", rep.Dir)
	return code
}
