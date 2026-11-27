package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os/exec"

	"github.com/CesarManzoCode/sello/internal/norms"
	"github.com/CesarManzoCode/sello/internal/trace"
)

// normsDir is where sources.json, clauses.json, applicability.json and the
// cache live, relative to the working directory (the repository root).
const normsDir = "norms"

// normsCmd runs "sello norms fetch" and "sello norms extract".
func normsCmd(ctx context.Context, args []string, fl *flag.FlagSet, stdout, stderr io.Writer) int {
	if len(args) < 2 || fl.Parse(args[2:]) != nil || fl.NArg() != 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[1] {
	case "fetch":
		if err := norms.Fetch(ctx, normsDir, stdout); err != nil {
			fmt.Fprintf(stderr, "sello: norms fetch: %v\n", err)
			return 2
		}
		return 0
	case "extract":
		cs, err := norms.Extract(ctx, normsDir)
		if errors.Is(err, exec.ErrNotFound) {
			fmt.Fprintf(stderr, "sello: norms extract: %v\n", err)
			return 77
		}
		if err == nil {
			err = norms.WriteClauses(normsDir, cs)
		}
		if err != nil {
			fmt.Fprintf(stderr, "sello: norms extract: %v\n", err)
			return 2
		}
		fmt.Fprintf(stdout, "sello: %d clauses in %s/clauses.json\n", len(cs), normsDir)
		return 0
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
}

// traceCmd runs "sello trace": exit 0 only if trace.Check finds nothing
// missing, uncited or unresolved.
func traceCmd(args []string, fl *flag.FlagSet, stdout, stderr io.Writer) int {
	if fl.Parse(args[1:]) != nil || fl.NArg() != 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	cs, err := norms.LoadClauses(normsDir)
	if err != nil {
		fmt.Fprintf(stderr, "sello: trace: %v\n", err)
		return 2
	}
	a, err := norms.LoadApplicability(normsDir)
	if err != nil {
		fmt.Fprintf(stderr, "sello: trace: %v\n", err)
		return 2
	}
	r := trace.Check(trace.Cases(), cs, a)
	r.Print(stdout, stderr)
	if !r.OK() {
		return 1
	}
	return 0
}
