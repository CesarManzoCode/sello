package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/CesarManzoCode/sello/internal/gen"
	"github.com/CesarManzoCode/sello/internal/k8s"
	"github.com/CesarManzoCode/sello/internal/report"
	"github.com/CesarManzoCode/sello/internal/stack"
)

// k8sCmd runs "sello k8s --seed S" (internal/k8s): refresh-race with seed S
// in kind and in Docker; the verdict of each run is its verdict.txt, the model
// and Postgres lines joined by "; ".
func k8sCmd(ctx context.Context, args []string, fl *flag.FlagSet, stdout, stderr io.Writer) int {
	out := fl.String("out", "", "run directory")
	seed := fl.Uint64("seed", 0, "seed of the program")
	if fl.Parse(args[1:]) != nil || fl.NArg() != 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	set := map[string]bool{}
	fl.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if !set["seed"] {
		fmt.Fprint(stderr, usage)
		return 2
	}
	prog, err := gen.Generate("refresh-race", *seed, gen.DefaultN)
	if err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	command := strings.Join(args, " ")
	rep, err := report.Open(command, "k8s", *out, stack.DefaultVersion, seed, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	race := func(ctx context.Context, dir string) (string, error) {
		code, _, d := runOnce(ctx, command, prog, stack.DefaultRTVersion, stack.DefaultVersion, dir, stdout, stderr)
		if code == 2 {
			return "", fmt.Errorf("refresh-race in %s did not reach a verdict", d)
		}
		v, err := os.ReadFile(filepath.Join(d, "verdict.txt"))
		if err != nil {
			return "", err
		}
		return strings.ReplaceAll(strings.TrimSpace(string(v)), "\n", "; "), nil
	}
	code, err := k8s.Run(ctx, rep.Dir, race, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "sello: k8s %s: %v\n", rep.Dir, err)
		code = stack.ExitCode(err)
	}
	if err := rep.WriteMeta(code); err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	fmt.Fprintf(stdout, "sello: run in %s\n", rep.Dir)
	return code
}
