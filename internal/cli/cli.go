// Package cli dispatches the sello subcommands and maps their results to the
// exit codes of the contract: 0 ok, 1 violation or difference, 2 usage or
// internal error, 77 missing external dependency.
package cli

import (
	"context"
	"flag"
	"fmt"
	"io"

	"github.com/CesarManzoCode/sello/internal/stack"
)

const usage = `usage:
  sello up [--version vX]
  sello down
`

// Main runs one subcommand and returns its exit code.
func Main(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	ctx := context.Background()
	fl := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fl.SetOutput(stderr)
	switch args[0] {
	case "up":
		version := fl.String("version", stack.DefaultVersion, "supabase/auth tag")
		if fl.Parse(args[1:]) != nil || fl.NArg() != 0 {
			return 2
		}
		return done(stack.Up(ctx, *version, stderr), stdout, stderr, "up "+*version)
	case "down":
		if fl.Parse(args[1:]) != nil || fl.NArg() != 0 {
			return 2
		}
		return done(stack.Down(ctx, stderr), stdout, stderr, "down")
	default:
		fmt.Fprintf(stderr, "unknown command %q\n%s", args[0], usage)
		return 2
	}
}

func done(err error, stdout, stderr io.Writer, what string) int {
	if err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
	} else {
		fmt.Fprintf(stdout, "sello: %s ok\n", what)
	}
	return stack.ExitCode(err)
}
