package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/CesarManzoCode/sello/internal/full"
	"github.com/CesarManzoCode/sello/internal/report"
	"github.com/CesarManzoCode/sello/internal/stack"
)

// allCmd runs "sello all [--mem-limit B] [--offline]" (internal/full): every
// step with this same binary, the memory samples and, offline, the nftables
// table. An interrupt cancels the run so the table is still deleted.
func allCmd(ctx context.Context, args []string, fl *flag.FlagSet, stdout, stderr io.Writer) int {
	out := fl.String("out", "", "run directory")
	limit := fl.Int64("mem-limit", full.DefaultMemLimit, "memory peak allowed, in bytes")
	offline := fl.Bool("offline", false, "drop outgoing traffic outside loopback and the project networks")
	if fl.Parse(args[1:]) != nil || fl.NArg() != 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	rep, err := report.Open(strings.Join(args, " "), "all", *out, stack.DefaultVersion, nil, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	code, err := full.Run(ctx, rep.Dir, exe, *limit, *offline, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "sello: all %s: %v\n", rep.Dir, err)
		code = stack.ExitCode(err)
	}
	if err := rep.WriteMeta(code); err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	if data, err := os.ReadFile(filepath.Join(rep.Dir, "report.txt")); err == nil {
		fmt.Fprint(stdout, string(data))
	}
	fmt.Fprintf(stdout, "sello: run in %s\n", rep.Dir)
	return code
}
