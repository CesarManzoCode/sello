package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/CesarManzoCode/sello/internal/migrate"
	"github.com/CesarManzoCode/sello/internal/report"
	"github.com/CesarManzoCode/sello/internal/stack"
)

// migrateCmd runs "sello migrate --from vA --to vB" (internal/migrate).
func migrateCmd(ctx context.Context, args []string, fl *flag.FlagSet, stdout, stderr io.Writer) int {
	out := fl.String("out", "", "run directory")
	from := fl.String("from", "", "supabase/auth tag before the migration")
	to := fl.String("to", "", "supabase/auth tag after the migration")
	if fl.Parse(args[1:]) != nil || fl.NArg() != 0 || *from == "" || *to == "" {
		fmt.Fprint(stderr, usage)
		return 2
	}
	rep, err := report.Open(strings.Join(args, " "), "migrate", *out, *from+".."+*to, nil, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	code, err := migrate.Run(ctx, *from, *to, rep.Dir, stdout, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "sello: migrate %s: %v\n", rep.Dir, err)
		code = stack.ExitCode(err)
	}
	if err := rep.WriteMeta(code); err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	fmt.Fprintf(stdout, "sello: run in %s\n", rep.Dir)
	return code
}
