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

// migrateCmd runs "sello migrate --from vA --to vB [--dbs M] [--traffic]"
// (internal/migrate): Run on the main bench, or RunDBs on M bases of
// deploy/compose-dbs.yaml when M > 1 or --traffic is given.
func migrateCmd(ctx context.Context, args []string, fl *flag.FlagSet, stdout, stderr io.Writer) int {
	out := fl.String("out", "", "run directory")
	from := fl.String("from", "", "supabase/auth tag before the migration")
	to := fl.String("to", "", "supabase/auth tag after the migration")
	dbs := fl.Int("dbs", 1, "number of Postgres bases (1 to 3)")
	traffic := fl.Bool("traffic", false, "keep logins, refreshes and logouts running during the migration")
	if fl.Parse(args[1:]) != nil || fl.NArg() != 0 || *from == "" || *to == "" || *dbs < 1 || *dbs > stack.MaxDBs {
		fmt.Fprint(stderr, usage)
		return 2
	}
	rep, err := report.Open(strings.Join(args, " "), "migrate", *out, *from+".."+*to, nil, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	var code int
	if *dbs == 1 && !*traffic {
		code, err = migrate.Run(ctx, *from, *to, rep.Dir, stdout, stderr)
	} else {
		code, err = migrate.RunDBs(ctx, *from, *to, *dbs, *traffic, rep.Dir, stdout, stderr)
	}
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
