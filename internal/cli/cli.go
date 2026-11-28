// Package cli dispatches the sello subcommands and maps their results to the
// exit codes of the contract: 0 ok, 1 violation or difference, 2 usage or
// internal error, 77 missing external dependency.
package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"path/filepath"

	"github.com/CesarManzoCode/sello/internal/httprec"
	"github.com/CesarManzoCode/sello/internal/report"
	"github.com/CesarManzoCode/sello/internal/stack"
	"github.com/CesarManzoCode/sello/internal/suites/authcode"
	"github.com/CesarManzoCode/sello/internal/suites/email"
	"github.com/CesarManzoCode/sello/internal/suites/idtoken"
	"github.com/CesarManzoCode/sello/internal/suites/jwt"
	"github.com/CesarManzoCode/sello/internal/suites/pkce"
	"github.com/CesarManzoCode/sello/internal/suites/redirect"
	"github.com/CesarManzoCode/sello/internal/suites/rp"
	"github.com/CesarManzoCode/sello/internal/suites/saml"
)

// suites are the protocol suites of sello suite <name>.
var suites = map[string]func(context.Context, *httprec.Recorder, *report.Run) error{
	"authcode":    authcode.Run,
	"email":       email.Run,
	"idtoken":     idtoken.Run,
	"jwt":         jwt.Run,
	"pkce":        pkce.Run,
	"redirect":    redirect.Run,
	"rp-oidc":     rp.Run,
	"saml":        saml.Run,
	"saml-replay": saml.RunReplay,
}

const usage = `usage:
  sello up [--version vX]
  sello down
  sello suite <authcode|email|idtoken|jwt|pkce|redirect|rp-oidc|saml|saml-replay> [--out DIR]
  sello run <scenario> --seed S [--n N] [--rt-version 1|2] [--version vX] [--out DIR]
  sello repeat <scenario> --seed S --k K [--n N] [--rt-version 1|2] [--version vX] [--out DIR]
  sello reduce <run-dir> --out <finding-dir>
  sello repro <finding-dir> --k K
  sello regress <ghsa-3529|ant-cgr7y3j8|ant-ct4zxp4z|ghsa-v36f> [--version vX] [--out DIR]
  sello norms fetch|extract
  sello trace
  sello conformance [--out DIR]
  sello metrics --seed S --inject R [--out DIR]
  sello migrate --from vA --to vB [--dbs M] [--traffic] [--out DIR]
  sello k8s --seed S [--out DIR]
  sello client ts --seed S [--out DIR]
  sello client nextjs --seed S [--out DIR]
  sello client django --seed S [--out DIR]
  sello all [--mem-limit B] [--offline] [--out DIR]
  sello rfc-check <file>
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
		return done(stack.Up(ctx, *version, stack.DefaultRTVersion, stderr), stdout, stderr, "up "+*version)
	case "down":
		if fl.Parse(args[1:]) != nil || fl.NArg() != 0 {
			return 2
		}
		return done(stack.Down(ctx, stderr), stdout, stderr, "down")
	case "suite":
		out := fl.String("out", "", "run directory")
		if len(args) < 2 || suites[args[1]] == nil || fl.Parse(args[2:]) != nil || fl.NArg() != 0 {
			fmt.Fprint(stderr, usage)
			return 2
		}
		return suite(ctx, args[1], *out, stdout, stderr)
	case "run", "repeat":
		return scenario(ctx, args, fl, stdout, stderr)
	case "reduce":
		return reduceRun(ctx, args, fl, stdout, stderr)
	case "repro":
		return repro(ctx, args, fl, stdout, stderr)
	case "regress":
		return regressCmd(ctx, args, fl, stdout, stderr)
	case "norms":
		return normsCmd(ctx, args, fl, stdout, stderr)
	case "trace":
		return traceCmd(args, fl, stdout, stderr)
	case "conformance":
		return conformanceCmd(ctx, args, fl, stdout, stderr)
	case "metrics":
		return metricsCmd(ctx, args, fl, stdout, stderr)
	case "migrate":
		return migrateCmd(ctx, args, fl, stdout, stderr)
	case "client":
		return clientCmd(ctx, args, fl, stdout, stderr)
	case "k8s":
		return k8sCmd(ctx, args, fl, stdout, stderr)
	case "all":
		return allCmd(ctx, args, fl, stdout, stderr)
	case "rfc-check":
		return rfcCheckCmd(args, fl, stdout, stderr)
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

func suite(ctx context.Context, name, out string, stdout, stderr io.Writer) int {
	if err := stack.Up(ctx, stack.DefaultVersion, stack.DefaultRTVersion, stderr); err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return stack.ExitCode(err)
	}
	rep, err := report.Open("suite "+name, "suite-"+name, out, stack.DefaultVersion, nil, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	rec, err := httprec.New(filepath.Join(rep.Dir, "http.jsonl"))
	if err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	runErr := suites[name](ctx, rec, rep)
	code := rep.Code()
	if runErr != nil {
		fmt.Fprintf(stderr, "sello: suite %s: %v\n", name, runErr)
		code = 2
	}
	if err := rec.Close(); err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		code = 2
	}
	if err := rep.Close(code); err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	fmt.Fprintf(stdout, "sello: run in %s\n", rep.Dir)
	return code
}
