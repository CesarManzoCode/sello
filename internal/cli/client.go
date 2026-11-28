package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/CesarManzoCode/sello/internal/gen"
	"github.com/CesarManzoCode/sello/internal/history"
	"github.com/CesarManzoCode/sello/internal/report"
	"github.com/CesarManzoCode/sello/internal/stack"
)

// tsScenarios are the scenarios of sello client ts (C14 and C20).
var tsScenarios = []string{"refresh-race", "logout-rotation", "reuse-revoked", "password-change"}

// harnessPath is the supabase-js harness, relative to the repository root.
const harnessPath = "clients/ts/harness.ts"

// harnessURL is auth as the harness reaches it: Node does not resolve
// *.sello.test, and the bench publishes the same port on 127.0.0.1.
const harnessURL = "http://127.0.0.1:9999"

// clientCmd runs "sello client ts --seed S": every scenario of tsScenarios
// with the raw Go client in <out>/<scenario>/raw/ and with the supabase-js
// harness in <out>/<scenario>/ts/, both judged by the same checker. It
// prints "<scenario> CRUDO <verdict> TS <verdict>" and exits 0 only if every
// pair of model verdicts is equal.
func clientCmd(ctx context.Context, args []string, fl *flag.FlagSet, stdout, stderr io.Writer) int {
	if len(args) >= 2 && args[1] == "nextjs" {
		return nextjsCmd(ctx, args, fl, stdout, stderr)
	}
	if len(args) >= 2 && args[1] == "django" {
		return djangoCmd(ctx, args, fl, stdout, stderr)
	}
	out := fl.String("out", "", "run directory")
	seed := fl.Uint64("seed", 0, "seed of the program")
	if len(args) < 2 || args[1] != "ts" || fl.Parse(args[2:]) != nil || fl.NArg() != 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	set := map[string]bool{}
	fl.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if !set["seed"] {
		fmt.Fprint(stderr, usage)
		return 2
	}
	if _, err := exec.LookPath("node"); err != nil {
		fmt.Fprintf(stderr, "sello: %v: node: %v\n", stack.ErrMissing, err)
		return 77
	}
	harness, err := filepath.Abs(harnessPath)
	if err == nil {
		_, err = os.Stat(harness)
	}
	if err != nil {
		fmt.Fprintf(stderr, "sello: %v (run sello client ts from the repository root)\n", err)
		return 2
	}
	if err := stack.Up(ctx, stack.DefaultVersion, stack.DefaultRTVersion, stderr); err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return stack.ExitCode(err)
	}
	command := strings.Join(args, " ")
	rep, err := report.Open(command, "client-ts", *out, stack.DefaultVersion, seed, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	ts := tsExec(harness, stderr)
	code := 0
	for _, name := range tsScenarios {
		prog, err := gen.Generate(name, *seed, gen.DefaultN)
		if err != nil {
			fmt.Fprintf(stderr, "sello: %v\n", err)
			return 2
		}
		dir := filepath.Join(rep.Dir, name)
		rc, raw, _ := runOnce(ctx, command, prog, stack.DefaultRTVersion, stack.DefaultVersion, filepath.Join(dir, "raw"), stdout, stderr)
		tc, tsLine, _ := runWith(ctx, command, prog, ts, stack.DefaultRTVersion, stack.DefaultVersion, filepath.Join(dir, "ts"), stdout, stderr)
		if rc == 2 || tc == 2 {
			code = 2
			if rc == 2 {
				raw = "ERROR"
			}
			if tc == 2 {
				tsLine = "ERROR"
			}
		} else if raw != tsLine && code == 0 {
			code = 1
		}
		fmt.Fprintf(stdout, "%s CRUDO %s TS %s\n", name, raw, tsLine)
	}
	if err := rep.WriteMeta(code); err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	fmt.Fprintf(stdout, "sello: runs in %s\n", rep.Dir)
	return code
}

// tsExec executes a program with the harness: it writes schedule.json in
// the run directory, runs node on it and reads the history.jsonl (and
// http.jsonl) that the harness writes there.
func tsExec(harness string, stderr io.Writer) execFunc {
	return func(ctx context.Context, prog *gen.Program, dir string) ([]history.Record, error) {
		path := filepath.Join(dir, "schedule.json")
		if err := writeSchedule(path, harnessURL, prog); err != nil {
			return nil, err
		}
		cmd := exec.CommandContext(ctx, "node", harness, path, dir)
		cmd.Stdout, cmd.Stderr = stderr, stderr
		if err := cmd.Run(); err != nil {
			return nil, fmt.Errorf("harness: %w", err)
		}
		return history.Read(filepath.Join(dir, "history.jsonl"))
	}
}

// schedule is schedule.json, the program as the harness executes it. Steps
// keep the meaning of gen.Step.
type schedule struct {
	URL         string          `json:"url"`
	AnonKey     string          `json:"anon_key"`
	AdminKey    string          `json:"admin_key"`
	Victim      scheduleUser    `json:"victim"`
	Noise       scheduleUser    `json:"noise"`
	NewPassword string          `json:"new_password"`
	Groups      []scheduleGroup `json:"groups"`
}

type scheduleUser struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type scheduleGroup struct {
	WaitMS int64          `json:"wait_ms"`
	Steps  []scheduleStep `json:"steps"`
}

type scheduleStep struct {
	Op       int         `json:"op"`
	Client   string      `json:"client"`
	Kind     string      `json:"kind"`
	Phase    string      `json:"phase"`
	OffsetMS int         `json:"offset_ms"`
	Token    scheduleRef `json:"token"`
	Session  int         `json:"session"`
	Scope    string      `json:"scope"`
	NoiseOp  string      `json:"noise_op"`
}

type scheduleRef struct {
	Op       int  `json:"op"`
	Returned bool `json:"returned"`
}

// writeSchedule writes schedule.json for prog with auth at url.
func writeSchedule(path, url string, prog *gen.Program) error {
	anon, err := stack.AnonToken()
	if err != nil {
		return err
	}
	admin, err := stack.AdminToken()
	if err != nil {
		return err
	}
	s := schedule{
		URL: url, AnonKey: anon, AdminKey: admin,
		Victim:      scheduleUser{prog.Victim.Email, prog.Victim.Password},
		Noise:       scheduleUser{prog.Noise.Email, prog.Noise.Password},
		NewPassword: prog.NewPassword,
	}
	for _, g := range prog.Groups {
		sg := scheduleGroup{WaitMS: g.Wait.Milliseconds(), Steps: []scheduleStep{}}
		for _, st := range g.Steps {
			sg.Steps = append(sg.Steps, scheduleStep{Op: st.Op, Client: st.Client, Kind: st.Kind, Phase: st.Phase, OffsetMS: st.OffsetMS,
				Token: scheduleRef{st.Token.Op, st.Token.Returned}, Session: st.Session, Scope: st.Scope, NoiseOp: st.NoiseOp})
		}
		s.Groups = append(s.Groups, sg)
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}
