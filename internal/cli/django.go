package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/CesarManzoCode/sello/internal/gen"
	"github.com/CesarManzoCode/sello/internal/history"
	"github.com/CesarManzoCode/sello/internal/httprec"
	"github.com/CesarManzoCode/sello/internal/oauthdrv"
	"github.com/CesarManzoCode/sello/internal/report"
	"github.com/CesarManzoCode/sello/internal/stack"
)

// The Django client (clients/django) and its image, relative to the
// repository root. The PKCE server joins the sello network as
// django.sello.test and publishes on 127.0.0.1 the port it listens on.
const (
	djangoDir        = "clients/django"
	djangoDockerfile = "deploy/django.Dockerfile"
	djangoImage      = "sello/django:dev"
	djangoContainer  = "sello-django"
	djangoURL        = "http://django.sello.test:53002"
	djangoAuthURL    = "http://auth.sello.test:9999"
)

// djangoScenarios are the C20 scenarios of sello client django, after pkce.
var djangoScenarios = []string{"logout-rotation", "reuse-revoked", "password-change"}

// djangoCmd runs "sello client django --seed S": the PKCE flow (a login and
// one code exchange of the OAuth server) and every scenario of
// djangoScenarios, each with the raw Go client in <out>/<scenario>/raw/ and
// with Django in <out>/<scenario>/django/, both judged by the same checker.
// It prints "<scenario> CRUDO <verdict> DJANGO <verdict>" and exits 0 only if
// every pair of verdicts is equal.
func djangoCmd(ctx context.Context, args []string, fl *flag.FlagSet, stdout, stderr io.Writer) int {
	out := fl.String("out", "", "run directory")
	seed := fl.Uint64("seed", 0, "seed of the program")
	if fl.Parse(args[2:]) != nil || fl.NArg() != 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	set := map[string]bool{}
	fl.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if !set["seed"] {
		fmt.Fprint(stderr, usage)
		return 2
	}
	for _, p := range []string{djangoDir, djangoDockerfile} {
		if _, err := os.Stat(p); err != nil {
			fmt.Fprintf(stderr, "sello: %v (run sello client django from the repository root)\n", err)
			return 2
		}
	}
	if err := stack.Up(ctx, stack.DefaultVersion, stack.DefaultRTVersion, stderr); err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return stack.ExitCode(err)
	}
	build := exec.CommandContext(ctx, "docker", "build", "-t", djangoImage, "-f", djangoDockerfile, djangoDir)
	build.Stdout, build.Stderr = stderr, stderr
	if err := build.Run(); err != nil {
		fmt.Fprintf(stderr, "sello: docker build %s: %v\n", djangoImage, err)
		return 2
	}
	command := strings.Join(args, " ")
	rep, err := report.Open(command, "client-django", *out, stack.DefaultVersion, seed, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	code := 0
	compare := func(name, raw, dj string, rc, dc int) {
		if rc == 2 || dc == 2 {
			code = 2
			if rc == 2 {
				raw = "ERROR"
			}
			if dc == 2 {
				dj = "ERROR"
			}
		} else if raw != dj && code == 0 {
			code = 1
		}
		fmt.Fprintf(stdout, "%s CRUDO %s DJANGO %s\n", name, raw, dj)
	}

	pkce, err := pkceProgram(*seed)
	if err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	dir := filepath.Join(rep.Dir, "pkce")
	var rawRecs, djRecs []history.Record
	rc, raw, _ := runWith(ctx, command, pkce, keepRecs(rawExec, &rawRecs), stack.DefaultRTVersion, stack.DefaultVersion, filepath.Join(dir, "raw"), stdout, stderr)
	dc, dj, _ := runWith(ctx, command, pkce, keepRecs(djangoPKCE(stderr), &djRecs), stack.DefaultRTVersion, stack.DefaultVersion, filepath.Join(dir, "django"), stdout, stderr)
	compare("pkce", pkceLine(raw, rawRecs), pkceLine(dj, djRecs), rc, dc)

	for _, name := range djangoScenarios {
		prog, err := gen.Generate(name, *seed, gen.DefaultN)
		if err != nil {
			fmt.Fprintf(stderr, "sello: %v\n", err)
			return 2
		}
		dir := filepath.Join(rep.Dir, name)
		rc, raw, _ := runOnce(ctx, command, prog, stack.DefaultRTVersion, stack.DefaultVersion, filepath.Join(dir, "raw"), stdout, stderr)
		dc, dj, _ := runWith(ctx, command, prog, djangoExec(stderr), stack.DefaultRTVersion, stack.DefaultVersion, filepath.Join(dir, "django"), stdout, stderr)
		compare(name, raw, dj, rc, dc)
	}
	if err := rep.WriteMeta(code); err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	fmt.Fprintf(stdout, "sello: runs in %s\n", rep.Dir)
	return code
}

// pkceProgram is the program of the pkce row: the victim login and the
// first code_exchange of code-double-exchange for seed, without noise.
func pkceProgram(seed uint64) (*gen.Program, error) {
	prog, err := gen.Generate("code-double-exchange", seed, gen.DefaultN)
	if err != nil {
		return nil, err
	}
	var login, exchange int
	for _, s := range prog.Steps() {
		switch {
		case s.Kind == "login" && login == 0:
			login = s.Op
		case s.Kind == "code_exchange" && exchange == 0:
			exchange = s.Op
		}
	}
	return prog.Keep([]int{login, exchange})
}

// keepRecs is exec that also keeps the records it returns in recs.
func keepRecs(exec execFunc, recs *[]history.Record) execFunc {
	return func(ctx context.Context, prog *gen.Program, dir string) ([]history.Record, error) {
		r, err := exec(ctx, prog, dir)
		*recs = r
		return r, err
	}
}

// pkceLine is the verdict of the pkce row: the model line, unless the model
// accepts the history but the code exchange did not succeed.
func pkceLine(line string, recs []history.Record) string {
	if line != "MODELO OK" {
		return line
	}
	for _, r := range recs {
		if r.Kind == "code_exchange" && !r.Result.OK {
			return fmt.Sprintf("CANJE FALLIDO status=%d error_code=%s", r.Result.Status, r.Result.ErrorCode)
		}
	}
	return line
}

// djangoPKCE runs the PKCE flow with the Django views: sello creates the
// user, signs in (the login op) and registers an OAuth client; the Django
// server, started with that client, redirects GET /start to /oauth/authorize;
// sello approves the consent through the API (oauthdrv.Approve) and delivers
// the redirect_url query to GET /callback, where Django redeems the code and
// appends the code_exchange line to history.jsonl and its exchange to
// http.jsonl.
func djangoPKCE(stderr io.Writer) execFunc {
	return func(ctx context.Context, prog *gen.Program, dir string) ([]history.Record, error) {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return nil, err
		}
		steps := prog.Steps()
		login, exchange := steps[0], steps[1]
		admin, err := stack.AdminToken()
		if err != nil {
			return nil, err
		}
		rec, err := httprec.New(filepath.Join(dir, "http.jsonl"))
		if err != nil {
			return nil, err
		}
		defer rec.Close()
		user, _ := json.Marshal(map[string]any{"email": prog.Victim.Email, "password": prog.Victim.Password, "email_confirm": true})
		resp, err := rec.Do(ctx, "c0", http.MethodPost, djangoAuthURL+"/admin/users",
			http.Header{"Content-Type": {"application/json"}, "Authorization": {"Bearer " + admin}}, user)
		if err != nil {
			return nil, err
		}
		if resp.Status != http.StatusOK {
			return nil, fmt.Errorf("POST /admin/users: status %d: %s", resp.Status, resp.Body)
		}
		creds, _ := json.Marshal(map[string]string{"email": prog.Victim.Email, "password": prog.Victim.Password})
		h := history.Record{Op: login.Op, Client: login.Client, Kind: login.Kind, Phase: login.Phase,
			Args: map[string]string{"email": prog.Victim.Email}, TInvoke: time.Now()}
		resp, err = rec.Do(ctx, login.Client, http.MethodPost, djangoAuthURL+"/token?grant_type=password",
			http.Header{"Content-Type": {"application/json"}}, creds)
		h.TComplete = time.Now()
		if err != nil {
			return nil, err
		}
		h.HTTP, h.Result = []int{resp.ID}, gen.Result(resp)
		var tokens struct {
			Access string `json:"access_token"`
		}
		if json.Unmarshal(resp.Body, &tokens) != nil || !h.Result.OK {
			return nil, fmt.Errorf("op %d (%s login): status %d: %s", login.Op, login.Client, resp.Status, resp.Body)
		}
		client, err := oauthdrv.Register(ctx, rec, "c0", admin)
		if err != nil {
			return nil, err
		}

		exec.CommandContext(ctx, "docker", "rm", "-f", djangoContainer).Run()
		run := exec.CommandContext(ctx, "docker", "run", "-d", "--rm", "--name", djangoContainer,
			"--network", "sello", "--network-alias", "django.sello.test", "-p", "127.0.0.1:53002:53002",
			"-u", strconv.Itoa(os.Getuid())+":"+strconv.Itoa(os.Getgid()), "-v", abs+":/sello",
			"-e", "AUTH_URL="+djangoAuthURL, "-e", "OAUTH_CLIENT_ID="+client.ID, "-e", "OAUTH_CLIENT_SECRET="+client.Secret,
			"-e", "OAUTH_REDIRECT_URI="+oauthdrv.RedirectURI, djangoImage)
		run.Stdout, run.Stderr = stderr, stderr
		if err := run.Run(); err != nil {
			return nil, fmt.Errorf("docker run %s: %w", djangoImage, err)
		}
		defer exec.Command("docker", "rm", "-f", djangoContainer).Run()
		c := stack.Client()
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		if err := djangoWait(ctx, c); err != nil {
			return nil, err
		}

		q := url.Values{"op": {strconv.Itoa(exchange.Op)}, "client": {exchange.Client}, "phase": {exchange.Phase}, "email": {prog.Victim.Email}}
		start, err := djangoGet(ctx, c, djangoURL+"/start?"+q.Encode(), "")
		if err != nil {
			return nil, err
		}
		if start.StatusCode != http.StatusFound {
			return nil, fmt.Errorf("GET /start: status %d", start.StatusCode)
		}
		cookie := nextjsCookie(start.Header.Values("Set-Cookie"))
		authz, err := rec.Do(ctx, "c0", http.MethodGet, start.Header.Get("Location"), nil, nil)
		if err != nil {
			return nil, err
		}
		redirect, err := oauthdrv.Approve(ctx, rec, "c0", tokens.Access, authz)
		if err != nil {
			return nil, err
		}
		ru, err := url.Parse(redirect)
		if err != nil {
			return nil, err
		}
		if err := history.Write(filepath.Join(dir, "history.jsonl"), []history.Record{h}); err != nil {
			return nil, err
		}
		if err := rec.Close(); err != nil {
			return nil, err
		}
		cb, err := djangoGet(ctx, c, djangoURL+"/callback?"+ru.RawQuery, cookie)
		if err != nil {
			return nil, err
		}
		if cb.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("GET /callback: status %d", cb.StatusCode)
		}
		return history.Read(filepath.Join(dir, "history.jsonl"))
	}
}

// djangoExec executes a program with the run_schedule command: it writes
// schedule.json in the run directory, runs the command in a container on the
// sello network with the directory mounted and reads the history.jsonl (and
// http.jsonl) that the command writes there.
func djangoExec(stderr io.Writer) execFunc {
	return func(ctx context.Context, prog *gen.Program, dir string) ([]history.Record, error) {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return nil, err
		}
		if err := writeSchedule(filepath.Join(dir, "schedule.json"), djangoAuthURL, prog); err != nil {
			return nil, err
		}
		cmd := exec.CommandContext(ctx, "docker", "run", "--rm", "--network", "sello",
			"-u", strconv.Itoa(os.Getuid())+":"+strconv.Itoa(os.Getgid()), "-v", abs+":/sello",
			djangoImage, "python", "manage.py", "run_schedule", "/sello/schedule.json", "/sello")
		cmd.Stdout, cmd.Stderr = stderr, stderr
		if err := cmd.Run(); err != nil {
			return nil, fmt.Errorf("run_schedule: %w", err)
		}
		return history.Read(filepath.Join(dir, "history.jsonl"))
	}
}

// djangoGet sends GET rawURL with cookie, if any, and reads the body.
func djangoGet(ctx context.Context, c *http.Client, rawURL, cookie string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	_, err = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp, err
}

// djangoWait waits up to 60 s until the Django server answers any HTTP
// response.
func djangoWait(ctx context.Context, c *http.Client) error {
	deadline := time.Now().Add(60 * time.Second)
	for {
		if _, err := djangoGet(ctx, c, djangoURL+"/callback", ""); err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s did not answer in 60s", djangoURL)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}
