package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/CesarManzoCode/sello/internal/gen"
	"github.com/CesarManzoCode/sello/internal/history"
	"github.com/CesarManzoCode/sello/internal/stack"
)

// The Next.js app (clients/nextjs) and its image, relative to the repository
// root. The container joins the sello network as app.sello.test and
// publishes on 127.0.0.1 the port it listens on.
const (
	nextjsDir        = "clients/nextjs"
	nextjsDockerfile = "deploy/nextjs.Dockerfile"
	nextjsImage      = "sello/nextjs:dev"
	nextjsContainer  = "sello-nextjs"
	nextjsURL        = "http://app.sello.test:53001"
)

// nextjsCmd runs "sello client nextjs --seed S": it builds and starts the
// app, signs in through its login route, sends gen.DefaultN concurrent
// requests to / (which go through the proxy and the server component) with
// the same cookie, keeps every raw Set-Cookie in cookies.txt and judges the
// history.jsonl that the app writes in the run directory. It exits 0 if the
// model sees no violation; line 2 of verdict.txt still compares Postgres.
func nextjsCmd(ctx context.Context, args []string, fl *flag.FlagSet, stdout, stderr io.Writer) int {
	out := fl.String("out", "", "run directory")
	seed := fl.Uint64("seed", 0, "seed of the user")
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
	for _, p := range []string{nextjsDir, nextjsDockerfile} {
		if _, err := os.Stat(p); err != nil {
			fmt.Fprintf(stderr, "sello: %v (run sello client nextjs from the repository root)\n", err)
			return 2
		}
	}
	if err := stack.Up(ctx, stack.DefaultVersion, stack.DefaultRTVersion, stderr); err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return stack.ExitCode(err)
	}
	build := exec.CommandContext(ctx, "docker", "build", "-t", nextjsImage, "-f", nextjsDockerfile, nextjsDir)
	build.Stdout, build.Stderr = stderr, stderr
	if err := build.Run(); err != nil {
		fmt.Fprintf(stderr, "sello: docker build %s: %v\n", nextjsImage, err)
		return 2
	}
	prog := &gen.Program{Scenario: "nextjs", Seed: *seed}
	code, line, dir := runWith(ctx, strings.Join(args, " "), prog, nextjsExec(stderr), stack.DefaultRTVersion, stack.DefaultVersion, *out, stdout, stderr)
	if code != 2 {
		fmt.Fprintln(stdout, line)
		if line == "MODELO OK" {
			code = 0
		} else {
			code = 1
		}
	}
	fmt.Fprintf(stdout, "sello: run in %s\n", dir)
	return code
}

// nextjsExec creates the seeded user, runs the app with dir mounted as its
// history volume, drives it and returns the history the app wrote.
func nextjsExec(stderr io.Writer) execFunc {
	return func(ctx context.Context, prog *gen.Program, dir string) ([]history.Record, error) {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return nil, err
		}
		r := rand.New(rand.NewPCG(prog.Seed, prog.Seed^0x5e110))
		email := fmt.Sprintf("nextjs-%016x@gen.sello.test", r.Uint64())
		password := fmt.Sprintf("p%016x", r.Uint64())
		admin, err := stack.AdminToken()
		if err != nil {
			return nil, err
		}
		anon, err := stack.AnonToken()
		if err != nil {
			return nil, err
		}
		c := stack.Client()
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		user, _ := json.Marshal(map[string]any{"email": email, "password": password, "email_confirm": true})
		if _, err := nextjsDo(ctx, c, http.MethodPost, "http://auth.sello.test:9999/admin/users", "Bearer "+admin, "", user); err != nil {
			return nil, err
		}

		exec.CommandContext(ctx, "docker", "rm", "-f", nextjsContainer).Run()
		run := exec.CommandContext(ctx, "docker", "run", "-d", "--rm", "--name", nextjsContainer,
			"--network", "sello", "--network-alias", "app.sello.test", "-p", "127.0.0.1:53001:53001",
			"-v", abs+":/sello", "-e", "SUPABASE_URL=http://auth.sello.test:9999", "-e", "SUPABASE_ANON_KEY="+anon, nextjsImage)
		run.Stdout, run.Stderr = stderr, stderr
		if err := run.Run(); err != nil {
			return nil, fmt.Errorf("docker run %s: %w", nextjsImage, err)
		}
		defer exec.Command("docker", "rm", "-f", nextjsContainer).Run()
		if err := nextjsWait(ctx, c); err != nil {
			return nil, err
		}

		var raw bytes.Buffer
		login, _ := json.Marshal(map[string]string{"email": email, "password": password})
		resp, err := nextjsDo(ctx, c, http.MethodPost, nextjsURL+"/login", "", "", login)
		if err != nil {
			return nil, err
		}
		nextjsRaw(&raw, "login", resp)
		cookie := nextjsCookie(resp.Header.Values("Set-Cookie"))
		if cookie == "" {
			return nil, fmt.Errorf("POST /login set no cookie")
		}

		resps := make([]*http.Response, gen.DefaultN)
		errs := make([]error, gen.DefaultN)
		var ready, done sync.WaitGroup
		start := make(chan struct{})
		for i := range resps {
			ready.Add(1)
			done.Add(1)
			go func() {
				defer done.Done()
				ready.Done()
				<-start
				resps[i], errs[i] = nextjsDo(ctx, c, http.MethodGet, nextjsURL+"/", "", cookie, nil)
			}()
		}
		ready.Wait()
		close(start)
		done.Wait()
		for i, resp := range resps {
			if errs[i] != nil {
				return nil, errs[i]
			}
			nextjsRaw(&raw, fmt.Sprintf("request-%d", i+1), resp)
		}
		if err := os.WriteFile(filepath.Join(dir, "cookies.txt"), raw.Bytes(), 0o644); err != nil {
			return nil, err
		}
		return history.Read(filepath.Join(dir, "history.jsonl"))
	}
}

// nextjsDo sends one request and fails unless the status is 200.
func nextjsDo(ctx context.Context, c *http.Client, method, url, auth, cookie string, body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s %s: status %d: %s", method, url, resp.StatusCode, data)
	}
	return resp, nil
}

// nextjsWait waits up to 60 s until the app answers any HTTP response.
func nextjsWait(ctx context.Context, c *http.Client) error {
	deadline := time.Now().Add(60 * time.Second)
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, nextjsURL+"/login", nil)
		if err != nil {
			return err
		}
		if resp, err := c.Do(req); err == nil {
			resp.Body.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s did not answer in 60s", nextjsURL)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// nextjsRaw appends to cookies.txt every Set-Cookie of resp as received,
// one per line after "<label> ".
func nextjsRaw(w *bytes.Buffer, label string, resp *http.Response) {
	for _, v := range resp.Header.Values("Set-Cookie") {
		fmt.Fprintf(w, "%s %s\n", label, v)
	}
}

// nextjsCookie is the Cookie header that sends back, in order, the cookies
// that setCookies set (those with a value).
func nextjsCookie(setCookies []string) string {
	var pairs []string
	for _, sc := range setCookies {
		pair, _, _ := strings.Cut(sc, ";")
		if name, value, ok := strings.Cut(pair, "="); ok && value != "" {
			pairs = append(pairs, strings.TrimSpace(name)+"="+value)
		}
	}
	return strings.Join(pairs, "; ")
}
