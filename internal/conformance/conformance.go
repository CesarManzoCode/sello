// Package conformance runs the Basic OP plan of the OpenID Foundation
// Conformance Suite against the supabase/auth OAuth/OIDC server of the bench
// and reconciles its per-module results with the sello cases that ask the same
// question (contract §2: the comparison is "comparable"; nothing is concluded
// outside the pairs).
//
// Pinned upstream: release-v5.3.5, commit 246b2c14b8562012b02d0ac462d667fe49e1a937
// (vault/RESEARCH.md §4 and §21).
package conformance

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/CesarManzoCode/sello/internal/httprec"
	"github.com/CesarManzoCode/sello/internal/report"
	"github.com/CesarManzoCode/sello/internal/stack"
)

const (
	commit   = "246b2c14b8562012b02d0ac462d667fe49e1a937"
	imageTag = "release-v5.3.5"
	project  = "sello-conformance"
	authURL  = "http://auth.sello.test:9999"

	// Plan is the plan and variants the suite runs (contract §13, decision 9).
	Plan = "oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]"
	// Alias fixes the suite's redirect URI to {BASEURL}test/a/<alias>/callback,
	// which the static clients register.
	Alias = "sello"
	// Callback is the redirect URI of the static clients.
	Callback = "https://localhost.emobix.co.uk:8443/test/a/" + Alias + "/callback"
	// suiteURL is the suite as the runner container reaches it on the sello network.
	suiteURL = "https://localhost.emobix.co.uk:8443/"

	// Email and Password are the test user the browser signs in with.
	Email    = "conformance@conformance.sello.test"
	Password = "Conformance-password-1"

	// runnerImage is python:3.14.10-slim with httpx 0.29.0 and pyparsing
	// 3.3.3 installed, built once by runnerBuild so that a run, also under
	// sello all --offline, needs no package index.
	runnerImage = "sello/conformance-runner:httpx-0.29.0-pyparsing-3.3.3"
)

// runnerDockerfile is the Dockerfile of runnerImage, sent on stdin with no
// build context.
const runnerDockerfile = `FROM python:3.14.10-slim
RUN pip install --no-cache-dir httpx==0.29.0 pyparsing==3.3.3
`

// scripts are the files of scripts/ that run-test-plan.py needs, with their
// sha256 at the pinned commit.
var scripts = map[string]string{
	"run-test-plan.py":    "30bffed4f9796701eeb0d78a853010a9fdc16aad7e10a054a14f12bf19b4ef25",
	"conformance.py":      "660214cc6ca9b3c09297f61908a575db7b1552e8f44eecd5740d1c27fa2cfca8",
	"test_plan_parser.py": "2b00870b2dc46f1d44d047c715c0ef6978f24ece97a4a9d3b48ceeea8d01830f",
}

// Pairs maps a suite module to the sello case that asks the same question.
// Modules without a pair are ignored.
var Pairs = map[string]string{
	// a code redeemed a second time is rejected
	"oidcc-codereuse": "authcode.codigo-un-solo-uso",
	// an unregistered redirect_uri gets an error and no redirect
	"oidcc-ensure-registered-redirect-uri": "authcode.redirect-uri-no-registrada",
	// an authorization request without response_type gets an error
	"oidcc-response-type-missing": "authcode.response-type-ausente",
}

// suiteVerdict is the sello verdict a module result stands for; results
// absent here (REVIEW, SKIPPED, UNKNOWN) give no comparable verdict.
var suiteVerdict = map[string]string{
	"PASSED":  report.Pass,
	"WARNING": report.Pass,
	"FAILED":  report.Fail,
}

// Client is a static client of the plan.
type Client struct {
	ID     string `json:"client_id"`
	Secret string `json:"client_secret"`
}

// Run starts the suite, prepares the bench (clients and user), runs the plan
// in the runner container and leaves the raw per-module results in
// out/suite/. rec records the requests to supabase/auth.
func Run(ctx context.Context, rec *httprec.Recorder, out string, log io.Writer) error {
	dir, err := stack.Dir()
	if err != nil {
		return err
	}
	// --force-recreate: a stopped container keeps the id of the sello network it
	// joined, and fails to start once sello down has recreated that network.
	if err := docker(ctx, log, []string{"IMAGE_TAG=" + imageTag}, "compose", "-p", project,
		"-f", filepath.Join(dir, "deploy", "conformance", "docker-compose-prebuilt.yml"), "up", "-d", "--force-recreate"); err != nil {
		return err
	}
	if err := stack.Reset(ctx); err != nil {
		return err
	}
	admin, err := stack.AdminToken()
	if err != nil {
		return err
	}
	var clients [2]Client
	for i := range clients {
		if clients[i], err = register(ctx, rec, admin, fmt.Sprintf("sello-conformance-%d", i+1)); err != nil {
			return err
		}
	}
	if err := createUser(ctx, rec, admin); err != nil {
		return err
	}
	cfg, err := Config(clients)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "config.json"), cfg, 0o644); err != nil {
		return err
	}
	cache, err := fetchScripts(ctx)
	if err != nil {
		return err
	}
	export := filepath.Join(out, "suite")
	if err := os.MkdirAll(export, 0o755); err != nil {
		return err
	}
	if err := runnerBuild(ctx, log); err != nil {
		return err
	}
	if err := runPlan(ctx, cache, out, export); err != nil {
		return err
	}
	return unzipExports(export)
}

// Config is the plan configuration: discovery URL, the two static clients,
// the alias and the browser automation that fills the consent screen of the
// fixtures (format of .gitlab-ci/local-provider-oidcc-conformance-config.json
// at the pinned commit).
func Config(clients [2]Client) ([]byte, error) {
	type task struct {
		Task     string  `json:"task"`
		Optional bool    `json:"optional,omitempty"`
		Match    string  `json:"match"`
		Commands [][]any `json:"commands"`
	}
	type browser struct {
		Comment string `json:"comment,omitempty"`
		Match   string `json:"match"`
		Tasks   []task `json:"tasks"`
	}
	authorize := authURL + "/oauth/authorize*"
	login := []browser{{
		Match: authorize,
		Tasks: []task{
			{Task: "Login and consent", Optional: true, Match: "http://consent.sello.test:53000/oauth/consent*", Commands: [][]any{
				{"text", "name", "email", Email},
				{"text", "name", "password", Password},
				{"click", "class", "submit"},
			}},
			{Task: "Verify Complete", Match: "*/test/*/callback*", Commands: [][]any{
				{"wait", "id", "submission_complete", 10},
			}},
		},
	}}
	// supabase/auth answers an unregistered redirect_uri with a 400 JSON body
	// "invalid redirect_uri" and no redirect (authorize.go of v2.199.0).
	errorPage := []browser{{
		Comment: "expect an immediate error page",
		Match:   authorize,
		Tasks: []task{{Task: "Expect redirect uri error page", Match: authorize, Commands: [][]any{
			{"wait", "xpath", "//*", 10, "invalid redirect_uri", "update-image-placeholder"},
		}}},
	}}
	return json.MarshalIndent(map[string]any{
		"alias":       Alias,
		"description": "sello: supabase/auth " + stack.DefaultVersion,
		"server":      map[string]string{"discoveryUrl": authURL + "/.well-known/openid-configuration"},
		"client":      clients[0],
		"client2":     clients[1],
		"browser":     login,
		"override": map[string]any{
			"oidcc-ensure-registered-redirect-uri": map[string]any{"browser": errorPage},
		},
	}, "", "  ")
}

// register creates a static client with POST /admin/oauth/clients (201).
func register(ctx context.Context, rec *httprec.Recorder, admin, name string) (Client, error) {
	body, _ := json.Marshal(map[string]any{"redirect_uris": []string{Callback}, "client_name": name,
		"token_endpoint_auth_method": "client_secret_basic"})
	h := http.Header{"Content-Type": {"application/json"}, "Authorization": {"Bearer " + admin}}
	resp, err := rec.Do(ctx, "conformance", http.MethodPost, authURL+"/admin/oauth/clients", h, body)
	if err != nil {
		return Client{}, err
	}
	var c Client
	if resp.Status != http.StatusCreated || json.Unmarshal(resp.Body, &c) != nil || c.Secret == "" {
		return Client{}, fmt.Errorf("POST /admin/oauth/clients: status %d: %s", resp.Status, resp.Body)
	}
	return c, nil
}

// createUser creates the confirmed test user with POST /admin/users.
func createUser(ctx context.Context, rec *httprec.Recorder, admin string) error {
	body, _ := json.Marshal(map[string]any{"email": Email, "password": Password, "email_confirm": true})
	h := http.Header{"Content-Type": {"application/json"}, "Authorization": {"Bearer " + admin}}
	resp, err := rec.Do(ctx, "conformance", http.MethodPost, authURL+"/admin/users", h, body)
	if err != nil {
		return err
	}
	if resp.Status != http.StatusOK {
		return fmt.Errorf("POST /admin/users: status %d: %s", resp.Status, resp.Body)
	}
	return nil
}

// fetchScripts downloads the scripts of the pinned commit, checked by sha256,
// to <UserCacheDir>/sello/conformance-<commit>/scripts/ unless cached, with
// the certs-keys/ directory run-test-plan.py lists at start.
func fetchScripts(ctx context.Context) (string, error) {
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(cache, "sello", "conformance-"+commit[:12], "scripts")
	if err := os.MkdirAll(filepath.Join(dir, "certs-keys"), 0o755); err != nil {
		return "", err
	}
	for name, want := range scripts {
		path := filepath.Join(dir, name)
		if data, err := os.ReadFile(path); err == nil && digest(data) == want {
			continue
		}
		u := "https://gitlab.com/openid/conformance-suite/-/raw/" + commit + "/scripts/" + name
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return "", err
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return "", err
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return "", err
		}
		if resp.StatusCode != http.StatusOK || digest(data) != want {
			return "", fmt.Errorf("%s: status %d, sha256 %s, want %s", u, resp.StatusCode, digest(data), want)
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			return "", err
		}
	}
	return dir, nil
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// runPlan runs run-test-plan.py in the runner container on the sello network
// with httpx 0.29.0 and pyparsing 3.3.3, exporting to export. Its output goes
// to out/run-test-plan.log. The script exits 1 on unexpected failures of the
// plan, which are results, so only a missing export is an error.
//
// The script aborts the run without exporting after
// CONFORMANCE_MAX_CONSECUTIVE_FAILURES (default 3) modules in a row end
// INTERRUPTED, taking it for a dead server. Here they end INTERRUPTED because
// the plan sends no PKCE and /oauth/authorize requires it (LIMITATIONS.md),
// so the limit is set above the size of the plan and every module runs.
func runPlan(ctx context.Context, scriptsDir, out, export string) error {
	logf, err := os.Create(filepath.Join(out, "run-test-plan.log"))
	if err != nil {
		return err
	}
	defer logf.Close()
	cfgDir, err := filepath.Abs(out)
	if err != nil {
		return err
	}
	exportDir, err := filepath.Abs(export)
	if err != nil {
		return err
	}
	err = docker(ctx, logf, nil, "run", "--rm", "--network", "sello",
		"--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
		"-e", "HOME=/tmp", "-e", "CONFORMANCE_SERVER="+suiteURL, "-e", "CONFORMANCE_DEV_MODE=1",
		"-e", "CONFORMANCE_MAX_CONSECUTIVE_FAILURES=1000",
		"-v", scriptsDir+":/scripts:ro", "-v", cfgDir+":/config:ro", "-v", exportDir+":/export",
		runnerImage, "python", "/scripts/run-test-plan.py", "--export-dir", "/export", Plan, "/config/config.json")
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return err
	}
	zips, _ := filepath.Glob(filepath.Join(export, "*.zip"))
	if len(zips) == 0 {
		return fmt.Errorf("run-test-plan.py exported nothing to %s (%v); see run-test-plan.log", export, err)
	}
	return nil
}

// runnerBuild builds runnerImage if it does not exist.
func runnerBuild(ctx context.Context, log io.Writer) error {
	if exec.CommandContext(ctx, "docker", "image", "inspect", runnerImage).Run() == nil {
		return nil
	}
	cmd := exec.CommandContext(ctx, "docker", "build", "-t", runnerImage, "-")
	cmd.Stdin = strings.NewReader(runnerDockerfile)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("docker build %s: %w", runnerImage, err)
	}
	return nil
}

// unzipExports extracts each exported zip (test-log-<module>-<id>.json and
// .sig, LogApi.exportLogsOfPlan) next to it.
func unzipExports(export string) error {
	zips, err := filepath.Glob(filepath.Join(export, "*.zip"))
	if err != nil {
		return err
	}
	for _, z := range zips {
		r, err := zip.OpenReader(z)
		if err != nil {
			return err
		}
		for _, f := range r.File {
			if err := extractFile(f, filepath.Join(export, filepath.Base(f.Name))); err != nil {
				r.Close()
				return err
			}
		}
		r.Close()
	}
	return nil
}

func extractFile(f *zip.File, path string) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	w, err := os.Create(path)
	if err != nil {
		return err
	}
	if _, err := io.Copy(w, rc); err != nil {
		w.Close()
		return err
	}
	return w.Close()
}

// ReadExport reads the result of each module from the test-log-*.json files
// of dir: testInfo.testName and testInfo.result (TestModule.Result).
func ReadExport(dir string) (map[string]string, error) {
	files, err := filepath.Glob(filepath.Join(dir, "test-log-*.json"))
	if err != nil {
		return nil, err
	}
	results := map[string]string{}
	for _, p := range files {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		var e struct {
			TestInfo struct {
				TestName string `json:"testName"`
				Result   string `json:"result"`
			} `json:"testInfo"`
		}
		if err := json.Unmarshal(data, &e); err != nil || e.TestInfo.TestName == "" {
			return nil, fmt.Errorf("%s: no testInfo.testName (%v)", p, err)
		}
		results[e.TestInfo.TestName] = e.TestInfo.Result
	}
	return results, nil
}

// ReadReport reads the verdict of each case from a sello report.txt.
func ReadReport(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	verdicts := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && (f[0] == report.Pass || f[0] == report.Fail || f[0] == report.NotApp) {
			verdicts[f[1]] = f[0]
		}
	}
	return verdicts, nil
}

// Reconcile compares each paired module with its sello case and returns the
// lines of reconcile.txt, sorted by module, and the exit code: 1 if any pair
// differs, else 0. Pairs where either side has no comparable verdict are
// written as NO-COMPARABLE and do not count; zero common cases is an error.
func Reconcile(suite, sello map[string]string) ([]string, int, error) {
	modules := make([]string, 0, len(Pairs))
	for m := range Pairs {
		modules = append(modules, m)
	}
	sort.Strings(modules)
	var lines []string
	common, code := 0, 0
	for _, m := range modules {
		c := Pairs[m]
		got, ran := suite[m]
		want, ok := sello[c]
		if !ran || !ok {
			continue
		}
		v, comparable := suiteVerdict[got]
		switch {
		case !comparable || want == report.NotApp:
			lines = append(lines, fmt.Sprintf("NO-COMPARABLE %s %s suite=%s sello=%s", m, c, got, want))
		case v == want:
			common++
			lines = append(lines, fmt.Sprintf("COINCIDE %s %s", m, c))
		default:
			common++
			code = 1
			lines = append(lines, fmt.Sprintf("DIFIERE %s %s suite=%s sello=%s", m, c, got, want))
		}
	}
	if common == 0 {
		return lines, 2, errors.New("no common case between the suite and sello")
	}
	return lines, code, nil
}

// docker runs docker with args and extra environment, output to log.
func docker(ctx context.Context, log io.Writer, env []string, args ...string) error {
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("docker %s: %w", args[0], err)
	}
	return nil
}
