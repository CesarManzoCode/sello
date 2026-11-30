// Package stack brings the local bench up and down with Docker Compose.
package stack

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/CesarManzoCode/sello"
)

// DefaultVersion is the supabase/auth tag of the bench.
const DefaultVersion = "v2.199.0"

// DefaultRTVersion is the refresh token algorithm of the bench (1 or 2).
const DefaultRTVersion = 1

const (
	project       = "sello"
	healthURL     = "http://auth.sello.test:9999/health"
	healthTimeout = 3 * time.Minute
)

// ErrMissing reports an absent external dependency (Docker or Compose).
var ErrMissing = errors.New("missing external dependency")

// lookPath is replaced in tests.
var lookPath = exec.LookPath

// ExitCode maps an Up or Down error to the exit codes of the contract.
func ExitCode(err error) int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, ErrMissing):
		return 77
	default:
		return 2
	}
}

// Env returns the variables that compose.yaml interpolates.
func Env(version, hash string, rt int) []string {
	if version == "" {
		version = DefaultVersion
	}
	return []string{"SELLO_AUTH_TAG=" + version, "SELLO_FIXTURES_TAG=" + hash, fmt.Sprintf("SELLO_RT_VERSION=%d", rt)}
}

// Client resolves every *.sello.test name to 127.0.0.1 and trusts the OIDC
// fixtures TLS certificate (deploy/keys/idp-oidc-tls.crt), which idp.sello.test
// serves over HTTPS.
func Client() *http.Client {
	var d net.Dialer
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return d.DialContext(ctx, network, dialAddr(addr))
			},
			TLSClientConfig: &tls.Config{RootCAs: idpRootCAs()},
		},
	}
}

var idpRoots struct {
	sync.Once
	pool *x509.CertPool
}

// idpRootCAs is the system pool plus the OIDC fixtures certificate.
func idpRootCAs() *x509.CertPool {
	idpRoots.Do(func() {
		pool, _ := x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
		if data, err := sello.Files.ReadFile("deploy/keys/idp-oidc-tls.crt"); err == nil {
			pool.AppendCertsFromPEM(data)
		}
		idpRoots.pool = pool
	})
	return idpRoots.pool
}

func dialAddr(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err == nil && strings.HasSuffix(host, ".sello.test") {
		return net.JoinHostPort("127.0.0.1", port)
	}
	return addr
}

type bench struct {
	dir, hash, version string
	rt                 int
	log                io.Writer
	project, file      string // Compose project and file under deploy/
}

// Up starts the bench with the given supabase/auth tag ("" for the default)
// and refresh token algorithm rt unless it already answers /health with that
// tag and runs the fixtures image of the current embedded files (so a change
// in deploy/ recreates it), and waits for /health 200. If only rt differs, it
// recreates auth alone.
func Up(ctx context.Context, version string, rt int, log io.Writer) error {
	b, err := open(version, rt, log)
	if err != nil {
		return err
	}
	if b.healthy(ctx, healthURL) && b.check(ctx, "auth", "{{.Image}}", "supabase/auth:"+b.version) == nil &&
		b.check(ctx, "fixtures", "{{.Image}}", "sello/fixtures:"+b.hash) == nil {
		if b.check(ctx, "auth", rtLabel, fmt.Sprint(b.rt)) == nil {
			return nil
		}
		if err := b.compose(ctx, "up", "-d", "--no-deps", "--force-recreate", "auth"); err != nil {
			return err
		}
	} else {
		if err := b.buildFixtures(ctx); err != nil {
			return err
		}
		if err := b.compose(ctx, "up", "-d", "--force-recreate"); err != nil {
			return err
		}
	}
	return b.wait(ctx)
}

// Switch stops auth and starts the given tag on the same Postgres, which
// keeps its data; auth applies its pending migrations when it starts (the root
// command runs migrate and then serve, cmd/root_cmd.go of v2.184.0 and
// v2.199.0). It waits for /health 200.
func Switch(ctx context.Context, version string, rt int, log io.Writer) error {
	b, err := open(version, rt, log)
	if err != nil {
		return err
	}
	if err := b.compose(ctx, "stop", "auth"); err != nil {
		return err
	}
	if err := b.compose(ctx, "up", "-d", "--no-deps", "--force-recreate", "auth"); err != nil {
		return err
	}
	return b.wait(ctx)
}

// wait waits for /health 200 and checks the tag and rt of the auth container.
func (b *bench) wait(ctx context.Context) error {
	deadline := time.Now().Add(healthTimeout)
	for !b.healthy(ctx, healthURL) {
		if time.Now().After(deadline) {
			return fmt.Errorf("%s did not answer 200 within %s", healthURL, healthTimeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	if err := b.check(ctx, "auth", "{{.Image}}", "supabase/auth:"+b.version); err != nil {
		return err
	}
	return b.check(ctx, "auth", rtLabel, fmt.Sprint(b.rt))
}

// rtLabel reads the refresh token algorithm label of deploy/compose.yaml.
const rtLabel = `{{.Label "sello.rt-version"}}`

// Down stops and removes the bench.
func Down(ctx context.Context, log io.Writer) error {
	b, err := open("", DefaultRTVersion, log)
	if err != nil {
		return err
	}
	return b.compose(ctx, "down")
}

func open(version string, rt int, log io.Writer) (*bench, error) {
	if err := checkDocker(); err != nil {
		return nil, err
	}
	dir, hash, err := extract()
	if err != nil {
		return nil, err
	}
	if version == "" {
		version = DefaultVersion
	}
	return &bench{dir: dir, hash: hash, version: version, rt: rt, log: log, project: project, file: "compose.yaml"}, nil
}

func checkDocker() error {
	if _, err := lookPath("docker"); err != nil {
		return fmt.Errorf("%w: docker: %v", ErrMissing, err)
	}
	if err := exec.Command("docker", "info", "--format", "{{.ServerVersion}}").Run(); err != nil {
		return fmt.Errorf("%w: docker daemon: %v", ErrMissing, err)
	}
	if err := exec.Command("docker", "compose", "version").Run(); err != nil {
		return fmt.Errorf("%w: docker compose: %v", ErrMissing, err)
	}
	return nil
}

// Dir is the directory the embedded files are extracted to, with deploy/
// inside it.
func Dir() (string, error) {
	dir, _, err := extract()
	return dir, err
}

// extract writes the embedded files to <UserCacheDir>/sello/<hash>/ once.
func extract() (dir, hash string, err error) {
	h := sha256.New()
	err = fs.WalkDir(sello.Files, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := sello.Files.ReadFile(p)
		fmt.Fprintf(h, "%s\x00%d\x00", p, len(data))
		h.Write(data)
		return err
	})
	if err != nil {
		return "", "", err
	}
	hash = hex.EncodeToString(h.Sum(nil))[:12]
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", "", err
	}
	dir = filepath.Join(cache, "sello", hash)
	if _, err := os.Stat(dir); err == nil {
		return dir, hash, nil
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return "", "", err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(dir), hash+".tmp-")
	if err != nil {
		return "", "", err
	}
	defer os.RemoveAll(tmp)
	if err := os.CopyFS(tmp, sello.Files); err != nil {
		return "", "", err
	}
	if err := os.Rename(tmp, dir); err != nil {
		if _, statErr := os.Stat(dir); statErr != nil {
			return "", "", err
		}
	}
	return dir, hash, nil
}

// FixturesImage builds sello/fixtures:<hash> of the embedded files if it does
// not exist and returns its name.
func FixturesImage(ctx context.Context, log io.Writer) (string, error) {
	b, err := open("", DefaultRTVersion, log)
	if err != nil {
		return "", err
	}
	return "sello/fixtures:" + b.hash, b.buildFixtures(ctx)
}

func (b *bench) buildFixtures(ctx context.Context) error {
	image := "sello/fixtures:" + b.hash
	if exec.CommandContext(ctx, "docker", "image", "inspect", image).Run() == nil {
		return nil
	}
	cmd := exec.CommandContext(ctx, "docker", "build", "-t", image, "-f", filepath.Join(b.dir, "deploy", "fixtures.Dockerfile"), b.dir)
	cmd.Stdout, cmd.Stderr = b.log, b.log
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("docker build %s: %w", image, err)
	}
	return nil
}

// portBusy is how long "docker compose up" is retried while Docker cannot bind
// a published port. The host ports 53000, 54329..54331, 58025, 59000 and 59001
// lie in the Linux ephemeral range, so a loopback connection of an earlier
// step left in TIME-WAIT on one of them (63 s measured) blocks the bind
// (vault/RESEARCH.md §28).
const portBusy = 90 * time.Second

func (b *bench) compose(ctx context.Context, args ...string) error {
	full := append([]string{"compose", "-p", b.project, "-f", filepath.Join(b.dir, "deploy", b.file)}, args...)
	deadline := time.Now().Add(portBusy)
	for {
		var out strings.Builder
		cmd := exec.CommandContext(ctx, "docker", full...)
		cmd.Env = append(os.Environ(), Env(b.version, b.hash, b.rt)...)
		cmd.Stdout, cmd.Stderr = b.log, io.MultiWriter(b.log, &out)
		err := cmd.Run()
		if err == nil {
			return nil
		}
		if args[0] != "up" || !strings.Contains(out.String(), "address already in use") || time.Now().After(deadline) {
			return fmt.Errorf("docker compose %s: %w", strings.Join(args, " "), err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

func (b *bench) healthy(ctx context.Context, url string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false
	}
	resp, err := Client().Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// check compares a docker ps --format field of the service container.
func (b *bench) check(ctx context.Context, service, format, want string) error {
	out, err := exec.CommandContext(ctx, "docker", "ps",
		"--filter", "label=com.docker.compose.project="+b.project,
		"--filter", "label=com.docker.compose.service="+service,
		"--format", format).Output()
	if err != nil {
		return fmt.Errorf("docker ps: %w", err)
	}
	if got := strings.TrimSpace(string(out)); got != want {
		return fmt.Errorf("%s container has %s = %q, want %q", service, format, got, want)
	}
	return nil
}
