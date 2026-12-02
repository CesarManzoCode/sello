package stack

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestEnv(t *testing.T) {
	if got := Env("", "h1", 1); !slices.Equal(got, []string{"SELLO_AUTH_TAG=v2.199.0", "SELLO_FIXTURES_TAG=h1", "SELLO_RT_VERSION=1"}) {
		t.Fatalf("default: %v", got)
	}
	if got := Env("v2.193.0", "h1", 2); got[0] != "SELLO_AUTH_TAG=v2.193.0" || got[2] != "SELLO_RT_VERSION=2" {
		t.Fatalf("--version: %v", got)
	}
}

func TestMissingDockerExits77(t *testing.T) {
	defer func(f func(string) (string, error)) { lookPath = f }(lookPath)
	lookPath = func(string) (string, error) { return "", errors.New("not found") }
	if code := ExitCode(Up(context.Background(), "", DefaultRTVersion, io.Discard)); code != 77 {
		t.Fatalf("up exit %d, want 77", code)
	}
	if code := ExitCode(Down(context.Background(), io.Discard)); code != 77 {
		t.Fatalf("down exit %d, want 77", code)
	}
}

func TestClientResolvesSelloTest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	port := srv.URL[strings.LastIndex(srv.URL, ":"):]
	resp, err := Client().Get("http://auth.sello.test" + port + "/health")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("get: %v %v", resp, err)
	}
	resp.Body.Close()
	if got := dialAddr("example.com:80"); got != "example.com:80" {
		t.Fatalf("other host rewritten to %s", got)
	}
}

func TestComposeRetriesBusyPort(t *testing.T) {
	dir := t.TempDir()
	// The fake docker fails the first call of each command with Docker's bind error.
	script := "#!/bin/sh\nf=" + dir + "/$6\nif [ ! -e \"$f\" ]; then : > \"$f\"; echo 'failed to bind host port 127.0.0.1:53000/tcp: address already in use' >&2; exit 1; fi\n"
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	b := &bench{dir: dir, project: "p", file: "compose.yaml", log: io.Discard}
	if err := b.compose(context.Background(), "up", "-d"); err != nil {
		t.Fatalf("up not retried: %v", err)
	}
	if err := b.compose(context.Background(), "down"); err == nil {
		t.Fatal("down retried")
	}
}

// deploy/auth.env does not set the reuse interval, so the bench runs with the
// server's 0 s.
func TestReuseWindowUnset(t *testing.T) {
	for _, v := range []string{"", "v2.184.0", "v2.193.0"} {
		if got, err := ReuseWindow(v); err != nil || got != 0*time.Second {
			t.Fatalf("ReuseWindow(%q) = %s, %v; want 0s", v, got, err)
		}
	}
}
