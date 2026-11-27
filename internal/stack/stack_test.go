package stack

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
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
